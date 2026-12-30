package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

func generateTestPKI(t *testing.T, dir string) (caPEMPath, srvCertPath, srvKeyPath, cliCertPath, cliKeyPath string) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "HostGrid Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPEMPath = filepath.Join(dir, "ca.pem")
	writePEM(t, caPEMPath, "CERTIFICATE", caDER)

	issue := func(prefix string, serial int64, extUsage x509.ExtKeyUsage) (string, string) {
		key, kErr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if kErr != nil {
			t.Fatal(kErr)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: prefix},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{extUsage},
			IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
			DNSNames:     []string{"localhost"},
		}
		der, cErr := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
		if cErr != nil {
			t.Fatal(cErr)
		}
		keyDER, mErr := x509.MarshalECPrivateKey(key)
		if mErr != nil {
			t.Fatal(mErr)
		}
		cPath := filepath.Join(dir, prefix+".crt")
		kPath := filepath.Join(dir, prefix+".key")
		writePEM(t, cPath, "CERTIFICATE", der)
		writePEM(t, kPath, "EC PRIVATE KEY", keyDER)
		return cPath, kPath
	}

	srvCertPath, srvKeyPath = issue("server", 2, x509.ExtKeyUsageServerAuth)
	cliCertPath, cliKeyPath = issue("client", 3, x509.ExtKeyUsageClientAuth)
	return caPEMPath, srvCertPath, srvKeyPath, cliCertPath, cliKeyPath
}

func writePEM(t *testing.T, path, blockType string, der []byte) {
	t.Helper()
	data := pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der})
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestBuildServerRejectsMisconfiguredTLSAndMTLS(t *testing.T) {
	if _, _, err := buildServer(relayConfig{
		upstreamURL: "https://127.0.0.1:8443",
		tlsCert:     "/tmp/cert.pem",
	}); err == nil {
		t.Fatal("expected error when --tls-cert is set without --tls-key")
	}

	if _, _, err := buildServer(relayConfig{
		upstreamURL: "https://127.0.0.1:8443",
		clientCA:    "/tmp/ca.pem",
	}); err == nil {
		t.Fatal("expected error when --client-ca is set without TLS cert/key")
	}

	// Fail-closed: no TLS certs MUST be rejected even on loopback unless allowInsecureHTTP is set.
	if _, _, err := buildServer(relayConfig{
		listenAddr:  "127.0.0.1:8443",
		upstreamURL: "https://127.0.0.1:8443",
	}); err == nil {
		t.Fatal("expected fail-closed error when TLS cert/key omitted without --allow-insecure-http")
	}

	// Fail-closed: --allow-insecure-http MUST be rejected on non-loopback addresses (0.0.0.0 / :8443).
	for _, nonLoopback := range []string{":8443", "0.0.0.0:8443", "[::]:8443", "10.0.0.5:8443"} {
		if _, _, err := buildServer(relayConfig{
			listenAddr:        nonLoopback,
			upstreamURL:       "https://127.0.0.1:8443",
			allowInsecureHTTP: true,
		}); err == nil {
			t.Fatalf("expected --allow-insecure-http on %q to be rejected", nonLoopback)
		}
	}

	// Allowed: --allow-insecure-http on loopback 127.0.0.1 succeeds and sets MaxHeaderBytes=1MiB.
	srv, useTLS, err := buildServer(relayConfig{
		listenAddr:        "127.0.0.1:8443",
		upstreamURL:       "https://127.0.0.1:8443",
		allowInsecureHTTP: true,
	})
	if err != nil || useTLS {
		t.Fatalf("expected loopback insecure HTTP allowed explicitly, got useTLS=%v err=%v", useTLS, err)
	}
	if srv.MaxHeaderBytes != 1<<20 {
		t.Fatalf("expected MaxHeaderBytes=1MiB, got %d", srv.MaxHeaderBytes)
	}
}

func TestRelayTLS13AndMTLSEndToEndAndHealthcheck(t *testing.T) {
	pkiDir := t.TempDir()
	caPEM, srvCert, srvKey, cliCert, cliKey := generateTestPKI(t, pkiDir)

	// TLS 1.3 upstream mock Control Plane
	upCert, err := tls.LoadX509KeyPair(srvCert, srvKey)
	if err != nil {
		t.Fatal(err)
	}
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/agents/550e8400-e29b-41d4-a716-446655440001/patch-jobs" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`[]`))
			return
		}
		http.NotFound(w, r)
	}))
	upstream.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{upCert},
	}
	upstream.StartTLS()
	defer upstream.Close()

	srv, useTLS, err := buildServer(relayConfig{
		listenAddr:  "127.0.0.1:0",
		upstreamURL: upstream.URL,
		cacheDir:    t.TempDir(),
		tlsCert:     srvCert,
		tlsKey:      srvKey,
		clientCA:    caPEM,
		upstreamCA:  caPEM,
	})
	if err != nil || !useTLS {
		t.Fatalf("expected valid TLS 1.3 mTLS server, got useTLS=%v err=%v", useTLS, err)
	}

	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsLn := tls.NewListener(ln, srv.TLSConfig)
	srvCertPair, err := tls.LoadX509KeyPair(srvCert, srvKey)
	if err != nil {
		t.Fatal(err)
	}
	srv.TLSConfig.Certificates = []tls.Certificate{srvCertPair}
	go func() {
		_ = srv.Serve(tlsLn)
	}()
	defer func() { _ = srv.Close() }()

	relayURL := "https://" + ln.Addr().String()
	caBytes, err := os.ReadFile(caPEM)
	if err != nil {
		t.Fatal(err)
	}
	caPool := x509.NewCertPool()
	caPool.AppendCertsFromPEM(caBytes)
	clientPair, err := tls.LoadX509KeyPair(cliCert, cliKey)
	if err != nil {
		t.Fatal(err)
	}

	// 1. TLS 1.2 client MUST be rejected
	tls12Client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MaxVersion:   tls.VersionTLS12,
				RootCAs:      caPool,
				Certificates: []tls.Certificate{clientPair},
			},
		},
	}
	reqTLS12, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, relayURL+"/healthz", nil)
	if resp12, err := tls12Client.Do(reqTLS12); err == nil {
		_ = resp12.Body.Close()
		t.Fatal("expected TLS 1.2 connection to be rejected by TLS 1.3 relay")
	}

	// 2. TLS 1.3 client WITHOUT client certificate MUST be rejected by mTLS
	noCertClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS13,
				RootCAs:    caPool,
			},
		},
	}
	reqNoCert, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, relayURL+"/healthz", nil)
	if respNoCert, err := noCertClient.Do(reqNoCert); err == nil {
		_ = respNoCert.Body.Close()
		t.Fatal("expected missing mTLS client cert to be rejected")
	}

	// 3. TLS 1.3 client WITH valid mTLS cert succeeds and forwards to TLS 1.3 upstream
	mtlsClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:   tls.VersionTLS13,
				RootCAs:      caPool,
				Certificates: []tls.Certificate{clientPair},
			},
		},
	}
	reqMTLS, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, relayURL+"/api/v1/agents/550e8400-e29b-41d4-a716-446655440001/patch-jobs", nil)
	resp, err := mtlsClient.Do(reqMTLS)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 over TLS 1.3 mTLS, got resp=%+v err=%v", resp, err)
	}
	_ = resp.Body.Close()

	// 4. Built-in healthcheck subcommand works over TLS 1.3 + mTLS and fails closed on partial client cert
	if err := runHealthcheck([]string{
		"--url", relayURL + "/healthz",
		"--ca-cert", caPEM,
		"--client-cert", cliCert,
		"--client-key", "",
	}); err == nil {
		t.Fatal("expected healthcheck to fail closed when --client-cert is provided without --client-key")
	}
	if err := runHealthcheck([]string{
		"--url", relayURL + "/healthz",
		"--ca-cert", caPEM,
		"--client-cert", cliCert,
		"--client-key", cliKey,
	}); err != nil {
		t.Fatalf("expected TLS 1.3 mTLS healthcheck to pass, got %v", err)
	}
}

func TestParseRelayArgsMaxCacheQuotaD02OptA(t *testing.T) {
	clearEnv := func(t *testing.T) {
		t.Helper()
		t.Setenv("HOSTGRID_RELAY_MAX_CACHE_MB", "")
		t.Setenv("HOSTGRID_RELAY_MAX_CACHE_BYTES", "")
	}

	t.Run("default_512MiB_when_unset", func(t *testing.T) {
		clearEnv(t)
		cfg, err := parseRelayArgs(nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if cfg.maxCacheBytes != 512*bytesPerMiB {
			t.Fatalf("expected 512 MiB default, got %d", cfg.maxCacheBytes)
		}
	})

	t.Run("explicit_max_cache_bytes_does_not_conflict_with_default_mb", func(t *testing.T) {
		clearEnv(t)
		cfg, err := parseRelayArgs([]string{"--max-cache-bytes=1048576"})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if cfg.maxCacheBytes != 1048576 {
			t.Fatalf("expected 1048576 bytes, got %d", cfg.maxCacheBytes)
		}
	})

	t.Run("explicit_max_cache_mb_does_not_conflict_with_default_bytes", func(t *testing.T) {
		clearEnv(t)
		cfg, err := parseRelayArgs([]string{"--max-cache-mb=128"})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if cfg.maxCacheBytes != 128*bytesPerMiB {
			t.Fatalf("expected 128 MiB, got %d", cfg.maxCacheBytes)
		}
	})

	t.Run("env_vars_and_same_knob_cli_override", func(t *testing.T) {
		clearEnv(t)
		t.Setenv("HOSTGRID_RELAY_MAX_CACHE_MB", "64")
		cfg, err := parseRelayArgs(nil)
		if err != nil || cfg.maxCacheBytes != 64*bytesPerMiB {
			t.Fatalf("expected 64 MiB from env, got bytes=%d err=%v", cfg.maxCacheBytes, err)
		}
		cfgOverride, err := parseRelayArgs([]string{"--max-cache-mb=32"})
		if err != nil || cfgOverride.maxCacheBytes != 32*bytesPerMiB {
			t.Fatalf("expected CLI --max-cache-mb to override env, got bytes=%d err=%v", cfgOverride.maxCacheBytes, err)
		}

		clearEnv(t)
		t.Setenv("HOSTGRID_RELAY_MAX_CACHE_BYTES", "2097152")
		cfgBytes, err := parseRelayArgs(nil)
		if err != nil || cfgBytes.maxCacheBytes != 2097152 {
			t.Fatalf("expected 2097152 from env, got bytes=%d err=%v", cfgBytes.maxCacheBytes, err)
		}
		cfgBytesOverride, err := parseRelayArgs([]string{"--max-cache-bytes=4096"})
		if err != nil || cfgBytesOverride.maxCacheBytes != 4096 {
			t.Fatalf("expected CLI --max-cache-bytes to override env, got bytes=%d err=%v", cfgBytesOverride.maxCacheBytes, err)
		}
	})

	t.Run("matching_explicit_mb_and_bytes_agree", func(t *testing.T) {
		clearEnv(t)
		cfg, err := parseRelayArgs([]string{"--max-cache-mb=2", "--max-cache-bytes=2097152"})
		if err != nil || cfg.maxCacheBytes != 2097152 {
			t.Fatalf("expected matching mb and bytes to succeed, got bytes=%d err=%v", cfg.maxCacheBytes, err)
		}
	})

	t.Run("explicit_conflicts_fail_closed", func(t *testing.T) {
		conflictCases := []struct {
			name     string
			envMB    string
			envBytes string
			args     []string
		}{
			{"both_flags_conflict", "", "", []string{"--max-cache-mb=2", "--max-cache-bytes=1048576"}},
			{"both_envs_conflict", "2", "1048576", nil},
			{"env_mb_vs_flag_bytes", "2", "", []string{"--max-cache-bytes=1048576"}},
			{"env_bytes_vs_flag_mb", "", "1048576", []string{"--max-cache-mb=2"}},
		}
		for _, tc := range conflictCases {
			t.Run(tc.name, func(t *testing.T) {
				clearEnv(t)
				if tc.envMB != "" {
					t.Setenv("HOSTGRID_RELAY_MAX_CACHE_MB", tc.envMB)
				}
				if tc.envBytes != "" {
					t.Setenv("HOSTGRID_RELAY_MAX_CACHE_BYTES", tc.envBytes)
				}
				if _, err := parseRelayArgs(tc.args); err == nil || !strings.Contains(err.Error(), "conflicting") {
					t.Fatalf("expected conflict error, got %v", err)
				}
			})
		}
	})

	t.Run("non_numeric_non_positive_and_overflow_fail_closed", func(t *testing.T) {
		overflowMB := fmt.Sprintf("%d", (math.MaxInt64/(1024*1024))+1)
		badCases := []struct {
			name     string
			envMB    string
			envBytes string
			args     []string
		}{
			{"flag_mb_zero", "", "", []string{"--max-cache-mb=0"}},
			{"flag_mb_negative", "", "", []string{"--max-cache-mb=-10"}},
			{"flag_mb_non_numeric", "", "", []string{"--max-cache-mb=abc"}},
			{"flag_mb_overflow", "", "", []string{"--max-cache-mb=" + overflowMB}},
			{"flag_bytes_zero", "", "", []string{"--max-cache-bytes=0"}},
			{"flag_bytes_negative", "", "", []string{"--max-cache-bytes=-1"}},
			{"flag_bytes_non_numeric", "", "", []string{"--max-cache-bytes=10MB"}},
			{"env_mb_zero", "0", "", nil},
			{"env_mb_negative", "-5", "", nil},
			{"env_mb_non_numeric", "notanumber", "", nil},
			{"env_mb_overflow", overflowMB, "", nil},
			{"env_bytes_zero", "", "0", nil},
			{"env_bytes_negative", "", "-1", nil},
			{"env_bytes_non_numeric", "", "xyz", nil},
			{"env_bytes_int64_overflow", "", "9223372036854775808", nil},
		}
		for _, tc := range badCases {
			t.Run(tc.name, func(t *testing.T) {
				clearEnv(t)
				if tc.envMB != "" {
					t.Setenv("HOSTGRID_RELAY_MAX_CACHE_MB", tc.envMB)
				}
				if tc.envBytes != "" {
					t.Setenv("HOSTGRID_RELAY_MAX_CACHE_BYTES", tc.envBytes)
				}
				if _, err := parseRelayArgs(tc.args); err == nil {
					t.Fatalf("expected fail-closed error for %s", tc.name)
				}
			})
		}

		if _, _, err := buildServer(relayConfig{
			listenAddr:        "127.0.0.1:8443",
			upstreamURL:       "https://127.0.0.1:8443",
			allowInsecureHTTP: true,
			maxCacheMB:        (math.MaxInt64 / (1024 * 1024)) + 1,
		}); err == nil {
			t.Fatal("expected buildServer to reject overflowing maxCacheMB")
		}
		if _, _, err := buildServer(relayConfig{
			listenAddr:        "127.0.0.1:8443",
			upstreamURL:       "https://127.0.0.1:8443",
			allowInsecureHTTP: true,
			maxCacheBytes:     -1,
		}); err == nil {
			t.Fatal("expected buildServer to reject negative maxCacheBytes")
		}
	})
}

func TestBuildServerWriteTimeoutSupportsSlowBundleDownloads(t *testing.T) {
	srv, _, err := buildServer(relayConfig{
		listenAddr:        "127.0.0.1:8443",
		upstreamURL:       "https://127.0.0.1:8443",
		allowInsecureHTTP: true,
	})
	if err != nil {
		t.Fatalf("buildServer failed: %v", err)
	}
	if srv.ReadHeaderTimeout != 10*time.Second {
		t.Fatalf("expected ReadHeaderTimeout=10s for slow-header protection, got %v", srv.ReadHeaderTimeout)
	}
	if srv.WriteTimeout < 5*time.Minute {
		t.Fatalf("expected WriteTimeout >= 5m (> 2m coalescedUpstreamTimeout + stream window), got %v", srv.WriteTimeout)
	}
}

func TestRelayMainHelpersAndCLIErrorExits(t *testing.T) {
	// mibToCacheBytes rejects <= 0
	if _, err := mibToCacheBytes(0); err == nil {
		t.Fatal("expected mibToCacheBytes(0) error")
	}
	if _, err := mibToCacheBytes(-5); err == nil {
		t.Fatal("expected mibToCacheBytes(-5) error")
	}

	// resolveServerMaxCacheBytes with positive maxCacheMB and conflict check
	got, err := resolveServerMaxCacheBytes(relayConfig{maxCacheMB: 4})
	if err != nil || got != 4*bytesPerMiB {
		t.Fatalf("expected 4 MiB, got %d err=%v", got, err)
	}
	if _, err := resolveServerMaxCacheBytes(relayConfig{maxCacheMB: 4, maxCacheBytes: 1024}); err == nil {
		t.Fatal("expected conflict error in resolveServerMaxCacheBytes")
	}

	// parsePositiveEnvInt64 when environment variable is completely unset
	unsetKey := "HOSTGRID_RELAY_TEST_DEFINITELY_UNSET_QUOTA"
	_ = os.Unsetenv(unsetKey)
	if v, set, err := parsePositiveEnvInt64(unsetKey); err != nil || set || v != 0 {
		t.Fatalf("expected (0, false, nil) for unset env, got (%d, %v, %v)", v, set, err)
	}

	// buildServer propagates attachInboundTLS client CA read failure
	if _, _, err := buildServer(relayConfig{
		listenAddr:  "127.0.0.1:8443",
		upstreamURL: "https://127.0.0.1:8443",
		tlsCert:     "/tmp/dummy.crt",
		tlsKey:      "/tmp/dummy.key",
		clientCA:    "/nonexistent/missing-client-ca.pem",
	}); err == nil {
		t.Fatal("expected buildServer to fail on missing client CA PEM")
	}

	// main() fails closed with exit code 2 on invalid args and invalid server config
	origArgs := os.Args
	origExit := exitProcess
	t.Cleanup(func() {
		os.Args = origArgs
		exitProcess = origExit
	})
	var gotCode int
	exitProcess = func(code int) { gotCode = code }

	os.Args = []string{"hostgrid-relay", "--max-cache-mb=0"}
	gotCode = 0
	main()
	if gotCode != 2 {
		t.Fatalf("expected exit code 2 on invalid flag, got %d", gotCode)
	}

	os.Args = []string{"hostgrid-relay", "--upstream", "http://remote.example.com:8443"}
	gotCode = 0
	main()
	if gotCode != 2 {
		t.Fatalf("expected exit code 2 on invalid server config, got %d", gotCode)
	}

	os.Args = []string{"hostgrid-relay", "--help"}
	gotCode = 0
	main()
	if gotCode != 0 {
		t.Fatalf("expected exit code 0 on --help, got %d", gotCode)
	}
}

func TestRelayFailClosedSizeAndDurationLimitsL01(t *testing.T) {
	clearLimitEnvs := func(t *testing.T) {
		t.Helper()
		for _, k := range []string{
			"HOSTGRID_RELAY_MAX_CACHE_MB",
			"HOSTGRID_RELAY_MAX_CACHE_BYTES",
			"HOSTGRID_RELAY_MAX_FORWARD_MB",
			"HOSTGRID_RELAY_MAX_BUNDLE_MB",
			"HOSTGRID_RELAY_AUTH_CACHE_TTL",
			"HOSTGRID_RELAY_UPSTREAM_TIMEOUT",
		} {
			t.Setenv(k, "")
		}
	}

	overflowMB := fmt.Sprintf("%d", (math.MaxInt64/(1024*1024))+1)

	// Valid env vars and CLI overrides
	t.Run("valid_env_and_cli_overrides", func(t *testing.T) {
		clearLimitEnvs(t)
		t.Setenv("HOSTGRID_RELAY_MAX_FORWARD_MB", "64")
		t.Setenv("HOSTGRID_RELAY_MAX_BUNDLE_MB", "100")
		t.Setenv("HOSTGRID_RELAY_AUTH_CACHE_TTL", "45s")
		t.Setenv("HOSTGRID_RELAY_UPSTREAM_TIMEOUT", "15s")
		cfg, err := parseRelayArgs(nil)
		if err != nil {
			t.Fatalf("expected valid env limits, got %v", err)
		}
		if cfg.maxForwardMB != 64 || cfg.maxBundleMB != 100 || cfg.authCacheTTL != 45*time.Second || cfg.upstreamTimeout != 15*time.Second {
			t.Fatalf("unexpected env parsed limits: %+v", cfg)
		}

		cfgCLI, err := parseRelayArgs([]string{
			"--max-forward-mb=16",
			"--max-bundle-mb=25",
			"--auth-cache-ttl=20s",
			"--upstream-timeout=10s",
		})
		if err != nil {
			t.Fatalf("expected valid CLI overrides, got %v", err)
		}
		if cfgCLI.maxForwardMB != 16 || cfgCLI.maxBundleMB != 25 || cfgCLI.authCacheTTL != 20*time.Second || cfgCLI.upstreamTimeout != 10*time.Second {
			t.Fatalf("unexpected CLI parsed limits: %+v", cfgCLI)
		}
		if _, _, err := buildServer(relayConfig{
			listenAddr:        "127.0.0.1:8443",
			upstreamURL:       "https://127.0.0.1:8443",
			allowInsecureHTTP: true,
			maxForwardMB:      cfgCLI.maxForwardMB,
			maxBundleMB:       cfgCLI.maxBundleMB,
			authCacheTTL:      cfgCLI.authCacheTTL,
			upstreamTimeout:   cfgCLI.upstreamTimeout,
		}); err != nil {
			t.Fatalf("expected buildServer to accept valid limits, got %v", err)
		}
	})

	// Invalid CLI flags and env vars MUST fail closed
	badCases := []struct {
		name   string
		envKey string
		envVal string
		args   []string
	}{
		{"flag_forward_zero", "", "", []string{"--max-forward-mb=0"}},
		{"flag_forward_neg", "", "", []string{"--max-forward-mb=-1"}},
		{"flag_forward_overflow", "", "", []string{"--max-forward-mb=" + overflowMB}},
		{"env_forward_bad", "HOSTGRID_RELAY_MAX_FORWARD_MB", "abc", nil},
		{"env_forward_overflow", "HOSTGRID_RELAY_MAX_FORWARD_MB", overflowMB, nil},
		{"flag_bundle_zero", "", "", []string{"--max-bundle-mb=0"}},
		{"flag_bundle_neg", "", "", []string{"--max-bundle-mb=-2"}},
		{"flag_bundle_overflow", "", "", []string{"--max-bundle-mb=" + overflowMB}},
		{"env_bundle_zero", "HOSTGRID_RELAY_MAX_BUNDLE_MB", "0", nil},
		{"flag_auth_ttl_zero", "", "", []string{"--auth-cache-ttl=0s"}},
		{"flag_auth_ttl_neg", "", "", []string{"--auth-cache-ttl=-5s"}},
		{"env_auth_ttl_bad", "HOSTGRID_RELAY_AUTH_CACHE_TTL", "invalid", nil},
		{"flag_upstream_timeout_zero", "", "", []string{"--upstream-timeout=0s"}},
		{"flag_upstream_timeout_neg", "", "", []string{"--upstream-timeout=-1s"}},
		{"env_upstream_timeout_zero", "HOSTGRID_RELAY_UPSTREAM_TIMEOUT", "0s", nil},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			clearLimitEnvs(t)
			if tc.envKey != "" {
				t.Setenv(tc.envKey, tc.envVal)
			}
			if _, err := parseRelayArgs(tc.args); err == nil {
				t.Fatalf("expected fail-closed error for %s", tc.name)
			}
		})
	}

	// Programmatic buildServer rejects negative durations and overflowing/negative MiB sizes
	badConfigs := []relayConfig{
		{listenAddr: "127.0.0.1:8443", upstreamURL: "https://127.0.0.1:8443", allowInsecureHTTP: true, authCacheTTL: -time.Second},
		{listenAddr: "127.0.0.1:8443", upstreamURL: "https://127.0.0.1:8443", allowInsecureHTTP: true, upstreamTimeout: -time.Second},
		{listenAddr: "127.0.0.1:8443", upstreamURL: "https://127.0.0.1:8443", allowInsecureHTTP: true, maxForwardMB: -1},
		{listenAddr: "127.0.0.1:8443", upstreamURL: "https://127.0.0.1:8443", allowInsecureHTTP: true, maxForwardMB: maxSafeCacheMB + 1},
		{listenAddr: "127.0.0.1:8443", upstreamURL: "https://127.0.0.1:8443", allowInsecureHTTP: true, maxBundleMB: -1},
		{listenAddr: "127.0.0.1:8443", upstreamURL: "https://127.0.0.1:8443", allowInsecureHTTP: true, maxBundleMB: maxSafeCacheMB + 1},
	}
	for idx, badCfg := range badConfigs {
		if _, _, err := buildServer(badCfg); err == nil {
			t.Fatalf("badConfig[%d]: expected buildServer error, got nil", idx)
		}
	}
}

const relayHelperEnv = "HOSTGRID_RELAY_TEST_HELPER"

func TestHelperProcessRelayMain(t *testing.T) {
	if os.Getenv(relayHelperEnv) != "1" {
		return
	}
	sep := slices.Index(os.Args, "--")
	if sep < 0 {
		os.Exit(99)
	}
	os.Args = append([]string{"hostgrid-relay"}, os.Args[sep+1:]...)
	main()
	os.Exit(0)
}

func runRelaySubprocess(t *testing.T, args ...string) (string, int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmdArgs := append([]string{"-test.run=^TestHelperProcessRelayMain$", "--"}, args...)
	cmd := exec.CommandContext(ctx, os.Args[0], cmdArgs...)
	cmd.Env = append(os.Environ(), relayHelperEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err == nil {
		return string(out), 0
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return string(out), exitErr.ExitCode()
	}
	t.Fatalf("subprocess failed unexpectedly: %v (out=%s)", err, string(out))
	return "", -1
}

func TestRelayCLISubprocessExitCodesAndGracefulSIGTERM(t *testing.T) {
	// 1. Exit 0 on version and --help
	outVer, codeVer := runRelaySubprocess(t, "version")
	if codeVer != 0 || !strings.Contains(outVer, "hostgrid-relay ") {
		t.Fatalf("expected version exit 0, got code=%d out=%q", codeVer, outVer)
	}
	if _, codeHelp := runRelaySubprocess(t, "--help"); codeHelp != 0 {
		t.Fatalf("expected --help exit 0, got %d", codeHelp)
	}

	// 2. Exit 2 on invalid config flag and unexpected positional args (e.g. `serve --client-ca ...`)
	if _, codeBad := runRelaySubprocess(t, "--max-forward-mb=0"); codeBad != 2 {
		t.Fatalf("expected invalid flag exit 2, got %d", codeBad)
	}
	if outPos, codePos := runRelaySubprocess(t, "serve", "--client-ca", "/etc/hostgrid/ca.pem"); codePos != 2 || !strings.Contains(outPos, "unexpected positional arguments") {
		t.Fatalf("expected unexpected positional args exit 2, got code=%d out=%q", codePos, outPos)
	}

	// 3. Exit 1 on failing healthcheck or unexpected healthcheck positional args
	if _, codeHC := runRelaySubprocess(t, "healthcheck", "--url", "http://127.0.0.1:1/healthz"); codeHC != 1 {
		t.Fatalf("expected unreachable healthcheck exit 1, got %d", codeHC)
	}
	if outHCPos, codeHCPos := runRelaySubprocess(t, "healthcheck", "extra", "--ca-cert", "/etc/hostgrid/ca.pem"); codeHCPos != 1 || !strings.Contains(outHCPos, "unexpected positional arguments") {
		t.Fatalf("expected healthcheck positional args exit 1, got code=%d out=%q", codeHCPos, outHCPos)
	}

	// 4. Live relay process shuts down cleanly (exit 0) on SIGTERM
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listenAddr := ln.Addr().String()
	_ = ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(
		ctx,
		os.Args[0],
		"-test.run=^TestHelperProcessRelayMain$",
		"--",
		"--listen", listenAddr,
		"--upstream", upstream.URL,
		"--allow-insecure-http",
		"--cache-dir", t.TempDir(),
	)
	cmd.Env = append(os.Environ(), relayHelperEnv+"=1")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start relay subprocess: %v", err)
	}

	ready := false
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+listenAddr+"/healthz", nil)
		resp, reqErr := http.DefaultClient.Do(req)
		if reqErr == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				ready = true
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !ready {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatal("relay subprocess never became ready on /healthz")
	}

	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("send SIGTERM to relay subprocess: %v", err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("expected graceful SIGTERM exit 0 for relay subprocess, got %v", err)
	}
}

func TestRelayFlagParsersRejectUnexpectedPositionalArgs(t *testing.T) {
	if _, err := parseRelayArgs([]string{"serve", "--client-ca", "/etc/hostgrid/ca.pem"}); err == nil || !strings.Contains(err.Error(), "unexpected positional arguments") {
		t.Fatalf("expected parseRelayArgs positional arg error, got %v", err)
	}
	if err := runHealthcheck([]string{"extra", "--ca-cert", "/etc/hostgrid/ca.pem"}); err == nil || !strings.Contains(err.Error(), "unexpected positional arguments") {
		t.Fatalf("expected runHealthcheck positional arg error, got %v", err)
	}
}
