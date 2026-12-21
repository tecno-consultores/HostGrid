package main

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestEnvHelpersAndLoopbackChecks(t *testing.T) {
	t.Setenv("TEST_RELAY_STR", "custom")
	if got := envOrDefault("TEST_RELAY_STR", "def"); got != "custom" {
		t.Fatalf("expected custom, got %s", got)
	}
	if got := envOrDefault("TEST_RELAY_MISSING_XYZ", "def"); got != "def" {
		t.Fatalf("expected def, got %s", got)
	}

	t.Setenv("TEST_RELAY_BOOL_TRUE", "yes")
	if !envBool("TEST_RELAY_BOOL_TRUE", false) {
		t.Fatal("expected true for yes")
	}
	t.Setenv("TEST_RELAY_BOOL_FALSE", "0")
	if envBool("TEST_RELAY_BOOL_FALSE", true) {
		t.Fatal("expected false for 0")
	}
	if !envBool("TEST_RELAY_BOOL_UNSET_XYZ", true) {
		t.Fatal("expected fallback true")
	}

	t.Setenv("TEST_RELAY_INT_OK", "42")
	if envInt("TEST_RELAY_INT_OK", 10) != 42 {
		t.Fatal("expected 42")
	}
	t.Setenv("TEST_RELAY_INT_BAD", "-5")
	if envInt("TEST_RELAY_INT_BAD", 10) != 10 {
		t.Fatal("expected fallback 10 for negative int")
	}
	if envInt("TEST_RELAY_INT_UNSET_XYZ", 10) != 10 {
		t.Fatal("expected fallback 10 for unset int")
	}

	t.Setenv("TEST_RELAY_DUR_OK", "15s")
	if envDuration("TEST_RELAY_DUR_OK", time.Second) != 15*time.Second {
		t.Fatal("expected 15s")
	}
	t.Setenv("TEST_RELAY_DUR_BAD", "not-a-dur")
	if envDuration("TEST_RELAY_DUR_BAD", 5*time.Second) != 5*time.Second {
		t.Fatal("expected fallback 5s")
	}
	if envDuration("TEST_RELAY_DUR_UNSET_XYZ", 5*time.Second) != 5*time.Second {
		t.Fatal("expected fallback 5s")
	}

	if !isLoopbackListenAddr("127.0.0.1:8443") || !isLoopbackListenAddr("[::1]:8443") || !isLoopbackListenAddr("localhost:8443") {
		t.Fatal("expected loopback addresses to pass")
	}
	if isLoopbackListenAddr("0.0.0.0:8443") || isLoopbackListenAddr("invalid-no-port") {
		t.Fatal("expected non-loopback or invalid listen addr to fail")
	}

	if got := resolveHealthcheckURL(":8443", true); got != "https://127.0.0.1:8443/healthz" {
		t.Fatalf("unexpected TLS health URL: %s", got)
	}
	if got := resolveHealthcheckURL("0.0.0.0:9000", false); got != "http://127.0.0.1:9000/healthz" {
		t.Fatalf("unexpected HTTP health URL: %s", got)
	}
	if got := resolveHealthcheckURL("bad-addr", true); got != "https://127.0.0.1:8443/healthz" {
		t.Fatalf("unexpected fallback health URL: %s", got)
	}
	if got := normalizeLoopbackHost("127.0.0.1"); got != "127.0.0.1" {
		t.Fatalf("unexpected normalized host: %s", got)
	}
}

func TestHealthcheckTLSAndErrorBranches(t *testing.T) {
	tmp := t.TempDir()
	caPEM, srvCert, srvKey, cliCert, cliKey := generateTestPKI(t, tmp)
	badPEM := filepath.Join(tmp, "bad.pem")
	if err := os.WriteFile(badPEM, []byte("not-a-pem"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := buildInboundTLSConfig(filepath.Join(tmp, "missing.pem")); err == nil {
		t.Fatal("expected missing client CA error")
	}
	if _, err := buildInboundTLSConfig(badPEM); err == nil {
		t.Fatal("expected invalid client CA PEM error")
	}
	cfg, err := buildInboundTLSConfig(caPEM)
	if err != nil || cfg.ClientAuth != tls.RequireAndVerifyClientCert {
		t.Fatalf("expected valid mTLS config, got err=%v", err)
	}

	if _, err := buildHealthcheckTLS(filepath.Join(tmp, "missing.pem"), "", ""); err == nil {
		t.Fatal("expected missing health CA error")
	}
	if _, err := buildHealthcheckTLS(badPEM, "", ""); err == nil {
		t.Fatal("expected bad health CA error")
	}
	if _, err := buildHealthcheckTLS(caPEM, cliCert, ""); err == nil {
		t.Fatal("expected mismatched client cert/key error")
	}
	if _, err := buildHealthcheckTLS(caPEM, badPEM, badPEM); err == nil {
		t.Fatal("expected invalid keypair error")
	}
	if _, err := buildHealthcheckTLS(caPEM, cliCert, cliKey); err != nil {
		t.Fatalf("expected valid healthcheck mTLS config: %v", err)
	}

	// Non-200 healthz must return an error
	badSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer badSrv.Close()
	if err := runHealthcheck([]string{"--url", badSrv.URL}); err == nil {
		t.Fatal("expected error for 503 healthcheck")
	}

	// Unreachable URL and invalid flag
	if err := runHealthcheck([]string{"--url", "http://127.0.0.1:1/healthz"}); err == nil {
		t.Fatal("expected connection error")
	}
	if err := runHealthcheck([]string{"--unknown-flag"}); err == nil {
		t.Fatal("expected flag parse error")
	}

	// Verify buildServer succeeds for TLS 1.3 + valid client CA and loopback insecure HTTP
	if _, useTLS, err := buildServer(relayConfig{
		listenAddr:  "127.0.0.1:0",
		upstreamURL: "https://127.0.0.1:8443",
		cacheDir:    filepath.Join(tmp, "cache1"),
		tlsCert:     srvCert,
		tlsKey:      srvKey,
		clientCA:    caPEM,
	}); err != nil || !useTLS {
		t.Fatalf("expected valid TLS server, got useTLS=%v err=%v", useTLS, err)
	}
	if _, useTLS, err := buildServer(relayConfig{
		listenAddr:        "127.0.0.1:0",
		upstreamURL:       "http://127.0.0.1:8000",
		cacheDir:          filepath.Join(tmp, "cache2"),
		allowInsecureHTTP: true,
	}); err != nil || useTLS {
		t.Fatalf("expected valid loopback insecure HTTP server, got useTLS=%v err=%v", useTLS, err)
	}

	// Verify version subcommand helper
	origArgs := os.Args
	defer func() { os.Args = origArgs }()
	os.Args = []string{"hostgrid-relay", "version"}
	if !handleSubcommands() {
		t.Fatal("expected version subcommand to be handled")
	}
	os.Args = []string{"hostgrid-relay"}
	if handleSubcommands() {
		t.Fatal("expected bare args not to be handled as subcommand")
	}
}
