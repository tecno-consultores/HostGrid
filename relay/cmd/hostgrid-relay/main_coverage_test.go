package main

import (
	"context"
	"crypto/tls"
	"flag"
	"net"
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

	t.Setenv("TEST_RELAY_DUR_OK", "15s")
	if d, set, err := parsePositiveEnvDuration("TEST_RELAY_DUR_OK"); err != nil || !set || d != 15*time.Second {
		t.Fatalf("expected (15s, true, nil), got (%v, %v, %v)", d, set, err)
	}
	t.Setenv("TEST_RELAY_DUR_BAD", "not-a-dur")
	if _, _, err := parsePositiveEnvDuration("TEST_RELAY_DUR_BAD"); err == nil {
		t.Fatal("expected fail-closed error for invalid duration env")
	}
	t.Setenv("TEST_RELAY_DUR_ZERO", "0s")
	if _, _, err := parsePositiveEnvDuration("TEST_RELAY_DUR_ZERO"); err == nil {
		t.Fatal("expected fail-closed error for zero duration env")
	}
	if d, set, err := parsePositiveEnvDuration("TEST_RELAY_DUR_UNSET_XYZ"); err != nil || set || d != 0 {
		t.Fatalf("expected (0, false, nil) for unset duration env, got (%v, %v, %v)", d, set, err)
	}
	t.Setenv("TEST_RELAY_DUR_EMPTY", "   ")
	if d, set, err := parsePositiveEnvDuration("TEST_RELAY_DUR_EMPTY"); err != nil || set || d != 0 {
		t.Fatalf("expected (0, false, nil) for blank duration env, got (%v, %v, %v)", d, set, err)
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

	// Verify version, healthcheck, and startup error routing through exitProcess
	origArgs := os.Args
	origExit := exitProcess
	defer func() {
		os.Args = origArgs
		exitProcess = origExit
	}()
	var exitCode int
	exitProcess = func(code int) { exitCode = code }

	os.Args = []string{"hostgrid-relay", "version"}
	if !handleSubcommands() {
		t.Fatal("expected version subcommand to be handled")
	}
	os.Args = []string{"hostgrid-relay", "healthcheck", "--help"}
	exitCode = 0
	if !handleSubcommands() || exitCode != 0 {
		t.Fatalf("expected healthcheck --help handled with exit 0, got exitCode=%d", exitCode)
	}
	os.Args = []string{"hostgrid-relay", "healthcheck", "--url", "http://127.0.0.1:1/healthz"}
	exitCode = 0
	if !handleSubcommands() || exitCode != 1 {
		t.Fatalf("expected failing healthcheck to route exitProcess(1), got exitCode=%d", exitCode)
	}
	os.Args = []string{"hostgrid-relay"}
	if handleSubcommands() {
		t.Fatal("expected bare args not to be handled as subcommand")
	}

	exitCode = 0
	handleRelayStartupError(flag.ErrHelp)
	if exitCode != 0 {
		t.Fatalf("expected flag.ErrHelp not to exit non-zero, got %d", exitCode)
	}

	// Occupied address triggers serveRelayGracefully error path -> exitProcess(1)
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	occupiedAddr := ln.Addr().String()
	exitCode = 0
	serveRelayGracefully(&http.Server{Addr: occupiedAddr, ReadHeaderTimeout: time.Second}, relayConfig{listenAddr: occupiedAddr}, false)
	if exitCode != 1 {
		t.Fatalf("expected serveRelayGracefully listen error to route exitProcess(1), got %d", exitCode)
	}
}
