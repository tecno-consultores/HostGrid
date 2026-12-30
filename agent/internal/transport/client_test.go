package transport_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tecno-consultores/HostGrid/agent/internal/transport"
)

func TestNewClientUsesEnvironmentProxyByDefault(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "https://env-relay.dmz:8443")
	t.Setenv("HTTP_PROXY", "")
	t.Setenv("NO_PROXY", "bypass.internal")

	client, err := transport.NewClient(transport.ClientOptions{
		ServerURL:    "https://control.internal:8443",
		AgentVersion: "0.1.0",
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	tr, ok := client.HTTPClient.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("expected *http.Transport, got %T", client.HTTPClient.Transport)
	}
	if tr.Proxy == nil {
		t.Fatal("expected Proxy function to be configured by default")
	}
	if tr.TLSClientConfig == nil || tr.TLSClientConfig.MinVersion != tls.VersionTLS13 {
		t.Fatal("expected TLS 1.3 minimum version")
	}
	if tr.TLSHandshakeTimeout <= 0 || tr.IdleConnTimeout <= 0 {
		t.Fatalf("expected hardened cloned transport timeouts, got TLSHandshakeTimeout=%v IdleConnTimeout=%v", tr.TLSHandshakeTimeout, tr.IdleConnTimeout)
	}

	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://control.internal:8443/api/v1/snapshots", nil)
	if err != nil {
		t.Fatal(err)
	}
	gotProxy, err := tr.Proxy(req)
	if err != nil {
		t.Fatalf("tr.Proxy failed: %v", err)
	}
	if gotProxy == nil || gotProxy.String() != "https://env-relay.dmz:8443" {
		t.Fatalf("expected env proxy https://env-relay.dmz:8443, got %v", gotProxy)
	}

	bypassReq, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://bypass.internal:8443/healthz", nil)
	if err != nil {
		t.Fatal(err)
	}
	bypassProxy, err := tr.Proxy(bypassReq)
	if err != nil {
		t.Fatalf("tr.Proxy bypass failed: %v", err)
	}
	if bypassProxy != nil {
		t.Fatalf("expected nil proxy for NO_PROXY host, got %v", bypassProxy)
	}
}

func TestNewClientExplicitProxyURLOverridesEnvAndRoutesTraffic(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "https://ignored-env-proxy.internal:9999")

	for _, proxyRaw := range []string{
		"http://relay.dmz:3128",
		"https://relay.dmz:8443",
		"https://relay.dmz:8443/",
		"http://[::1]:3128",
	} {
		client, err := transport.NewClient(transport.ClientOptions{
			ServerURL:    "https://control.internal:8443",
			AgentVersion: "0.1.0",
			ProxyURL:     "  " + proxyRaw + "  ",
		})
		if err != nil {
			t.Fatalf("NewClient(%q) failed: %v", proxyRaw, err)
		}
		tr := client.HTTPClient.Transport.(*http.Transport)
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://control.internal:8443/api/v1/bundles/lynis/latest/manifest", nil)
		gotProxy, err := tr.Proxy(req)
		if err != nil {
			t.Fatalf("tr.Proxy failed for %q: %v", proxyRaw, err)
		}
		if gotProxy == nil || gotProxy.String() != proxyRaw {
			t.Fatalf("expected explicit proxy %q, got %v", proxyRaw, gotProxy)
		}
	}

	// End-to-end check: verify HTTP requests are actually forwarded through the configured proxy server.
	var proxiedTarget string
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxiedTarget = r.URL.String()
		w.WriteHeader(http.StatusOK)
	}))
	defer proxySrv.Close()

	client, err := transport.NewClient(transport.ClientOptions{
		ServerURL:    "http://127.0.0.1:19999",
		Credential:   "hg_agent_test_cred",
		AgentVersion: "0.1.0",
		ProxyURL:     proxySrv.URL,
	})
	if err != nil {
		t.Fatalf("NewClient with local proxy failed: %v", err)
	}
	if err := client.Heartbeat(context.Background(), "host-123", transport.HeartbeatRequest{
		AgentVersion: "0.1.0",
		UptimeSec:    42,
	}); err != nil {
		t.Fatalf("Heartbeat via proxy failed: %v", err)
	}
	expectedURL, _ := url.Parse("http://127.0.0.1:19999/api/v1/agents/host-123/heartbeat")
	if proxiedTarget != expectedURL.String() {
		t.Fatalf("expected proxy to receive %q, got %q", expectedURL.String(), proxiedTarget)
	}
}

func TestNewClientTLS13MTLSOverHTTPConnectProxy(t *testing.T) {
	pkiDir := t.TempDir()
	caPEM, serverCert, clientCertPath, clientKeyPath := generateTestMTLSBundle(t, pkiDir)
	caPath := filepath.Join(pkiDir, "ca.pem")
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(caPEM) {
		t.Fatal("failed to load test CA pool")
	}

	var sawClientCN atomic.Value
	cpSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || len(r.TLS.PeerCertificates) == 0 {
			http.Error(w, "tls 1.3 mTLS required", http.StatusForbidden)
			return
		}
		sawClientCN.Store(r.TLS.PeerCertificates[0].Subject.CommonName)
		if r.URL.Path == "/api/v1/enrollments/register" {
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(transport.EnrollResponse{
				HostID:               "550e8400-e29b-41d4-a716-446655440000",
				AgentCredential:      "hg_agent_cred_mtls",
				BundleSigningPubKey:  "dGVzdC1wdWJrZXk=",
				HeartbeatIntervalSec: 300,
				ScanIntervalSec:      3600,
			})
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	cpSrv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{serverCert},
		ClientCAs:    caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}
	cpSrv.StartTLS()
	defer cpSrv.Close()

	var connectCount atomic.Int32
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "CONNECT required", http.StatusMethodNotAllowed)
			return
		}
		connectCount.Add(1)
		dialer := &net.Dialer{Timeout: 5 * time.Second}
		destConn, err := dialer.DialContext(r.Context(), "tcp", r.Host)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		hijacker, ok := w.(http.Hijacker)
		if !ok {
			_ = destConn.Close()
			http.Error(w, "hijacking not supported", http.StatusInternalServerError)
			return
		}
		clientConn, _, err := hijacker.Hijack()
		if err != nil {
			_ = destConn.Close()
			return
		}
		_, _ = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
		go func() {
			defer func() { _ = destConn.Close() }()
			defer func() { _ = clientConn.Close() }()
			_, _ = io.Copy(destConn, clientConn)
		}()
		go func() {
			defer func() { _ = destConn.Close() }()
			defer func() { _ = clientConn.Close() }()
			_, _ = io.Copy(clientConn, destConn)
		}()
	}))
	defer proxySrv.Close()

	client, err := transport.NewClient(transport.ClientOptions{
		ServerURL:      cpSrv.URL,
		AgentVersion:   "0.1.0",
		CACertPath:     caPath,
		ClientCertPath: clientCertPath,
		ClientKeyPath:  clientKeyPath,
		ProxyURL:       proxySrv.URL,
	})
	if err != nil {
		t.Fatalf("NewClient for mTLS CONNECT proxy failed: %v", err)
	}

	resp, err := client.Enroll(context.Background(), transport.EnrollRequest{
		EnrollmentToken: "hg_enroll_test",
		Hostname:        "srv-dmz-01",
	})
	if err != nil {
		t.Fatalf("Enroll via TLS 1.3 mTLS CONNECT proxy failed: %v", err)
	}
	if resp.HostID != "550e8400-e29b-41d4-a716-446655440000" {
		t.Fatalf("unexpected EnrollResponse: %+v", resp)
	}
	if connectCount.Load() != 1 {
		t.Fatalf("expected exactly 1 CONNECT tunnel through proxy, got %d", connectCount.Load())
	}
	if gotCN, _ := sawClientCN.Load().(string); gotCN != "hostgrid-test-agent" {
		t.Fatalf("expected server to verify mTLS CN hostgrid-test-agent, got %q", gotCN)
	}
}

func TestNewClientRejectsInvalidProxyURLsWithoutLeakingCredentials(t *testing.T) {
	const secret = "placeholder-proxy-pass-99"
	invalidProxies := []string{
		"socks5://user:" + secret + "@relay.dmz:1080",
		"ftp://relay.dmz:21",
		"file:///etc/passwd",
		"relay.dmz:3128",
		"user:" + secret + "@relay.dmz:3128",
		"http://",
		"https://",
		"http://user:" + secret + "@:3128",
		"http://user:" + secret + "@[::1",
		"http://relay.dmz:0",
		"http://relay.dmz:65536",
		"http://relay.dmz:99999",
		"https://relay.dmz:8443/subpath",
		"https://relay.dmz:8443?foo=bar",
		"https://relay.dmz:8443#frag",
		"http:opaque.relay.dmz:3128",
		"http://user:" + secret + "@relay.dmz:3128/\n",
		"http://user:" + secret + "@relay.dmz:3128/foo\r\nX-Injected: 1",
	}

	for _, badProxy := range invalidProxies {
		_, err := transport.NewClient(transport.ClientOptions{
			ServerURL:    "https://control.internal:8443",
			AgentVersion: "0.1.0",
			ProxyURL:     badProxy,
		})
		if err == nil {
			t.Errorf("expected error for invalid ProxyURL %q, got nil", badProxy)
			continue
		}
		if strings.Contains(err.Error(), secret) {
			t.Errorf("error for invalid ProxyURL leaked proxy credentials: %v", err)
		}
	}
}

func generateTestMTLSBundle(t *testing.T, dir string) ([]byte, tls.Certificate, string, string) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "HostGrid Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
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
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	srvKeyDER, err := x509.MarshalECPrivateKey(srvKey)
	if err != nil {
		t.Fatal(err)
	}
	srvCert, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: srvKeyDER}),
	)
	if err != nil {
		t.Fatal(err)
	}

	cliKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cliTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "hostgrid-test-agent"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	cliDER, err := x509.CreateCertificate(rand.Reader, cliTmpl, caCert, &cliKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	cliKeyDER, err := x509.MarshalECPrivateKey(cliKey)
	if err != nil {
		t.Fatal(err)
	}

	cliCertPath := filepath.Join(dir, "client.crt")
	cliKeyPath := filepath.Join(dir, "client.key")
	if err := os.WriteFile(cliCertPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cliDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cliKeyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: cliKeyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return caPEM, srvCert, cliCertPath, cliKeyPath
}

func TestClientRotateCredential(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/agents/550e8400-e29b-41d4-a716-446655440000/rotate-credential" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Authorization") != "Bearer hg_agent_old" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(transport.RotateCredentialResponse{
			HostID:          "550e8400-e29b-41d4-a716-446655440000",
			AgentCredential: "hg_agent_rotated_new",
			RotatedAt:       "2026-11-28T00:00:00.000Z",
		})
	}))
	defer srv.Close()

	client, err := transport.NewClient(transport.ClientOptions{
		ServerURL:    srv.URL,
		Credential:   "hg_agent_old",
		AgentVersion: "0.1.0",
	})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.RotateCredential(context.Background(), "550e8400-e29b-41d4-a716-446655440000")
	if err != nil {
		t.Fatalf("RotateCredential failed: %v", err)
	}
	if resp.AgentCredential != "hg_agent_rotated_new" {
		t.Fatalf("unexpected rotated credential: %+v", resp)
	}
}

func TestNewClientBlocksRedirectsWithoutLeakingCredentials(t *testing.T) {
	var redirectTargetHits atomic.Int32
	trapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		redirectTargetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer trapSrv.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, trapSrv.URL+"/steal", http.StatusFound)
	}))
	defer redirector.Close()

	client, err := transport.NewClient(transport.ClientOptions{
		ServerURL:    redirector.URL,
		Credential:   "hg_agent_secret_token",
		AgentVersion: "0.3.2",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Heartbeat(context.Background(), "host-1", transport.HeartbeatRequest{AgentVersion: "0.3.2"}); err == nil || !strings.Contains(err.Error(), "302") {
		t.Fatalf("expected HTTP 302 error without following redirect on HTTPClient, got %v", err)
	}
	if stream, err := client.DownloadToolStream(context.Background(), "/api/v1/bundles/lynis/3.1.4/download"); err == nil || !strings.Contains(err.Error(), "302") {
		if stream != nil {
			_ = stream.Close()
		}
		t.Fatalf("expected HTTP 302 error without following redirect on DownloadClient, got %v", err)
	}
	if redirectTargetHits.Load() != 0 {
		t.Fatalf("expected 0 hits on redirect target server, got %d", redirectTargetHits.Load())
	}
}

func TestNewClientRejectsDisallowedSchemesOnLoopbackAndUnsafeDownloadPaths(t *testing.T) {
	for _, badServer := range []string{
		"ftp://127.0.0.1:21",
		"file://localhost/etc/passwd",
		"gopher://127.0.0.1:70",
		"http://control.example.com:8443",
		"https://control.internal:8443/\r\nX-Inject: 1",
	} {
		if _, err := transport.NewClient(transport.ClientOptions{
			ServerURL:    badServer,
			AgentVersion: "0.3.2",
		}); err == nil {
			t.Errorf("expected ServerURL %q to be rejected", badServer)
		}
	}

	client, err := transport.NewClient(transport.ClientOptions{
		ServerURL:    "http://127.0.0.1:19998",
		Credential:   "hg_agent_tok",
		AgentVersion: "0.3.2",
	})
	if err != nil {
		t.Fatalf("expected loopback HTTP server URL to be accepted, got %v", err)
	}
	for _, badPath := range []string{
		"/api/v1/other/lynis",
		"/api/v1/bundles/../../etc/passwd",
		"/api/v1/bundles/lynis/%2e%2e/secret",
		"/api/v1/bundles/lynis/%2E%2E/secret",
		"/api/v1/bundles/lynis/1.0%2fdownload",
		"/api/v1/bundles/lynis/1.0%2Fdownload",
		"/api/v1/bundles/lynis/1.0%5cdownload",
		"/api/v1/bundles/lynis/1.0%5Cdownload",
		"/api/v1/bundles/lynis/1.0\\download",
		"/api/v1/bundles/lynis/1.0/download\r\nX-Inject: 1",
		"/api/v1/bundles/lynis/1.0/download\x00",
		"/api/v1/bundles/https://evil.example/a",
	} {
		stream, dlErr := client.DownloadToolStream(context.Background(), badPath)
		if dlErr == nil {
			_ = stream.Close()
			t.Errorf("expected disallowed download path %q to be rejected", badPath)
		}
	}
}

func TestClientReusesSingleTCPConnectionAcrossSequentialCalls(t *testing.T) {
	var newConns atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/agents/h-ka/heartbeat":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok"}` + "\n"))
		case "/api/v1/snapshots":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"snapshot_id":"snap-1"}` + "\n"))
		case "/api/v1/agents/h-ka/patch-jobs/plan-1/result":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"recorded":true}` + "\n"))
		case "/api/v1/agents/h-ka/patch-jobs":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`[{"plan_id":"plan-1","mode":"dry_run","packages":["curl"]}]` + "\n"))
		case "/api/v1/bundles/lynis/missing/download":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"detail":"bundle not found"}` + "\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	srv.Config.ConnState = func(_ net.Conn, st http.ConnState) {
		if st == http.StateNew {
			newConns.Add(1)
		}
	}
	srv.Start()
	defer srv.Close()

	client, err := transport.NewClient(transport.ClientOptions{
		ServerURL:    srv.URL,
		Credential:   "hg_agent_keepalive",
		AgentVersion: "0.3.2",
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	if err := client.Heartbeat(ctx, "h-ka", transport.HeartbeatRequest{AgentVersion: "0.3.2", UptimeSec: 10}); err != nil {
		t.Fatalf("Heartbeat 1 failed: %v", err)
	}
	if err := client.SendSnapshot(ctx, transport.SnapshotPayload{HostID: "h-ka", Hostname: "srv-ka"}); err != nil {
		t.Fatalf("SendSnapshot failed: %v", err)
	}
	if err := client.ReportPatchJobResult(ctx, "h-ka", "plan-1", transport.PatchJobResult{Mode: "dry_run", Status: "dry_run_only", Succeeded: true}); err != nil {
		t.Fatalf("ReportPatchJobResult 1 failed: %v", err)
	}
	if err := client.Heartbeat(ctx, "h-ka", transport.HeartbeatRequest{AgentVersion: "0.3.2", UptimeSec: 20}); err != nil {
		t.Fatalf("Heartbeat 2 failed: %v", err)
	}
	if err := client.ReportPatchJobResult(ctx, "h-ka", "plan-1", transport.PatchJobResult{Mode: "dry_run", Status: "dry_run_only", Succeeded: true}); err != nil {
		t.Fatalf("ReportPatchJobResult 2 failed: %v", err)
	}
	jobs, err := client.FetchPatchJobs(ctx, "h-ka")
	if err != nil || len(jobs) != 1 {
		t.Fatalf("FetchPatchJobs failed: jobs=%+v err=%v", jobs, err)
	}
	if stream, dlErr := client.DownloadToolStream(ctx, "/api/v1/bundles/lynis/missing/download"); dlErr == nil {
		_ = stream.Close()
		t.Fatal("expected 404 error from DownloadToolStream")
	}
	if err := client.Heartbeat(ctx, "h-ka", transport.HeartbeatRequest{AgentVersion: "0.3.2", UptimeSec: 30}); err != nil {
		t.Fatalf("Heartbeat 3 after 404 download failed: %v", err)
	}

	if got := newConns.Load(); got != 1 {
		t.Fatalf("expected all sequential calls to reuse 1 TCP keep-alive connection, got newConns=%d", got)
	}
}
