// SPDX-License-Identifier: GPL-3.0-only
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/tecno-consultores/HostGrid/agent/internal/config"
)

func TestDaemonReusesSharedClientAcrossTicksWithoutRereadingCA(t *testing.T) {
	tmpDir := t.TempDir()
	caPEM, serverCert := generateSelfSignedLoopbackTLS(t)
	caPath := filepath.Join(tmpDir, "ca.pem")
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var snapshots atomic.Int32
	var heartbeats atomic.Int32
	cpSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/snapshots":
			n := snapshots.Add(1)
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"status":"ok"}` + "\n"))
			if n >= 2 && heartbeats.Load() >= 1 {
				cancel()
			}
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/heartbeat"):
			h := heartbeats.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok"}` + "\n"))
			if snapshots.Load() >= 2 && h >= 1 {
				cancel()
			}
		default:
			http.NotFound(w, r)
		}
	}))
	cpSrv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{serverCert},
	}
	cpSrv.StartTLS()
	defer cpSrv.Close()

	cfg := &config.AgentConfig{
		ServerURL:        cpSrv.URL,
		HostID:           "550e8400-e29b-41d4-a716-446655440077",
		AgentCredential:  "hg_agent_shared_client",
		ConnectivityMode: "lan",
		Environment:      "prod",
		CACertPath:       caPath,
	}
	client, err := newClientFromConfig(cfg)
	if err != nil {
		t.Fatalf("newClientFromConfig failed: %v", err)
	}

	// Remove the CA file from disk AFTER constructing the shared client.
	// If daemon scans attempted to reconstruct a new client, reading caPath would fail!
	if err := os.Remove(caPath); err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 1)
	go func() {
		done <- runDaemonLoop(ctx, daemonOptions{
			cfg:           cfg,
			client:        client,
			skipLynis:     true,
			patchInterval: 0,
			hbInterval:    25 * time.Millisecond,
			scanInterval:  30 * time.Millisecond,
		})
	}()

	select {
	case runErr := <-done:
		if runErr != nil {
			t.Fatalf("runDaemonLoop failed: %v", runErr)
		}
	case <-time.After(35 * time.Second):
		cancel()
		t.Fatalf("timed out waiting for shared-client daemon ticks (snapshots=%d heartbeats=%d)", snapshots.Load(), heartbeats.Load())
	}

	if snapshots.Load() < 2 || heartbeats.Load() < 1 {
		t.Fatalf("expected >=2 snapshots and >=1 heartbeat reusing shared client, got snapshots=%d heartbeats=%d", snapshots.Load(), heartbeats.Load())
	}

	// Fallback when opts.client is nil invokes executeOnlineScan cleanly.
	nilClientScan := resolveScanFn(daemonOptions{
		cfg:       &config.AgentConfig{ServerURL: "http://remote.invalid"},
		skipLynis: true,
	})
	if _, err := nilClientScan(context.Background()); err == nil {
		t.Fatal("expected error from nil-client fallback with invalid remote HTTP server URL")
	}

	// Managed Lynis fetch branch & SendSnapshot error path in executeOnlineScanWithClient.
	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	}))
	defer failSrv.Close()
	failCfg := &config.AgentConfig{
		ServerURL:           failSrv.URL,
		HostID:              "550e8400-e29b-41d4-a716-446655440078",
		AgentCredential:     "hg_agent_fail_scan",
		BundleSigningPubKey: "dGVzdC1wdWJrZXk=",
		ToolsDir:            t.TempDir(),
		Environment:         "prod",
	}
	failClient, err := newClientFromConfig(failCfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := executeOnlineScanWithClient(context.Background(), failClient, failCfg, "", false); err == nil {
		t.Fatal("expected error when SendSnapshot receives HTTP 503")
	}
}

func TestParseEnrollFlagsValidatesModeEnvAndCLIExitCodes(t *testing.T) {
	if _, err := parseEnrollFlags([]string{"--server", "https://cp.internal:8443"}); err == nil {
		t.Fatal("expected error when --token missing")
	}
	if _, err := parseEnrollFlags([]string{"--server", "https://cp.internal:8443", "--token", "tok", "--mode", "mesh"}); err == nil {
		t.Fatal("expected error for invalid --mode")
	}
	if _, err := parseEnrollFlags([]string{"--server", "https://cp.internal:8443", "--token", "tok", "--env", "qa"}); err == nil {
		t.Fatal("expected error for invalid --env")
	}
	parsed, err := parseEnrollFlags([]string{
		"--server", "https://cp.internal:8443",
		"--token", "tok",
		"--mode", " relay ",
		"--env", " staging ",
	})
	if err != nil || parsed.mode != "relay" || parsed.envName != "staging" {
		t.Fatalf("expected valid trimmed mode/env, got parsed=%+v err=%v", parsed, err)
	}

	// In-process CLI dispatch and main() coverage
	if code := runCLI(nil); code != 2 {
		t.Fatalf("expected exit 2 for empty args, got %d", code)
	}
	for _, helpArg := range []string{"-h", "--help", "help"} {
		if code := runCLI([]string{helpArg}); code != 0 {
			t.Fatalf("expected exit 0 for %q, got %d", helpArg, code)
		}
	}
	if code := runCLI([]string{"version"}); code != 0 {
		t.Fatalf("expected exit 0 for version, got %d", code)
	}
	if code := runCLI([]string{"unknown-subcmd"}); code != 2 {
		t.Fatalf("expected exit 2 for unknown subcommand, got %d", code)
	}
	if code := runCLI([]string{"enroll", "--help"}); code != 0 {
		t.Fatalf("expected exit 0 for enroll --help (flag.ErrHelp), got %d", code)
	}
	if code := runCLI([]string{"enroll", "--server", "https://cp.internal", "--token", "tok", "--mode", "invalid"}); code != 1 {
		t.Fatalf("expected exit 1 for enroll invalid mode, got %d", code)
	}

	origArgs := os.Args
	origExit := exitProcess
	t.Cleanup(func() {
		os.Args = origArgs
		exitProcess = origExit
	})
	var gotExit int
	exitProcess = func(code int) { gotExit = code }

	os.Args = []string{"hostgrid-agent", "version"}
	gotExit = -1
	main()
	if gotExit != -1 {
		t.Fatalf("expected main(version) to return cleanly without exitProcess, got %d", gotExit)
	}

	os.Args = []string{"hostgrid-agent", "unknown"}
	gotExit = -1
	main()
	if gotExit != 2 {
		t.Fatalf("expected main(unknown) to call exitProcess(2), got %d", gotExit)
	}
}

const agentHelperEnv = "HOSTGRID_AGENT_TEST_HELPER"

func TestHelperProcessAgentMain(t *testing.T) {
	if os.Getenv(agentHelperEnv) != "1" {
		return
	}
	sep := slices.Index(os.Args, "--")
	if sep < 0 {
		os.Exit(99)
	}
	os.Args = append([]string{"hostgrid-agent"}, os.Args[sep+1:]...)
	main()
	os.Exit(0)
}

func runAgentSubprocess(t *testing.T, args ...string) (string, int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmdArgs := append([]string{"-test.run=^TestHelperProcessAgentMain$", "--"}, args...)
	cmd := exec.CommandContext(ctx, os.Args[0], cmdArgs...)
	cmd.Env = append(os.Environ(), agentHelperEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err == nil {
		return string(out), 0
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return string(out), exitErr.ExitCode()
	}
	t.Fatalf("agent subprocess failed unexpectedly: %v (out=%s)", err, string(out))
	return "", -1
}

func TestAgentCLISubprocessExitCodesAndGracefulSIGTERM(t *testing.T) {
	// 1. Exit 0 on version, --help, and subcommand --help
	outVer, codeVer := runAgentSubprocess(t, "version")
	if codeVer != 0 || !strings.Contains(outVer, "hostgrid-agent ") {
		t.Fatalf("expected version exit 0, got code=%d out=%q", codeVer, outVer)
	}
	if _, codeHelp := runAgentSubprocess(t, "--help"); codeHelp != 0 {
		t.Fatalf("expected --help exit 0, got %d", codeHelp)
	}
	if _, codeSubHelp := runAgentSubprocess(t, "enroll", "--help"); codeSubHelp != 0 {
		t.Fatalf("expected enroll --help exit 0, got %d", codeSubHelp)
	}

	// 2. Exit 2 on missing or unknown subcommand
	if _, codeEmpty := runAgentSubprocess(t); codeEmpty != 2 {
		t.Fatalf("expected empty args exit 2, got %d", codeEmpty)
	}
	if _, codeUnknown := runAgentSubprocess(t, "nonexistent"); codeUnknown != 2 {
		t.Fatalf("expected unknown subcommand exit 2, got %d", codeUnknown)
	}

	// 3. Exit 1 on validation failure
	outBad, codeBad := runAgentSubprocess(t, "enroll", "--server", "https://127.0.0.1:8443", "--token", "tok", "--mode", "bad")
	if codeBad != 1 || !strings.Contains(outBad, "--mode") {
		t.Fatalf("expected invalid --mode exit 1, got code=%d out=%q", codeBad, outBad)
	}

	// 3b. Exit 1 on unexpected positional arguments across every flag-parsed subcommand
	positionalCases := [][]string{
		{"run", "extra", "--allow-mutation"},
		{"enroll", "--server", "https://127.0.0.1:8443", "--token", "tok", "extra"},
		{"scan", "extra"},
		{"scan", "--offline-export", filepath.Join(t.TempDir(), "out.bundle"), "extra"},
		{"patch", "extra", "--allow-mutation"},
		{"rotate-credential", "extra"},
	}
	for _, tcArgs := range positionalCases {
		outPos, codePos := runAgentSubprocess(t, tcArgs...)
		if codePos != 1 || !strings.Contains(outPos, "unexpected positional arguments") {
			t.Fatalf("args=%v: expected exit 1 with unexpected positional arguments, got code=%d out=%q", tcArgs, codePos, outPos)
		}
	}

	// 4. Graceful SIGTERM shutdown on live daemon subprocess (exit 0)
	gotSnapshot := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/api/v1/snapshots" {
			select {
			case gotSnapshot <- struct{}{}:
			default:
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"status":"ok"}` + "\n"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}` + "\n"))
	}))
	defer srv.Close()

	cfgPath := filepath.Join(t.TempDir(), "agent.json")
	if err := config.Save(cfgPath, &config.AgentConfig{
		ServerURL:            srv.URL,
		HostID:               "550e8400-e29b-41d4-a716-446655440088",
		AgentCredential:      "hg_agent_sigterm_test",
		ConnectivityMode:     "lan",
		Environment:          "prod",
		HeartbeatIntervalSec: 3600,
		ScanIntervalSec:      3600,
	}); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(
		ctx,
		os.Args[0],
		"-test.run=^TestHelperProcessAgentMain$",
		"--",
		"run",
		"--config", cfgPath,
		"--skip-lynis",
		"--patch-interval", "0",
	)
	cmd.Env = append(os.Environ(), agentHelperEnv+"=1")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start agent daemon subprocess: %v", err)
	}

	select {
	case <-gotSnapshot:
	case <-time.After(15 * time.Second):
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatal("timed out waiting for agent daemon subprocess initial snapshot")
	}

	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("send SIGTERM to agent subprocess: %v", err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("expected graceful SIGTERM exit 0 for agent subprocess, got %v", err)
	}
}

func TestAgentSubcommandParsersRejectUnexpectedPositionalArgs(t *testing.T) {
	if _, err := parseEnrollFlags([]string{"--server", "https://cp.internal:8443", "--token", "tok", "extra"}); err == nil || !strings.Contains(err.Error(), "unexpected positional arguments") {
		t.Fatalf("expected parseEnrollFlags positional arg error, got %v", err)
	}
	if err := runScan([]string{"extra"}); err == nil || !strings.Contains(err.Error(), "unexpected positional arguments") {
		t.Fatalf("expected runScan positional arg error, got %v", err)
	}
	if err := runScan([]string{"--offline-export", filepath.Join(t.TempDir(), "x.bundle"), "extra"}); err == nil || !strings.Contains(err.Error(), "unexpected positional arguments") {
		t.Fatalf("expected runScan --offline-export positional arg error, got %v", err)
	}
	if err := runDaemon([]string{"extra", "--allow-mutation"}); err == nil || !strings.Contains(err.Error(), "unexpected positional arguments") {
		t.Fatalf("expected runDaemon positional arg error, got %v", err)
	}
	if err := runPatch([]string{"extra", "--allow-mutation"}); err == nil || !strings.Contains(err.Error(), "unexpected positional arguments") {
		t.Fatalf("expected runPatch positional arg error, got %v", err)
	}
	if err := runRotateCredential([]string{"extra"}); err == nil || !strings.Contains(err.Error(), "unexpected positional arguments") {
		t.Fatalf("expected runRotateCredential positional arg error, got %v", err)
	}
}
