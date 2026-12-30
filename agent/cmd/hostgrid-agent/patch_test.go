package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tecno-consultores/HostGrid/agent/internal/config"
	"github.com/tecno-consultores/HostGrid/agent/internal/probe"
	"github.com/tecno-consultores/HostGrid/agent/internal/transport"
	"github.com/tecno-consultores/HostGrid/agent/internal/updater"
)

type stubPatchVerifier struct{}

func (stubPatchVerifier) VerifyRepos(_ context.Context) (updater.RepoCheckResult, error) {
	return updater.RepoCheckResult{Accessible: true, SignedMetadataOK: true, Detail: "ok"}, nil
}

type stubPatchDryRunner struct{}

func (stubPatchDryRunner) DryRun(_ context.Context, req updater.PatchRequest) (updater.DryRunReport, error) {
	return updater.DryRunReport{
		PlanID:         req.PlanID,
		PackageManager: updater.PackageManagerAPT,
		Succeeded:      true,
		PlannedChanges: []updater.PackageChange{{Name: req.Packages[0], TargetVersion: "2.0", Action: "upgrade"}},
	}, nil
}

func TestProcessPendingPatchJobsDryRunAndReadOnlySkip(t *testing.T) {
	var reported atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/agents/h-1/patch-jobs":
			_ = json.NewEncoder(w).Encode([]transport.PatchJob{
				{PlanID: "plan-dry", Title: "Dry", Mode: "dry_run", Packages: []string{"curl"}, SafeModeEnabled: true, RollbackOnFailure: true},
				{PlanID: "plan-apply", Title: "Apply", Mode: "apply", Packages: []string{"curl"}, SafeModeEnabled: true, RollbackOnFailure: true},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/agents/h-1/patch-jobs/plan-dry/result":
			var body transport.PatchJobResult
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if body.Mode != "dry_run" || !body.Succeeded || body.PlannedChangesCount != 1 {
				http.Error(w, "unexpected body", http.StatusBadRequest)
				return
			}
			reported.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		default:
			http.Error(w, "unexpected path: "+r.URL.Path, http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client, err := transport.NewClient(transport.ClientOptions{
		ServerURL:    srv.URL,
		Credential:   "hg_agent_test_token",
		AgentVersion: "0.1.0",
	})
	if err != nil {
		t.Fatal(err)
	}
	exec := &updater.Executor{
		Verifier:      stubPatchVerifier{},
		Runner:        stubPatchDryRunner{},
		AllowMutation: false,
	}
	if err := processPendingPatchJobs(context.Background(), client, "h-1", exec); err != nil {
		t.Fatalf("processPendingPatchJobs failed: %v", err)
	}
	if reported.Load() != 1 {
		t.Fatalf("expected exactly 1 dry-run report (apply skipped in read-only mode), got %d", reported.Load())
	}
}

type failingMultiLineDryRunner struct{}

func (failingMultiLineDryRunner) DryRun(_ context.Context, req updater.PatchRequest) (updater.DryRunReport, error) {
	return updater.DryRunReport{
		PlanID:   req.PlanID,
		Warnings: []string{"warn line 1\nwarn line 2\t" + strings.Repeat("w", 300)},
	}, errors.New("E: line one\r\nE: line two " + strings.Repeat("x", 600))
}

func TestProcessPendingPatchJobsSanitizesMultilineAndLongErrorDetails(t *testing.T) {
	var captured transport.PatchJobResult
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/agents/h-2/patch-jobs":
			_ = json.NewEncoder(w).Encode([]transport.PatchJob{
				{PlanID: "plan-err", Title: "Fail", Mode: "dry_run", Packages: []string{"curl"}, SafeModeEnabled: true, RollbackOnFailure: true},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/agents/h-2/patch-jobs/plan-err/result":
			if err := json.NewDecoder(r.Body).Decode(&captured); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client, err := transport.NewClient(transport.ClientOptions{
		ServerURL:    srv.URL,
		Credential:   "hg_agent_test_token",
		AgentVersion: "0.1.0",
	})
	if err != nil {
		t.Fatal(err)
	}
	exec := &updater.Executor{
		Verifier: stubPatchVerifier{},
		Runner:   failingMultiLineDryRunner{},
	}
	if err := processPendingPatchJobs(context.Background(), client, "h-2", exec); err != nil {
		t.Fatalf("processPendingPatchJobs failed: %v", err)
	}
	if strings.ContainsAny(captured.Detail, "\r\n\t") || len([]rune(captured.Detail)) > 500 {
		t.Fatalf("detail must be single-line and <=500 runes for Control Plane schema, got len=%d detail=%q", len([]rune(captured.Detail)), captured.Detail)
	}
	if len(captured.Warnings) != 1 || strings.ContainsAny(captured.Warnings[0], "\r\n\t") || len([]rune(captured.Warnings[0])) > 255 {
		t.Fatalf("warnings must be single-line and <=255 runes, got %+v", captured.Warnings)
	}
}

type stubPatchApplier struct {
	applied atomic.Int32
}

func (s *stubPatchApplier) ApplyPackages(_ context.Context, _ updater.PatchRequest) error {
	s.applied.Add(1)
	return nil
}

type stubSafeModeGuard struct{}

func (stubSafeModeGuard) CapturePrePatch(_ context.Context, planID string) (updater.PrePatchSnapshot, error) {
	return updater.PrePatchSnapshot{
		PlanID:          planID,
		ActiveServices:  []string{"sshd"},
		PackageVersions: map[string]string{"curl": "1.0"},
	}, nil
}

func (stubSafeModeGuard) VerifyPostPatch(_ context.Context, _ updater.PrePatchSnapshot, _ updater.SafeModePolicy) (updater.HealthCheckResult, error) {
	return updater.HealthCheckResult{Healthy: true, ControlPlaneReachable: true, Detail: "ok"}, nil
}

func (stubSafeModeGuard) Rollback(_ context.Context, _ updater.PrePatchSnapshot) error {
	return nil
}

func TestRunDaemonLoopPollsPatchJobsReadOnlyAndResilient(t *testing.T) {
	var polls atomic.Int32
	var dryRunReports atomic.Int32
	var applyReports atomic.Int32

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/agents/h-daemon/patch-jobs":
			attempt := polls.Add(1)
			// Simulate transient Control Plane 500 on first poll to confirm daemon keeps polling.
			if attempt == 1 {
				http.Error(w, "temporary outage", http.StatusInternalServerError)
				return
			}
			_ = json.NewEncoder(w).Encode([]transport.PatchJob{
				{PlanID: "plan-dry", Title: "Dry", Mode: "dry_run", Packages: []string{"curl"}, SafeModeEnabled: true, RollbackOnFailure: true},
				{PlanID: "plan-apply", Title: "Apply", Mode: "apply", Packages: []string{"curl"}, SafeModeEnabled: true, RollbackOnFailure: true},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/agents/h-daemon/patch-jobs/plan-dry/result":
			dryRunReports.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
			go func() {
				time.Sleep(10 * time.Millisecond)
				cancel()
			}()
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/agents/h-daemon/patch-jobs/plan-apply/result":
			applyReports.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	client, err := transport.NewClient(transport.ClientOptions{
		ServerURL:    srv.URL,
		Credential:   "hg_agent_daemon_ro",
		AgentVersion: "0.1.0",
	})
	if err != nil {
		t.Fatal(err)
	}

	applier := &stubPatchApplier{}
	exec := &updater.Executor{
		Verifier:      stubPatchVerifier{},
		Runner:        stubPatchDryRunner{},
		Applier:       applier,
		Guard:         stubSafeModeGuard{},
		AllowMutation: false,
	}

	done := make(chan error, 1)
	go func() {
		done <- runDaemonLoop(ctx, daemonOptions{
			cfg:           &config.AgentConfig{HostID: "h-daemon", HeartbeatIntervalSec: 3600, ScanIntervalSec: 3600},
			client:        client,
			exec:          exec,
			patchInterval: 15 * time.Millisecond,
			hbInterval:    time.Hour,
			scanInterval:  time.Hour,
			scanFn: func(context.Context) (transport.SnapshotPayload, error) {
				return transport.SnapshotPayload{CollectedAt: "2026-11-28T00:00:00.000Z"}, nil
			},
		})
	}()

	select {
	case runErr := <-done:
		if runErr != nil {
			t.Fatalf("runDaemonLoop returned unexpected error: %v", runErr)
		}
	case <-time.After(3 * time.Second):
		cancel()
		t.Fatal("timed out waiting for daemon patch-jobs poll")
	}

	if polls.Load() < 2 {
		t.Fatalf("expected daemon to recover after transient 500 and poll >= 2 times, got %d", polls.Load())
	}
	if dryRunReports.Load() != 1 {
		t.Fatalf("expected 1 dry-run report, got %d", dryRunReports.Load())
	}
	if applyReports.Load() != 0 || applier.applied.Load() != 0 {
		t.Fatalf("read-only daemon must NOT apply or report apply jobs: applyReports=%d applied=%d", applyReports.Load(), applier.applied.Load())
	}
}

func TestRunDaemonLoopAllowMutationAndDisabledPolling(t *testing.T) {
	var reportedApply atomic.Bool
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/agents/h-mut/patch-jobs":
			_ = json.NewEncoder(w).Encode([]transport.PatchJob{
				{PlanID: "plan-wave-1", Title: "Canary", Mode: "apply", Packages: []string{"curl"}, SafeModeEnabled: true, RollbackOnFailure: true},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/agents/h-mut/patch-jobs/plan-wave-1/result":
			var body transport.PatchJobResult
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if body.Mode == "apply" && body.Succeeded && body.HealthyAfterPatch != nil && *body.HealthyAfterPatch {
				reportedApply.Store(true)
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
			go func() {
				time.Sleep(10 * time.Millisecond)
				cancel()
			}()
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	client, err := transport.NewClient(transport.ClientOptions{
		ServerURL:    srv.URL,
		Credential:   "hg_agent_daemon_rw",
		AgentVersion: "0.1.0",
	})
	if err != nil {
		t.Fatal(err)
	}

	applier := &stubPatchApplier{}
	exec := &updater.Executor{
		Verifier:      stubPatchVerifier{},
		Runner:        stubPatchDryRunner{},
		Applier:       applier,
		Guard:         stubSafeModeGuard{},
		AllowMutation: true,
	}

	if err := runDaemonLoop(ctx, daemonOptions{
		cfg:           &config.AgentConfig{HostID: "h-mut"},
		client:        client,
		exec:          exec,
		patchInterval: 20 * time.Millisecond,
		hbInterval:    time.Hour,
		scanInterval:  time.Hour,
		scanFn: func(context.Context) (transport.SnapshotPayload, error) {
			return transport.SnapshotPayload{}, nil
		},
	}); err != nil {
		t.Fatalf("runDaemonLoop allow-mutation failed: %v", err)
	}
	if !reportedApply.Load() || applier.applied.Load() != 1 {
		t.Fatalf("expected apply job to run and report healthy, reported=%v applied=%d", reportedApply.Load(), applier.applied.Load())
	}

	// Disabled patch polling (--patch-interval=0) must never call /patch-jobs
	var disabledPolls atomic.Int32
	srvDisabled := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/patch-jobs") {
			disabledPolls.Add(1)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srvDisabled.Close()

	disabledClient, err := transport.NewClient(transport.ClientOptions{
		ServerURL:    srvDisabled.URL,
		Credential:   "hg_agent_disabled",
		AgentVersion: "0.1.0",
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel2()
	if err := runDaemonLoop(ctx2, daemonOptions{
		cfg:           &config.AgentConfig{HostID: "h-disabled"},
		client:        disabledClient,
		exec:          exec,
		patchInterval: 0,
		hbInterval:    time.Hour,
		scanInterval:  time.Hour,
		scanFn: func(context.Context) (transport.SnapshotPayload, error) {
			return transport.SnapshotPayload{}, nil
		},
	}); err != nil {
		t.Fatalf("runDaemonLoop disabled polling failed: %v", err)
	}
	if disabledPolls.Load() != 0 {
		t.Fatalf("expected 0 patch-jobs polls when patchInterval=0, got %d", disabledPolls.Load())
	}

	// Negative --patch-interval CLI flag rejected before loading config
	if err := runDaemon([]string{"--patch-interval", "-5s"}); err == nil {
		t.Fatal("expected error for negative --patch-interval")
	}
}

func TestProcessPendingPatchJobsContinuesAfterSingleJobReportError(t *testing.T) {
	var secondJobReported atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/agents/h-multi/patch-jobs":
			_ = json.NewEncoder(w).Encode([]transport.PatchJob{
				{PlanID: "plan-conflict", Title: "Stale", Mode: "dry_run", Packages: []string{"curl"}, SafeModeEnabled: true, RollbackOnFailure: true},
				{PlanID: "plan-valid", Title: "Valid", Mode: "dry_run", Packages: []string{"openssl"}, SafeModeEnabled: true, RollbackOnFailure: true},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/agents/h-multi/patch-jobs/plan-conflict/result":
			http.Error(w, "already closed", http.StatusConflict)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/agents/h-multi/patch-jobs/plan-valid/result":
			secondJobReported.Store(true)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client, err := transport.NewClient(transport.ClientOptions{
		ServerURL:    srv.URL,
		Credential:   "hg_agent_multi",
		AgentVersion: "0.1.0",
	})
	if err != nil {
		t.Fatal(err)
	}
	exec := &updater.Executor{
		Verifier: stubPatchVerifier{},
		Runner:   stubPatchDryRunner{},
	}
	err = processPendingPatchJobs(context.Background(), client, "h-multi", exec)
	if err == nil {
		t.Fatal("expected aggregated error when first job report fails with 409")
	}
	if !secondJobReported.Load() {
		t.Fatal("expected second valid job to execute and report even after first job report failed")
	}
}

func TestRunDaemonLoopHeartbeatNotStarvedBySlowScan(t *testing.T) {
	var heartbeats atomic.Int32
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/heartbeat") {
			heartbeats.Add(1)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	client, err := transport.NewClient(transport.ClientOptions{
		ServerURL:    srv.URL,
		Credential:   "hg_agent_hb_concurrent",
		AgentVersion: "0.2.0",
	})
	if err != nil {
		t.Fatal(err)
	}

	scanDone := make(chan struct{})
	go func() {
		_ = runDaemonLoop(ctx, daemonOptions{
			cfg:           &config.AgentConfig{HostID: "h-hb"},
			client:        client,
			patchInterval: 0,
			hbInterval:    20 * time.Millisecond,
			scanInterval:  time.Hour,
			scanFn: func(sctx context.Context) (transport.SnapshotPayload, error) {
				defer close(scanDone)
				select {
				case <-time.After(150 * time.Millisecond):
				case <-sctx.Done():
				}
				return transport.SnapshotPayload{CollectedAt: "2026-12-04T00:00:00.000Z"}, nil
			},
		})
	}()

	<-scanDone
	cancel()
	if heartbeats.Load() < 2 {
		t.Fatalf("expected >= 2 heartbeats while initial scan slept 150ms, got %d", heartbeats.Load())
	}
}

type cancellingPatchApplier struct {
	cancel context.CancelFunc
}

func (a *cancellingPatchApplier) ApplyPackages(_ context.Context, _ updater.PatchRequest) error {
	a.cancel()
	return errors.New("apply aborted by daemon shutdown")
}

func TestExecuteAndReportPatchJobReportsRolledBackWhenContextCancelled(t *testing.T) {
	var captured transport.PatchJobResult
	var reportCount atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/api/v1/agents/h-cancel/patch-jobs/plan-rb/result" {
			if err := json.NewDecoder(r.Body).Decode(&captured); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			reportCount.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	client, err := transport.NewClient(transport.ClientOptions{
		ServerURL:    srv.URL,
		Credential:   "hg_agent_cancel",
		AgentVersion: "0.2.0",
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	exec := &updater.Executor{
		Verifier:      stubPatchVerifier{},
		Runner:        stubPatchDryRunner{},
		Applier:       &cancellingPatchApplier{cancel: cancel},
		Guard:         stubSafeModeGuard{},
		AllowMutation: true,
	}
	job := transport.PatchJob{
		PlanID:            "plan-rb",
		Title:             "Apply with SIGTERM",
		Mode:              "apply",
		Packages:          []string{"curl"},
		SafeModeEnabled:   true,
		RollbackOnFailure: true,
	}
	if err := executeAndReportPatchJob(ctx, client, "h-cancel", exec, job); err != nil {
		t.Fatalf("expected detached report context to succeed after ctx cancel, got %v", err)
	}
	if ctx.Err() == nil {
		t.Fatal("expected original context to be cancelled")
	}
	if reportCount.Load() != 1 || captured.Status != string(updater.StatusRolledBack) || !captured.RolledBack {
		t.Fatalf("expected rolled_back report delivered once, got count=%d body=%+v", reportCount.Load(), captured)
	}
}

func TestExecuteAndReportPatchJobFailsClosedOnInvalidMode(t *testing.T) {
	var reportedCount atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/agents/h-mode/patch-jobs":
			_ = json.NewEncoder(w).Encode([]transport.PatchJob{
				{PlanID: "plan-empty-mode", Title: "BadEmpty", Mode: "", Packages: []string{"curl"}, SafeModeEnabled: true},
				{PlanID: "plan-typo-mode", Title: "BadTypo", Mode: "dry-run", Packages: []string{"curl"}, SafeModeEnabled: true},
				{PlanID: "plan-unknown-mode", Title: "BadUnknown", Mode: "force_upgrade", Packages: []string{"curl"}, SafeModeEnabled: true},
				{PlanID: "plan-ok-dry", Title: "GoodDry", Mode: "dry_run", Packages: []string{"curl"}, SafeModeEnabled: true},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/agents/h-mode/patch-jobs/plan-ok-dry/result":
			reportedCount.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		default:
			http.Error(w, "unexpected request: "+r.URL.Path, http.StatusBadRequest)
		}
	}))
	defer srv.Close()

	client, err := transport.NewClient(transport.ClientOptions{
		ServerURL:    srv.URL,
		Credential:   "hg_agent_mode_guard",
		AgentVersion: "0.3.2",
	})
	if err != nil {
		t.Fatal(err)
	}
	applier := &stubPatchApplier{}
	exec := &updater.Executor{
		Verifier:      stubPatchVerifier{},
		Runner:        stubPatchDryRunner{},
		Applier:       applier,
		Guard:         stubSafeModeGuard{},
		AllowMutation: true,
	}

	err = processPendingPatchJobs(context.Background(), client, "h-mode", exec)
	if err == nil {
		t.Fatal("expected errors for invalid patch job modes")
	}
	if !strings.Contains(err.Error(), "unsupported patch job mode") {
		t.Fatalf("expected unsupported patch job mode error, got %v", err)
	}
	if applier.applied.Load() != 0 {
		t.Fatalf("invalid modes must NEVER invoke ApplyPackages even with AllowMutation=true, got %d calls", applier.applied.Load())
	}
	if reportedCount.Load() != 1 {
		t.Fatalf("expected only the valid dry_run job to be reported, got %d", reportedCount.Load())
	}
}

func TestCollectActiveReposSanitizesCheckDetailToSingleLine255Runes(t *testing.T) {
	root := t.TempDir()
	srcFile := filepath.Join(root, "etc/apt/sources.list")
	keyFile := filepath.Join(root, "etc/apt/trusted.gpg.d/test.gpg")
	fakeBin := filepath.Join(root, "fake-apt")
	for _, p := range []string{srcFile, keyFile} {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(srcFile, []byte("deb https://mirror.internal/debian bookworm main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, []byte("keyring"), 0o644); err != nil {
		t.Fatal(err)
	}
	longOut := "E: line one\r\nE: line two\t" + strings.Repeat("Z", 400)
	script := "#!/bin/sh\nprintf '%s' '" + longOut + "'\nexit 100\n"
	if err := os.WriteFile(fakeBin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	env := probe.Env{
		RootDir: root,
		LookPath: func(bin string) (string, error) {
			if bin == "apt-get" {
				return fakeBin, nil
			}
			return "", errors.New("not found")
		},
	}
	repos := collectActiveRepos(context.Background(), env)
	if repos.AccessOK == nil || *repos.AccessOK {
		t.Fatalf("expected AccessOK=false on failing repo check, got %+v", repos)
	}
	if strings.ContainsAny(repos.CheckDetail, "\r\n\t") {
		t.Fatalf("CheckDetail must be single-line, got %q", repos.CheckDetail)
	}
	if gotLen := len([]rune(repos.CheckDetail)); gotLen > 255 || gotLen == 0 {
		t.Fatalf("CheckDetail must be 1..255 runes, got len=%d detail=%q", gotLen, repos.CheckDetail)
	}
}

type trackingDryRunner struct {
	plans []string
}

func (r *trackingDryRunner) DryRun(_ context.Context, req updater.PatchRequest) (updater.DryRunReport, error) {
	r.plans = append(r.plans, req.PlanID)
	return updater.DryRunReport{
		PlanID:         req.PlanID,
		PackageManager: updater.PackageManagerAPT,
		Succeeded:      true,
		PlannedChanges: []updater.PackageChange{{Name: req.Packages[0], TargetVersion: "2.0", Action: "upgrade"}},
	}, nil
}

type trackingCancellingApplier struct {
	cancel  context.CancelFunc
	applied []string
}

func (a *trackingCancellingApplier) ApplyPackages(_ context.Context, req updater.PatchRequest) error {
	a.applied = append(a.applied, req.PlanID)
	if req.PlanID == "plan-cancel-1" {
		a.cancel()
		return errors.New("apply aborted by SIGTERM")
	}
	return nil
}

func TestProcessPendingPatchJobsStopsAfterContextCancel(t *testing.T) {
	var plan1Result transport.PatchJobResult
	var plan1Reports atomic.Int32
	var plan2Reports atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/agents/h-cancel-q/patch-jobs":
			_ = json.NewEncoder(w).Encode([]transport.PatchJob{
				{PlanID: "plan-cancel-1", Title: "Job 1", Mode: "apply", Packages: []string{"curl"}, SafeModeEnabled: true, RollbackOnFailure: true},
				{PlanID: "plan-cancel-2", Title: "Job 2", Mode: "apply", Packages: []string{"openssl"}, SafeModeEnabled: true, RollbackOnFailure: true},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/agents/h-cancel-q/patch-jobs/plan-cancel-1/result":
			if err := json.NewDecoder(r.Body).Decode(&plan1Result); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			plan1Reports.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/agents/h-cancel-q/patch-jobs/plan-cancel-2/result":
			plan2Reports.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client, err := transport.NewClient(transport.ClientOptions{
		ServerURL:    srv.URL,
		Credential:   "hg_agent_cancel_q",
		AgentVersion: "0.3.2",
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dryRunner := &trackingDryRunner{}
	applier := &trackingCancellingApplier{cancel: cancel}
	exec := &updater.Executor{
		Verifier:      stubPatchVerifier{},
		Runner:        dryRunner,
		Applier:       applier,
		Guard:         stubSafeModeGuard{},
		AllowMutation: true,
	}

	if err := processPendingPatchJobs(ctx, client, "h-cancel-q", exec); err != nil {
		t.Fatalf("processPendingPatchJobs returned unexpected error: %v", err)
	}
	if ctx.Err() == nil {
		t.Fatal("expected context to be cancelled by job 1")
	}
	if plan1Reports.Load() != 1 || plan1Result.Status != string(updater.StatusRolledBack) || !plan1Result.RolledBack {
		t.Fatalf("expected job 1 to report rolled_back once, got count=%d body=%+v", plan1Reports.Load(), plan1Result)
	}
	if plan2Reports.Load() != 0 {
		t.Fatalf("expected job 2 NOT to be reported after ctx cancel, got %d reports", plan2Reports.Load())
	}
	if len(dryRunner.plans) != 1 || dryRunner.plans[0] != "plan-cancel-1" {
		t.Fatalf("expected only job 1 dry-run before cancel, got %v", dryRunner.plans)
	}
	if len(applier.applied) != 1 || applier.applied[0] != "plan-cancel-1" {
		t.Fatalf("expected only job 1 applied before cancel, got %v", applier.applied)
	}
}
