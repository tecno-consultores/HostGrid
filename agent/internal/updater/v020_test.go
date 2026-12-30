package updater_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/tecno-consultores/HostGrid/agent/internal/probe"
	"github.com/tecno-consultores/HostGrid/agent/internal/updater"
)

func TestZypperPackageManagerWorkflow(t *testing.T) {
	root := t.TempDir()
	mustWrite := func(rel, content string) {
		t.Helper()
		full := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite("etc/zypp/repos.d/oss.repo", "[oss]\nbaseurl=https://mirror.internal/sles/15.6\ngpgcheck=1\n")
	mustWrite("etc/pki/rpm-gpg/RPM-GPG-KEY-suse", "fake-suse-key")

	zypperEnv := probe.Env{
		RootDir: root,
		LookPath: func(bin string) (string, error) {
			if bin == "zypper" {
				return "/usr/bin/zypper", nil
			}
			return "", errors.New("not found")
		},
	}

	pm, bin := updater.DetectPackageManager(zypperEnv)
	if pm != updater.PackageManagerZypper || bin != "/usr/bin/zypper" {
		t.Fatalf("expected zypper, got pm=%q bin=%q", pm, bin)
	}

	var repoArgs []string
	verifier := &updater.NativeRepoVerifier{
		Env: zypperEnv,
		Run: func(_ context.Context, _ []string, _ string, args ...string) ([]byte, error) {
			repoArgs = args
			return []byte("1 | oss | OSS | Yes | (r ) Yes | Yes\n"), nil
		},
	}
	res, err := verifier.VerifyRepos(context.Background())
	if err != nil || !res.Accessible || !res.SignedMetadataOK {
		t.Fatalf("expected verified zypper repo, got %+v err=%v", res, err)
	}
	if !strings.Contains(strings.Join(repoArgs, " "), "lr") {
		t.Fatalf("expected zypper lr args, got %v", repoArgs)
	}

	dryRunner := &updater.NativeDryRunner{
		Env: zypperEnv,
		Run: func(_ context.Context, _ []string, _ string, args ...string) ([]byte, error) {
			wantArgs := []string{"--non-interactive", "-v", "update", "--dry-run", "--", "openssh"}
			if !reflect.DeepEqual(args, wantArgs) {
				t.Fatalf("unexpected zypper dry-run args: got %v, want %v", args, wantArgs)
			}
			return []byte("The following package is going to be upgraded:\n  openssh (8.4p1-1.1 -> 8.4p1-2.1)\n"), nil
		},
	}
	req := updater.PatchRequest{
		PlanID:     "plan-suse-1",
		Packages:   []string{"openssh"},
		SafeMode:   updater.DefaultSafeModePolicy(),
		DryRunOnly: true,
	}
	dr, err := dryRunner.DryRun(context.Background(), req)
	if err != nil || !dr.Succeeded || dr.PackageManager != updater.PackageManagerZypper || len(dr.PlannedChanges) != 1 {
		t.Fatalf("unexpected zypper dry-run report: %+v err=%v", dr, err)
	}
	if dr.PlannedChanges[0].Name != "openssh" || dr.PlannedChanges[0].TargetVersion != "8.4p1-2.1" {
		t.Fatalf("unexpected zypper parsed change: %+v", dr.PlannedChanges[0])
	}
}

type contextInspectingGuard struct {
	rollbackCtxErr  error
	rollbackCalled  bool
	verifyHasDeadl  bool
	verifyRemaining time.Duration
	healthResult    updater.HealthCheckResult
}

func (g *contextInspectingGuard) CapturePrePatch(_ context.Context, planID string) (updater.PrePatchSnapshot, error) {
	return updater.PrePatchSnapshot{PlanID: planID, ActiveServices: []string{"sshd"}}, nil
}

func (g *contextInspectingGuard) VerifyPostPatch(
	ctx context.Context,
	_ updater.PrePatchSnapshot,
	_ updater.SafeModePolicy,
) (updater.HealthCheckResult, error) {
	if dl, ok := ctx.Deadline(); ok {
		g.verifyHasDeadl = true
		g.verifyRemaining = time.Until(dl)
	}
	return g.healthResult, nil
}

func (g *contextInspectingGuard) Rollback(ctx context.Context, _ updater.PrePatchSnapshot) error {
	g.rollbackCalled = true
	g.rollbackCtxErr = ctx.Err()
	return nil
}

func TestExecutorRollbackWithCancelledContextAndHealthTimeout(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	guard := &contextInspectingGuard{
		healthResult: updater.HealthCheckResult{
			Healthy:          false,
			FailedServices:   []string{"sshd"},
			RollbackRequired: true,
			Detail:           "missing_critical_services:sshd",
		},
	}
	cancelApplier := &cancellingApplier{cancel: cancel}
	exec := &updater.Executor{
		Verifier: &stubRepoVerifier{
			res: updater.RepoCheckResult{Accessible: true, SignedMetadataOK: true, Detail: "ok"},
		},
		Runner: &stubDryRunner{
			report: updater.DryRunReport{PlanID: "plan-ctx", PackageManager: updater.PackageManagerAPT, Succeeded: true},
		},
		Applier:       cancelApplier,
		Guard:         guard,
		AllowMutation: true,
	}

	policy := updater.DefaultSafeModePolicy()
	policy.HealthCheckTimeout = 2 * time.Second
	req := updater.PatchRequest{
		PlanID:   "plan-ctx",
		Packages: []string{"openssl"},
		SafeMode: policy,
	}

	status, _, _ := exec.Apply(ctx, req)
	if status != updater.StatusRolledBack || !guard.rollbackCalled {
		t.Fatalf("expected rollback on cancelled apply, got status=%q called=%v", status, guard.rollbackCalled)
	}
	if guard.rollbackCtxErr != nil {
		t.Fatalf("expected detached non-cancelled rollback context, got ctx.Err()=%v", guard.rollbackCtxErr)
	}

	// Verify HealthCheckTimeout sets deadline on VerifyPostPatch context.
	guard2 := &contextInspectingGuard{
		healthResult: updater.HealthCheckResult{Healthy: true, ControlPlaneReachable: true},
	}
	exec.Applier = &stubApplier{}
	exec.Guard = guard2
	status2, _, err2 := exec.Apply(context.Background(), req)
	if err2 != nil || status2 != updater.StatusCompleted {
		t.Fatalf("expected completed, got status=%q err=%v", status2, err2)
	}
	if !guard2.verifyHasDeadl || guard2.verifyRemaining > 3*time.Second {
		t.Fatalf("expected VerifyPostPatch deadline ~2s, hasDeadline=%v rem=%v", guard2.verifyHasDeadl, guard2.verifyRemaining)
	}
}

type cancellingApplier struct {
	cancel context.CancelFunc
}

func (a *cancellingApplier) ApplyPackages(_ context.Context, _ updater.PatchRequest) error {
	a.cancel()
	return errors.New("apply aborted by context cancel")
}

func TestNativeSafeModeDetectsCrashedSysVinitSSH(t *testing.T) {
	root := t.TempDir()
	initScript := filepath.Join(root, "etc/init.d/sshd")
	if err := os.MkdirAll(filepath.Dir(initScript), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(initScript, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	env := probe.Env{RootDir: root}
	guard := &updater.NativeSafeModeGuard{
		Env:               env,
		RollbackCacheDir:  t.TempDir(),
		ReachabilityCheck: func(_ context.Context) bool { return true },
	}
	pre, err := guard.CapturePrePatch(context.Background(), "plan-sysv-crash")
	if err != nil {
		t.Fatalf("CapturePrePatch failed: %v", err)
	}

	// Simulate sshd crashing after patch (exit 3).
	if err := os.WriteFile(initScript, []byte("#!/bin/sh\nexit 3\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	hc, err := guard.VerifyPostPatch(context.Background(), pre, updater.DefaultSafeModePolicy())
	if err != nil {
		t.Fatalf("VerifyPostPatch failed: %v", err)
	}
	if hc.Healthy || !hc.RollbackRequired {
		t.Fatalf("expected crashed SysVinit sshd to fail healthcheck and require rollback, got %+v", hc)
	}
}

func TestOfflineRollbackCacheBacksUpAndRestoresAndRemovesNewPackages(t *testing.T) {
	root := t.TempDir()
	cacheDir := t.TempDir()
	mustWrite := func(rel, content string, perm os.FileMode) {
		t.Helper()
		full := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), perm); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite("etc/init.d/sshd", "#!/bin/sh\nexit 0\n", 0o755)
	mustWrite(
		"var/lib/dpkg/status",
		"Package: openssh-server\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1:9.2p1-2+deb12u1\n\n",
		0o644,
	)
	mustWrite("var/cache/apt/archives/openssh-server_1%3a9.2p1-2+deb12u1_amd64.deb", "fake-deb-archive", 0o644)

	env := probe.Env{
		RootDir: root,
		LookPath: func(bin string) (string, error) {
			if bin == "apt-get" {
				return "/usr/bin/apt-get", nil
			}
			if bin == "dpkg" {
				return "/usr/bin/dpkg", nil
			}
			return "", errors.New("not found")
		},
	}

	var calls [][]string
	guard := &updater.NativeSafeModeGuard{
		Env:              env,
		RollbackCacheDir: cacheDir,
		Run: func(_ context.Context, _ []string, binary string, args ...string) ([]byte, error) {
			calls = append(calls, append([]string{binary}, args...))
			return []byte("ok"), nil
		},
	}
	pre, err := guard.CapturePrePatch(context.Background(), "plan-cache-1")
	if err != nil {
		t.Fatalf("CapturePrePatch failed: %v", err)
	}
	manifestPath := filepath.Join(cacheDir, "plan-cache-1", "manifest.json")
	if _, err := os.Stat(manifestPath); err != nil {
		t.Fatalf("expected rollback cache manifest at %s: %v", manifestPath, err)
	}

	// Simulate openssh-server upgraded AND a brand-new unwanted dependency extra-dep installed.
	mustWrite(
		"var/lib/dpkg/status",
		"Package: openssh-server\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1:9.2p1-2+deb12u3\n\n"+
			"Package: extra-dep\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.0-1\n\n",
		0o644,
	)
	if err := guard.Rollback(context.Background(), pre); err != nil {
		t.Fatalf("Rollback failed: %v", err)
	}

	joinedAll := make([]string, 0, len(calls))
	for _, c := range calls {
		joinedAll = append(joinedAll, strings.Join(c, " "))
	}
	allText := strings.Join(joinedAll, "\n")
	if !strings.Contains(allText, filepath.Join(cacheDir, "plan-cache-1")) {
		t.Fatalf("expected offline cached .deb reinstall from %s, got calls:\n%s", cacheDir, allText)
	}
	if !strings.Contains(allText, "remove") || !strings.Contains(allText, "extra-dep") {
		t.Fatalf("expected rollback to remove newly added package extra-dep, got calls:\n%s", allText)
	}
}

func TestZypperOfflineRollbackFallbackUsesInstallOldpackageWhenRpmAbsent(t *testing.T) {
	root := t.TempDir()
	cacheDir := t.TempDir()
	planDir := filepath.Join(cacheDir, "plan-zypp")
	rpmFile := filepath.Join(planDir, "openssh-8.4p1-1.1.x86_64.rpm")
	if err := os.MkdirAll(planDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rpmFile, []byte("fake-rpm"), 0o600); err != nil {
		t.Fatal(err)
	}
	manifestBytes, err := json.Marshal(updater.RollbackManifest{
		PlanID:          "plan-zypp",
		PackageManager:  updater.PackageManagerZypper,
		PackageVersions: map[string]string{"openssh": "8.4p1-1.1"},
		CachedFiles:     map[string]string{"openssh": rpmFile},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(planDir, "manifest.json"), manifestBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	env := probe.Env{
		RootDir: root,
		LookPath: func(bin string) (string, error) {
			if bin == "zypper" {
				return "/usr/bin/zypper", nil
			}
			return "", errors.New("not found")
		},
	}
	var calls [][]string
	guard := &updater.NativeSafeModeGuard{
		Env:              env,
		RollbackCacheDir: cacheDir,
		Run: func(_ context.Context, _ []string, binary string, args ...string) ([]byte, error) {
			calls = append(calls, append([]string{binary}, args...))
			return []byte("ok"), nil
		},
	}
	pre := updater.PrePatchSnapshot{
		PlanID:          "plan-zypp",
		PackageVersions: map[string]string{"openssh": "8.4p1-1.1"},
	}
	if err := guard.Rollback(context.Background(), pre); err != nil {
		t.Fatalf("zypper rollback failed: %v", err)
	}
	if len(calls) == 0 {
		t.Fatal("expected zypper rollback command invocation")
	}
	joined := strings.Join(calls[0], " ")
	if !strings.Contains(joined, "/usr/bin/zypper --non-interactive install --oldpackage --") || !strings.Contains(joined, rpmFile) {
		t.Fatalf("expected zypper --non-interactive install --oldpackage -- <rpm>, got %q", joined)
	}
}
