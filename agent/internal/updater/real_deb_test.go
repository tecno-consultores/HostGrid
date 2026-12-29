//go:build real_distro

package updater

import (
	"context"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/tecno-consultores/HostGrid/agent/internal/probe"
)

type alwaysVerifiedLocalRepo struct{}

func (alwaysVerifiedLocalRepo) VerifyRepos(_ context.Context) (RepoCheckResult, error) {
	return RepoCheckResult{
		Accessible:        true,
		SignedMetadataOK:  true,
		ConfiguredSources: []string{"file:/tmp/local-apt-repo"},
		Detail:            "local_test_repo_verified",
		CheckedAt:         time.Now().UTC(),
	}, nil
}

func queryInstalledDebVersion(t *testing.T, pkg string) string {
	t.Helper()
	out, err := exec.Command("dpkg-query", "-W", "-f=${Version}", pkg).CombinedOutput()
	if err != nil {
		t.Fatalf("dpkg-query %s failed: %v (%s)", pkg, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func TestRealDebianAptUpgradeAndSafeModeRollback(t *testing.T) {
	ctx := context.Background()
	env := probe.DefaultEnv()

	// 1. Confirm real NativeRepoVerifier rejects unsigned [trusted=yes] directive even on real Debian.
	realVerifier := &NativeRepoVerifier{Env: env}
	repoRes, err := realVerifier.VerifyRepos(ctx)
	if err != nil {
		t.Fatalf("VerifyRepos error: %v", err)
	}
	if repoRes.SignedMetadataOK {
		t.Fatalf("expected NativeRepoVerifier to flag [trusted=yes] as unsigned, got %+v", repoRes)
	}

	// 2. Real failed-healthcheck upgrade: 1.0.0 -> 2.0.0 -> Safe Mode detects dead SysVinit svc -> real rollback -> 1.0.0.
	guard := &NativeSafeModeGuard{
		Env:               env,
		RollbackCacheDir:  "/var/lib/hostgrid/rollback",
		ReachabilityCheck: func(context.Context) bool { return true },
	}
	executor := &Executor{
		Verifier:      alwaysVerifiedLocalRepo{},
		Runner:        &NativeDryRunner{Env: env},
		Applier:       &NativePackageApplier{Env: env},
		Guard:         guard,
		AllowMutation: true,
	}

	if got := queryInstalledDebVersion(t, "hostgrid-canary-bad"); got != "1.0.0" {
		t.Fatalf("expected baseline hostgrid-canary-bad=1.0.0, got %s", got)
	}

	badReq := PatchRequest{
		PlanID:   "real-deb-rollback",
		Packages: []string{"hostgrid-canary-bad"},
		SafeMode: SafeModePolicy{
			Enabled:                        true,
			CriticalServices:               []string{"hostgrid-canary-svc"},
			VerifyControlPlaneReachability: true,
			RollbackOnFailure:              true,
			HealthCheckTimeout:             10 * time.Second,
		},
	}
	status, report, applyErr := executor.Apply(ctx, badReq)
	if status != StatusRolledBack || applyErr == nil {
		t.Fatalf("expected StatusRolledBack on unhealthy upgrade, got status=%s err=%v report=%+v", status, applyErr, report)
	}
	if report.RollbackCoverage != RollbackCoverageFullOffline {
		t.Fatalf("expected report.RollbackCoverage=full_offline after prefetch, got %q (warnings=%v)", report.RollbackCoverage, report.Warnings)
	}
	for _, w := range report.Warnings {
		if strings.HasPrefix(w, "rollback_coverage=") {
			t.Fatalf("expected stale rollback_coverage= warning removed when full_offline, got %v", report.Warnings)
		}
	}
	if got := queryInstalledDebVersion(t, "hostgrid-canary-bad"); got != "1.0.0" {
		t.Fatalf("expected real dpkg rollback to restore 1.0.0, got %s", got)
	}
	manifest, mErr := LoadRollbackCache("/var/lib/hostgrid/rollback", "real-deb-rollback")
	if mErr != nil {
		t.Fatalf("expected persisted rollback manifest: %v", mErr)
	}
	if manifest.RollbackCoverage != RollbackCoverageFullOffline {
		t.Fatalf("expected full_offline rollback coverage after active prefetch, got %s (cached=%v)", manifest.RollbackCoverage, manifest.CachedFiles)
	}

	// 3. Real healthy upgrade: hostgrid-canary-ok 1.0.0 -> 2.0.0 stays COMPLETED.
	okReq := PatchRequest{
		PlanID:   "real-deb-complete",
		Packages: []string{"hostgrid-canary-ok"},
		SafeMode: SafeModePolicy{
			Enabled:                        true,
			CriticalServices:               []string{"hostgrid-canary-svc"},
			VerifyControlPlaneReachability: true,
			RollbackOnFailure:              true,
			HealthCheckTimeout:             10 * time.Second,
		},
	}
	okStatus, okReport, okErr := executor.Apply(ctx, okReq)
	if okStatus != StatusCompleted || okErr != nil {
		t.Fatalf("expected StatusCompleted for healthy upgrade, got status=%s err=%v", okStatus, okErr)
	}
	if okReport.RollbackCoverage != RollbackCoverageFullOffline {
		t.Fatalf("expected okReport.RollbackCoverage=full_offline, got %q (warnings=%v)", okReport.RollbackCoverage, okReport.Warnings)
	}
	if got := queryInstalledDebVersion(t, "hostgrid-canary-ok"); got != "2.0.0" {
		t.Fatalf("expected hostgrid-canary-ok upgraded to 2.0.0, got %s", got)
	}
}
