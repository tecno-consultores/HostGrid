package updater

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tecno-consultores/HostGrid/agent/internal/probe"
)

func TestBuildLocalRPMRollbackCmdBranches(t *testing.T) {
	files := []string{"/tmp/openssh-8.4.rpm"}

	rpmLookPath := func(bin string) (string, error) {
		if bin == "rpm" {
			return "/usr/bin/rpm", nil
		}
		return "", errors.New("not found")
	}
	cmdBin, args, _, err := buildLocalRPMRollbackCmd(rpmLookPath, PackageManagerZypper, "/usr/bin/zypper", files)
	if err != nil || cmdBin != "/usr/bin/rpm" || !strings.Contains(strings.Join(args, " "), "-Uvh --oldpackage") {
		t.Fatalf("expected /usr/bin/rpm -Uvh --oldpackage, got bin=%q args=%v err=%v", cmdBin, args, err)
	}

	cmdBin, args, _, err = buildLocalRPMRollbackCmd(nil, PackageManagerDNF, "/usr/bin/dnf", files)
	if err != nil || cmdBin != "/usr/bin/dnf" || !strings.Contains(strings.Join(args, " "), "-y downgrade") {
		t.Fatalf("expected /usr/bin/dnf -y downgrade, got bin=%q args=%v err=%v", cmdBin, args, err)
	}

	cmdBin, args, _, err = buildLocalRPMRollbackCmd(nil, PackageManagerZypper, "/usr/bin/zypper", files)
	if err != nil || cmdBin != "/usr/bin/zypper" || !strings.Contains(strings.Join(args, " "), "--oldpackage") {
		t.Fatalf("expected zypper --oldpackage fallback, got bin=%q args=%v err=%v", cmdBin, args, err)
	}

	cmdBin, args, _, err = buildLocalArchiveRollbackCmd(nil, PackageManagerAPK, "/sbin/apk", []string{"/tmp/a.apk"})
	if err != nil || cmdBin != "/sbin/apk" || !strings.Contains(strings.Join(args, " "), "--allow-untrusted") {
		t.Fatalf("expected apk --allow-untrusted, got bin=%q args=%v err=%v", cmdBin, args, err)
	}
	if _, _, _, err := buildLocalArchiveRollbackCmd(nil, PackageManagerUnknown, "", files); err == nil {
		t.Fatal("expected error for unknown package manager")
	}
}

func TestEvaluateAndInspectRollbackCoverageAndPrefetch(t *testing.T) {
	tmp := t.TempDir()
	debPath := filepath.Join(tmp, "openssl_3.0.11_amd64.deb")
	if err := os.WriteFile(debPath, []byte("deb-bytes"), 0o600); err != nil {
		t.Fatal(err)
	}

	if got := EvaluateRollbackCoverage(nil, nil); got != RollbackCoverageOnlineOnly {
		t.Fatalf("expected online_only for empty targets, got %s", got)
	}
	if got := EvaluateRollbackCoverage([]string{"openssl"}, map[string]string{"openssl": debPath}); got != RollbackCoverageFullOffline {
		t.Fatalf("expected full_offline, got %s", got)
	}
	if got := EvaluateRollbackCoverage([]string{"openssl", "curl"}, map[string]string{"openssl": debPath}); got != RollbackCoveragePartialOffline {
		t.Fatalf("expected partial_offline, got %s", got)
	}
	if got := EvaluateRollbackCoverage([]string{"curl"}, map[string]string{"openssl": debPath}); got != RollbackCoverageOnlineOnly {
		t.Fatalf("expected online_only, got %s", got)
	}

	// InspectHostRollbackCoverage against host /var/cache/apt/archives
	rootDir := filepath.Join(tmp, "hostroot")
	aptCache := filepath.Join(rootDir, "var", "cache", "apt", "archives")
	if err := os.MkdirAll(aptCache, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(aptCache, "openssl_3.0.11_amd64.deb"), []byte("deb"), 0o600); err != nil {
		t.Fatal(err)
	}
	versions := map[string]string{"openssl": "3.0.11", "curl": "7.88.1"}
	if cov := InspectHostRollbackCoverage(rootDir, PackageManagerAPT, versions, []string{"openssl"}); cov != RollbackCoverageFullOffline {
		t.Fatalf("expected full_offline from host cache, got %s", cov)
	}
	if cov := InspectHostRollbackCoverage(rootDir, PackageManagerAPT, versions, []string{"openssl", "curl"}); cov != RollbackCoveragePartialOffline {
		t.Fatalf("expected partial_offline, got %s", cov)
	}
	if cov := InspectHostRollbackCoverage(rootDir, PackageManagerAPT, versions, []string{"missing"}); cov != RollbackCoverageOnlineOnly {
		t.Fatalf("expected online_only for unknown version, got %s", cov)
	}

	// SaveRollbackCacheWithPrefetch prefetches missing target archive ("curl") into planDir
	rollbackBase := filepath.Join(tmp, "rollback-store")
	var prefetchCalls []string
	fakeRunner := func(_ context.Context, _ []string, bin string, args ...string) ([]byte, error) {
		prefetchCalls = append(prefetchCalls, bin+" "+strings.Join(args, " "))
		planDir := filepath.Join(rollbackBase, "plan-prefetch-1")
		if wErr := os.WriteFile(filepath.Join(planDir, "curl_7.88.1_amd64.deb"), []byte("fetched-deb"), 0o600); wErr != nil {
			return nil, wErr
		}
		return []byte("downloaded"), nil
	}
	env := probe.Env{
		RootDir: rootDir,
		LookPath: func(bin string) (string, error) {
			if bin == "apt-get" {
				return "/usr/bin/apt-get", nil
			}
			return "", errors.New("not found")
		},
	}
	manifest, err := SaveRollbackCacheWithPrefetch(
		context.Background(),
		env,
		fakeRunner,
		rollbackBase,
		"plan-prefetch-1",
		PackageManagerAPT,
		versions,
		[]string{"openssl", "curl"},
	)
	if err != nil {
		t.Fatalf("SaveRollbackCacheWithPrefetch failed: %v", err)
	}
	if len(prefetchCalls) != 1 || !strings.Contains(prefetchCalls[0], "download") {
		t.Fatalf("expected single apt-get download prefetch call, got %v", prefetchCalls)
	}
	if manifest.RollbackCoverage != RollbackCoverageFullOffline {
		t.Fatalf("expected full_offline after prefetch, got %s (cached=%v)", manifest.RollbackCoverage, manifest.CachedFiles)
	}
	if _, ok := manifest.CachedFiles["curl"]; !ok {
		t.Fatalf("expected prefetched curl archive in CachedFiles: %v", manifest.CachedFiles)
	}

	// Verify buildPrefetchCmd across all supported package managers
	for _, tc := range []struct {
		pm   PackageManager
		want string
		ok   bool
	}{
		{PackageManagerAPT, "download", true},
		{PackageManagerDNF, "download", true},
		{PackageManagerYUM, "download", true},
		{PackageManagerZypper, "--pkg-cache-dir", true},
		{PackageManagerAPK, "fetch", true},
		{PackageManagerUnknown, "", false},
	} {
		args, _, ok := buildPrefetchCmd(tc.pm, "/tmp/plan", []string{"pkg=1.0"})
		if ok != tc.ok {
			t.Fatalf("pm=%s expected ok=%v got %v", tc.pm, tc.ok, ok)
		}
		if ok && !strings.Contains(strings.Join(args, " "), tc.want) {
			t.Fatalf("pm=%s expected %q in args %v", tc.pm, tc.want, args)
		}
	}
}

func TestZypperArgBuildersAndParsers(t *testing.T) {
	if got := strings.Join(zypperRepoCheckArgs(), " "); !strings.Contains(got, "lr -E") {
		t.Fatalf("unexpected zypper repo args: %s", got)
	}
	if got := strings.Join(zypperDryRunArgs([]string{"openssl"}), " "); !strings.Contains(got, "--dry-run") {
		t.Fatalf("unexpected zypper dry-run args: %s", got)
	}
	if got := strings.Join(zypperApplyArgs([]string{"openssl"}), " "); !strings.Contains(got, "update -- openssl") {
		t.Fatalf("unexpected zypper apply args: %s", got)
	}
	if got := strings.Join(zypperRollbackArgs([]string{"openssl-3.0"}), " "); !strings.Contains(got, "--oldpackage") {
		t.Fatalf("unexpected zypper rollback args: %s", got)
	}
	if got := strings.Join(zypperRemoveArgs([]string{"extra"}), " "); !strings.Contains(got, "remove -- extra") {
		t.Fatalf("unexpected zypper remove args: %s", got)
	}

	ch, ok := parseZypperDryRunLine("openssl (3.0.8 -> 3.0.11)")
	if !ok || ch.Name != "openssl" || ch.CurrentVersion != "3.0.8" || ch.TargetVersion != "3.0.11" {
		t.Fatalf("unexpected arrow parse result: ok=%v ch=%+v", ok, ch)
	}
	ch2, ok2 := parseZypperDryRunLine("v | curl | 7.88.0 | 7.88.1 | x86_64")
	if !ok2 || ch2.Name != "curl" || ch2.CurrentVersion != "7.88.0" || ch2.TargetVersion != "7.88.1" {
		t.Fatalf("unexpected table parse result: ok=%v ch=%+v", ok2, ch2)
	}
	if _, ok3 := parseZypperDryRunLine("invalid | bad!pkg | 1.0 | 2.0 | x86_64"); ok3 {
		t.Fatal("expected invalid package name to be rejected")
	}
	if _, ok4 := parseZypperDryRunLine("short | line"); ok4 {
		t.Fatal("expected short table line to be rejected")
	}
}

type stubRollbackVerifier struct{}

func (stubRollbackVerifier) VerifyRepos(_ context.Context) (RepoCheckResult, error) {
	return RepoCheckResult{Accessible: true, SignedMetadataOK: true}, nil
}

type stubRollbackApplier struct{}

func (stubRollbackApplier) ApplyPackages(_ context.Context, _ PatchRequest) error {
	return nil
}

func TestRollbackCoverageErrorAndNativeGuardIntegrationBranches(t *testing.T) {
	tmp := t.TempDir()

	// 1. Invalid planID & unwritable base dir in SaveRollbackCacheWithPrefetch + persistOfflineCache
	if _, err := SaveRollbackCacheWithPrefetch(
		context.Background(), probe.Env{RootDir: tmp}, nil, tmp, "bad..plan", PackageManagerAPT, nil, nil,
	); err == nil {
		t.Fatal("expected invalid planID error")
	}
	blockingFile := filepath.Join(tmp, "not-a-dir")
	if err := os.WriteFile(blockingFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := SaveRollbackCacheWithPrefetch(
		context.Background(), probe.Env{RootDir: tmp}, nil, blockingFile, "plan-err", PackageManagerAPT, nil, nil,
	); err == nil {
		t.Fatal("expected mkdir failure when cacheBaseDir is a file")
	}

	// 2. NativeSafeModeGuard.persistOfflineCache error fallback & NativeDryRunner full_offline branch
	rootDir := filepath.Join(tmp, "host")
	dpkgDir := filepath.Join(rootDir, "var", "lib", "dpkg")
	aptCache := filepath.Join(rootDir, "var", "cache", "apt", "archives")
	if err := os.MkdirAll(dpkgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(aptCache, 0o755); err != nil {
		t.Fatal(err)
	}
	dpkgStatus := "Package: openssl\nStatus: install ok installed\nArchitecture: amd64\nVersion: 3.0.11\n\n"
	if err := os.WriteFile(filepath.Join(dpkgDir, "status"), []byte(dpkgStatus), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(aptCache, "openssl_3.0.11_amd64.deb"), []byte("deb"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := probe.Env{
		RootDir: rootDir,
		LookPath: func(bin string) (string, error) {
			if bin == "apt-get" {
				return "/usr/bin/apt-get", nil
			}
			return "", errors.New("missing")
		},
	}
	dryRunner := &NativeDryRunner{
		Env: env,
		Run: func(_ context.Context, _ []string, _ string, _ ...string) ([]byte, error) {
			return []byte("Inst openssl [3.0.11] (3.0.12 Debian)"), nil
		},
	}
	report, err := dryRunner.DryRun(context.Background(), PatchRequest{
		PlanID:     "plan-full-offline",
		Packages:   []string{"openssl"},
		DryRunOnly: true,
	})
	if err != nil || report.RollbackCoverage != RollbackCoverageFullOffline || len(report.Warnings) != 0 {
		t.Fatalf("expected full_offline with 0 warnings, got cov=%s warnings=%v err=%v", report.RollbackCoverage, report.Warnings, err)
	}

	// Exercise NativeSafeModeGuard error fallback and Executor.executeLiveMutation TargetPackages wiring
	guard := &NativeSafeModeGuard{
		Env:               env,
		RollbackCacheDir:  blockingFile,
		ReachabilityCheck: func(context.Context) bool { return true },
	}
	if cov := guard.persistOfflineCache(context.Background(), env, "plan-fail-dir", map[string]string{"openssl": "3.0.11"}); cov != RollbackCoverageOnlineOnly {
		t.Fatalf("expected online_only fallback on persist error, got %s", cov)
	}

	guardOK := &NativeSafeModeGuard{
		Env:               env,
		RollbackCacheDir:  filepath.Join(tmp, "rb-ok"),
		ReachabilityCheck: func(context.Context) bool { return true },
	}
	exec := &Executor{
		Verifier:      stubRollbackVerifier{},
		Runner:        dryRunner,
		Applier:       stubRollbackApplier{},
		Guard:         guardOK,
		AllowMutation: true,
	}
	st, _, applyErr := exec.Apply(context.Background(), PatchRequest{
		PlanID:   "plan-wire-targets",
		Packages: []string{"openssl"},
		SafeMode: SafeModePolicy{Enabled: true, VerifyControlPlaneReachability: true},
	})
	if st != StatusCompleted || applyErr != nil || len(guardOK.TargetPackages) != 1 {
		t.Fatalf("expected TargetPackages wired and completed, got status=%s err=%v targets=%v", st, applyErr, guardOK.TargetPackages)
	}

	// Exercise runPrefetchCommand with nil runner against real /bin/true + missingTargetVersions skip + resolvePrefetchInvocation empty
	if _, err := runPrefetchCommand(context.Background(), nil, tmp, []string{"HG_TEST=1"}, "/bin/true"); err != nil {
		t.Fatalf("expected /bin/true runPrefetchCommand to succeed: %v", err)
	}
	if m := missingTargetVersions(map[string]string{"openssl": "3.0.11"}, []string{"unknown-pkg"}, nil); len(m) != 0 {
		t.Fatalf("expected empty missing map for unknown pkg, got %v", m)
	}
	if _, _, _, ok := resolvePrefetchInvocation(probe.Env{LookPath: func(string) (string, error) { return "", errors.New("no") }}, PackageManagerAPT, tmp, map[string]string{"openssl": "3.0.11"}); ok {
		t.Fatal("expected resolvePrefetchInvocation false when pm binary missing")
	}
	if _, _, _, ok := resolvePrefetchInvocation(env, PackageManagerAPT, tmp, map[string]string{"bad!pkg": "1.0"}); ok {
		t.Fatal("expected resolvePrefetchInvocation false on invalid pkg spec")
	}
}
