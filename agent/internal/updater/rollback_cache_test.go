package updater

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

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

	cmdBin, args, apkEnv, err := buildLocalArchiveRollbackCmd(nil, PackageManagerAPK, "/sbin/apk", []string{"/tmp/a.apk"})
	joinedAPK := strings.Join(args, " ")
	if err != nil || cmdBin != "/sbin/apk" || !strings.Contains(joinedAPK, "--no-network") || strings.Contains(joinedAPK, "--allow-untrusted") {
		t.Fatalf("expected apk --no-network without --allow-untrusted, got bin=%q args=%v err=%v", cmdBin, args, err)
	}
	if !reflect.DeepEqual(apkEnv, []string{"LC_ALL=C"}) {
		t.Fatalf("expected LC_ALL=C for apk offline rollback, got %v", apkEnv)
	}

	dpkgLookPath := func(bin string) (string, error) {
		if bin == "dpkg" {
			return "/usr/bin/dpkg", nil
		}
		return "", errors.New("not found")
	}
	debBin, debArgs, debEnv, err := buildLocalDebRollbackCmd(dpkgLookPath, "/usr/bin/apt-get", []string{"/tmp/a.deb"})
	joinedDeb := strings.Join(debArgs, " ")
	if err != nil || debBin != "/usr/bin/dpkg" || !strings.Contains(joinedDeb, "-i --force-confdef --force-confold --") {
		t.Fatalf("expected dpkg -i --force-confdef --force-confold, got bin=%q args=%v err=%v", debBin, debArgs, err)
	}
	if !reflect.DeepEqual(debEnv, []string{"DEBIAN_FRONTEND=noninteractive", "LC_ALL=C"}) {
		t.Fatalf("expected noninteractive + LC_ALL=C for dpkg offline rollback, got %v", debEnv)
	}
	aptFbBin, aptFbArgs, _, err := buildLocalDebRollbackCmd(nil, "/usr/bin/apt-get", []string{"/tmp/a.deb"})
	joinedAptFb := strings.Join(aptFbArgs, " ")
	if err != nil || aptFbBin != "/usr/bin/apt-get" || !strings.Contains(joinedAptFb, "Dpkg::Options::=--force-confdef") || !strings.Contains(joinedAptFb, "Dpkg::Options::=--force-confold") {
		t.Fatalf("expected apt-get fallback with confdef/confold, got bin=%q args=%v err=%v", aptFbBin, aptFbArgs, err)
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
		pm      PackageManager
		want    string
		notWant string
		ok      bool
	}{
		{PackageManagerAPT, "download", "", true},
		{PackageManagerDNF, "download", "", true},
		{PackageManagerYUM, "--downloadonly --downloaddir /tmp/plan reinstall -y", "yum download", true},
		{PackageManagerZypper, "--pkg-cache-dir", "", true},
		{PackageManagerAPK, "fetch", "", true},
		{PackageManagerUnknown, "", "", false},
	} {
		args, extraEnv, ok := buildPrefetchCmd(tc.pm, "/tmp/plan", []string{"pkg=1.0"})
		if ok != tc.ok {
			t.Fatalf("pm=%s expected ok=%v got %v", tc.pm, tc.ok, ok)
		}
		joined := strings.Join(args, " ")
		if ok && !strings.Contains(joined, tc.want) {
			t.Fatalf("pm=%s expected %q in args %v", tc.pm, tc.want, args)
		}
		if ok && tc.notWant != "" && strings.Contains(joined, tc.notWant) {
			t.Fatalf("pm=%s must not contain %q in args %v", tc.pm, tc.notWant, args)
		}
		if ok && !strings.Contains(strings.Join(extraEnv, ","), "LC_ALL=C") {
			t.Fatalf("pm=%s expected LC_ALL=C in prefetch env, got %v", tc.pm, extraEnv)
		}
	}

	// Verify YUM resolvePrefetchInvocation prefers yumdownloader when installed, else yum --downloadonly reinstall.
	yumDownloaderEnv := probe.Env{
		LookPath: func(bin string) (string, error) {
			switch bin {
			case "yum":
				return "/usr/bin/yum", nil
			case "yumdownloader":
				return "/usr/bin/yumdownloader", nil
			default:
				return "", errors.New("missing")
			}
		},
	}
	dlBin, dlArgs, dlEnv, dlOK := resolvePrefetchInvocation(yumDownloaderEnv, PackageManagerYUM, "/tmp/plan", map[string]string{"curl": "7.88.1-1"})
	if !dlOK || dlBin != "/usr/bin/yumdownloader" || !strings.Contains(strings.Join(dlArgs, " "), "--destdir /tmp/plan -- curl-7.88.1-1") {
		t.Fatalf("expected yumdownloader invocation, got ok=%v bin=%q args=%v", dlOK, dlBin, dlArgs)
	}
	if !reflect.DeepEqual(dlEnv, []string{"LC_ALL=C"}) {
		t.Fatalf("expected LC_ALL=C for yumdownloader, got %v", dlEnv)
	}
	yumOnlyEnv := probe.Env{
		LookPath: func(bin string) (string, error) {
			if bin == "yum" {
				return "/usr/bin/yum", nil
			}
			return "", errors.New("missing")
		},
	}
	yumBin, yumArgs, _, yumOK := resolvePrefetchInvocation(yumOnlyEnv, PackageManagerYUM, "/tmp/plan", map[string]string{"curl": "7.88.1-1"})
	if !yumOK || yumBin != "/usr/bin/yum" || !strings.Contains(strings.Join(yumArgs, " "), "--downloadonly --downloaddir /tmp/plan reinstall -y -- curl-7.88.1-1") {
		t.Fatalf("expected yum --downloadonly fallback, got ok=%v bin=%q args=%v", yumOK, yumBin, yumArgs)
	}
}

func TestZypperArgBuildersAndParsers(t *testing.T) {
	if got := strings.Join(zypperRepoCheckArgs(), " "); !strings.Contains(got, "lr -E") {
		t.Fatalf("unexpected zypper repo args: %s", got)
	}
	wantDryRun := []string{"--non-interactive", "-v", "update", "--dry-run", "--", "openssl"}
	if got := zypperDryRunArgs([]string{"openssl"}); !reflect.DeepEqual(got, wantDryRun) {
		t.Fatalf("unexpected zypper dry-run args: got %v, want %v", got, wantDryRun)
	}
	if got := strings.Join(zypperApplyArgs([]string{"openssl"}), " "); !strings.Contains(got, "update -- openssl") {
		t.Fatalf("unexpected zypper apply args: %s", got)
	}
	if got := strings.Join(zypperRollbackArgs([]string{"openssl=3.0"}), " "); !strings.Contains(got, "--oldpackage") {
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
		t.Fatalf("unexpected 5-col table parse result: ok=%v ch=%+v", ok2, ch2)
	}
	if _, ok3 := parseZypperDryRunLine("invalid | bad!pkg | 1.0 | 2.0 | x86_64"); ok3 {
		t.Fatal("expected invalid package name to be rejected")
	}
	if _, ok4 := parseZypperDryRunLine("short | line"); ok4 {
		t.Fatal("expected short table line to be rejected")
	}

	// Verbatim zypper -v update --dry-run output + prose non-version arrow rejection.
	verboseOutput := strings.Join([]string{
		"Loading repository data...",
		"Reading installed packages...",
		"The following 2 packages are going to be upgraded:",
		"  openssh               8.4p1-1.1 -> 8.4p1-2.1",
		"    x86_64  SLE-Module-Basesystem15-SP6-Updates  SUSE LLC <https://www.suse.com/>",
		"  openssl-3             3.1.4-150600.5.3.1 -> 3.1.4-150600.5.9.1",
		"  note foo -> bar",
	}, "\n")
	verboseChanges := parseDryRunOutput(PackageManagerZypper, []byte(verboseOutput))
	if len(verboseChanges) != 2 {
		t.Fatalf("expected 2 verbose zypper changes, got %+v", verboseChanges)
	}
	if verboseChanges[0].Name != "openssh" || verboseChanges[0].CurrentVersion != "8.4p1-1.1" || verboseChanges[0].TargetVersion != "8.4p1-2.1" {
		t.Fatalf("unexpected first verbose zypper change: %+v", verboseChanges[0])
	}
	if verboseChanges[1].Name != "openssl-3" || verboseChanges[1].CurrentVersion != "3.1.4-150600.5.3.1" || verboseChanges[1].TargetVersion != "3.1.4-150600.5.9.1" {
		t.Fatalf("unexpected second verbose zypper change: %+v", verboseChanges[1])
	}

	// Verbatim 6-column and 5-column zypper tables reject headers, dividers, and non-version rows.
	tableOutput := strings.Join([]string{
		"S  | Repository                          | Name    | Current Version | Available Version | Arch",
		"---+-------------------------------------+---------+-----------------+-------------------+-------",
		"v  | openSUSE-Leap-15.6-Update           | openssl | 3.1.4-1.1       | 3.1.4-2.1         | x86_64",
		"i+ | SLE-Module-Basesystem15-SP6-Updates | curl    | 7.88.0-1.1      | 7.88.1-2.1        | x86_64",
		"Status | Name | Current | Available | Arch",
		"--- | --- | --- | --- | ---",
		"v  | zlib | 1.2.13-1 | 1.2.13-2 | x86_64",
		"v  | fake | 1.0 | noversion | x86_64",
	}, "\n")
	tableChanges := parseDryRunOutput(PackageManagerZypper, []byte(tableOutput))
	if len(tableChanges) != 3 {
		t.Fatalf("expected exactly 3 table changes (zero headers/dividers), got %+v", tableChanges)
	}
	if tableChanges[0].Name != "openssl" || tableChanges[0].CurrentVersion != "3.1.4-1.1" || tableChanges[0].TargetVersion != "3.1.4-2.1" {
		t.Fatalf("unexpected 6-col table row 0: %+v", tableChanges[0])
	}
	if tableChanges[1].Name != "curl" || tableChanges[1].CurrentVersion != "7.88.0-1.1" || tableChanges[1].TargetVersion != "7.88.1-2.1" {
		t.Fatalf("unexpected 6-col table row 1: %+v", tableChanges[1])
	}
	if tableChanges[2].Name != "zlib" || tableChanges[2].CurrentVersion != "1.2.13-1" || tableChanges[2].TargetVersion != "1.2.13-2" {
		t.Fatalf("unexpected 5-col table row 2: %+v", tableChanges[2])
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
	if cov := guard.persistOfflineCache(context.Background(), env, "plan-fail-dir", map[string]string{"openssl": "3.0.11"}, []string{"openssl"}); cov != RollbackCoverageOnlineOnly {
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
	st, applyReport, applyErr := exec.Apply(context.Background(), PatchRequest{
		PlanID:   "plan-wire-targets",
		Packages: []string{"openssl"},
		SafeMode: SafeModePolicy{Enabled: true, VerifyControlPlaneReachability: true},
	})
	if st != StatusCompleted || applyErr != nil || applyReport.RollbackCoverage != RollbackCoverageFullOffline {
		t.Fatalf("expected completed with full_offline coverage, got status=%s err=%v cov=%s", st, applyErr, applyReport.RollbackCoverage)
	}
	if len(guardOK.TargetPackages) != 0 {
		t.Fatalf("Executor.Apply must NOT mutate shared guardOK.TargetPackages, got %v", guardOK.TargetPackages)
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

func TestMatchesPkgArchiveNameEpochStripAndDotBoundary(t *testing.T) {
	cases := []struct {
		filename string
		pkg      string
		ver      string
		want     bool
	}{
		{"openssl-libs-3.0.7-27.el9.x86_64.rpm", "openssl-libs", "1:3.0.7-27.el9", true},
		{"curl-7.88.1-1.el9.x86_64.rpm", "curl", "7.88.1-1", true},
		{"curl-7.88.1-10.el9.x86_64.rpm", "curl", "7.88.1-1", false},
		{"busybox-1.36.1-r2.apk", "busybox", "1.36.1-r2", true},
		{"busybox-1.36.1-r2.deadbeef.apk", "busybox", "1.36.1-r2", true},
		{"busybox-1.36.1-r20.apk", "busybox", "1.36.1-r2", false},
		{"openssh-server_1%3a9.2p1-2+deb12u1_amd64.deb", "openssh-server", "1:9.2p1-2+deb12u1", true},
		{"openssh-server_1%3a9.2p1-2+deb12u10_amd64.deb", "openssh-server", "1:9.2p1-2+deb12u1", false},
	}
	for _, tc := range cases {
		if got := matchesPkgArchiveName(tc.filename, tc.pkg, tc.ver); got != tc.want {
			t.Errorf("matchesPkgArchiveName(%q, %q, %q) = %v, want %v", tc.filename, tc.pkg, tc.ver, got, tc.want)
		}
	}
}

func TestCopyRegularFileWithLimitRejectsOversizedArchiveAndDeletesDest(t *testing.T) {
	tmp := t.TempDir()
	srcOK := filepath.Join(tmp, "ok.deb")
	dstOK := filepath.Join(tmp, "dst-ok.deb")
	if err := os.WriteFile(srcOK, []byte("12345"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := copyRegularFileWithLimit(srcOK, dstOK, 5); err != nil {
		t.Fatalf("exact-limit copy failed: %v", err)
	}
	got, err := os.ReadFile(dstOK)
	if err != nil || string(got) != "12345" {
		t.Fatalf("expected exact content copied, got %q err=%v", string(got), err)
	}

	srcTooBig := filepath.Join(tmp, "oversized.deb")
	dstTooBig := filepath.Join(tmp, "dst-oversized.deb")
	if err := os.WriteFile(srcTooBig, []byte("123456"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := copyRegularFileWithLimit(srcTooBig, dstTooBig, 5); !errors.Is(err, errCachedPkgExceedsLimit) {
		t.Fatalf("expected errCachedPkgExceedsLimit, got %v", err)
	}
	if _, statErr := os.Stat(dstTooBig); !os.IsNotExist(statErr) {
		t.Fatalf("oversized destination file must be removed, statErr=%v", statErr)
	}
}

type staticWarningDryRunner struct {
	coverage RollbackCoverage
	warnings []string
}

func (r staticWarningDryRunner) DryRun(_ context.Context, req PatchRequest) (DryRunReport, error) {
	return DryRunReport{
		PlanID:           req.PlanID,
		PackageManager:   PackageManagerAPT,
		Succeeded:        true,
		RollbackCoverage: r.coverage,
		Warnings:         append([]string(nil), r.warnings...),
	}, nil
}

func TestExecutorApplyPropagatesPrefetchedRollbackCoverageAndAvoidsGuardRace(t *testing.T) {
	tmp := t.TempDir()
	rootDir := filepath.Join(tmp, "host")
	dpkgDir := filepath.Join(rootDir, "var", "lib", "dpkg")
	if err := os.MkdirAll(dpkgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	dpkgStatus := "Package: openssl\nStatus: install ok installed\nArchitecture: amd64\nVersion: 3.0.11\n\n" +
		"Package: curl\nStatus: install ok installed\nArchitecture: amd64\nVersion: 7.88.1\n\n"
	if err := os.WriteFile(filepath.Join(dpkgDir, "status"), []byte(dpkgStatus), 0o600); err != nil {
		t.Fatal(err)
	}
	rbBase := filepath.Join(tmp, "rollback")
	env := probe.Env{
		RootDir: rootDir,
		LookPath: func(bin string) (string, error) {
			if bin == "apt-get" {
				return "/usr/bin/apt-get", nil
			}
			return "", errors.New("missing")
		},
	}

	var runMu sync.Mutex
	guard := &NativeSafeModeGuard{
		Env:               env,
		RollbackCacheDir:  rbBase,
		ReachabilityCheck: func(context.Context) bool { return true },
		Run: func(_ context.Context, _ []string, _ string, args ...string) ([]byte, error) {
			runMu.Lock()
			defer runMu.Unlock()
			spec := args[len(args)-1]
			entries, _ := os.ReadDir(rbBase)
			for _, e := range entries {
				if e.IsDir() {
					if strings.HasPrefix(spec, "openssl=") {
						_ = os.WriteFile(filepath.Join(rbBase, e.Name(), "openssl_3.0.11_amd64.deb"), []byte("deb"), 0o600)
					}
					if strings.HasPrefix(spec, "curl=") {
						_ = os.WriteFile(filepath.Join(rbBase, e.Name(), "curl_7.88.1_amd64.deb"), []byte("deb"), 0o600)
					}
				}
			}
			return []byte("downloaded"), nil
		},
	}
	exec := &Executor{
		Verifier: stubRollbackVerifier{},
		Runner: staticWarningDryRunner{
			coverage: RollbackCoverageOnlineOnly,
			warnings: []string{"rollback_coverage=online_only", "keep_other_warning"},
		},
		Applier:       stubRollbackApplier{},
		Guard:         guard,
		AllowMutation: true,
	}

	st, report, err := exec.Apply(context.Background(), PatchRequest{
		PlanID:   "plan-prefetch-cov",
		Packages: []string{"openssl"},
		SafeMode: SafeModePolicy{Enabled: true, VerifyControlPlaneReachability: true},
	})
	if err != nil || st != StatusCompleted {
		t.Fatalf("expected completed apply, got st=%s err=%v", st, err)
	}
	if report.RollbackCoverage != RollbackCoverageFullOffline {
		t.Fatalf("expected report.RollbackCoverage propagated to full_offline, got %q", report.RollbackCoverage)
	}
	if !reflect.DeepEqual(report.Warnings, []string{"keep_other_warning"}) {
		t.Fatalf("expected stale rollback_coverage= warning stripped while preserving other warnings, got %v", report.Warnings)
	}
	if len(guard.TargetPackages) != 0 {
		t.Fatalf("guard.TargetPackages must not be mutated in place, got %v", guard.TargetPackages)
	}

	// Concurrent Apply calls sharing the same NativeSafeModeGuard must be race-free.
	var wg sync.WaitGroup
	for i, pkg := range []string{"openssl", "curl", "openssl", "curl"} {
		wg.Add(1)
		go func(idx int, target string) {
			defer wg.Done()
			planID := "plan-concurrent-" + string(rune('a'+idx))
			gotSt, _, gotErr := exec.Apply(context.Background(), PatchRequest{
				PlanID:   planID,
				Packages: []string{target},
				SafeMode: SafeModePolicy{Enabled: true, VerifyControlPlaneReachability: true},
			})
			if gotErr != nil || gotSt != StatusCompleted {
				t.Errorf("concurrent apply %s failed: st=%s err=%v", planID, gotSt, gotErr)
			}
		}(i, pkg)
	}
	wg.Wait()
	if len(guard.TargetPackages) != 0 {
		t.Fatalf("concurrent applies must not leak into guard.TargetPackages, got %v", guard.TargetPackages)
	}
}

type stubErrDirEntry struct {
	name string
}

func (e stubErrDirEntry) Name() string               { return e.name }
func (e stubErrDirEntry) IsDir() bool                { return true }
func (e stubErrDirEntry) Type() fs.FileMode          { return fs.ModeDir }
func (e stubErrDirEntry) Info() (fs.FileInfo, error) { return nil, errors.New("stat vanished") }

func TestRollbackCacheScopesTargetsSkipsSymlinksAndPrunesRetention(t *testing.T) {
	if got := resolveRollbackBaseDir(""); got != DefaultRollbackCacheDir {
		t.Fatalf("expected DefaultRollbackCacheDir for empty base, got %q", got)
	}

	tmp := t.TempDir()
	rootDir := filepath.Join(tmp, "hostroot")
	aptCache := filepath.Join(rootDir, "var", "cache", "apt", "archives")
	if err := os.MkdirAll(aptCache, 0o755); err != nil {
		t.Fatal(err)
	}
	secretTarget := filepath.Join(tmp, "secret.txt")
	if err := os.WriteFile(secretTarget, []byte("secret-content"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(aptCache, "openssl_3.0.11_amd64.deb"), []byte("target-deb"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(aptCache, "unrelated_1.0.0_amd64.deb"), []byte("unrelated-deb"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secretTarget, filepath.Join(aptCache, "symlinked_2.0.0_amd64.deb")); err != nil {
		t.Fatal(err)
	}

	versions := map[string]string{
		"openssl":   "3.0.11",
		"unrelated": "1.0.0",
		"symlinked": "2.0.0",
	}

	// 1. Symlinked .deb MUST be skipped by InspectHostRollbackCoverage AND SaveRollbackCacheWithPrefetch.
	if cov := InspectHostRollbackCoverage(rootDir, PackageManagerAPT, versions, []string{"symlinked"}); cov != RollbackCoverageOnlineOnly {
		t.Fatalf("expected symlinked archive to be skipped in host coverage, got %s", cov)
	}
	if _, ok := validCachedArchivePath(filepath.Join(aptCache, "symlinked_2.0.0_amd64.deb")); ok {
		t.Fatal("expected validCachedArchivePath to reject symlink")
	}

	// 2. SaveRollbackCacheWithPrefetch copies ONLY target .deb (never unrelated or symlinked).
	rbBase := filepath.Join(tmp, "rollback-store")
	env := probe.Env{
		RootDir:  rootDir,
		LookPath: func(string) (string, error) { return "", errors.New("missing") },
	}
	manifest, err := SaveRollbackCacheWithPrefetch(
		context.Background(), env, nil, rbBase, "plan-scoped", PackageManagerAPT, versions, []string{"openssl", "symlinked"},
	)
	if err != nil {
		t.Fatalf("SaveRollbackCacheWithPrefetch failed: %v", err)
	}
	if _, ok := manifest.CachedFiles["openssl"]; !ok {
		t.Fatalf("expected target openssl cached, got %v", manifest.CachedFiles)
	}
	if _, ok := manifest.CachedFiles["unrelated"]; ok {
		t.Fatalf("unrelated package archive MUST NOT be copied when targets are specified: %v", manifest.CachedFiles)
	}
	if _, ok := manifest.CachedFiles["symlinked"]; ok {
		t.Fatalf("symlinked archive MUST NOT be copied: %v", manifest.CachedFiles)
	}
	if _, statErr := os.Stat(filepath.Join(rbBase, "plan-scoped", "unrelated_1.0.0_amd64.deb")); !os.IsNotExist(statErr) {
		t.Fatalf("expected unrelated deb not on disk in planDir, statErr=%v", statErr)
	}

	// 3. writeRollbackManifest error path (manifest.json occupied by directory).
	badPlanDir := filepath.Join(rbBase, "plan-bad-manifest", "manifest.json")
	if err := os.MkdirAll(badPlanDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := SaveRollbackCacheWithPrefetch(
		context.Background(), env, nil, rbBase, "plan-bad-manifest", PackageManagerAPT, versions, []string{"openssl"},
	); err == nil {
		t.Fatal("expected error when manifest.json path is a directory")
	}

	// 4. Deterministic retention pruning past maxRollbackPlanDirs (10), preserving active plan.
	pruneBase := filepath.Join(tmp, "prune-count")
	if err := os.MkdirAll(filepath.Join(pruneBase, ".hidden-dir"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pruneBase, "stray-file.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	baseTime := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for i := 1; i <= 12; i++ {
		planID := fmt.Sprintf("plan-%02d", i)
		if _, saveErr := SaveRollbackCacheWithPrefetch(
			context.Background(), env, nil, pruneBase, planID, PackageManagerAPT, versions, []string{"openssl"},
		); saveErr != nil {
			t.Fatalf("save %s failed: %v", planID, saveErr)
		}
		// Give plan-01 and plan-02 identical modTime to cover lexicographical tie-break.
		mt := baseTime.Add(time.Duration(i) * time.Minute)
		if i == 2 {
			mt = baseTime.Add(time.Minute)
		}
		if err := os.Chtimes(filepath.Join(pruneBase, planID), mt, mt); err != nil {
			t.Fatal(err)
		}
	}
	// Run one final save with plan-13 to trigger prune after controlled modTimes.
	if _, saveErr := SaveRollbackCacheWithPrefetch(
		context.Background(), env, nil, pruneBase, "plan-13", PackageManagerAPT, versions, []string{"openssl"},
	); saveErr != nil {
		t.Fatalf("save plan-13 failed: %v", saveErr)
	}
	for _, pruned := range []string{"plan-01", "plan-02", "plan-03"} {
		if _, err := os.Stat(filepath.Join(pruneBase, pruned)); !os.IsNotExist(err) {
			t.Fatalf("expected oldest plan %s to be pruned, stat err=%v", pruned, err)
		}
	}
	for _, kept := range []string{"plan-04", "plan-13"} {
		if _, err := os.Stat(filepath.Join(pruneBase, kept)); err != nil {
			t.Fatalf("expected newer/active plan %s to be kept: %v", kept, err)
		}
	}

	// 5. Byte-budget pruning never removes activePlanID even if it is the oldest/largest.
	byteBase := filepath.Join(tmp, "prune-bytes")
	for idx, name := range []string{"plan-active-oldest", "plan-second", "plan-third"} {
		pDir := filepath.Join(byteBase, name)
		if err := os.MkdirAll(pDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(pDir, "data.bin"), []byte(strings.Repeat("A", 100)), 0o600); err != nil {
			t.Fatal(err)
		}
		mt := baseTime.Add(time.Duration(idx+1) * time.Minute)
		if err := os.Chtimes(pDir, mt, mt); err != nil {
			t.Fatal(err)
		}
	}
	pruneRollbackCacheDirs(byteBase, "plan-active-oldest", 10, 50)
	if _, err := os.Stat(filepath.Join(byteBase, "plan-active-oldest")); err != nil {
		t.Fatalf("active plan must NEVER be pruned even when exceeding byte cap: %v", err)
	}
	for _, evicted := range []string{"plan-second", "plan-third"} {
		if _, err := os.Stat(filepath.Join(byteBase, evicted)); !os.IsNotExist(err) {
			t.Fatalf("expected non-active plan %s evicted under byte cap, err=%v", evicted, err)
		}
	}

	// 6. Edge branches: nonexistent base dir + DirEntry.Info error.
	if entries, total := collectRollbackPlanEntries(filepath.Join(tmp, "does-not-exist")); len(entries) != 0 || total != 0 {
		t.Fatalf("expected empty entries for missing base dir, got %d / %d", len(entries), total)
	}
	if _, ok := inspectRollbackPlanEntry(tmp, stubErrDirEntry{name: "vanished"}); ok {
		t.Fatal("expected inspectRollbackPlanEntry false when DirEntry.Info fails")
	}
}

func TestFormatRollbackSpecAndZypperPrefetchUsesEqualsSeparator(t *testing.T) {
	specCases := []struct {
		pm   PackageManager
		pkg  string
		ver  string
		want string
	}{
		{PackageManagerZypper, "openssh", "8.4p1-1.1", "openssh=8.4p1-1.1"},
		{PackageManagerAPT, "openssh-server", "1:9.2p1-2+deb12u1", "openssh-server=1:9.2p1-2+deb12u1"},
		{PackageManagerAPK, "openssl", "3.3.2-r0", "openssl=3.3.2-r0"},
		{PackageManagerDNF, "openssh", "8.4p1-1.1", "openssh-8.4p1-1.1"},
		{PackageManagerYUM, "openssh", "8.4p1-1.1", "openssh-8.4p1-1.1"},
	}
	for _, tc := range specCases {
		got, err := formatRollbackSpec(tc.pm, tc.pkg, tc.ver)
		if err != nil || got != tc.want {
			t.Fatalf("formatRollbackSpec(%s, %q, %q) = (%q, %v), want %q", tc.pm, tc.pkg, tc.ver, got, err, tc.want)
		}
	}

	zypperEnv := probe.Env{
		LookPath: func(bin string) (string, error) {
			if bin == "zypper" {
				return "/usr/bin/zypper", nil
			}
			return "", errors.New("missing")
		},
	}
	bin, args, extraEnv, ok := resolvePrefetchInvocation(
		zypperEnv,
		PackageManagerZypper,
		"/tmp/plan",
		map[string]string{"openssh": "8.4p1-1.1"},
	)
	wantArgs := []string{"--non-interactive", "--pkg-cache-dir", "/tmp/plan", "download", "--", "openssh=8.4p1-1.1"}
	if !ok || bin != "/usr/bin/zypper" || !reflect.DeepEqual(args, wantArgs) {
		t.Fatalf("unexpected zypper prefetch invocation: ok=%v bin=%q args=%v wantArgs=%v", ok, bin, args, wantArgs)
	}
	if !reflect.DeepEqual(extraEnv, []string{"LC_ALL=C"}) {
		t.Fatalf("expected LC_ALL=C for zypper prefetch, got %v", extraEnv)
	}
}

func TestDNF5Libdnf5CacheDirectoryAchievesFullOfflineCoverage(t *testing.T) {
	tmp := t.TempDir()
	rootDir := filepath.Join(tmp, "hostroot")
	dnf5PkgDir := filepath.Join(rootDir, "var", "cache", "libdnf5", "updates-abc", "packages")
	if err := os.MkdirAll(dnf5PkgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	rpmName := "openssh-server-9.9p1-5.fc41.x86_64.rpm"
	if err := os.WriteFile(filepath.Join(dnf5PkgDir, rpmName), []byte("dnf5-rpm-bytes"), 0o600); err != nil {
		t.Fatal(err)
	}

	versions := map[string]string{"openssh-server": "9.9p1-5.fc41"}
	targets := []string{"openssh-server"}
	if cov := InspectHostRollbackCoverage(rootDir, PackageManagerDNF, versions, targets); cov != RollbackCoverageFullOffline {
		t.Fatalf("expected full_offline from var/cache/libdnf5, got %s", cov)
	}

	var prefetchCalled bool
	env := probe.Env{
		RootDir: rootDir,
		LookPath: func(bin string) (string, error) {
			if bin == "dnf" {
				return "/usr/bin/dnf", nil
			}
			return "", errors.New("missing")
		},
	}
	rbBase := filepath.Join(tmp, "rollback-store")
	manifest, err := SaveRollbackCacheWithPrefetch(
		context.Background(),
		env,
		func(_ context.Context, _ []string, _ string, _ ...string) ([]byte, error) {
			prefetchCalled = true
			return nil, errors.New("prefetch should not be called when libdnf5 cache already has archive")
		},
		rbBase,
		"plan-dnf5-cache",
		PackageManagerDNF,
		versions,
		targets,
	)
	if err != nil {
		t.Fatalf("SaveRollbackCacheWithPrefetch failed: %v", err)
	}
	if prefetchCalled {
		t.Fatal("expected no prefetch call when archive exists under var/cache/libdnf5")
	}
	if manifest.RollbackCoverage != RollbackCoverageFullOffline {
		t.Fatalf("expected full_offline coverage from libdnf5 cache, got %s (cached=%v)", manifest.RollbackCoverage, manifest.CachedFiles)
	}
	cachedPath, ok := manifest.CachedFiles["openssh-server"]
	if !ok || filepath.Base(cachedPath) != rpmName {
		t.Fatalf("expected cached %s in manifest, got %v", rpmName, manifest.CachedFiles)
	}
}
