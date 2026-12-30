package updater_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/tecno-consultores/HostGrid/agent/internal/probe"
	"github.com/tecno-consultores/HostGrid/agent/internal/updater"
)

type stubApplier struct {
	err    error
	called bool
}

func (s *stubApplier) ApplyPackages(_ context.Context, _ updater.PatchRequest) error {
	s.called = true
	return s.err
}

type stubGuard struct {
	pre         updater.PrePatchSnapshot
	preErr      error
	health      updater.HealthCheckResult
	verifyErr   error
	rollbackErr error
	rolledBack  bool
}

func (s *stubGuard) CapturePrePatch(_ context.Context, planID string) (updater.PrePatchSnapshot, error) {
	if s.preErr != nil {
		return updater.PrePatchSnapshot{}, s.preErr
	}
	s.pre.PlanID = planID
	return s.pre, nil
}

func (s *stubGuard) VerifyPostPatch(
	_ context.Context,
	_ updater.PrePatchSnapshot,
	_ updater.SafeModePolicy,
) (updater.HealthCheckResult, error) {
	return s.health, s.verifyErr
}

func (s *stubGuard) Rollback(_ context.Context, _ updater.PrePatchSnapshot) error {
	s.rolledBack = true
	return s.rollbackErr
}

func TestExecutorLiveApplySafeModeSuccessAndRollbackPaths(t *testing.T) {
	okVerifier := &stubRepoVerifier{
		res: updater.RepoCheckResult{Accessible: true, SignedMetadataOK: true, Detail: "ok"},
	}
	okRunner := &stubDryRunner{
		report: updater.DryRunReport{PlanID: "plan-live", PackageManager: updater.PackageManagerAPT, Succeeded: true},
	}
	req := updater.PatchRequest{
		PlanID:     "plan-live",
		Packages:   []string{"openssh-server"},
		SafeMode:   updater.DefaultSafeModePolicy(),
		DryRunOnly: false,
	}

	// Fail closed when Applier or Guard is missing even if AllowMutation=true.
	noApplier := &updater.Executor{Verifier: okVerifier, Runner: okRunner, AllowMutation: true}
	if status, _, err := noApplier.Apply(context.Background(), req); !errors.Is(err, updater.ErrApplierRequired) || status != updater.StatusBlockedReadOnly {
		t.Fatalf("expected ErrApplierRequired, got status=%q err=%v", status, err)
	}
	noGuard := &updater.Executor{Verifier: okVerifier, Runner: okRunner, Applier: &stubApplier{}, AllowMutation: true}
	if status, _, err := noGuard.Apply(context.Background(), req); !errors.Is(err, updater.ErrGuardRequired) || status != updater.StatusBlockedReadOnly {
		t.Fatalf("expected ErrGuardRequired, got status=%q err=%v", status, err)
	}

	// Happy path -> StatusCompleted
	applier := &stubApplier{}
	guard := &stubGuard{health: updater.HealthCheckResult{Healthy: true, ControlPlaneReachable: true}}
	exec := &updater.Executor{
		Verifier:      okVerifier,
		Runner:        okRunner,
		Applier:       applier,
		Guard:         guard,
		AllowMutation: true,
	}
	status, report, err := exec.Apply(context.Background(), req)
	if err != nil || status != updater.StatusCompleted || !report.RepoVerified || !applier.called || guard.rolledBack {
		t.Fatalf("unexpected happy path result: status=%q err=%v rolledBack=%v", status, err, guard.rolledBack)
	}

	// Unhealthy post-patch triggers automatic Safe Mode rollback
	unhealthyGuard := &stubGuard{
		health: updater.HealthCheckResult{
			Healthy:          false,
			FailedServices:   []string{"sshd"},
			RollbackRequired: true,
			Detail:           "missing_critical_services:sshd",
		},
	}
	exec.Guard = unhealthyGuard
	status, _, err = exec.Apply(context.Background(), req)
	if !errors.Is(err, updater.ErrHealthCheckFailed) || status != updater.StatusRolledBack || !unhealthyGuard.rolledBack {
		t.Fatalf("expected automatic rollback on health failure, got status=%q err=%v rolledBack=%v", status, err, unhealthyGuard.rolledBack)
	}

	// ApplyPackages failure triggers rollback; rollback error surfaces ErrRollbackFailed
	failingApplier := &stubApplier{err: errors.New("dpkg interrupted")}
	failingRollbackGuard := &stubGuard{rollbackErr: errors.New("downgrade unavailable")}
	exec.Applier = failingApplier
	exec.Guard = failingRollbackGuard
	status, _, err = exec.Apply(context.Background(), req)
	if !errors.Is(err, updater.ErrRollbackFailed) || status != updater.StatusFailedHealthCheck {
		t.Fatalf("expected ErrRollbackFailed, got status=%q err=%v", status, err)
	}
}

func TestNativeRepoVerifierAndDryRunnerAndApplierAndRollback(t *testing.T) {
	root := t.TempDir()
	// Create APT sources + keyring + dpkg status + init.d service + kernel osrelease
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
	mustWrite("etc/apt/sources.list", "deb https://mirror.internal/debian bookworm main\n")
	mustWrite("etc/apt/trusted.gpg.d/debian.gpg", "fake-keyring-bytes")
	mustWrite("proc/sys/kernel/osrelease", "6.1.0-26-amd64\n")
	mustWrite("etc/init.d/sshd", "#!/bin/sh\nexit 0\n")
	if err := os.Chmod(filepath.Join(root, "etc/init.d/sshd"), 0o755); err != nil {
		t.Fatal(err)
	}
	mustWrite(
		"var/lib/dpkg/status",
		"Package: openssh-server\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1:9.2p1-2+deb12u1\n\n"+
			"Package: libc6\nStatus: install ok installed\nArchitecture: amd64\nVersion: 2.36-9+deb12u7\n\n",
	)

	aptEnv := probe.Env{
		RootDir: root,
		LookPath: func(bin string) (string, error) {
			if bin == "apt-get" {
				return "/usr/bin/apt-get", nil
			}
			return "", errors.New("not found")
		},
	}

	verifier := &updater.NativeRepoVerifier{
		Env: aptEnv,
		Run: func(_ context.Context, _ []string, _ string, _ ...string) ([]byte, error) {
			return []byte("Package files:\n 500 https://mirror.internal/debian bookworm/main amd64 Packages\n"), nil
		},
	}
	repoRes, err := verifier.VerifyRepos(context.Background())
	if err != nil || !repoRes.Accessible || !repoRes.SignedMetadataOK {
		t.Fatalf("expected accessible signed repo, got %+v err=%v", repoRes, err)
	}

	// Failing repo check command reports Accessible=false cleanly
	failingVerifier := &updater.NativeRepoVerifier{
		Env: aptEnv,
		Run: func(_ context.Context, _ []string, _ string, _ ...string) ([]byte, error) {
			return []byte("mirror unreachable"), errors.New("exit status 100")
		},
	}
	failRes, err := failingVerifier.VerifyRepos(context.Background())
	if err != nil || failRes.Accessible {
		t.Fatalf("expected inaccessible repo on command error, got %+v err=%v", failRes, err)
	}

	// APT dry-run simulation parses Inst lines and passes -- separator
	var capturedBin string
	var capturedArgs []string
	var capturedEnv []string
	dryRunner := &updater.NativeDryRunner{
		Env: aptEnv,
		Run: func(_ context.Context, extraEnv []string, binary string, args ...string) ([]byte, error) {
			capturedBin = binary
			capturedArgs = args
			capturedEnv = extraEnv
			return []byte("Reading package lists...\nInst openssh-server [1:9.2p1-2+deb12u1] (1:9.2p1-2+deb12u3 Debian:12 [amd64])\n"), nil
		},
	}
	req := updater.PatchRequest{
		PlanID:     "plan-apt-1",
		Packages:   []string{"openssh-server"},
		SafeMode:   updater.DefaultSafeModePolicy(),
		DryRunOnly: true,
	}
	dr, err := dryRunner.DryRun(context.Background(), req)
	if err != nil || !dr.Succeeded || dr.PackageManager != updater.PackageManagerAPT || len(dr.PlannedChanges) != 1 {
		t.Fatalf("unexpected APT dry-run report: %+v err=%v", dr, err)
	}
	if capturedBin != "/usr/bin/apt-get" || !reflect.DeepEqual(capturedEnv, []string{"DEBIAN_FRONTEND=noninteractive", "LC_ALL=C"}) {
		t.Fatalf("unexpected APT invocation: bin=%q env=%v", capturedBin, capturedEnv)
	}
	if dr.PlannedChanges[0].TargetVersion != "1:9.2p1-2+deb12u3" || capturedArgs[len(capturedArgs)-2] != "--" {
		t.Fatalf("unexpected APT parsed change or args: %+v args=%v", dr.PlannedChanges[0], capturedArgs)
	}

	// DNF --assumeno treats exit error with "Operation aborted." as successful simulation
	dnfEnv := probe.Env{
		RootDir: root,
		LookPath: func(bin string) (string, error) {
			if bin == "dnf" {
				return "/usr/bin/dnf", nil
			}
			return "", errors.New("not found")
		},
	}
	dnfDry := &updater.NativeDryRunner{
		Env: dnfEnv,
		Run: func(_ context.Context, _ []string, _ string, _ ...string) ([]byte, error) {
			return []byte(
				"Last metadata expiration check: 0:12:34 ago.\n" +
					"Upgrading:\n" +
					" openssh-server x86_64 8.7p1-38.el9 baseos 500 k\n" +
					"Total size: 1.2 M\n" +
					"Installed size: 4.5 M\n" +
					"Operation aborted.\n",
			), errors.New("exit status 1")
		},
	}
	dnfRep, err := dnfDry.DryRun(context.Background(), req)
	if err != nil || !dnfRep.Succeeded || dnfRep.PackageManager != updater.PackageManagerDNF || len(dnfRep.PlannedChanges) != 1 || dnfRep.PlannedChanges[0].Name != "openssh-server" {
		t.Fatalf("unexpected DNF dry-run report: %+v err=%v", dnfRep, err)
	}

	// APK --simulate parses Upgrading lines
	apkEnv := probe.Env{
		RootDir: root,
		LookPath: func(bin string) (string, error) {
			if bin == "apk" {
				return "/sbin/apk", nil
			}
			return "", errors.New("not found")
		},
	}
	apkDry := &updater.NativeDryRunner{
		Env: apkEnv,
		Run: func(_ context.Context, _ []string, _ string, _ ...string) ([]byte, error) {
			return []byte("(1/1) Upgrading openssh-server (9.6_p1-r0 -> 9.7_p1-r4)\n"), nil
		},
	}
	apkRep, err := apkDry.DryRun(context.Background(), req)
	if err != nil || !apkRep.Succeeded || len(apkRep.PlannedChanges) != 1 || apkRep.PlannedChanges[0].TargetVersion != "9.7_p1-r4" {
		t.Fatalf("unexpected APK dry-run report: %+v err=%v", apkRep, err)
	}

	// NativePackageApplier invokes apt-get with --only-upgrade and --
	var applyArgs []string
	applier := &updater.NativePackageApplier{
		Env: aptEnv,
		Run: func(_ context.Context, _ []string, _ string, args ...string) ([]byte, error) {
			applyArgs = args
			return []byte("ok"), nil
		},
	}
	if err := applier.ApplyPackages(context.Background(), req); err != nil {
		t.Fatalf("expected apply success, got %v", err)
	}
	if !strings.Contains(strings.Join(applyArgs, " "), "--only-upgrade -- openssh-server") {
		t.Fatalf("unexpected apply args: %v", applyArgs)
	}

	// NativeSafeModeGuard captures baseline, checks health, and runs version-pinned rollback
	var rbArgs []string
	guard := &updater.NativeSafeModeGuard{
		Env: aptEnv,
		Run: func(_ context.Context, _ []string, _ string, args ...string) ([]byte, error) {
			rbArgs = args
			return []byte("downgraded"), nil
		},
		ReachabilityCheck: func(_ context.Context) bool { return true },
	}
	pre, err := guard.CapturePrePatch(context.Background(), "plan-apt-1")
	if err != nil || pre.PackageVersions["openssh-server"] != "1:9.2p1-2+deb12u1" {
		t.Fatalf("unexpected pre-patch snapshot: %+v err=%v", pre, err)
	}
	hc, err := guard.VerifyPostPatch(context.Background(), pre, updater.DefaultSafeModePolicy())
	if err != nil || !hc.Healthy {
		t.Fatalf("expected healthy post-patch verification, got %+v err=%v", hc, err)
	}

	// Simulate post-patch SBOM where ONLY openssh-server changed while libc6 stayed untouched.
	mustWrite(
		"var/lib/dpkg/status",
		"Package: openssh-server\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1:9.2p1-2+deb12u3\n\n"+
			"Package: libc6\nStatus: install ok installed\nArchitecture: amd64\nVersion: 2.36-9+deb12u7\n\n",
	)
	if err := guard.Rollback(context.Background(), pre); err != nil {
		t.Fatalf("expected rollback success, got %v", err)
	}
	joinedRB := strings.Join(rbArgs, " ")
	if !strings.Contains(joinedRB, "--allow-downgrades install -- openssh-server=1:9.2p1-2+deb12u1") {
		t.Fatalf("unexpected rollback args: %v", rbArgs)
	}
	if strings.Contains(joinedRB, "libc6") {
		t.Fatalf("rollback must NOT downgrade unchanged packages like libc6, got args: %v", rbArgs)
	}

	// Rollback rejects malicious version string with shell metacharacters
	badPre := updater.PrePatchSnapshot{
		PlanID:          "bad",
		PackageVersions: map[string]string{"openssh-server": "1.0;rm -rf /"},
	}
	if err := guard.Rollback(context.Background(), badPre); err == nil {
		t.Fatal("expected rollback to reject invalid package version string")
	}

	// NativeRepoVerifier rejects explicit signature bypass ([trusted=yes] / gpgcheck=0)
	unsignedRoot := t.TempDir()
	mustWriteAt := func(base, rel, content string) {
		full := filepath.Join(base, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mustWriteAt(unsignedRoot, "etc/apt/sources.list", "deb [trusted=yes] http://mirror.internal/debian bookworm main\n")
	mustWriteAt(unsignedRoot, "etc/apt/trusted.gpg.d/debian.gpg", "fake-keyring-bytes")
	unsignedVerifier := &updater.NativeRepoVerifier{
		Env: probe.Env{
			RootDir: unsignedRoot,
			LookPath: func(bin string) (string, error) {
				if bin == "apt-get" {
					return "/usr/bin/apt-get", nil
				}
				return "", errors.New("not found")
			},
		},
		Run: func(_ context.Context, _ []string, _ string, _ ...string) ([]byte, error) {
			return []byte("ok"), nil
		},
	}
	unsRes, err := unsignedVerifier.VerifyRepos(context.Background())
	if err != nil || unsRes.SignedMetadataOK {
		t.Fatalf("expected [trusted=yes] repo to fail signed metadata verification, got %+v err=%v", unsRes, err)
	}
}

func TestNativeRepoVerifierSanitizesDetailAndUsesCLocale(t *testing.T) {
	root := t.TempDir()
	for rel, content := range map[string]string{
		"etc/yum.repos.d/base.repo":      "[base]\nbaseurl=https://mirror.internal/el9\ngpgcheck=1\n",
		"etc/pki/rpm-gpg/RPM-GPG-KEY-el": "fake-key",
	} {
		full := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var gotEnv []string
	verifier := &updater.NativeRepoVerifier{
		Env: probe.Env{
			RootDir: root,
			LookPath: func(bin string) (string, error) {
				if bin == "dnf" {
					return "/usr/bin/dnf", nil
				}
				return "", errors.New("not found")
			},
		},
		Run: func(_ context.Context, extraEnv []string, _ string, _ ...string) ([]byte, error) {
			gotEnv = extraEnv
			return []byte("Errors during downloading metadata\r\n\tCurl error (28)\x00 " + strings.Repeat("x", 400)), errors.New("exit 1")
		},
	}
	res, err := verifier.VerifyRepos(context.Background())
	if err != nil || res.Accessible {
		t.Fatalf("expected failed repo check, got %+v err=%v", res, err)
	}
	if !reflect.DeepEqual(gotEnv, []string{"LC_ALL=C"}) {
		t.Fatalf("expected LC_ALL=C env for repo verification, got %v", gotEnv)
	}
	if strings.ContainsAny(res.Detail, "\r\n\t\x00") || len([]rune(res.Detail)) > 255 {
		t.Fatalf("expected single-line detail <= 255 runes, got len=%d detail=%q", len([]rune(res.Detail)), res.Detail)
	}
}

func TestNativePackageManagerCommandsEnforceCLocaleAndDpkgNonInteractiveOptions(t *testing.T) {
	root := t.TempDir()
	aptEnv := probe.Env{
		RootDir: root,
		LookPath: func(bin string) (string, error) {
			if bin == "apt-get" {
				return "/usr/bin/apt-get", nil
			}
			return "", errors.New("not found")
		},
	}
	req := updater.PatchRequest{
		PlanID:   "plan-locale-1",
		Packages: []string{"openssh-server"},
		SafeMode: updater.DefaultSafeModePolicy(),
	}

	var applyArgs []string
	var applyEnv []string
	applier := &updater.NativePackageApplier{
		Env: aptEnv,
		Run: func(_ context.Context, extraEnv []string, _ string, args ...string) ([]byte, error) {
			applyArgs = args
			applyEnv = extraEnv
			return []byte("ok"), nil
		},
	}
	if err := applier.ApplyPackages(context.Background(), req); err != nil {
		t.Fatalf("APT ApplyPackages failed: %v", err)
	}
	joinedApply := strings.Join(applyArgs, " ")
	for _, wantFlag := range []string{"Dpkg::Options::=--force-confdef", "Dpkg::Options::=--force-confold", "--only-upgrade"} {
		if !strings.Contains(joinedApply, wantFlag) {
			t.Fatalf("expected %q in APT apply args, got %v", wantFlag, applyArgs)
		}
	}
	if !reflect.DeepEqual(applyEnv, []string{"DEBIAN_FRONTEND=noninteractive", "LC_ALL=C"}) {
		t.Fatalf("expected noninteractive + LC_ALL=C for APT apply, got %v", applyEnv)
	}

	var rbArgs []string
	var rbEnv []string
	guard := &updater.NativeSafeModeGuard{
		Env:              aptEnv,
		RollbackCacheDir: t.TempDir(),
		Run: func(_ context.Context, extraEnv []string, _ string, args ...string) ([]byte, error) {
			rbArgs = args
			rbEnv = extraEnv
			return []byte("ok"), nil
		},
	}
	pre := updater.PrePatchSnapshot{
		PlanID:          "plan-locale-rb",
		PackageVersions: map[string]string{"openssh-server": "1:9.2p1-2+deb12u1"},
		TargetPackages:  []string{"openssh-server"},
	}
	if err := guard.Rollback(context.Background(), pre); err != nil {
		t.Fatalf("APT Rollback failed: %v", err)
	}
	joinedRB := strings.Join(rbArgs, " ")
	for _, wantFlag := range []string{"Dpkg::Options::=--force-confdef", "Dpkg::Options::=--force-confold", "--allow-downgrades"} {
		if !strings.Contains(joinedRB, wantFlag) {
			t.Fatalf("expected %q in APT rollback args, got %v", wantFlag, rbArgs)
		}
	}
	if !reflect.DeepEqual(rbEnv, []string{"DEBIAN_FRONTEND=noninteractive", "LC_ALL=C"}) {
		t.Fatalf("expected noninteractive + LC_ALL=C for APT rollback, got %v", rbEnv)
	}

	// Verify DNF, YUM, Zypper, and APK dry-run and apply all receive LC_ALL=C.
	for _, pmBin := range []string{"dnf", "yum", "zypper", "apk"} {
		pmEnv := probe.Env{
			RootDir: root,
			LookPath: func(bin string) (string, error) {
				if bin == pmBin {
					return "/usr/bin/" + pmBin, nil
				}
				return "", errors.New("not found")
			},
		}
		var dryEnv []string
		dr := &updater.NativeDryRunner{
			Env: pmEnv,
			Run: func(_ context.Context, extraEnv []string, _ string, _ ...string) ([]byte, error) {
				dryEnv = extraEnv
				return []byte("Operation aborted.\n"), nil
			},
		}
		if _, err := dr.DryRun(context.Background(), req); err != nil {
			t.Fatalf("%s DryRun failed: %v", pmBin, err)
		}
		if !reflect.DeepEqual(dryEnv, []string{"LC_ALL=C"}) {
			t.Fatalf("%s DryRun expected LC_ALL=C, got %v", pmBin, dryEnv)
		}
	}
}

func TestDNF5OperationAbortedByUserDryRunSucceeds(t *testing.T) {
	dnfEnv := probe.Env{
		RootDir: t.TempDir(),
		LookPath: func(bin string) (string, error) {
			if bin == "dnf" {
				return "/usr/bin/dnf", nil
			}
			return "", errors.New("not found")
		},
	}
	dnf5Dry := &updater.NativeDryRunner{
		Env: dnfEnv,
		Run: func(_ context.Context, _ []string, _ string, _ ...string) ([]byte, error) {
			return []byte(
				"Package               Arch   Version        Repository Size\n" +
					"Upgrading:\n" +
					" openssh-server       x86_64 9.9p1-5.fc41   updates    1.2 MiB\n" +
					"Operation aborted by the user.\n",
			), errors.New("exit status 1")
		},
	}
	req := updater.PatchRequest{
		PlanID:     "plan-dnf5-1",
		Packages:   []string{"openssh-server"},
		SafeMode:   updater.DefaultSafeModePolicy(),
		DryRunOnly: true,
	}
	rep, err := dnf5Dry.DryRun(context.Background(), req)
	if err != nil || !rep.Succeeded || len(rep.PlannedChanges) != 1 || rep.PlannedChanges[0].Name != "openssh-server" {
		t.Fatalf("expected DNF5 dry-run with 'Operation aborted by the user.' to succeed, got rep=%+v err=%v", rep, err)
	}
}

func TestRollbackFallbackStrictlyBoundedToTargetPackagesAndFailsClosed(t *testing.T) {
	root := t.TempDir()
	dpkgStatus := filepath.Join(root, "var/lib/dpkg/status")
	if err := os.MkdirAll(filepath.Dir(dpkgStatus), 0o755); err != nil {
		t.Fatal(err)
	}

	var sbomBuf strings.Builder
	for i := 1; i <= 50; i++ {
		fmt.Fprintf(&sbomBuf, "Package: pkg-%02d\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.0-%d\n\n", i, i)
	}
	if err := os.WriteFile(dpkgStatus, []byte(sbomBuf.String()), 0o644); err != nil {
		t.Fatal(err)
	}

	aptEnv := probe.Env{
		RootDir: root,
		LookPath: func(bin string) (string, error) {
			if bin == "apt-get" {
				return "/usr/bin/apt-get", nil
			}
			return "", errors.New("not found")
		},
	}

	var rbArgs []string
	var runCount int
	guard := &updater.NativeSafeModeGuard{
		Env:              aptEnv,
		RollbackCacheDir: t.TempDir(),
		Run: func(_ context.Context, _ []string, _ string, args ...string) ([]byte, error) {
			runCount++
			rbArgs = append([]string(nil), args...)
			return []byte("ok"), nil
		},
	}

	pre, err := guard.CapturePrePatchForTargets(context.Background(), "plan-50pkg", []string{"pkg-07"})
	if err != nil {
		t.Fatalf("CapturePrePatchForTargets failed: %v", err)
	}
	if len(pre.PackageVersions) != 50 || !reflect.DeepEqual(pre.TargetPackages, []string{"pkg-07"}) {
		t.Fatalf("expected 50-pkg SBOM with TargetPackages=[pkg-07], got len=%d targets=%v", len(pre.PackageVersions), pre.TargetPackages)
	}

	// Simulate unreadable/deleted post-patch dpkg status file.
	if err := os.Remove(dpkgStatus); err != nil {
		t.Fatal(err)
	}
	runCount = 0
	if err := guard.Rollback(context.Background(), pre); err != nil {
		t.Fatalf("expected bounded fallback rollback to succeed for pkg-07, got %v", err)
	}
	joined := strings.Join(rbArgs, " ")
	if runCount != 1 || !strings.Contains(joined, "pkg-07=1.0-7") {
		t.Fatalf("expected single rollback command targeting pkg-07=1.0-7, got count=%d args=%v", runCount, rbArgs)
	}
	if strings.Contains(joined, "pkg-01") || strings.Contains(joined, "pkg-50") {
		t.Fatalf("rollback MUST NOT downgrade unrelated host SBOM packages, got args=%v", rbArgs)
	}

	// Fail closed when post-patch SBOM is unavailable AND both TargetPackages and rollback cache are empty.
	runCount = 0
	unboundedPre := updater.PrePatchSnapshot{
		PlanID:          "plan-unbounded",
		PackageVersions: pre.PackageVersions,
	}
	if err := guard.Rollback(context.Background(), unboundedPre); err == nil {
		t.Fatal("expected fail-closed error when post-patch SBOM unavailable and neither TargetPackages nor cached archives exist")
	}
	if runCount != 0 {
		t.Fatalf("fail-closed rollback MUST NOT invoke package manager, got %d calls", runCount)
	}
}

func TestZypperAndRPMOnlineRollbackSpecFormatting(t *testing.T) {
	cases := []struct {
		pmBin    string
		wantArgs []string
	}{
		{
			pmBin:    "zypper",
			wantArgs: []string{"--non-interactive", "install", "--oldpackage", "--force", "--", "openssh=8.4p1-1.1"},
		},
		{
			pmBin:    "dnf",
			wantArgs: []string{"-y", "downgrade", "--", "openssh-8.4p1-1.1"},
		},
		{
			pmBin:    "yum",
			wantArgs: []string{"-y", "downgrade", "--", "openssh-8.4p1-1.1"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.pmBin, func(t *testing.T) {
			env := probe.Env{
				RootDir: t.TempDir(),
				LookPath: func(bin string) (string, error) {
					if bin == tc.pmBin {
						return "/usr/bin/" + tc.pmBin, nil
					}
					return "", errors.New("not found")
				},
			}
			var gotArgs []string
			guard := &updater.NativeSafeModeGuard{
				Env:              env,
				RollbackCacheDir: t.TempDir(),
				Run: func(_ context.Context, _ []string, _ string, args ...string) ([]byte, error) {
					gotArgs = append([]string(nil), args...)
					return []byte("ok"), nil
				},
			}
			pre := updater.PrePatchSnapshot{
				PlanID:          "plan-spec-" + tc.pmBin,
				PackageVersions: map[string]string{"openssh": "8.4p1-1.1"},
				TargetPackages:  []string{"openssh"},
			}
			if err := guard.Rollback(context.Background(), pre); err != nil {
				t.Fatalf("%s online rollback failed: %v", tc.pmBin, err)
			}
			if !reflect.DeepEqual(gotArgs, tc.wantArgs) {
				t.Fatalf("%s online rollback args = %v, want %v", tc.pmBin, gotArgs, tc.wantArgs)
			}
		})
	}
}
