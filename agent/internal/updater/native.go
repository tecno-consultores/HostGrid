package updater

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/tecno-consultores/HostGrid/agent/internal/collectors"
	"github.com/tecno-consultores/HostGrid/agent/internal/probe"
)

// CommandRunner executes a validated binary with explicit args and optional extra env vars (never sh -c).
type CommandRunner func(ctx context.Context, extraEnv []string, binary string, args ...string) ([]byte, error)

// DefaultCommandRunner invokes exec.CommandContext directly with zero shell interpolation.
func DefaultCommandRunner(ctx context.Context, extraEnv []string, binary string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, binary, args...) // #nosec G204 -- caller validates binary via LookPath and allowlisted args
	if len(extraEnv) > 0 {
		cmd.Env = append(os.Environ(), extraEnv...)
	}
	return cmd.CombinedOutput()
}

// DetectPackageManager identifies the host's native Linux package manager binary.
func DetectPackageManager(env probe.Env) (PackageManager, string) {
	look := env.LookPath
	if look == nil {
		look = exec.LookPath
	}
	candidates := []struct {
		pm  PackageManager
		bin string
	}{
		{PackageManagerAPT, "apt-get"},
		{PackageManagerDNF, "dnf"},
		{PackageManagerYUM, "yum"},
		{PackageManagerZypper, "zypper"},
		{PackageManagerAPK, "apk"},
	}
	for _, c := range candidates {
		if binPath, err := look(c.bin); err == nil && binPath != "" {
			return c.pm, binPath
		}
	}
	return PackageManagerUnknown, ""
}

// NativeRepoVerifier verifies configured Linux package repositories and local GPG keyrings read-only.
type NativeRepoVerifier struct {
	Env probe.Env
	Run CommandRunner
}

// VerifyRepos inspects configured sources, GPG keyrings, and read-only package manager repo metadata.
func (v *NativeRepoVerifier) VerifyRepos(ctx context.Context) (RepoCheckResult, error) {
	env := normalizeProbeEnv(v.Env)
	repos := collectors.CollectRepos(env)
	if res, blocked := checkStaticRepoPolicy(env.RootDir, repos.ConfiguredSources); blocked {
		return res, nil
	}
	return v.runLiveRepoMetadataCheck(ctx, env, repos.ConfiguredSources), nil
}

func normalizeProbeEnv(env probe.Env) probe.Env {
	if env.RootDir == "" {
		env.RootDir = "/"
	}
	return env
}

func checkStaticRepoPolicy(rootDir string, sources []string) (RepoCheckResult, bool) {
	if len(sources) == 0 {
		return makeRepoResult(false, false, sources, "no_repositories_configured"), true
	}
	if !collectors.HasTrustedKeyring(rootDir) {
		return makeRepoResult(false, false, sources, "missing_trusted_gpg_keyrings"), true
	}
	if collectors.HasUnsignedRepoDirective(rootDir) {
		return makeRepoResult(true, false, sources, "unsigned_repository_directive_detected"), true
	}
	return RepoCheckResult{}, false
}

const maxRepoCheckDetailRunes = 255

func cLocaleEnv() []string {
	return []string{"LC_ALL=C"}
}

func aptNonInteractiveEnv() []string {
	return []string{"DEBIAN_FRONTEND=noninteractive", "LC_ALL=C"}
}

func sanitizeSingleLineDetail(raw string, maxRunes int) string {
	var b strings.Builder
	b.Grow(len(raw))
	for _, r := range raw {
		writeCleanDetailRune(&b, r)
	}
	return capDetailRunes(strings.Join(strings.Fields(b.String()), " "), maxRunes)
}

func writeCleanDetailRune(b *strings.Builder, r rune) {
	if r < 0x20 || r == 0x7f {
		b.WriteByte(' ')
		return
	}
	b.WriteRune(r)
}

func capDetailRunes(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return s
	}
	runes := []rune(s)
	if len(runes) > maxRunes {
		return string(runes[:maxRunes])
	}
	return s
}

func (v *NativeRepoVerifier) runLiveRepoMetadataCheck(
	ctx context.Context,
	env probe.Env,
	sources []string,
) RepoCheckResult {
	pm, binPath := DetectPackageManager(env)
	if pm == PackageManagerUnknown {
		return makeRepoResult(false, true, sources, "no_supported_package_manager")
	}
	checkBin, checkArgs := buildRepoCheckCommand(env, pm, binPath)
	out, err := resolveRunner(v.Run)(ctx, cLocaleEnv(), checkBin, checkArgs...)
	if err != nil {
		detail := sanitizeSingleLineDetail("repo_metadata_check_failed: "+string(out), maxRepoCheckDetailRunes)
		return makeRepoResult(false, true, sources, detail)
	}
	return makeRepoResult(true, true, sources, "repo_metadata_and_gpg_verified")
}

func makeRepoResult(accessible, signedOK bool, sources []string, detail string) RepoCheckResult {
	return RepoCheckResult{
		Accessible:        accessible,
		SignedMetadataOK:  signedOK,
		ConfiguredSources: sources,
		Detail:            sanitizeSingleLineDetail(detail, maxRepoCheckDetailRunes),
		CheckedAt:         time.Now().UTC(),
	}
}

func resolveRunner(run CommandRunner) CommandRunner {
	if run != nil {
		return run
	}
	return DefaultCommandRunner
}

var staticRepoCheckArgs = map[PackageManager][]string{
	PackageManagerDNF:    {"repolist", "--enabled"},
	PackageManagerYUM:    {"repolist", "enabled"},
	PackageManagerZypper: zypperRepoCheckArgs(),
	PackageManagerAPK:    {"policy"},
}

func buildRepoCheckCommand(env probe.Env, pm PackageManager, pmBin string) (string, []string) {
	if pm == PackageManagerAPT {
		return buildAPTRepoCheckCmd(env, pmBin)
	}
	return pmBin, staticRepoCheckArgs[pm]
}

func buildAPTRepoCheckCmd(env probe.Env, pmBin string) (string, []string) {
	if env.LookPath != nil {
		if cacheBin, err := env.LookPath("apt-cache"); err == nil && cacheBin != "" {
			return cacheBin, []string{"policy"}
		}
	}
	return pmBin, []string{"check", "-o", "Debug::NoLocking=1"}
}

// NativeDryRunner runs non-mutating package manager simulations (apt-get -s, dnf/yum --assumeno, zypper --dry-run, apk --simulate).
type NativeDryRunner struct {
	Env probe.Env
	Run CommandRunner
}

var (
	aptInstRe = regexp.MustCompile(`^Inst\s+(\S+)\s+(?:\[([^\]]+)\]\s+)?\(([^\s)]+)`)
	apkUpgRe  = regexp.MustCompile(`Upgrading\s+(\S+)\s+\(([^\s]+)\s+->\s+([^\s)]+)\)`)
)

// DryRun simulates package upgrades without touching host packages.
func (r *NativeDryRunner) DryRun(ctx context.Context, req PatchRequest) (DryRunReport, error) {
	if err := ValidatePatchRequest(req); err != nil {
		return DryRunReport{}, err
	}
	pm, binPath := DetectPackageManager(r.Env)
	if pm == PackageManagerUnknown {
		return DryRunReport{PlanID: req.PlanID, PackageManager: pm}, errors.New("no supported package manager detected")
	}
	args, extraEnv := buildDryRunArgs(pm, req.Packages)
	out, err := resolveRunner(r.Run)(ctx, extraEnv, binPath, args...)
	succeeded, finalErr := normalizeDryRunError(pm, out, err)
	coverage, warnings := evaluateDryRunRollbackCoverage(ctx, r.Env, pm, req.Packages)
	return DryRunReport{
		PlanID:           req.PlanID,
		PackageManager:   pm,
		Succeeded:        succeeded,
		RollbackCoverage: coverage,
		PlannedChanges:   parseDryRunOutput(pm, out),
		Warnings:         warnings,
		SimulatedAt:      time.Now().UTC(),
	}, finalErr
}

func evaluateDryRunRollbackCoverage(
	ctx context.Context,
	env probe.Env,
	pm PackageManager,
	targetPackages []string,
) (RollbackCoverage, []string) {
	normEnv := normalizeProbeEnv(env)
	versions, _ := collectPackageVersionMap(ctx, normEnv)
	coverage := InspectHostRollbackCoverage(normEnv.RootDir, pm, versions, targetPackages)
	if coverage != RollbackCoverageFullOffline {
		return coverage, []string{"rollback_coverage=" + string(coverage)}
	}
	return coverage, nil
}

func normalizeDryRunError(pm PackageManager, out []byte, err error) (bool, error) {
	if err == nil {
		return true, nil
	}
	if (pm == PackageManagerDNF || pm == PackageManagerYUM) && strings.Contains(string(out), "Operation aborted") {
		return true, nil
	}
	return false, err
}

type pmArgsBuilder func([]string) ([]string, []string)

var dryRunArgBuilders = map[PackageManager]pmArgsBuilder{
	PackageManagerAPT: func(pkgs []string) ([]string, []string) {
		return append([]string{"-s", "-o", "Debug::NoLocking=1", "install", "--only-upgrade", "--"}, pkgs...),
			aptNonInteractiveEnv()
	},
	PackageManagerDNF: func(pkgs []string) ([]string, []string) {
		return append([]string{"--assumeno", "upgrade", "--"}, pkgs...), cLocaleEnv()
	},
	PackageManagerYUM: func(pkgs []string) ([]string, []string) {
		return append([]string{"--assumeno", "upgrade", "--"}, pkgs...), cLocaleEnv()
	},
	PackageManagerZypper: func(pkgs []string) ([]string, []string) {
		return zypperDryRunArgs(pkgs), cLocaleEnv()
	},
	PackageManagerAPK: func(pkgs []string) ([]string, []string) {
		return append([]string{"upgrade", "--simulate", "--"}, pkgs...), cLocaleEnv()
	},
}

func buildDryRunArgs(pm PackageManager, packages []string) ([]string, []string) {
	if fn, ok := dryRunArgBuilders[pm]; ok {
		return fn(packages)
	}
	return nil, nil
}

var validRPMArches = map[string]struct{}{
	"x86_64":  {},
	"aarch64": {},
	"noarch":  {},
	"i686":    {},
	"i386":    {},
	"armv7hl": {},
	"ppc64le": {},
	"s390x":   {},
	"riscv64": {},
}

func parseDryRunOutput(pm PackageManager, out []byte) []PackageChange {
	scanner := bufio.NewScanner(bytes.NewReader(out))
	var changes []PackageChange
	for scanner.Scan() {
		if ch, ok := parseDryRunLine(pm, strings.TrimSpace(scanner.Text())); ok {
			changes = append(changes, ch)
		}
	}
	return changes
}

var dryRunLineParsers = map[PackageManager]func(string) (PackageChange, bool){
	PackageManagerAPT:    func(line string) (PackageChange, bool) { return parseRegexUpgradeLine(aptInstRe, line) },
	PackageManagerAPK:    func(line string) (PackageChange, bool) { return parseRegexUpgradeLine(apkUpgRe, line) },
	PackageManagerDNF:    parseRPMUpgradeLine,
	PackageManagerYUM:    parseRPMUpgradeLine,
	PackageManagerZypper: parseZypperDryRunLine,
}

func parseDryRunLine(pm PackageManager, line string) (PackageChange, bool) {
	if fn, ok := dryRunLineParsers[pm]; ok {
		return fn(line)
	}
	return PackageChange{}, false
}

func parseRegexUpgradeLine(re *regexp.Regexp, line string) (PackageChange, bool) {
	m := re.FindStringSubmatch(line)
	if len(m) != 4 {
		return PackageChange{}, false
	}
	return PackageChange{
		Name:           m[1],
		CurrentVersion: m[2],
		TargetVersion:  m[3],
		Action:         "upgrade",
	}, true
}

func parseRPMUpgradeLine(line string) (PackageChange, bool) {
	fields := strings.Fields(line)
	if len(fields) < 4 || !validPackageNameRe.MatchString(fields[0]) || !validVersionRe.MatchString(fields[2]) {
		return PackageChange{}, false
	}
	if _, isArch := validRPMArches[fields[1]]; !isArch {
		return PackageChange{}, false
	}
	return PackageChange{Name: fields[0], TargetVersion: fields[2], Action: "upgrade"}, true
}

// NativePackageApplier performs validated, non-interactive native package upgrades (no shell).
type NativePackageApplier struct {
	Env probe.Env
	Run CommandRunner
}

// ApplyPackages invokes the native package manager with strictly validated package arguments.
func (a *NativePackageApplier) ApplyPackages(ctx context.Context, req PatchRequest) error {
	if err := ValidatePatchRequest(req); err != nil {
		return err
	}
	pm, binPath := DetectPackageManager(a.Env)
	if pm == PackageManagerUnknown {
		return errors.New("no supported package manager detected")
	}
	args, extraEnv := buildApplyArgs(pm, req.Packages)
	out, err := resolveRunner(a.Run)(ctx, extraEnv, binPath, args...)
	if err != nil {
		return fmt.Errorf("%s upgrade failed: %w (%s)", pm, err, strings.TrimSpace(string(out)))
	}
	return nil
}

var applyArgBuilders = map[PackageManager]pmArgsBuilder{
	PackageManagerAPT: func(pkgs []string) ([]string, []string) {
		return append([]string{
			"-y",
			"-o", "Dpkg::Options::=--force-confdef",
			"-o", "Dpkg::Options::=--force-confold",
			"install", "--only-upgrade", "--",
		}, pkgs...), aptNonInteractiveEnv()
	},
	PackageManagerDNF: func(pkgs []string) ([]string, []string) {
		return append([]string{"-y", "upgrade", "--"}, pkgs...), cLocaleEnv()
	},
	PackageManagerYUM: func(pkgs []string) ([]string, []string) {
		return append([]string{"-y", "upgrade", "--"}, pkgs...), cLocaleEnv()
	},
	PackageManagerZypper: func(pkgs []string) ([]string, []string) {
		return zypperApplyArgs(pkgs), cLocaleEnv()
	},
	PackageManagerAPK: func(pkgs []string) ([]string, []string) {
		return append([]string{"upgrade", "--"}, pkgs...), cLocaleEnv()
	},
}

func buildApplyArgs(pm PackageManager, packages []string) ([]string, []string) {
	if fn, ok := applyArgBuilders[pm]; ok {
		return fn(packages)
	}
	return nil, nil
}

// NativeSafeModeGuard captures baselines, caches rollback archives, verifies health, and rolls back on failure.
type NativeSafeModeGuard struct {
	Env               probe.Env
	Run               CommandRunner
	ReachabilityCheck func(ctx context.Context) bool
	RollbackCacheDir  string
	TargetPackages    []string
}

func collectPackageVersionMap(ctx context.Context, env probe.Env) (map[string]string, error) {
	pkgs, err := collectors.CollectSBOM(ctx, env)
	if err != nil {
		return nil, err
	}
	versions := make(map[string]string, len(pkgs))
	for _, p := range pkgs {
		versions[p.Name] = formatPackageVersion(p)
	}
	return versions, nil
}

func formatPackageVersion(p collectors.PackageItem) string {
	ver := p.Version
	if p.Epoch != "" {
		ver = p.Epoch + ":" + ver
	}
	if p.Release != "" && !strings.Contains(ver, "-") {
		ver += "-" + p.Release
	}
	return ver
}

func collectRunningServiceNames(ctx context.Context, env probe.Env, initSystem string) []string {
	svcs := collectors.CollectServices(ctx, env, initSystem)
	active := make([]string, 0, len(svcs))
	for _, s := range svcs {
		// Strictly require running/active state (never "configured"), catching crashed SysVinit/OpenRC daemons.
		if s.State == "running" || s.State == "active" {
			active = append(active, s.Name)
		}
	}
	return active
}

// CapturePrePatch records kernel, live running services, installed versions, and offline rollback cache.
func (g *NativeSafeModeGuard) CapturePrePatch(ctx context.Context, planID string) (PrePatchSnapshot, error) {
	return g.CapturePrePatchForTargets(ctx, planID, g.TargetPackages)
}

// CapturePrePatchForTargets records baseline and offline rollback cache for explicit targets without mutating g.
func (g *NativeSafeModeGuard) CapturePrePatchForTargets(
	ctx context.Context,
	planID string,
	targetPackages []string,
) (PrePatchSnapshot, error) {
	env := normalizeProbeEnv(g.Env)
	probeRes := probe.Run(env)
	active := collectRunningServiceNames(ctx, env, probeRes.InitSystem)
	versions, _ := collectPackageVersionMap(ctx, env)
	if versions == nil {
		versions = map[string]string{}
	}
	coverage := g.persistOfflineCache(ctx, env, planID, versions, targetPackages)
	return PrePatchSnapshot{
		PlanID:           planID,
		CapturedAt:       time.Now().UTC(),
		KernelVersion:    probeRes.KernelVersion,
		ActiveServices:   active,
		PackageVersions:  versions,
		TargetPackages:   append([]string(nil), targetPackages...),
		RollbackCoverage: coverage,
	}, nil
}

func (g *NativeSafeModeGuard) persistOfflineCache(
	ctx context.Context,
	env probe.Env,
	planID string,
	versions map[string]string,
	targetPackages []string,
) RollbackCoverage {
	if !validPlanIDRe.MatchString(planID) {
		return RollbackCoverageOnlineOnly
	}
	pm, _ := DetectPackageManager(env)
	manifest, err := SaveRollbackCacheWithPrefetch(
		ctx, env, g.Run, g.RollbackCacheDir, planID, pm, versions, targetPackages,
	)
	if err != nil {
		return RollbackCoverageOnlineOnly
	}
	return manifest.RollbackCoverage
}

// VerifyPostPatch evaluates live running services and Control Plane reachability against SafeModePolicy.
func (g *NativeSafeModeGuard) VerifyPostPatch(
	ctx context.Context,
	pre PrePatchSnapshot,
	policy SafeModePolicy,
) (HealthCheckResult, error) {
	env := normalizeProbeEnv(g.Env)
	probeRes := probe.Run(env)
	activeAfter := collectRunningServiceNames(ctx, env, probeRes.InitSystem)
	reachable := true
	if policy.VerifyControlPlaneReachability && g.ReachabilityCheck != nil {
		reachable = g.ReachabilityCheck(ctx)
	}
	return EvaluatePostPatchHealth(pre, activeAfter, reachable, policy), nil
}

func selectRollbackTargets(preVersions, currentVersions map[string]string) map[string]string {
	changed := make(map[string]string)
	for pkg, preVer := range preVersions {
		if currVer, exists := currentVersions[pkg]; !exists || currVer != preVer {
			changed[pkg] = preVer
		}
	}
	return changed
}

// Rollback restores changed packages (preferring offline rollback cache) and removes newly installed packages.
func (g *NativeSafeModeGuard) Rollback(ctx context.Context, pre PrePatchSnapshot) error {
	if len(pre.PackageVersions) == 0 {
		return nil
	}
	pm, binPath := DetectPackageManager(g.Env)
	if pm == PackageManagerUnknown {
		return errors.New("no supported package manager detected for rollback")
	}
	return g.executeRollback(ctx, pre, pm, binPath)
}

func (g *NativeSafeModeGuard) executeRollback(
	ctx context.Context,
	pre PrePatchSnapshot,
	pm PackageManager,
	binPath string,
) error {
	targets, newlyAdded, err := g.computeRollbackPlan(ctx, pre)
	if err != nil {
		return err
	}
	if err := g.restoreChangedPackages(ctx, pre.PlanID, pm, binPath, targets); err != nil {
		return err
	}
	return g.removeNewlyInstalledPackages(ctx, pm, binPath, newlyAdded)
}

func (g *NativeSafeModeGuard) computeRollbackPlan(
	ctx context.Context,
	pre PrePatchSnapshot,
) (map[string]string, []string, error) {
	currentVersions, sbomErr := collectPackageVersionMap(ctx, g.Env)
	if sbomErr != nil || len(currentVersions) == 0 {
		targets, err := g.boundedFallbackRollbackTargets(pre)
		return targets, nil, err
	}
	return selectRollbackTargets(pre.PackageVersions, currentVersions),
		SelectNewlyInstalledPackages(pre.PackageVersions, currentVersions),
		nil
}

func (g *NativeSafeModeGuard) boundedFallbackRollbackTargets(
	pre PrePatchSnapshot,
) (map[string]string, error) {
	if bounded := filterTargetVersions(pre.PackageVersions, pre.TargetPackages); len(bounded) > 0 {
		return bounded, nil
	}
	if cached := g.cachedManifestRollbackTargets(pre); len(cached) > 0 {
		return cached, nil
	}
	return nil, errors.New("post-patch SBOM unavailable and no bounded rollback targets or cached archives exist")
}

func (g *NativeSafeModeGuard) cachedManifestRollbackTargets(pre PrePatchSnapshot) map[string]string {
	manifest, err := LoadRollbackCache(g.RollbackCacheDir, pre.PlanID)
	if err != nil || len(manifest.CachedFiles) == 0 {
		return nil
	}
	keys := make([]string, 0, len(manifest.CachedFiles))
	for pkg := range manifest.CachedFiles {
		keys = append(keys, pkg)
	}
	return filterTargetVersions(pre.PackageVersions, keys)
}

func (g *NativeSafeModeGuard) restoreChangedPackages(
	ctx context.Context,
	planID string,
	pm PackageManager,
	binPath string,
	targets map[string]string,
) error {
	if len(targets) == 0 {
		return nil
	}
	manifest, _ := LoadRollbackCache(g.RollbackCacheDir, planID)
	localFiles, remaining := partitionCachedRollbackTargets(targets, manifest)
	if err := g.reinstallLocalArchives(ctx, pm, binPath, localFiles); err != nil {
		return err
	}
	return g.downgradeOnlinePackages(ctx, pm, binPath, remaining)
}

func (g *NativeSafeModeGuard) reinstallLocalArchives(
	ctx context.Context,
	pm PackageManager,
	binPath string,
	localFiles []string,
) error {
	if len(localFiles) == 0 {
		return nil
	}
	cmdBin, args, extraEnv, err := buildLocalArchiveRollbackCmd(g.Env.LookPath, pm, binPath, localFiles)
	if err != nil {
		return err
	}
	out, err := resolveRunner(g.Run)(ctx, extraEnv, cmdBin, args...)
	if err != nil {
		return fmt.Errorf("%s offline cache rollback failed: %w (%s)", pm, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (g *NativeSafeModeGuard) downgradeOnlinePackages(
	ctx context.Context,
	pm PackageManager,
	binPath string,
	remaining map[string]string,
) error {
	if len(remaining) == 0 {
		return nil
	}
	specs, err := buildRollbackSpecs(pm, remaining)
	if err != nil {
		return err
	}
	args, extraEnv := buildRollbackArgs(pm, specs)
	out, err := resolveRunner(g.Run)(ctx, extraEnv, binPath, args...)
	if err != nil {
		return fmt.Errorf("%s rollback failed: %w (%s)", pm, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (g *NativeSafeModeGuard) removeNewlyInstalledPackages(
	ctx context.Context,
	pm PackageManager,
	binPath string,
	newlyAdded []string,
) error {
	if len(newlyAdded) == 0 {
		return nil
	}
	for _, pkg := range newlyAdded {
		if !validPackageNameRe.MatchString(pkg) {
			return fmt.Errorf("invalid newly installed package name %q", pkg)
		}
	}
	args, extraEnv := buildRemoveArgs(pm, newlyAdded)
	out, err := resolveRunner(g.Run)(ctx, extraEnv, binPath, args...)
	if err != nil {
		return fmt.Errorf("%s remove newly installed packages failed: %w (%s)", pm, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func buildRollbackSpecs(pm PackageManager, versions map[string]string) ([]string, error) {
	names := make([]string, 0, len(versions))
	for pkg := range versions {
		names = append(names, pkg)
	}
	sort.Strings(names)
	specs := make([]string, 0, len(names))
	for _, pkg := range names {
		spec, err := formatRollbackSpec(pm, pkg, versions[pkg])
		if err != nil {
			return nil, err
		}
		specs = append(specs, spec)
	}
	return specs, nil
}

var rpmFamilyPMs = map[PackageManager]bool{
	PackageManagerDNF:    true,
	PackageManagerYUM:    true,
	PackageManagerZypper: true,
}

func formatRollbackSpec(pm PackageManager, pkg, ver string) (string, error) {
	if !validPackageNameRe.MatchString(pkg) || !validVersionRe.MatchString(ver) {
		return "", fmt.Errorf("invalid rollback package specification %q=%q", pkg, ver)
	}
	if rpmFamilyPMs[pm] {
		return pkg + "-" + ver, nil
	}
	return pkg + "=" + ver, nil
}

var rollbackArgBuilders = map[PackageManager]pmArgsBuilder{
	PackageManagerAPT: func(specs []string) ([]string, []string) {
		return append([]string{
			"-y",
			"-o", "Dpkg::Options::=--force-confdef",
			"-o", "Dpkg::Options::=--force-confold",
			"--allow-downgrades", "install", "--",
		}, specs...), aptNonInteractiveEnv()
	},
	PackageManagerDNF: func(specs []string) ([]string, []string) {
		return append([]string{"-y", "downgrade", "--"}, specs...), cLocaleEnv()
	},
	PackageManagerYUM: func(specs []string) ([]string, []string) {
		return append([]string{"-y", "downgrade", "--"}, specs...), cLocaleEnv()
	},
	PackageManagerZypper: func(specs []string) ([]string, []string) {
		return zypperRollbackArgs(specs), cLocaleEnv()
	},
	PackageManagerAPK: func(specs []string) ([]string, []string) {
		return append([]string{"add", "--"}, specs...), cLocaleEnv()
	},
}

func buildRollbackArgs(pm PackageManager, specs []string) ([]string, []string) {
	if fn, ok := rollbackArgBuilders[pm]; ok {
		return fn(specs)
	}
	return nil, nil
}

var removeArgBuilders = map[PackageManager]pmArgsBuilder{
	PackageManagerAPT: func(pkgs []string) ([]string, []string) {
		return append([]string{"-y", "remove", "--"}, pkgs...), aptNonInteractiveEnv()
	},
	PackageManagerDNF: func(pkgs []string) ([]string, []string) {
		return append([]string{"-y", "remove", "--"}, pkgs...), cLocaleEnv()
	},
	PackageManagerYUM: func(pkgs []string) ([]string, []string) {
		return append([]string{"-y", "remove", "--"}, pkgs...), cLocaleEnv()
	},
	PackageManagerZypper: func(pkgs []string) ([]string, []string) {
		return zypperRemoveArgs(pkgs), cLocaleEnv()
	},
	PackageManagerAPK: func(pkgs []string) ([]string, []string) {
		return append([]string{"del", "--"}, pkgs...), cLocaleEnv()
	},
}

func buildRemoveArgs(pm PackageManager, packages []string) ([]string, []string) {
	if fn, ok := removeArgBuilders[pm]; ok {
		return fn(packages)
	}
	return nil, nil
}

// NewNativeExecutor wires all native Linux Phase 3 patching components with AllowMutation defaulting to false.
func NewNativeExecutor(env probe.Env, allowMutation bool, reachability func(ctx context.Context) bool) *Executor {
	return &Executor{
		Verifier:      &NativeRepoVerifier{Env: env},
		Runner:        &NativeDryRunner{Env: env},
		Applier:       &NativePackageApplier{Env: env},
		Guard:         &NativeSafeModeGuard{Env: env, ReachabilityCheck: reachability},
		AllowMutation: allowMutation,
	}
}
