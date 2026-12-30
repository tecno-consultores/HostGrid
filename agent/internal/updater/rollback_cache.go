package updater

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/tecno-consultores/HostGrid/agent/internal/probe"
)

// DefaultRollbackCacheDir stores per-plan offline rollback manifests and cached package archives.
const (
	DefaultRollbackCacheDir    = "/var/lib/hostgrid/rollback"
	maxCachedPkgBytes          = 200 << 20 // 200 MiB safety cap per cached package archive
	maxRollbackPlanDirs        = 10
	maxRollbackTotalCacheBytes = 512 << 20 // 512 MiB total cap across retained rollback plans
)

// RollbackManifest records pre-patch versions and locally cached package archives for offline rollback.
type RollbackManifest struct {
	PlanID           string            `json:"plan_id"`
	CapturedAt       time.Time         `json:"captured_at"`
	PackageManager   PackageManager    `json:"package_manager"`
	PackageVersions  map[string]string `json:"package_versions"`
	CachedFiles      map[string]string `json:"cached_files"`
	RollbackCoverage RollbackCoverage  `json:"rollback_coverage,omitempty"`
}

func resolveRollbackBaseDir(cacheBaseDir string) string {
	if cacheBaseDir == "" {
		return DefaultRollbackCacheDir
	}
	return cacheBaseDir
}

func resolveRollbackPlanDir(cacheBaseDir, planID string) (string, error) {
	if !validPlanIDRe.MatchString(planID) || strings.Contains(planID, "..") {
		return "", fmt.Errorf("invalid rollback plan_id %q", planID)
	}
	return filepath.Join(resolveRollbackBaseDir(cacheBaseDir), planID), nil
}

// LoadRollbackCache reads a previously saved per-plan offline rollback manifest.
func LoadRollbackCache(cacheBaseDir, planID string) (RollbackManifest, error) {
	planDir, err := resolveRollbackPlanDir(cacheBaseDir, planID)
	if err != nil {
		return RollbackManifest{}, err
	}
	raw, err := os.ReadFile(filepath.Join(planDir, "manifest.json")) // #nosec G304 -- validated planID inside cacheBaseDir
	if err != nil {
		return RollbackManifest{}, err
	}
	var manifest RollbackManifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return RollbackManifest{}, err
	}
	return manifest, nil
}

// SelectNewlyInstalledPackages returns sorted package names installed after CapturePrePatch.
func SelectNewlyInstalledPackages(preVersions, currentVersions map[string]string) []string {
	if len(preVersions) == 0 || len(currentVersions) == 0 {
		return nil
	}
	var added []string
	for pkg := range currentVersions {
		if _, existed := preVersions[pkg]; !existed {
			added = append(added, pkg)
		}
	}
	sort.Strings(added)
	return added
}

type pmCacheSpec struct {
	relDirs []string
	ext     string
}

var pmCacheSpecs = map[PackageManager]pmCacheSpec{
	PackageManagerAPT:    {relDirs: []string{"var/cache/apt/archives"}, ext: ".deb"},
	PackageManagerDNF:    {relDirs: []string{"var/cache/libdnf5", "var/cache/dnf", "var/cache/yum"}, ext: ".rpm"},
	PackageManagerYUM:    {relDirs: []string{"var/cache/dnf", "var/cache/yum"}, ext: ".rpm"},
	PackageManagerZypper: {relDirs: []string{"var/cache/zypp/packages"}, ext: ".rpm"},
	PackageManagerAPK:    {relDirs: []string{"etc/apk/cache"}, ext: ".apk"},
}

func packageCacheDirsForPM(rootDir string, pm PackageManager) ([]string, string) {
	spec, ok := pmCacheSpecs[pm]
	if !ok {
		return nil, ""
	}
	dirs := make([]string, 0, len(spec.relDirs))
	for _, rel := range spec.relDirs {
		dirs = append(dirs, filepath.Join(rootDir, rel))
	}
	return dirs, spec.ext
}

func backupCachedPackages(
	rootDir, planDir string,
	pm PackageManager,
	pkgVersions map[string]string,
) map[string]string {
	cached := make(map[string]string)
	dirs, ext := packageCacheDirsForPM(rootDir, pm)
	for _, srcDir := range dirs {
		copyMatchingArchives(srcDir, planDir, ext, pkgVersions, cached)
	}
	return cached
}

func maybeCopyArchive(
	path, planDir, ext string,
	d os.DirEntry,
	pkgVersions, cached map[string]string,
) {
	if !d.Type().IsRegular() || !strings.HasSuffix(d.Name(), ext) {
		return
	}
	pkgName, ok := matchCachedPackageArchive(d.Name(), pkgVersions)
	if !ok {
		return
	}
	destPath := filepath.Join(planDir, d.Name())
	if copyRegularFile(path, destPath) == nil {
		cached[pkgName] = destPath
	}
}

func copyMatchingArchives(
	srcDir, planDir, ext string,
	pkgVersions map[string]string,
	cached map[string]string,
) {
	_ = filepath.WalkDir(srcDir, func(path string, d os.DirEntry, err error) error {
		if err == nil {
			maybeCopyArchive(path, planDir, ext, d, pkgVersions, cached)
		}
		return nil
	})
}

func matchCachedPackageArchive(filename string, pkgVersions map[string]string) (string, bool) {
	for pkg, ver := range pkgVersions {
		if matchesPkgArchiveName(filename, pkg, ver) {
			return pkg, true
		}
	}
	return "", false
}

var errCachedPkgExceedsLimit = errors.New("cached package archive exceeds size limit")

func stripVersionEpoch(ver string) string {
	if _, after, ok := strings.Cut(ver, ":"); ok && after != "" {
		return after
	}
	return ver
}

func matchesDebArchiveName(filename, pkg, ver string) bool {
	encodedVer := strings.ReplaceAll(ver, ":", "%3a")
	return strings.HasPrefix(filename, pkg+"_"+encodedVer+"_") ||
		strings.HasPrefix(filename, pkg+"_"+ver+"_")
}

func matchesPkgArchiveName(filename, pkg, ver string) bool {
	if matchesDebArchiveName(filename, pkg, ver) {
		return true
	}
	verNoEpoch := stripVersionEpoch(ver)
	return strings.HasPrefix(filename, pkg+"-"+verNoEpoch+".")
}

func copyRegularFile(srcPath, dstPath string) error {
	return copyRegularFileWithLimit(srcPath, dstPath, maxCachedPkgBytes)
}

func copyRegularFileWithLimit(srcPath, dstPath string, maxBytes int64) error {
	src, err := os.Open(srcPath) // #nosec G304 -- copying matched archive from host package cache
	if err != nil {
		return err
	}
	defer func() { _ = src.Close() }()
	dst, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) // #nosec G304 -- destination inside validated planDir
	if err != nil {
		return err
	}
	if err := copyBoundedAndClose(dst, src, maxBytes); err != nil {
		_ = os.Remove(dstPath)
		return err
	}
	return nil
}

func copyBoundedAndClose(dst *os.File, src io.Reader, maxBytes int64) error {
	n, copyErr := io.Copy(dst, io.LimitReader(src, maxBytes+1))
	closeErr := dst.Close()
	if copyErr != nil {
		return copyErr
	}
	if n > maxBytes {
		return fmt.Errorf("%w (%d > %d)", errCachedPkgExceedsLimit, n, maxBytes)
	}
	return closeErr
}

func partitionCachedRollbackTargets(
	targets map[string]string,
	manifest RollbackManifest,
) ([]string, map[string]string) {
	var localFiles []string
	remaining := make(map[string]string, len(targets))
	for pkg, ver := range targets {
		if localPath, ok := validCachedArchivePath(manifest.CachedFiles[pkg]); ok {
			localFiles = append(localFiles, localPath)
			continue
		}
		remaining[pkg] = ver
	}
	sort.Strings(localFiles)
	return localFiles, remaining
}

func validCachedArchivePath(path string) (string, bool) {
	if strings.TrimSpace(path) == "" {
		return "", false
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return "", false
	}
	return path, true
}

func buildLocalArchiveRollbackCmd(
	envLookPath func(string) (string, error),
	pm PackageManager,
	pmBin string,
	localFiles []string,
) (string, []string, []string, error) {
	switch pm {
	case PackageManagerAPT:
		return buildLocalDebRollbackCmd(envLookPath, pmBin, localFiles)
	case PackageManagerDNF, PackageManagerYUM, PackageManagerZypper:
		return buildLocalRPMRollbackCmd(envLookPath, pm, pmBin, localFiles)
	case PackageManagerAPK:
		args := append([]string{"add", "--no-network", "--"}, localFiles...)
		return pmBin, args, cLocaleEnv(), nil
	default:
		return "", nil, nil, errors.New("unsupported package manager for offline rollback")
	}
}

func buildLocalDebRollbackCmd(
	lookPath func(string) (string, error),
	pmBin string,
	localFiles []string,
) (string, []string, []string, error) {
	if dpkgBin, ok := lookupBinary(lookPath, "dpkg"); ok {
		args := append([]string{"-i", "--force-confdef", "--force-confold", "--"}, localFiles...)
		return dpkgBin, args, aptNonInteractiveEnv(), nil
	}
	args := append([]string{
		"-y",
		"-o", "Dpkg::Options::=--force-confdef",
		"-o", "Dpkg::Options::=--force-confold",
		"--allow-downgrades", "install", "--",
	}, localFiles...)
	return pmBin, args, aptNonInteractiveEnv(), nil
}

func buildLocalRPMRollbackCmd(
	lookPath func(string) (string, error),
	pm PackageManager,
	pmBin string,
	localFiles []string,
) (string, []string, []string, error) {
	if rpmBin, ok := lookupBinary(lookPath, "rpm"); ok {
		args := append([]string{"-Uvh", "--oldpackage", "--"}, localFiles...)
		return rpmBin, args, cLocaleEnv(), nil
	}
	if pm == PackageManagerZypper {
		args := append([]string{"--non-interactive", "install", "--oldpackage", "--"}, localFiles...)
		return pmBin, args, cLocaleEnv(), nil
	}
	args := append([]string{"-y", "downgrade", "--"}, localFiles...)
	return pmBin, args, cLocaleEnv(), nil
}

func lookupBinary(lookPath func(string) (string, error), name string) (string, bool) {
	if lookPath == nil {
		return "", false
	}
	bin, err := lookPath(name)
	return bin, err == nil && bin != ""
}

// EvaluateRollbackCoverage classifies offline rollback readiness for target packages.
func EvaluateRollbackCoverage(targetPackages []string, cachedFiles map[string]string) RollbackCoverage {
	if len(targetPackages) == 0 {
		return RollbackCoverageOnlineOnly
	}
	hits := countCachedTargets(targetPackages, cachedFiles)
	if hits == len(targetPackages) {
		return RollbackCoverageFullOffline
	}
	if hits > 0 {
		return RollbackCoveragePartialOffline
	}
	return RollbackCoverageOnlineOnly
}

func countCachedTargets(targets []string, cached map[string]string) int {
	hits := 0
	for _, pkg := range targets {
		if _, ok := validCachedArchivePath(cached[pkg]); ok {
			hits++
		}
	}
	return hits
}

// InspectHostRollbackCoverage inspects host package cache directories read-only for target packages.
func InspectHostRollbackCoverage(
	rootDir string,
	pm PackageManager,
	pkgVersions map[string]string,
	targetPackages []string,
) RollbackCoverage {
	if len(targetPackages) == 0 || len(pkgVersions) == 0 {
		return RollbackCoverageOnlineOnly
	}
	targetMap := filterTargetVersions(pkgVersions, targetPackages)
	if len(targetMap) == 0 {
		return RollbackCoverageOnlineOnly
	}
	found := findHostCachedArchives(rootDir, pm, targetMap)
	return EvaluateRollbackCoverage(targetPackages, found)
}

func filterTargetVersions(pkgVersions map[string]string, targets []string) map[string]string {
	subset := make(map[string]string, len(targets))
	for _, pkg := range targets {
		if ver, ok := pkgVersions[pkg]; ok && ver != "" {
			subset[pkg] = ver
		}
	}
	return subset
}

func findHostCachedArchives(
	rootDir string,
	pm PackageManager,
	targetVersions map[string]string,
) map[string]string {
	found := make(map[string]string)
	dirs, ext := packageCacheDirsForPM(rootDir, pm)
	for _, srcDir := range dirs {
		scanDirForMatchingArchives(srcDir, ext, targetVersions, found)
	}
	return found
}

func scanDirForMatchingArchives(
	dir, ext string,
	pkgVersions, found map[string]string,
) {
	_ = filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() || !strings.HasSuffix(d.Name(), ext) {
			return nil
		}
		if pkgName, ok := matchCachedPackageArchive(d.Name(), pkgVersions); ok {
			found[pkgName] = path
		}
		return nil
	})
}

func selectBackupVersions(pkgVersions map[string]string, targetPackages []string) map[string]string {
	if len(targetPackages) > 0 {
		return filterTargetVersions(pkgVersions, targetPackages)
	}
	return pkgVersions
}

const prefetchArchiveTimeout = 45 * time.Second

// SaveRollbackCacheWithPrefetch saves rollback manifest, attempting non-destructive prefetch of missing targets.
func SaveRollbackCacheWithPrefetch(
	ctx context.Context,
	env probe.Env,
	run CommandRunner,
	cacheBaseDir, planID string,
	pm PackageManager,
	pkgVersions map[string]string,
	targetPackages []string,
) (RollbackManifest, error) {
	planDir, err := resolveRollbackPlanDir(cacheBaseDir, planID)
	if err != nil {
		return RollbackManifest{}, err
	}
	if err := os.MkdirAll(planDir, 0o700); err != nil {
		return RollbackManifest{}, err
	}
	backupVersions := selectBackupVersions(pkgVersions, targetPackages)
	cachedFiles := backupCachedPackages(env.RootDir, planDir, pm, backupVersions)
	prefetchMissingTargetArchives(ctx, env, run, pm, planDir, pkgVersions, targetPackages, cachedFiles)
	manifest := RollbackManifest{
		PlanID:           planID,
		CapturedAt:       time.Now().UTC(),
		PackageManager:   pm,
		PackageVersions:  pkgVersions,
		CachedFiles:      cachedFiles,
		RollbackCoverage: EvaluateRollbackCoverage(targetPackages, cachedFiles),
	}
	written, err := writeRollbackManifest(planDir, manifest)
	if err != nil {
		return RollbackManifest{}, err
	}
	pruneRollbackCacheDirs(resolveRollbackBaseDir(cacheBaseDir), planID, maxRollbackPlanDirs, maxRollbackTotalCacheBytes)
	return written, nil
}

type rollbackPlanEntry struct {
	name    string
	path    string
	modTime time.Time
	size    int64
}

func pruneRollbackCacheDirs(baseDir, activePlanID string, maxDirs int, maxTotalBytes int64) {
	entries, totalBytes := collectRollbackPlanEntries(baseDir)
	if !needsRollbackPrune(len(entries), totalBytes, maxDirs, maxTotalBytes) {
		return
	}
	sortRollbackPlansOldestFirst(entries)
	evictOldRollbackPlans(entries, activePlanID, totalBytes, maxDirs, maxTotalBytes)
}

func collectRollbackPlanEntries(baseDir string) ([]rollbackPlanEntry, int64) {
	dirEntries, err := os.ReadDir(baseDir)
	if err != nil {
		return nil, 0
	}
	var plans []rollbackPlanEntry
	var totalBytes int64
	for _, e := range dirEntries {
		if plan, ok := inspectRollbackPlanEntry(baseDir, e); ok {
			plans = append(plans, plan)
			totalBytes += plan.size
		}
	}
	return plans, totalBytes
}

func inspectRollbackPlanEntry(baseDir string, e os.DirEntry) (rollbackPlanEntry, bool) {
	if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
		return rollbackPlanEntry{}, false
	}
	info, err := e.Info()
	if err != nil {
		return rollbackPlanEntry{}, false
	}
	planPath := filepath.Join(baseDir, e.Name())
	return rollbackPlanEntry{
		name:    e.Name(),
		path:    planPath,
		modTime: info.ModTime(),
		size:    rollbackDirBytes(planPath),
	}, true
}

func rollbackDirBytes(dir string) int64 {
	var total int64
	_ = filepath.WalkDir(dir, func(_ string, d os.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			if info, statErr := d.Info(); statErr == nil {
				total += info.Size()
			}
		}
		return nil
	})
	return total
}

func sortRollbackPlansOldestFirst(plans []rollbackPlanEntry) {
	sort.Slice(plans, func(i, j int) bool {
		if !plans[i].modTime.Equal(plans[j].modTime) {
			return plans[i].modTime.Before(plans[j].modTime)
		}
		return plans[i].name < plans[j].name
	})
}

func needsRollbackPrune(remainingDirs int, totalBytes int64, maxDirs int, maxTotalBytes int64) bool {
	return remainingDirs > maxDirs || totalBytes > maxTotalBytes
}

func tryRemoveRollbackPlan(p rollbackPlanEntry, activePlanID string) bool {
	return p.name != activePlanID && os.RemoveAll(p.path) == nil
}

func evictOldRollbackPlans(
	plans []rollbackPlanEntry,
	activePlanID string,
	totalBytes int64,
	maxDirs int,
	maxTotalBytes int64,
) {
	remaining := len(plans)
	for _, p := range plans {
		if !needsRollbackPrune(remaining, totalBytes, maxDirs, maxTotalBytes) {
			return
		}
		if tryRemoveRollbackPlan(p, activePlanID) {
			remaining--
			totalBytes -= p.size
		}
	}
}

func writeRollbackManifest(planDir string, manifest RollbackManifest) (RollbackManifest, error) {
	raw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return RollbackManifest{}, err
	}
	manifestPath := filepath.Join(planDir, "manifest.json")
	if err := os.WriteFile(manifestPath, append(raw, '\n'), 0o600); err != nil {
		return RollbackManifest{}, err
	}
	return manifest, nil
}

type prefetchBuilder func(planDir string, specs []string) ([]string, []string)

var prefetchCmdBuilders = map[PackageManager]prefetchBuilder{
	PackageManagerAPT: func(_ string, specs []string) ([]string, []string) {
		return append([]string{"-q", "download", "--"}, specs...), aptNonInteractiveEnv()
	},
	PackageManagerDNF: func(planDir string, specs []string) ([]string, []string) {
		return append([]string{"download", "--destdir", planDir, "--"}, specs...), cLocaleEnv()
	},
	PackageManagerYUM: func(planDir string, specs []string) ([]string, []string) {
		return append([]string{"--downloadonly", "--downloaddir", planDir, "reinstall", "-y", "--"}, specs...), cLocaleEnv()
	},
	PackageManagerZypper: func(planDir string, specs []string) ([]string, []string) {
		return append([]string{"--non-interactive", "--pkg-cache-dir", planDir, "download", "--"}, specs...), cLocaleEnv()
	},
	PackageManagerAPK: func(planDir string, specs []string) ([]string, []string) {
		return append([]string{"fetch", "--output", planDir, "--"}, specs...), cLocaleEnv()
	},
}

func runPrefetchCommand(
	ctx context.Context,
	run CommandRunner,
	workDir string,
	extraEnv []string,
	binary string,
	args ...string,
) ([]byte, error) {
	if run != nil {
		return run(ctx, extraEnv, binary, args...)
	}
	cmd := exec.CommandContext(ctx, binary, args...) // #nosec G204 -- caller validates binary via LookPath and allowlisted package specs
	cmd.Dir = workDir
	if len(extraEnv) > 0 {
		cmd.Env = append(os.Environ(), extraEnv...)
	}
	return cmd.CombinedOutput()
}

func resolvePrefetchInvocation(
	env probe.Env,
	pm PackageManager,
	planDir string,
	missing map[string]string,
) (string, []string, []string, bool) {
	_, pmBin := DetectPackageManager(env)
	if pmBin == "" || len(missing) == 0 {
		return "", nil, nil, false
	}
	specs, err := buildRollbackSpecs(pm, missing)
	if err != nil || len(specs) == 0 {
		return "", nil, nil, false
	}
	return selectPrefetchBinaryAndArgs(env.LookPath, pm, pmBin, planDir, specs)
}

func selectPrefetchBinaryAndArgs(
	lookPath func(string) (string, error),
	pm PackageManager,
	pmBin, planDir string,
	specs []string,
) (string, []string, []string, bool) {
	if pm == PackageManagerYUM {
		if dlBin, ok := lookupBinary(lookPath, "yumdownloader"); ok {
			args := append([]string{"--destdir", planDir, "--"}, specs...)
			return dlBin, args, cLocaleEnv(), true
		}
	}
	args, extraEnv, ok := buildPrefetchCmd(pm, planDir, specs)
	return pmBin, args, extraEnv, ok
}

func prefetchMissingTargetArchives(
	ctx context.Context,
	env probe.Env,
	run CommandRunner,
	pm PackageManager,
	planDir string,
	pkgVersions map[string]string,
	targetPackages []string,
	cached map[string]string,
) {
	missing := missingTargetVersions(pkgVersions, targetPackages, cached)
	pmBin, args, extraEnv, ok := resolvePrefetchInvocation(env, pm, planDir, missing)
	if !ok {
		return
	}
	pctx, cancel := context.WithTimeout(ctx, prefetchArchiveTimeout)
	defer cancel()
	_, _ = runPrefetchCommand(pctx, run, planDir, extraEnv, pmBin, args...)
	if _, ext := packageCacheDirsForPM(env.RootDir, pm); ext != "" {
		scanDirForMatchingArchives(planDir, ext, missing, cached)
	}
}

func missingTargetVersions(
	pkgVersions map[string]string,
	targets []string,
	cached map[string]string,
) map[string]string {
	missing := make(map[string]string)
	for _, pkg := range targets {
		ver := pkgVersions[pkg]
		if ver == "" {
			continue
		}
		if _, ok := validCachedArchivePath(cached[pkg]); !ok {
			missing[pkg] = ver
		}
	}
	return missing
}

func buildPrefetchCmd(pm PackageManager, planDir string, specs []string) ([]string, []string, bool) {
	builder, ok := prefetchCmdBuilders[pm]
	if !ok {
		return nil, nil, false
	}
	args, extraEnv := builder(planDir, specs)
	return args, extraEnv, true
}
