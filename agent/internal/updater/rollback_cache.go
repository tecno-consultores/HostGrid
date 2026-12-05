package updater

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// DefaultRollbackCacheDir stores per-plan offline rollback manifests and cached package archives.
const (
	DefaultRollbackCacheDir = "/var/lib/hostgrid/rollback"
	maxCachedPkgBytes       = 200 << 20 // 200 MiB safety cap per cached package archive
)

// RollbackManifest records pre-patch versions and locally cached package archives for offline rollback.
type RollbackManifest struct {
	PlanID          string            `json:"plan_id"`
	CapturedAt      time.Time         `json:"captured_at"`
	PackageManager  PackageManager    `json:"package_manager"`
	PackageVersions map[string]string `json:"package_versions"`
	CachedFiles     map[string]string `json:"cached_files"`
}

func resolveRollbackPlanDir(cacheBaseDir, planID string) (string, error) {
	if !validPlanIDRe.MatchString(planID) || strings.Contains(planID, "..") {
		return "", fmt.Errorf("invalid rollback plan_id %q", planID)
	}
	base := cacheBaseDir
	if base == "" {
		base = DefaultRollbackCacheDir
	}
	return filepath.Join(base, planID), nil
}

// SaveRollbackCache persists manifest.json and backs up matching local package archives for offline rollback.
func SaveRollbackCache(
	cacheBaseDir, rootDir, planID string,
	pm PackageManager,
	pkgVersions map[string]string,
) (RollbackManifest, error) {
	planDir, err := resolveRollbackPlanDir(cacheBaseDir, planID)
	if err != nil {
		return RollbackManifest{}, err
	}
	if err := os.MkdirAll(planDir, 0o700); err != nil {
		return RollbackManifest{}, err
	}
	cachedFiles := backupCachedPackages(rootDir, planDir, pm, pkgVersions)
	manifest := RollbackManifest{
		PlanID:          planID,
		CapturedAt:      time.Now().UTC(),
		PackageManager:  pm,
		PackageVersions: pkgVersions,
		CachedFiles:     cachedFiles,
	}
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
	PackageManagerDNF:    {relDirs: []string{"var/cache/dnf", "var/cache/yum"}, ext: ".rpm"},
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
	if d.IsDir() || !strings.HasSuffix(d.Name(), ext) {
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

func matchesPkgArchiveName(filename, pkg, ver string) bool {
	encodedVer := strings.ReplaceAll(ver, ":", "%3a")
	debPrefix := pkg + "_" + encodedVer + "_"
	rpmPrefix := pkg + "-" + ver
	apkPrefix := pkg + "-" + ver + "."
	return strings.HasPrefix(filename, debPrefix) ||
		strings.HasPrefix(filename, pkg+"_"+ver+"_") ||
		strings.HasPrefix(filename, rpmPrefix) ||
		strings.HasPrefix(filename, apkPrefix)
}

func copyRegularFile(srcPath, dstPath string) error {
	src, err := os.Open(srcPath) // #nosec G304 -- copying matched archive from host package cache
	if err != nil {
		return err
	}
	defer func() { _ = src.Close() }()
	dst, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) // #nosec G304 -- destination inside validated planDir
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(dst, io.LimitReader(src, maxCachedPkgBytes))
	closeErr := dst.Close()
	if copyErr != nil {
		_ = os.Remove(dstPath)
		return copyErr
	}
	if closeErr != nil {
		_ = os.Remove(dstPath)
		return closeErr
	}
	return nil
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
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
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
		args := append([]string{"add", "--allow-untrusted", "--"}, localFiles...)
		return pmBin, args, nil, nil
	default:
		return "", nil, nil, errors.New("unsupported package manager for offline rollback")
	}
}

func buildLocalDebRollbackCmd(
	lookPath func(string) (string, error),
	pmBin string,
	localFiles []string,
) (string, []string, []string, error) {
	if lookPath != nil {
		if dpkgBin, err := lookPath("dpkg"); err == nil && dpkgBin != "" {
			args := append([]string{"-i", "--"}, localFiles...)
			return dpkgBin, args, []string{"DEBIAN_FRONTEND=noninteractive"}, nil
		}
	}
	args := append([]string{"-y", "--allow-downgrades", "install", "--"}, localFiles...)
	return pmBin, args, []string{"DEBIAN_FRONTEND=noninteractive"}, nil
}

func buildLocalRPMRollbackCmd(
	lookPath func(string) (string, error),
	pm PackageManager,
	pmBin string,
	localFiles []string,
) (string, []string, []string, error) {
	if rpmBin, ok := lookupBinary(lookPath, "rpm"); ok {
		args := append([]string{"-Uvh", "--oldpackage", "--"}, localFiles...)
		return rpmBin, args, nil, nil
	}
	if pm == PackageManagerZypper {
		args := append([]string{"--non-interactive", "install", "--oldpackage", "--"}, localFiles...)
		return pmBin, args, nil, nil
	}
	args := append([]string{"-y", "downgrade", "--"}, localFiles...)
	return pmBin, args, nil, nil
}

func lookupBinary(lookPath func(string) (string, error), name string) (string, bool) {
	if lookPath == nil {
		return "", false
	}
	bin, err := lookPath(name)
	return bin, err == nil && bin != ""
}
