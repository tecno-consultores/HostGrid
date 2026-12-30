package tools

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// ToolManifest matches SPEC.md section 4.4 portable tool bundle manifest.
type ToolManifest struct {
	ToolName              string `json:"tool_name"`
	Version               string `json:"version"`
	Arch                  string `json:"arch"`
	Filename              string `json:"filename"`
	SHA256                string `json:"sha256"`
	SizeBytes             int64  `json:"size_bytes"`
	ManifestCanonicalJSON string `json:"manifest_canonical_json"`
	SignatureB64          string `json:"signature_b64"`
	DownloadURL           string `json:"download_url"`
}

// LynisPayload matches SPEC.md section 4.5 Lynis report section.
type LynisPayload struct {
	Executed     bool   `json:"executed"`
	LynisVersion string `json:"lynis_version,omitempty"`
	ReportDat    string `json:"report_dat"`
}

var safeSegRe = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,64}$`)

const (
	MaxToolArchiveBytes      int64 = 50 * 1024 * 1024
	MaxToolUncompressedBytes int64 = 100 * 1024 * 1024
	maxLynisReportBytes      int64 = 16 * 1024 * 1024
	maxIntegrityFileBytes    int64 = 2 * 1024 * 1024
	maxTarEntries                  = 2000
	integrityMarkerFile            = ".hostgrid-sha256"
	binIntegrityMarkerFile         = ".hostgrid-bin-sha256"
)

// VerifyManifestSignature verifies Ed25519 signature over manifest_canonical_json using the pinned pubkey.
func VerifyManifestSignature(manifest ToolManifest, pinnedPubKeyB64 string) error {
	pubRaw, sigRaw, err := decodeManifestKeys(manifest.SignatureB64, pinnedPubKeyB64)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pubRaw, []byte(manifest.ManifestCanonicalJSON), sigRaw) {
		return errors.New("Ed25519 manifest signature verification failed")
	}
	return verifyCanonicalManifestFields(manifest)
}

func decodeManifestKeys(sigB64, pubB64 string) (ed25519.PublicKey, []byte, error) {
	pubRaw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(pubB64))
	if err != nil || len(pubRaw) != ed25519.PublicKeySize {
		return nil, nil, errors.New("invalid pinned Ed25519 public key")
	}
	sigRaw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sigB64))
	if err != nil || len(sigRaw) != ed25519.SignatureSize {
		return nil, nil, errors.New("invalid Ed25519 signature encoding")
	}
	return ed25519.PublicKey(pubRaw), sigRaw, nil
}

type canonicalManifestFields struct {
	ToolName  string `json:"tool_name"`
	Version   string `json:"version"`
	SHA256    string `json:"sha256"`
	SizeBytes int64  `json:"size_bytes"`
}

func canonicalMatchesManifest(p canonicalManifestFields, m ToolManifest) bool {
	return p.ToolName == m.ToolName && p.Version == m.Version &&
		p.SHA256 == m.SHA256 && p.SizeBytes == m.SizeBytes
}

func verifyCanonicalManifestFields(manifest ToolManifest) error {
	var parsed canonicalManifestFields
	if err := json.Unmarshal([]byte(manifest.ManifestCanonicalJSON), &parsed); err != nil {
		return fmt.Errorf("parse signed canonical manifest: %w", err)
	}
	if !canonicalMatchesManifest(parsed, manifest) {
		return errors.New("manifest fields do not match signed canonical JSON")
	}
	return nil
}

func isSafePathSeg(seg string) bool {
	return safeSegRe.MatchString(seg) && !strings.Contains(seg, "..")
}

func isValidArchiveSize(size int64) bool {
	return size > 0 && size <= MaxToolArchiveBytes
}

func validateManifestBounds(manifest ToolManifest, pinnedPubKeyB64 string) error {
	if err := VerifyManifestSignature(manifest, pinnedPubKeyB64); err != nil {
		return err
	}
	if !isSafePathSeg(manifest.ToolName) || !isSafePathSeg(manifest.Version) {
		return errors.New("unsafe tool name or version")
	}
	if !isValidArchiveSize(manifest.SizeBytes) {
		return fmt.Errorf("archive size %d out of permitted bounds", manifest.SizeBytes)
	}
	return nil
}

func computeFileSHA256(path string) (string, error) {
	return computeFileSHA256Bounded(path, MaxToolUncompressedBytes)
}

func computeFileSHA256Bounded(path string, maxBytes int64) (string, error) {
	f, err := os.Open(path) // #nosec G304 -- hashing validated tool binary path inside toolsBaseDir
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxBytes+1))
	if err != nil {
		return "", err
	}
	if n > maxBytes {
		return "", fmt.Errorf("file %q exceeds maximum integrity size (%d bytes)", filepath.Base(path), maxBytes)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func isIntegrityMarkerName(relSlash string) bool {
	return relSlash == integrityMarkerFile || relSlash == binIntegrityMarkerFile
}

func collectBundleRegularFiles(dir string) ([]string, error) {
	var files []string
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, walkErr error) error {
		return visitBundleIntegrityEntry(dir, path, d, walkErr, &files)
	})
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, errors.New("tool bundle contains no regular files")
	}
	sort.Strings(files)
	return files, nil
}

func visitBundleIntegrityEntry(dir, path string, d os.DirEntry, walkErr error, files *[]string) error {
	if walkErr != nil {
		return walkErr
	}
	if d.IsDir() {
		return nil
	}
	if !d.Type().IsRegular() {
		return fmt.Errorf("non-regular file %q in verified tool bundle", path)
	}
	return appendBundleRelativeFile(dir, path, files)
}

func appendBundleRelativeFile(dir, path string, files *[]string) error {
	rel, err := filepath.Rel(dir, path)
	if err != nil {
		return err
	}
	slashRel := filepath.ToSlash(rel)
	if !isIntegrityMarkerName(slashRel) {
		*files = append(*files, slashRel)
	}
	return nil
}

func computeBundleIntegrityManifest(dir string) (string, error) {
	files, err := collectBundleRegularFiles(dir)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	for _, rel := range files {
		fileHash, hashErr := computeFileSHA256(filepath.Join(dir, filepath.FromSlash(rel)))
		if hashErr != nil {
			return "", hashErr
		}
		b.WriteString(strings.ToLower(fileHash))
		b.WriteString("  ")
		b.WriteString(rel)
		b.WriteByte('\n')
	}
	return b.String(), nil
}

func ensureRegularToolBinary(dir, toolName string) error {
	binPath := filepath.Join(dir, toolName)
	info, err := os.Lstat(binPath)
	if err != nil || !info.Mode().IsRegular() {
		return fmt.Errorf("extracted tool binary %s missing or non-regular", toolName)
	}
	return nil
}

func verifyInstalledBinaryIntegrity(dir, toolName string) bool {
	if err := ensureRegularToolBinary(dir, toolName); err != nil {
		return false
	}
	expectedRaw, err := readLimitedTextFile(filepath.Join(dir, binIntegrityMarkerFile), maxIntegrityFileBytes)
	if err != nil {
		return false
	}
	actualManifest, err := computeBundleIntegrityManifest(dir)
	if err != nil {
		return false
	}
	return expectedRaw == actualManifest
}

// ResolveCachedBundle verifies manifest Ed25519 signature, archive marker, and live binary SHA-256.
func ResolveCachedBundle(
	manifest ToolManifest,
	pinnedPubKeyB64 string,
	toolsBaseDir string,
) (string, bool, error) {
	if err := validateManifestBounds(manifest, pinnedPubKeyB64); err != nil {
		return "", false, err
	}
	finalDir := filepath.Join(toolsBaseDir, manifest.ToolName, manifest.Version)
	markerBytes, err := os.ReadFile(filepath.Join(finalDir, integrityMarkerFile)) // #nosec G304 -- marker inside validated toolsBaseDir
	if err != nil || !strings.EqualFold(strings.TrimSpace(string(markerBytes)), strings.TrimSpace(manifest.SHA256)) {
		return "", false, nil
	}
	if !verifyInstalledBinaryIntegrity(finalDir, manifest.ToolName) {
		return "", false, nil
	}
	return finalDir, true, nil
}

// InstallVerifiedBundle validates signature, SHA-256, and safely extracts tarball into toolsDir/tool/version.
func InstallVerifiedBundle(
	manifest ToolManifest,
	pinnedPubKeyB64 string,
	tarballReader io.Reader,
	toolsBaseDir string,
) (string, error) {
	if cachedDir, ok, err := ResolveCachedBundle(manifest, pinnedPubKeyB64, toolsBaseDir); err != nil || ok {
		return cachedDir, err
	}
	toolRoot := filepath.Join(toolsBaseDir, manifest.ToolName)
	if err := os.MkdirAll(toolRoot, 0o700); err != nil {
		return "", fmt.Errorf("create tools root: %w", err)
	}
	tmpArchivePath, gotHash, err := streamAndVerifyArchive(toolRoot, manifest, tarballReader)
	if err != nil {
		return "", err
	}
	defer func() { _ = os.Remove(tmpArchivePath) }()
	return extractAndCommitBundle(toolRoot, manifest, tmpArchivePath, gotHash)
}

func streamAndVerifyArchive(
	toolRoot string,
	manifest ToolManifest,
	tarballReader io.Reader,
) (string, string, error) {
	tmpArchive, err := os.CreateTemp(toolRoot, ".download-*.tar.gz")
	if err != nil {
		return "", "", fmt.Errorf("create temp archive: %w", err)
	}
	tmpPath := tmpArchive.Name()
	hasher := sha256.New()
	written, copyErr := io.Copy(io.MultiWriter(tmpArchive, hasher), io.LimitReader(tarballReader, MaxToolArchiveBytes+1))
	_ = tmpArchive.Close()
	if err := checkArchiveCopy(written, manifest, hasher.Sum(nil), copyErr); err != nil {
		_ = os.Remove(tmpPath)
		return "", "", err
	}
	return tmpPath, hex.EncodeToString(hasher.Sum(nil)), nil
}

func checkArchiveCopy(written int64, manifest ToolManifest, sum []byte, copyErr error) error {
	if copyErr != nil {
		return fmt.Errorf("stream tool archive: %w", copyErr)
	}
	if written != manifest.SizeBytes {
		return fmt.Errorf("downloaded byte count %d does not match manifest %d", written, manifest.SizeBytes)
	}
	gotHash := hex.EncodeToString(sum)
	if !strings.EqualFold(gotHash, manifest.SHA256) {
		return fmt.Errorf("SHA-256 mismatch: expected %s, got %s", manifest.SHA256, gotHash)
	}
	return nil
}

func extractAndCommitBundle(
	toolRoot string,
	manifest ToolManifest,
	archivePath, archiveHash string,
) (string, error) {
	stagingDir, err := os.MkdirTemp(toolRoot, ".extract-*")
	if err != nil {
		return "", fmt.Errorf("create staging dir: %w", err)
	}
	if err := populateStagingDir(stagingDir, manifest.ToolName, archivePath, archiveHash); err != nil {
		_ = os.RemoveAll(stagingDir)
		return "", err
	}
	finalDir := filepath.Join(toolRoot, manifest.Version)
	if err := atomicReplaceDir(stagingDir, finalDir); err != nil {
		_ = os.RemoveAll(stagingDir)
		return "", err
	}
	return finalDir, nil
}

func populateStagingDir(stagingDir, toolName, archivePath, archiveHash string) error {
	if err := safeExtractTarGz(archivePath, stagingDir); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(stagingDir, integrityMarkerFile), []byte(strings.ToLower(archiveHash)+"\n"), 0o600); err != nil {
		return fmt.Errorf("write integrity marker: %w", err)
	}
	return writeBinaryIntegrityMarker(stagingDir, toolName)
}

func writeBinaryIntegrityMarker(stagingDir, toolName string) error {
	if err := ensureRegularToolBinary(stagingDir, toolName); err != nil {
		return err
	}
	manifest, err := computeBundleIntegrityManifest(stagingDir)
	if err != nil {
		return fmt.Errorf("hash extracted tool bundle %s: %w", toolName, err)
	}
	return os.WriteFile(filepath.Join(stagingDir, binIntegrityMarkerFile), []byte(manifest), 0o600)
}

func atomicReplaceDir(stagingDir, finalDir string) error {
	if _, statErr := os.Stat(finalDir); statErr != nil {
		return os.Rename(stagingDir, finalDir)
	}
	staleDir := finalDir + ".stale"
	_ = os.RemoveAll(staleDir)
	if err := os.Rename(finalDir, staleDir); err != nil {
		return fmt.Errorf("move stale install: %w", err)
	}
	if err := os.Rename(stagingDir, finalDir); err != nil {
		_ = os.Rename(staleDir, finalDir)
		return fmt.Errorf("atomic install rename: %w", err)
	}
	_ = os.RemoveAll(staleDir)
	return nil
}

func safeExtractTarGz(archivePath, destDir string) error {
	f, err := os.Open(archivePath) // #nosec G304 -- reading agent-created temp archive
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	gzr, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("open gzip: %w", err)
	}
	defer func() { _ = gzr.Close() }()
	absDest, err := filepath.Abs(destDir)
	if err != nil {
		return err
	}
	return extractTarStream(tar.NewReader(gzr), absDest)
}

func extractTarStream(tr *tar.Reader, absDest string) error {
	var totalBytes int64
	for entries := 1; ; entries++ {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err := checkAndExtractTarEntry(tr, hdr, err, entries, absDest, &totalBytes); err != nil {
			return err
		}
	}
}

func checkAndExtractTarEntry(
	tr *tar.Reader,
	hdr *tar.Header,
	readErr error,
	entries int,
	absDest string,
	totalBytes *int64,
) error {
	if readErr != nil {
		return fmt.Errorf("read tar entry: %w", readErr)
	}
	if entries > maxTarEntries {
		return fmt.Errorf("tool archive exceeded maximum entry count (%d)", maxTarEntries)
	}
	return extractSingleTarEntry(tr, hdr, absDest, totalBytes)
}

func extractSingleTarEntry(tr *tar.Reader, hdr *tar.Header, absDest string, totalBytes *int64) error {
	targetPath, err := resolveSafeTarTarget(hdr.Name, absDest)
	if err != nil {
		return err
	}
	switch hdr.Typeflag {
	case tar.TypeDir:
		return os.MkdirAll(targetPath, 0o700)
	case tar.TypeReg:
		return writeTarRegFile(tr, hdr, targetPath, totalBytes)
	default:
		return fmt.Errorf("disallowed tar entry type %d for %q", hdr.Typeflag, hdr.Name)
	}
}

func resolveSafeTarTarget(rawName, absDest string) (string, error) {
	cleanRel, err := validateTarEntryPath(rawName)
	if err != nil {
		return "", err
	}
	targetPath := filepath.Join(absDest, cleanRel)
	if !strings.HasPrefix(targetPath, absDest+string(os.PathSeparator)) && targetPath != absDest {
		return "", fmt.Errorf("zip-slip blocked for entry %q", rawName)
	}
	return targetPath, nil
}

func writeTarRegFile(tr *tar.Reader, hdr *tar.Header, targetPath string, totalBytes *int64) error {
	if err := os.MkdirAll(filepath.Dir(targetPath), 0o700); err != nil {
		return err
	}
	mode := resolveSafeFileMode(hdr.Mode)
	outFile, err := os.OpenFile(targetPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode) // #nosec G304 -- targetPath verified inside absDest
	if err != nil {
		return err
	}
	_ = outFile.Chmod(mode)
	remaining := MaxToolUncompressedBytes - *totalBytes
	n, copyErr := io.Copy(outFile, io.LimitReader(tr, remaining+1))
	closeErr := outFile.Close()
	if err := firstError(copyErr, closeErr); err != nil {
		return err
	}
	*totalBytes += n
	if *totalBytes > MaxToolUncompressedBytes {
		return errors.New("tool archive exceeded uncompressed byte ceiling")
	}
	return nil
}

func resolveSafeFileMode(rawMode int64) os.FileMode {
	if rawMode < 0 {
		return 0o600
	}
	mode := os.FileMode(rawMode) & 0o700 // #nosec G115 -- masked to owner rwx bits only
	if mode == 0 {
		return 0o600
	}
	return mode
}

func firstError(a, b error) error {
	if a != nil {
		return a
	}
	return b
}

func isParentTraversal(cleaned string) bool {
	return cleaned == ".." || strings.HasPrefix(cleaned, ".."+string(os.PathSeparator))
}

func validateTarEntryPath(raw string) (string, error) {
	if strings.HasPrefix(raw, "/") || strings.Contains(raw, "\\") {
		return "", fmt.Errorf("disallowed absolute or backslash path %q", raw)
	}
	cleaned := filepath.Clean(raw)
	if isParentTraversal(cleaned) {
		return "", fmt.Errorf("path traversal blocked: %q", raw)
	}
	return cleaned, nil
}

// FindLatestInstalledTool locates the most recently modified integrity-verified tool directory.
func FindLatestInstalledTool(toolsBaseDir, toolName string) string {
	if strings.TrimSpace(toolsBaseDir) == "" || !isSafePathSeg(toolName) {
		return ""
	}
	toolRoot := filepath.Join(toolsBaseDir, toolName)
	currentDir := filepath.Join(toolRoot, "current")
	if isVerifiedToolDir(currentDir, toolName) {
		return currentDir
	}
	return selectNewestVerifiedToolDir(toolRoot, toolName)
}

func isVerifiedToolDir(dir, toolName string) bool {
	if _, err := os.Stat(filepath.Join(dir, integrityMarkerFile)); err != nil {
		return false
	}
	return verifyInstalledBinaryIntegrity(dir, toolName)
}

func isNewerToolCandidate(ok bool, bestDir string, mod, bestMod int64) bool {
	return ok && (bestDir == "" || mod >= bestMod)
}

func selectNewestVerifiedToolDir(toolRoot, toolName string) string {
	entries, err := os.ReadDir(toolRoot)
	if err != nil {
		return ""
	}
	var bestDir string
	var bestMod int64
	for _, entry := range entries {
		dir, mod, ok := inspectToolDirCandidate(toolRoot, entry, toolName)
		if isNewerToolCandidate(ok, bestDir, mod, bestMod) {
			bestDir, bestMod = dir, mod
		}
	}
	return bestDir
}

func inspectToolDirCandidate(toolRoot string, entry os.DirEntry, toolName string) (string, int64, bool) {
	if !entry.IsDir() || strings.HasPrefix(entry.Name(), ".") {
		return "", 0, false
	}
	dir := filepath.Join(toolRoot, entry.Name())
	if !isVerifiedToolDir(dir, toolName) {
		return "", 0, false
	}
	info, err := os.Stat(filepath.Join(dir, toolName))
	if err != nil {
		return "", 0, false
	}
	return dir, info.ModTime().UnixNano(), true
}

// RunIsolatedLynis executes a verified portable Lynis directory using explicit args (never sh -c).
func RunIsolatedLynis(ctx context.Context, lynisDir string) (LynisPayload, error) {
	if strings.TrimSpace(lynisDir) == "" {
		return LynisPayload{Executed: false}, nil
	}
	absDir, lynisBin, err := resolveLynisBinary(lynisDir)
	if err != nil {
		return LynisPayload{Executed: false}, err
	}
	return executeLynisInTempDir(ctx, absDir, lynisBin)
}

func verifyOptionalLynisMarker(absDir string) error {
	_, markerErr := os.Stat(filepath.Join(absDir, binIntegrityMarkerFile))
	if markerErr != nil {
		return handleMissingBinIntegrityMarker(absDir, markerErr)
	}
	if !verifyInstalledBinaryIntegrity(absDir, "lynis") {
		return errors.New("portable lynis binary failed SHA-256 integrity verification")
	}
	return nil
}

func handleMissingBinIntegrityMarker(absDir string, markerErr error) error {
	if !errors.Is(markerErr, os.ErrNotExist) {
		return fmt.Errorf("stat lynis integrity marker: %w", markerErr)
	}
	if hasManagedArchiveMarker(absDir) {
		return errors.New("managed portable lynis bundle is missing binary integrity manifest")
	}
	return nil
}

func hasManagedArchiveMarker(absDir string) bool {
	_, err := os.Stat(filepath.Join(absDir, integrityMarkerFile))
	return err == nil || !errors.Is(err, os.ErrNotExist)
}

func resolveLynisBinary(lynisDir string) (string, string, error) {
	absDir, err := filepath.Abs(lynisDir)
	if err != nil {
		return "", "", err
	}
	lynisBin := filepath.Join(absDir, "lynis")
	info, err := os.Stat(lynisBin)
	if err != nil || info.IsDir() {
		return "", "", fmt.Errorf("portable lynis binary not found at %s", lynisBin)
	}
	if err := verifyOptionalLynisMarker(absDir); err != nil {
		return "", "", err
	}
	return absDir, lynisBin, nil
}

func executeLynisInTempDir(ctx context.Context, absDir, lynisBin string) (LynisPayload, error) {
	tmpDir, err := os.MkdirTemp("", "hostgrid-lynis-*")
	if err != nil {
		return LynisPayload{Executed: false}, err
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	reportFile := filepath.Join(tmpDir, "lynis-report.dat")
	logFile := filepath.Join(tmpDir, "lynis.log")
	cmd := exec.CommandContext( // #nosec G204 -- verified portable lynis binary with fixed flags
		ctx, lynisBin, "audit", "system", "--quick", "--no-colors", "--quiet",
		"--report-file", reportFile, "--logfile", logFile,
	)
	cmd.Dir = absDir
	runErr := cmd.Run()
	if ctxErr := ctx.Err(); ctxErr != nil {
		return LynisPayload{Executed: false}, fmt.Errorf("lynis execution canceled: %w", ctxErr)
	}
	reportStr, readErr := readLimitedTextFile(reportFile, maxLynisReportBytes)
	if readErr != nil {
		return LynisPayload{Executed: false}, fmt.Errorf("lynis execution failed (%v) and report unreadable (%w)", runErr, readErr)
	}
	return LynisPayload{Executed: true, LynisVersion: extractLynisVersion(reportStr), ReportDat: reportStr}, nil
}

func readLimitedTextFile(path string, maxBytes int64) (string, error) {
	f, err := os.Open(path) // #nosec G304 -- reading agent-created temp report file
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes))
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func extractLynisVersion(reportDat string) string {
	for _, line := range strings.Split(reportDat, "\n") {
		if strings.HasPrefix(line, "lynis_version=") {
			return strings.TrimSpace(strings.TrimPrefix(line, "lynis_version="))
		}
	}
	return ""
}
