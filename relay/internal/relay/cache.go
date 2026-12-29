package relay

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

type flightCall struct {
	done     chan struct{}
	res      bundleFetchResult
	panicked bool
}

type flightGroup struct {
	mu    sync.Mutex
	calls map[string]*flightCall
}

func (g *flightGroup) acquireFlight(key string) (*flightCall, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.calls == nil {
		g.calls = make(map[string]*flightCall)
	}
	if existing, ok := g.calls[key]; ok {
		return existing, true
	}
	call := &flightCall{done: make(chan struct{}), panicked: true}
	g.calls[key] = call
	return call, false
}

func (g *flightGroup) Do(
	ctx context.Context,
	key string,
	fn func() bundleFetchResult,
) (bundleFetchResult, bool, error) {
	call, isFollower := g.acquireFlight(key)
	if isFollower {
		res, err := waitForFlight(ctx, call)
		return res, true, err
	}
	return g.runFlightLeader(key, call, fn), false, nil
}

func waitForFlight(ctx context.Context, call *flightCall) (bundleFetchResult, error) {
	select {
	case <-call.done:
		if call.panicked {
			return bundleFetchResult{
				statusCode:  http.StatusBadGateway,
				problemText: "Coalesced upstream fetch aborted unexpectedly.",
			}, nil
		}
		return call.res, nil
	case <-ctx.Done():
		return bundleFetchResult{}, ctx.Err()
	}
}

func (g *flightGroup) runFlightLeader(
	key string,
	call *flightCall,
	fn func() bundleFetchResult,
) bundleFetchResult {
	defer g.finishFlight(key, call)
	call.res = fn()
	call.panicked = false
	return call.res
}

func (g *flightGroup) finishFlight(key string, call *flightCall) {
	g.mu.Lock()
	delete(g.calls, key)
	g.mu.Unlock()
	close(call.done)
}

type bundleFetchResult struct {
	statusCode  int
	problemText string
	headers     http.Header
	errorBody   []byte
	digest      string
	cachePath   string
	tempPath    string
}

func (h *Handler) openVerifiedCachedFile(cachePath, shaPath string) (*os.File, os.FileInfo, string, bool) {
	h.mu.RLock()
	defer h.mu.RUnlock()

	expected, ok := readExpectedSHA(shaPath)
	if !ok {
		return nil, nil, "", false
	}
	f, info, ok := openAndVerifyFileSHA(cachePath, expected)
	if !ok {
		return nil, nil, "", false
	}
	now := time.Now()
	_ = os.Chtimes(cachePath, now, now)
	return f, info, expected, true
}

func readExpectedSHA(shaPath string) (string, bool) {
	raw, err := os.ReadFile(shaPath) // #nosec G304 -- shaPath inside validated h.cacheDir
	if err != nil {
		return "", false
	}
	expected := strings.ToLower(strings.TrimSpace(string(raw)))
	return expected, sha256HexRe.MatchString(expected)
}

func isVerifiedRegularFile(f *os.File, expected string) (os.FileInfo, bool) {
	info, err := f.Stat()
	if err != nil || info.IsDir() {
		return nil, false
	}
	return info, verifyFileStreamSHA(f, expected)
}

func openAndVerifyFileSHA(cachePath, expected string) (*os.File, os.FileInfo, bool) {
	f, err := os.Open(cachePath) // #nosec G304 -- cachePath inside validated h.cacheDir
	if err != nil {
		return nil, nil, false
	}
	info, ok := isVerifiedRegularFile(f, expected)
	if !ok {
		_ = f.Close()
		return nil, nil, false
	}
	if _, seekErr := f.Seek(0, io.SeekStart); seekErr != nil {
		_ = f.Close()
		return nil, nil, false
	}
	return f, info, true
}

func verifyFileStreamSHA(f *os.File, expected string) bool {
	hasher := sha256.New()
	if _, err := io.Copy(hasher, f); err != nil {
		return false
	}
	return hex.EncodeToString(hasher.Sum(nil)) == expected
}

func streamBodyToTempFile(dir string, body io.Reader, maxBytes int64) (string, string, error) {
	tmpDir := dir
	if tmpDir == "" {
		tmpDir = os.TempDir()
	}
	tmp, err := os.CreateTemp(tmpDir, ".relay-stream-*")
	if err != nil {
		return "", "", err
	}
	tmpPath := tmp.Name()
	digest, err := copyStreamToFile(tmp, body, maxBytes)
	if err != nil {
		_ = os.Remove(tmpPath)
		return "", "", err
	}
	return tmpPath, digest, nil
}

var errBundleExceedsLimit = errors.New("upstream bundle exceeds relay size limit")

func copyStreamToFile(f *os.File, body io.Reader, maxBytes int64) (string, error) {
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return "", err
	}
	hasher := sha256.New()
	written, copyErr := io.Copy(io.MultiWriter(f, hasher), io.LimitReader(body, maxBytes+1))
	if copyErr != nil {
		_ = f.Close()
		return "", copyErr
	}
	if written > maxBytes {
		_ = f.Close()
		return "", errBundleExceedsLimit
	}
	if err := syncAndCloseRelayFile(f); err != nil {
		return "", err
	}
	return hex.EncodeToString(hasher.Sum(nil)), nil
}

func syncAndCloseRelayFile(f *os.File) error {
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func writeAtomicFile(dir, destPath string, data []byte) error {
	tmp, err := os.CreateTemp(dir, ".relay-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if err := writeAndSyncBytes(tmp, data); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, destPath); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

func writeAndSyncBytes(f *os.File, data []byte) error {
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	return syncAndCloseRelayFile(f)
}

func (h *Handler) commitStreamedBundle(tmpPath, cachePath, shaPath, digest string) error {
	h.mu.Lock()
	defer h.mu.Unlock()

	if err := os.Rename(tmpPath, cachePath); err != nil {
		return err
	}
	if err := writeAtomicFile(h.cacheDir, shaPath, []byte(digest+"\n")); err != nil {
		_ = os.Remove(cachePath)
		return err
	}
	h.evictCacheToQuotaLocked(filepath.Base(cachePath))
	return nil
}

type cacheEntryMeta struct {
	baseName string
	size     int64
	modTime  time.Time
}

func (h *Handler) evictCacheToQuotaLocked(protectedBase string) {
	if h.maxCacheBytes <= 0 || h.cacheDir == "" {
		return
	}
	entries, total := collectCacheEntryMetas(h.cacheDir)
	if total <= h.maxCacheBytes {
		return
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].modTime.Before(entries[j].modTime)
	})
	h.evictSortedEntriesLocked(entries, total, protectedBase)
}

func (h *Handler) canEvictCacheEntryLocked(baseName, protectedBase string) bool {
	if baseName == protectedBase {
		return false
	}
	return h.pinnedCache[baseName] == 0
}

func (h *Handler) evictSortedEntriesLocked(entries []cacheEntryMeta, total int64, protectedBase string) {
	for _, entry := range entries {
		if total <= h.maxCacheBytes {
			return
		}
		if h.canEvictCacheEntryLocked(entry.baseName, protectedBase) {
			removeCachePair(h.cacheDir, entry.baseName)
			total -= entry.size
		}
	}
}

func collectCacheEntryMetas(cacheDir string) ([]cacheEntryMeta, int64) {
	dirEntries, err := os.ReadDir(cacheDir)
	if err != nil {
		return nil, 0
	}
	byBase := make(map[string]*cacheEntryMeta)
	var total int64
	for _, de := range dirEntries {
		total += recordCacheDirEntry(de, byBase)
	}
	out := make([]cacheEntryMeta, 0, len(byBase))
	for _, meta := range byBase {
		out = append(out, *meta)
	}
	return out, total
}

func recordCacheDirEntry(de os.DirEntry, byBase map[string]*cacheEntryMeta) int64 {
	if de.IsDir() || strings.HasPrefix(de.Name(), ".") {
		return 0
	}
	info, err := de.Info()
	if err != nil {
		return 0
	}
	base := strings.TrimSuffix(de.Name(), ".sha256")
	meta := getOrCreateCacheMeta(byBase, base, info.ModTime())
	meta.size += info.Size()
	if !strings.HasSuffix(de.Name(), ".sha256") {
		meta.modTime = info.ModTime()
	}
	return info.Size()
}

func getOrCreateCacheMeta(byBase map[string]*cacheEntryMeta, base string, modTime time.Time) *cacheEntryMeta {
	if existing, ok := byBase[base]; ok {
		return existing
	}
	created := &cacheEntryMeta{baseName: base, modTime: modTime}
	byBase[base] = created
	return created
}

func removeCachePair(cacheDir, baseName string) {
	_ = os.Remove(filepath.Join(cacheDir, baseName))
	_ = os.Remove(filepath.Join(cacheDir, baseName+".sha256"))
}

func serveBundleStream(
	w http.ResponseWriter,
	r *http.Request,
	action, cacheKey, digest, cacheStatus string,
	f *os.File,
	modTime time.Time,
) {
	w.Header().Set("X-HostGrid-Relay-Cache", cacheStatus)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if action == "manifest" {
		w.Header().Set("Content-Type", "application/json")
	} else {
		w.Header().Set("Content-Type", "application/gzip")
		w.Header().Set("X-HostGrid-SHA256", digest)
	}
	http.ServeContent(w, r, cacheKey, modTime, f)
}
