package relay

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestCacheStreamVerificationAndLimits(t *testing.T) {
	tmp := t.TempDir()

	// Exceeding maxBytes triggers errBundleExceedsLimit and cleans up temp file
	_, _, err := streamBodyToTempFile(tmp, bytes.NewReader([]byte("0123456789")), 5)
	if err != errBundleExceedsLimit {
		t.Fatalf("expected errBundleExceedsLimit, got %v", err)
	}

	// Valid stream computes exact SHA-256 and opens verified file
	payload := []byte("signed-lynis-bundle-bytes")
	sum := sha256.Sum256(payload)
	wantSHA := hex.EncodeToString(sum[:])

	tmpPath, digest, err := streamBodyToTempFile(tmp, bytes.NewReader(payload), 1024)
	if err != nil || digest != wantSHA {
		t.Fatalf("streamBodyToTempFile failed: digest=%s want=%s err=%v", digest, wantSHA, err)
	}
	f, info, ok := openAndVerifyFileSHA(tmpPath, wantSHA)
	if !ok || f == nil || info.Size() != int64(len(payload)) {
		t.Fatalf("expected verified regular file, ok=%v", ok)
	}
	_ = f.Close()

	// Tampered SHA fails closed
	if fBad, _, okBad := openAndVerifyFileSHA(tmpPath, strings.Repeat("0", 64)); okBad || fBad != nil {
		t.Fatal("expected tampered SHA verification to fail")
	}

	// Directory path fails isVerifiedRegularFile
	if fDir, _, okDir := openAndVerifyFileSHA(tmp, wantSHA); okDir || fDir != nil {
		t.Fatal("expected directory to be rejected")
	}

	// Missing or invalid .sha256 file returns false
	if _, ok := readExpectedSHA(filepath.Join(tmp, "missing.sha256")); ok {
		t.Fatal("expected missing sha file to fail")
	}
	badSHA := filepath.Join(tmp, "bad.sha256")
	if err := os.WriteFile(badSHA, []byte("not-a-sha"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := readExpectedSHA(badSHA); ok {
		t.Fatal("expected invalid sha format to fail")
	}

	// writeAtomicFile persists content cleanly
	dest := filepath.Join(tmp, "atomic.json")
	if err := writeAtomicFile(tmp, dest, []byte(`{"ok":true}`)); err != nil {
		t.Fatalf("writeAtomicFile failed: %v", err)
	}
}

func TestFlightGroupCoalescingAndRejectRoutes(t *testing.T) {
	var fg flightGroup
	var calls atomic.Int32
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res := fg.Do("lynis:3.1.4:noarch", func() bundleFetchResult {
				calls.Add(1)
				time.Sleep(25 * time.Millisecond)
				return bundleFetchResult{statusCode: http.StatusOK, digest: "abc"}
			})
			if res.statusCode != http.StatusOK {
				t.Errorf("unexpected status %d", res.statusCode)
			}
		}()
	}
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatalf("expected singleflight coalescing to 1 upstream call, got %d", calls.Load())
	}

	// Reject non-loopback HTTP upstream and invalid URL
	if _, err := NewHandler(Options{UpstreamURL: "", CacheDir: t.TempDir()}); err == nil {
		t.Fatal("expected error for empty upstream URL")
	}
	if _, err := NewHandler(Options{UpstreamURL: "http://remote.example.com:8000", CacheDir: t.TempDir()}); err == nil {
		t.Fatal("expected error for non-loopback plaintext HTTP upstream")
	}

	// Allow-listed route rejection (403/404) & missing Authorization fail closed
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer up.Close()
	h, err := NewHandler(Options{UpstreamURL: up.URL, CacheDir: t.TempDir()})
	if err != nil {
		t.Fatalf("NewHandler failed: %v", err)
	}
	for _, path := range []string{"/api/v1/users", "/api/v1/vault/status", "/api/v1/bundles/bad..name/1.0/manifest"} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil)
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden && rec.Code != http.StatusNotFound {
			t.Fatalf("expected disallowed route %s to be blocked, got %d", path, rec.Code)
		}
	}
}
