package relay

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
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
			res, _, err := fg.Do(t.Context(), "lynis:3.1.4:noarch", func() bundleFetchResult {
				calls.Add(1)
				time.Sleep(25 * time.Millisecond)
				return bundleFetchResult{statusCode: http.StatusOK, digest: "abc"}
			})
			if err != nil || res.statusCode != http.StatusOK {
				t.Errorf("unexpected status %d err=%v", res.statusCode, err)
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

func TestFlightGroupPanicUnblocksFollowerAndCleansKey(t *testing.T) {
	var fg flightGroup
	started := make(chan struct{})
	release := make(chan struct{})
	leaderDone := make(chan any, 1)

	go func() {
		defer func() {
			leaderDone <- recover()
		}()
		_, _, _ = fg.Do(context.Background(), "panic-key", func() bundleFetchResult {
			close(started)
			<-release
			panic("boom")
		})
	}()

	<-started
	followerDone := make(chan bundleFetchResult, 1)
	go func() {
		res, isFollower, err := fg.Do(context.Background(), "panic-key", func() bundleFetchResult {
			t.Error("follower must not execute fn")
			return bundleFetchResult{}
		})
		if err != nil || !isFollower {
			t.Errorf("expected follower without ctx error, got isFollower=%v err=%v", isFollower, err)
		}
		followerDone <- res
	}()

	time.Sleep(20 * time.Millisecond)
	close(release)

	if rec := <-leaderDone; rec != "boom" {
		t.Fatalf("expected leader panic to propagate, got %v", rec)
	}
	select {
	case res := <-followerDone:
		if res.statusCode != http.StatusBadGateway {
			t.Fatalf("expected 502 from panicked flight, got %+v", res)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("follower deadlocked after leader panic")
	}

	// Subsequent call on the same key must run fresh without stale flight entry.
	res, isFollower, err := fg.Do(context.Background(), "panic-key", func() bundleFetchResult {
		return bundleFetchResult{statusCode: http.StatusOK, digest: "fresh"}
	})
	if err != nil || isFollower || res.statusCode != http.StatusOK || res.digest != "fresh" {
		t.Fatalf("expected fresh flight after panic cleanup, got res=%+v isFollower=%v err=%v", res, isFollower, err)
	}
}

func TestFlightGroupFollowerAbortsOnContextCancel(t *testing.T) {
	var fg flightGroup
	started := make(chan struct{})
	release := make(chan struct{})
	leaderDone := make(chan struct{})

	go func() {
		defer close(leaderDone)
		_, _, _ = fg.Do(context.Background(), "cancel-key", func() bundleFetchResult {
			close(started)
			<-release
			return bundleFetchResult{statusCode: http.StatusOK}
		})
	}()

	<-started
	followerCtx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		_, isFollower, err := fg.Do(followerCtx, "cancel-key", func() bundleFetchResult {
			return bundleFetchResult{}
		})
		if !isFollower {
			t.Error("expected follower")
		}
		errCh <- err
	}()

	time.Sleep(20 * time.Millisecond)
	cancel()

	select {
	case err := <-errCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled for canceled follower, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("follower did not abort on context cancellation")
	}
	close(release)
	<-leaderDone
}

func TestRelayInternalDeadlinesPinningAndCanceledFetch504(t *testing.T) {
	// Non-positive deadline is a safe no-op
	setHandlerWriteDeadline(httptest.NewRecorder(), 0)

	// forwardWriteDeadline scales above default when client Timeout is large
	hLong := &Handler{client: &http.Client{Timeout: 2 * time.Minute}}
	if d := hLong.forwardWriteDeadline(); d != 2*time.Minute+30*time.Second {
		t.Fatalf("expected 2m30s deadline, got %v", d)
	}

	// pinCacheBase lazily initializes pinnedCache map if nil
	hLazy := &Handler{}
	hLazy.pinCacheBase("lazy.download")
	if hLazy.pinnedCache["lazy.download"] != 1 {
		t.Fatalf("expected pin count 1, got %d", hLazy.pinnedCache["lazy.download"])
	}

	// Canceled follower waiting on coalesced bundle fetch gets 504 Gateway Timeout
	started := make(chan struct{})
	release := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		select {
		case <-started:
		default:
			close(started)
		}
		<-release
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer upstream.Close()

	h, err := NewHandler(Options{
		UpstreamURL: upstream.URL,
		CacheDir:    t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	h.markAuthVerified("tok-cancel")

	leaderDone := make(chan struct{})
	go func() {
		defer close(leaderDone)
		req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "http://relay/api/v1/bundles/lynis/3.1.4/download", nil)
		req.Header.Set("Authorization", "Bearer tok-cancel")
		h.ServeHTTP(httptest.NewRecorder(), req)
	}()

	<-started
	ctx, cancel := context.WithCancel(context.Background())
	rec := httptest.NewRecorder()
	followerDone := make(chan struct{})
	go func() {
		defer close(followerDone)
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, "http://relay/api/v1/bundles/lynis/3.1.4/download", nil)
		req.Header.Set("Authorization", "Bearer tok-cancel")
		h.ServeHTTP(rec, req)
	}()

	time.Sleep(25 * time.Millisecond)
	cancel()
	<-followerDone
	if rec.Code != http.StatusGatewayTimeout {
		t.Fatalf("expected 504 Gateway Timeout for canceled follower, got %d", rec.Code)
	}
	close(release)
	<-leaderDone
}
