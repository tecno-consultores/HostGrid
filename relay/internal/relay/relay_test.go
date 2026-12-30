package relay_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tecno-consultores/HostGrid/relay/internal/relay"
)

func mustReq(t *testing.T, method, target string, body io.Reader) *http.Request {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), method, target, body)
	if err != nil {
		t.Fatal(err)
	}
	return req
}

func TestRelayRejectsNonHTTPSRemoteUpstream(t *testing.T) {
	if _, err := relay.NewHandler(relay.Options{UpstreamURL: "http://controlplane.internal:8443"}); err == nil {
		t.Fatal("expected non-loopback HTTP upstream to be rejected")
	}
}

func TestRelayAllowListBlocksAdminSurfaceAndForwardsAgentTraffic(t *testing.T) {
	var snapshotHits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/snapshots":
			if r.Header.Get("Authorization") != "Bearer hg_agent_abc" {
				http.Error(w, "missing auth", http.StatusUnauthorized)
				return
			}
			if r.Header.Get("Idempotency-Key") != "550e8400-e29b-41d4-a716-446655440000" {
				http.Error(w, "missing idempotency key", http.StatusBadRequest)
				return
			}
			body, _ := io.ReadAll(r.Body)
			if string(body) != `{"host":"demo"}` {
				http.Error(w, "payload mutated", http.StatusBadRequest)
				return
			}
			snapshotHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"snapshot_id":"s1"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/agents/550e8400-e29b-41d4-a716-446655440001/patch-jobs":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`[]`))
		default:
			http.Error(w, "unexpected upstream call: "+r.URL.Path, http.StatusNotFound)
		}
	}))
	defer upstream.Close()

	handler, err := relay.NewHandler(relay.Options{
		UpstreamURL: upstream.URL,
		CacheDir:    t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	relaySrv := httptest.NewServer(handler)
	defer relaySrv.Close()

	// Healthcheck responds locally
	healthResp, err := http.DefaultClient.Do(mustReq(t, http.MethodGet, relaySrv.URL+"/healthz", nil))
	if err != nil || healthResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 /healthz, got %v err=%v", healthResp, err)
	}
	_ = healthResp.Body.Close()

	// Admin/user routes MUST be blocked with 403 on DMZ relay
	for _, blocked := range []string{"/api/v1/auth/login", "/api/v1/users", "/api/v1/cves/search", "/api/v1/patching/plans", "/api/v1/audit/logs"} {
		resp, reqErr := http.DefaultClient.Do(mustReq(t, http.MethodGet, relaySrv.URL+blocked, nil))
		if reqErr != nil {
			t.Fatal(reqErr)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 for %s, got %d", blocked, resp.StatusCode)
		}
	}

	// Agent snapshot POST forwarded verbatim with headers preserved
	req := mustReq(t, http.MethodPost, relaySrv.URL+"/api/v1/snapshots", bytes.NewBufferString(`{"host":"demo"}`))
	req.Header.Set("Authorization", "Bearer hg_agent_abc")
	req.Header.Set("Idempotency-Key", "550e8400-e29b-41d4-a716-446655440000")
	req.Header.Set("Content-Type", "application/json")
	snapResp, err := http.DefaultClient.Do(req)
	if err != nil || snapResp.StatusCode != http.StatusCreated || snapResp.Header.Get("X-HostGrid-Relay") != "1" {
		t.Fatalf("expected 201 forwarded snapshot, got resp=%+v err=%v", snapResp, err)
	}
	_ = snapResp.Body.Close()
	if snapshotHits.Load() != 1 {
		t.Fatalf("expected 1 upstream hit, got %d", snapshotHits.Load())
	}

	// Agent pull patch-jobs route is allowed
	jobReq := mustReq(t, http.MethodGet, relaySrv.URL+"/api/v1/agents/550e8400-e29b-41d4-a716-446655440001/patch-jobs", nil)
	jobResp, err := http.DefaultClient.Do(jobReq)
	if err != nil || jobResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 patch-jobs, got %v err=%v", jobResp, err)
	}
	_ = jobResp.Body.Close()
}

func TestRelayBundleCacheMissThenHitAndIntegrityRejection(t *testing.T) {
	tarBytes := []byte("signed-portable-lynis-tarball-bytes")
	sum := sha256.Sum256(tarBytes)
	tarSHA := hex.EncodeToString(sum[:])

	var upstreamDownloadHits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer hg_agent_123" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/v1/bundles/lynis/3.1.4/download":
			upstreamDownloadHits.Add(1)
			w.Header().Set("Content-Type", "application/gzip")
			w.Header().Set("X-HostGrid-SHA256", tarSHA)
			_, _ = w.Write(tarBytes)
		case "/api/v1/bundles/lynis/9.9.9/download":
			w.Header().Set("Content-Type", "application/gzip")
			w.Header().Set("X-HostGrid-SHA256", "0000000000000000000000000000000000000000000000000000000000000000")
			_, _ = w.Write([]byte("corrupted-stream"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	cacheDir := t.TempDir()
	handler, err := relay.NewHandler(relay.Options{UpstreamURL: upstream.URL, CacheDir: cacheDir})
	if err != nil {
		t.Fatal(err)
	}
	relaySrv := httptest.NewServer(handler)
	defer relaySrv.Close()

	// Unauthenticated bundle request rejected with 401
	unauth, err := http.DefaultClient.Do(mustReq(t, http.MethodGet, relaySrv.URL+"/api/v1/bundles/lynis/3.1.4/download", nil))
	if err != nil {
		t.Fatal(err)
	}
	_ = unauth.Body.Close()
	if unauth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without Bearer token, got %d", unauth.StatusCode)
	}

	// First authenticated fetch -> MISS and cached to disk
	doDownload := func(ver string) (int, string, []byte) {
		t.Helper()
		req := mustReq(t, http.MethodGet, relaySrv.URL+"/api/v1/bundles/lynis/"+ver+"/download", nil)
		req.Header.Set("Authorization", "Bearer hg_agent_123")
		resp, reqErr := http.DefaultClient.Do(req)
		if reqErr != nil {
			t.Fatal(reqErr)
		}
		defer func() { _ = resp.Body.Close() }()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, resp.Header.Get("X-HostGrid-Relay-Cache"), body
	}

	s1, c1, b1 := doDownload("3.1.4")
	if s1 != http.StatusOK || c1 != "MISS" || !bytes.Equal(b1, tarBytes) {
		t.Fatalf("expected MISS with exact bytes, got status=%d cache=%q", s1, c1)
	}

	// Second authenticated fetch -> HIT served locally without calling upstream again!
	s2, c2, b2 := doDownload("3.1.4")
	if s2 != http.StatusOK || c2 != "HIT" || !bytes.Equal(b2, tarBytes) {
		t.Fatalf("expected HIT with exact bytes, got status=%d cache=%q", s2, c2)
	}
	if upstreamDownloadHits.Load() != 1 {
		t.Fatalf("expected upstream hit count 1 (served from cache on 2nd request), got %d", upstreamDownloadHits.Load())
	}

	// Tampered local cache file fails SHA-256 verification and falls back cleanly to upstream
	if err := os.WriteFile(filepath.Join(cacheDir, "lynis__3.1.4.download"), []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	s3, c3, b3 := doDownload("3.1.4")
	if s3 != http.StatusOK || c3 != "MISS" || !bytes.Equal(b3, tarBytes) {
		t.Fatalf("expected tampered cache fallback MISS, got status=%d cache=%q", s3, c3)
	}

	// Corrupted upstream SHA-256 rejected with 502 Bad Gateway
	sBad, _, _ := doDownload("9.9.9")
	if sBad != http.StatusBadGateway {
		t.Fatalf("expected 502 on upstream SHA-256 mismatch, got %d", sBad)
	}

	// Empty Bearer token MUST be rejected with 401
	emptyAuthReq := mustReq(t, http.MethodGet, relaySrv.URL+"/api/v1/bundles/lynis/3.1.4/download", nil)
	emptyAuthReq.Header.Set("Authorization", "Bearer   ")
	emptyAuthResp, err := http.DefaultClient.Do(emptyAuthReq)
	if err != nil || emptyAuthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for empty Bearer token, got resp=%+v err=%v", emptyAuthResp, err)
	}
	_ = emptyAuthResp.Body.Close()

	// Forged/unverified Bearer token MUST NOT receive a cache HIT (forwarded to upstream -> 401)
	forgedReq := mustReq(t, http.MethodGet, relaySrv.URL+"/api/v1/bundles/lynis/3.1.4/download", nil)
	forgedReq.Header.Set("Authorization", "Bearer forged_attacker_token")
	forgedResp, err := http.DefaultClient.Do(forgedReq)
	if err != nil || forgedResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for forged Bearer token on cached bundle, got resp=%+v err=%v", forgedResp, err)
	}
	_ = forgedResp.Body.Close()

	// Concurrent authenticated reads against cached bundle stay race-free and consistent
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			st, _, body := doDownload("3.1.4")
			if st != http.StatusOK || !bytes.Equal(body, tarBytes) {
				t.Errorf("concurrent cache download failed: status=%d", st)
			}
		}()
	}
	wg.Wait()
}

func TestRelayBundleCacheSeparatesByArchQuery(t *testing.T) {
	amd64Bytes := []byte("tool-amd64-tarball")
	arm64Bytes := []byte("tool-arm64-tarball")
	amdSum := sha256.Sum256(amd64Bytes)
	armSum := sha256.Sum256(arm64Bytes)
	amdSHA := hex.EncodeToString(amdSum[:])
	armSHA := hex.EncodeToString(armSum[:])

	var upstreamHits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer hg_agent_arch" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		upstreamHits.Add(1)
		switch r.URL.Query().Get("arch") {
		case "amd64":
			w.Header().Set("Content-Type", "application/gzip")
			w.Header().Set("X-HostGrid-SHA256", amdSHA)
			_, _ = w.Write(amd64Bytes)
		case "arm64":
			w.Header().Set("Content-Type", "application/gzip")
			w.Header().Set("X-HostGrid-SHA256", armSHA)
			_, _ = w.Write(arm64Bytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	handler, err := relay.NewHandler(relay.Options{UpstreamURL: upstream.URL, CacheDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	relaySrv := httptest.NewServer(handler)
	defer relaySrv.Close()

	fetchArch := func(arch string) (int, string, []byte) {
		t.Helper()
		req := mustReq(t, http.MethodGet, relaySrv.URL+"/api/v1/bundles/lynis/3.1.4/download?arch="+arch, nil)
		req.Header.Set("Authorization", "Bearer hg_agent_arch")
		resp, reqErr := http.DefaultClient.Do(req)
		if reqErr != nil {
			t.Fatal(reqErr)
		}
		defer func() { _ = resp.Body.Close() }()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, resp.Header.Get("X-HostGrid-Relay-Cache"), body
	}

	sAmd1, cAmd1, bAmd1 := fetchArch("amd64")
	if sAmd1 != http.StatusOK || cAmd1 != "MISS" || !bytes.Equal(bAmd1, amd64Bytes) {
		t.Fatalf("unexpected amd64 MISS: status=%d cache=%q", sAmd1, cAmd1)
	}
	sArm1, cArm1, bArm1 := fetchArch("arm64")
	if sArm1 != http.StatusOK || cArm1 != "MISS" || !bytes.Equal(bArm1, arm64Bytes) {
		t.Fatalf("unexpected arm64 MISS: status=%d cache=%q", sArm1, cArm1)
	}
	sArm2, cArm2, bArm2 := fetchArch("arm64")
	if sArm2 != http.StatusOK || cArm2 != "HIT" || !bytes.Equal(bArm2, arm64Bytes) {
		t.Fatalf("unexpected arm64 HIT: status=%d cache=%q", sArm2, cArm2)
	}
	if upstreamHits.Load() != 2 {
		t.Fatalf("expected 2 upstream hits (1 amd64 + 1 arm64), got %d", upstreamHits.Load())
	}

	for _, badQuery := range []string{"?arch=bad$arch", "?arch=a..b", "?arch=mips", "?arch=amd64&arch=arm64"} {
		badReq := mustReq(t, http.MethodGet, relaySrv.URL+"/api/v1/bundles/lynis/3.1.4/download"+badQuery, nil)
		badReq.Header.Set("Authorization", "Bearer hg_agent_arch")
		badResp, err := http.DefaultClient.Do(badReq)
		if err != nil || badResp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 for invalid arch query %q, got resp=%+v err=%v", badQuery, badResp, err)
		}
		_ = badResp.Body.Close()
	}
}

func TestRelayForwardsRotateCredentialAndRevokesOldAuthCache(t *testing.T) {
	const hostID = "550e8400-e29b-41d4-a716-446655440099"
	const oldTok = "hg_agent_old_secret"
	const newTok = "hg_agent_new_secret"

	var currentTok atomic.Value
	currentTok.Store(oldTok)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		expected := "Bearer " + currentTok.Load().(string)
		if r.Header.Get("Authorization") != expected {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/v1/bundles/lynis/3.1.4/manifest":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"version":"3.1.4"}`))
		case "/api/v1/agents/" + hostID + "/rotate-credential":
			currentTok.Store(newTok)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"host_id":"` + hostID + `","agent_credential":"` + newTok + `","rotated_at":"2026-11-28T00:00:00.000Z"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	handler, err := relay.NewHandler(relay.Options{UpstreamURL: upstream.URL, CacheDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	relaySrv := httptest.NewServer(handler)
	defer relaySrv.Close()

	// Warm bundle + auth cache with oldTok
	warmReq := mustReq(t, http.MethodGet, relaySrv.URL+"/api/v1/bundles/lynis/3.1.4/manifest", nil)
	warmReq.Header.Set("Authorization", "Bearer "+oldTok)
	warmResp, err := http.DefaultClient.Do(warmReq)
	if err != nil || warmResp.StatusCode != http.StatusOK {
		t.Fatalf("warm bundle failed: resp=%+v err=%v", warmResp, err)
	}
	_ = warmResp.Body.Close()

	// Rotate credential through relay
	rotReq := mustReq(t, http.MethodPost, relaySrv.URL+"/api/v1/agents/"+hostID+"/rotate-credential", nil)
	rotReq.Header.Set("Authorization", "Bearer "+oldTok)
	rotResp, err := http.DefaultClient.Do(rotReq)
	if err != nil || rotResp.StatusCode != http.StatusOK {
		t.Fatalf("rotate-credential through relay failed: resp=%+v err=%v", rotResp, err)
	}
	_ = rotResp.Body.Close()

	// Old token MUST immediately be evicted from relay auth cache and get 401 from upstream
	staleReq := mustReq(t, http.MethodGet, relaySrv.URL+"/api/v1/bundles/lynis/3.1.4/manifest", nil)
	staleReq.Header.Set("Authorization", "Bearer "+oldTok)
	staleResp, err := http.DefaultClient.Do(staleReq)
	if err != nil || staleResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for rotated-away token on cached bundle, got resp=%+v err=%v", staleResp, err)
	}
	_ = staleResp.Body.Close()

	// New token succeeds and hits cached manifest after first validation
	newReq := mustReq(t, http.MethodGet, relaySrv.URL+"/api/v1/bundles/lynis/3.1.4/manifest", nil)
	newReq.Header.Set("Authorization", "Bearer "+newTok)
	newResp, err := http.DefaultClient.Do(newReq)
	if err != nil || newResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 with rotated token, got resp=%+v err=%v", newResp, err)
	}
	_ = newResp.Body.Close()
}

func TestRelaySingleflightLRUQuotaRFC9457AndPlanID(t *testing.T) {
	if relay.DefaultAuthCacheTTL != 30*time.Second {
		t.Fatalf("expected DefaultAuthCacheTTL=30s, got %v", relay.DefaultAuthCacheTTL)
	}

	makePayload := func(seed byte, size int) ([]byte, string) {
		buf := bytes.Repeat([]byte{seed}, size)
		s := sha256.Sum256(buf)
		return buf, hex.EncodeToString(s[:])
	}
	p1, sha1 := makePayload('A', 120)
	p2, sha2 := makePayload('B', 120)
	p3, sha3 := makePayload('C', 120)

	var hitsV1 atomic.Int32
	var planResultHits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer hg_agent_sf" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/v1/bundles/lynis/1.0.0/download":
			hitsV1.Add(1)
			time.Sleep(60 * time.Millisecond)
			w.Header().Set("Content-Type", "application/gzip")
			w.Header().Set("X-HostGrid-SHA256", sha1)
			_, _ = w.Write(p1)
		case "/api/v1/bundles/lynis/2.0.0/download":
			w.Header().Set("Content-Type", "application/gzip")
			w.Header().Set("X-HostGrid-SHA256", sha2)
			_, _ = w.Write(p2)
		case "/api/v1/bundles/lynis/3.0.0/download":
			w.Header().Set("Content-Type", "application/gzip")
			w.Header().Set("X-HostGrid-SHA256", sha3)
			_, _ = w.Write(p3)
		case "/api/v1/bundles/lynis/nohash/download":
			w.Header().Set("Content-Type", "application/gzip")
			_, _ = w.Write([]byte("missing-sha256-header"))
		case "/api/v1/agents/550e8400-e29b-41d4-a716-446655440001/patch-jobs/plan-canary-1/result":
			planResultHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	cacheDir := t.TempDir()
	// Quota allows ~2 entries of 120 bytes (+ .sha256 ~65B each => ~185B each), forcing LRU eviction on 3rd.
	handler, err := relay.NewHandler(relay.Options{
		UpstreamURL:   upstream.URL,
		CacheDir:      cacheDir,
		MaxCacheBytes: 420,
	})
	if err != nil {
		t.Fatal(err)
	}
	relaySrv := httptest.NewServer(handler)
	defer relaySrv.Close()

	// Warm auth cache once with valid token on non-cached path (or concurrent cold fetch).
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := mustReq(t, http.MethodGet, relaySrv.URL+"/api/v1/bundles/lynis/1.0.0/download", nil)
			req.Header.Set("Authorization", "Bearer hg_agent_sf")
			resp, reqErr := http.DefaultClient.Do(req)
			if reqErr != nil {
				t.Errorf("concurrent cold fetch failed: %v", reqErr)
				return
			}
			defer func() { _ = resp.Body.Close() }()
			body, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != http.StatusOK || !bytes.Equal(body, p1) {
				t.Errorf("unexpected cold fetch result: status=%d len=%d", resp.StatusCode, len(body))
			}
		}()
	}
	wg.Wait()
	if hitsV1.Load() != 1 {
		t.Fatalf("singleflight must deduplicate 6 concurrent cold misses into 1 upstream fetch, got %d", hitsV1.Load())
	}

	// Fetch v2 then v3 exceeding 420-byte quota -> v1 (oldest) MUST be evicted by LRU.
	fetch := func(ver string) *http.Response {
		t.Helper()
		req := mustReq(t, http.MethodGet, relaySrv.URL+"/api/v1/bundles/lynis/"+ver+"/download", nil)
		req.Header.Set("Authorization", "Bearer hg_agent_sf")
		req.Header.Set("X-Request-ID", "trace-relay-123")
		resp, reqErr := http.DefaultClient.Do(req)
		if reqErr != nil {
			t.Fatal(reqErr)
		}
		return resp
	}
	time.Sleep(15 * time.Millisecond)
	r2 := fetch("2.0.0")
	_, _ = io.ReadAll(r2.Body)
	_ = r2.Body.Close()
	time.Sleep(15 * time.Millisecond)
	r3 := fetch("3.0.0")
	_, _ = io.ReadAll(r3.Body)
	_ = r3.Body.Close()

	// v3 must still be cached (HIT), whereas v1 was evicted (MISS -> hitsV1 becomes 2).
	r3Hit := fetch("3.0.0")
	_, _ = io.ReadAll(r3Hit.Body)
	_ = r3Hit.Body.Close()
	if r3Hit.Header.Get("X-HostGrid-Relay-Cache") != "HIT" {
		t.Fatalf("expected newest entry 3.0.0 to remain HIT, got %q", r3Hit.Header.Get("X-HostGrid-Relay-Cache"))
	}
	r1AfterEvict := fetch("1.0.0")
	_, _ = io.ReadAll(r1AfterEvict.Body)
	_ = r1AfterEvict.Body.Close()
	if r1AfterEvict.Header.Get("X-HostGrid-Relay-Cache") != "MISS" {
		t.Fatalf("expected oldest entry 1.0.0 to be evicted by LRU quota, got %q", r1AfterEvict.Header.Get("X-HostGrid-Relay-Cache"))
	}

	// Missing X-HostGrid-SHA256 on download rejected with 502 and complete RFC 9457 (instance + trace_id).
	rNoHash := fetch("nohash")
	rawProb, _ := io.ReadAll(rNoHash.Body)
	_ = rNoHash.Body.Close()
	if rNoHash.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 for download missing X-HostGrid-SHA256, got %d", rNoHash.StatusCode)
	}
	var prob map[string]any
	if err := json.Unmarshal(rawProb, &prob); err != nil {
		t.Fatalf("invalid RFC 9457 JSON: %v", err)
	}
	if prob["instance"] != "/api/v1/bundles/lynis/nohash/download" || prob["trace_id"] != "trace-relay-123" {
		t.Fatalf("expected complete RFC 9457 instance and trace_id, got %+v", prob)
	}

	// Agent-compatible non-UUID plan_id route MUST be permitted.
	planReq := mustReq(
		t,
		http.MethodPost,
		relaySrv.URL+"/api/v1/agents/550e8400-e29b-41d4-a716-446655440001/patch-jobs/plan-canary-1/result",
		bytes.NewBufferString(`{"mode":"dry_run","status":"dry_run_only","succeeded":true}`),
	)
	planReq.Header.Set("Authorization", "Bearer hg_agent_sf")
	planReq.Header.Set("Content-Type", "application/json")
	planResp, err := http.DefaultClient.Do(planReq)
	if err != nil || planResp.StatusCode != http.StatusOK || planResultHits.Load() != 1 {
		t.Fatalf("expected plan-canary-1 patch-job result forwarded, got resp=%+v err=%v hits=%d", planResp, err, planResultHits.Load())
	}
	_ = planResp.Body.Close()
}

func TestRelayConcurrentUncacheableLatestDownloadsHaveNoTempFileRace(t *testing.T) {
	payload := bytes.Repeat([]byte("L"), 1024)
	sum := sha256.Sum256(payload)
	digest := hex.EncodeToString(sum[:])

	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer hg_agent_latest" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		hits.Add(1)
		time.Sleep(25 * time.Millisecond)
		w.Header().Set("Content-Type", "application/gzip")
		w.Header().Set("X-HostGrid-SHA256", digest)
		_, _ = w.Write(payload)
	}))
	defer upstream.Close()

	handler, err := relay.NewHandler(relay.Options{
		UpstreamURL: upstream.URL,
		CacheDir:    t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	relaySrv := httptest.NewServer(handler)
	defer relaySrv.Close()

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := mustReq(t, http.MethodGet, relaySrv.URL+"/api/v1/bundles/lynis/latest/download", nil)
			req.Header.Set("Authorization", "Bearer hg_agent_latest")
			resp, reqErr := http.DefaultClient.Do(req)
			if reqErr != nil {
				t.Errorf("concurrent latest download failed: %v", reqErr)
				return
			}
			defer func() { _ = resp.Body.Close() }()
			body, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != http.StatusOK || !bytes.Equal(body, payload) {
				t.Errorf("expected 200 and full payload for concurrent latest download, got status=%d len=%d", resp.StatusCode, len(body))
			}
		}()
	}
	wg.Wait()
	if hits.Load() < 2 {
		t.Fatalf("expected non-cacheable latest downloads not to share singleflight tempPath, got %d hits", hits.Load())
	}
}

func TestRelayCoalescedLeaderCancelDoesNotFailFollower(t *testing.T) {
	payload := bytes.Repeat([]byte("F"), 2048)
	sum := sha256.Sum256(payload)
	digest := hex.EncodeToString(sum[:])

	started := make(chan struct{}, 1)
	release := make(chan struct{})
	var upstreamHits atomic.Int32

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer hg_agent_coalesce" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/api/v1/bundles/lynis/3.1.4/manifest" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"version":"3.1.4"}`))
			return
		}
		upstreamHits.Add(1)
		select {
		case started <- struct{}{}:
		default:
		}
		<-release
		w.Header().Set("Content-Type", "application/gzip")
		w.Header().Set("X-HostGrid-SHA256", digest)
		_, _ = w.Write(payload)
	}))
	defer upstream.Close()

	handler, err := relay.NewHandler(relay.Options{
		UpstreamURL: upstream.URL,
		CacheDir:    t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	relaySrv := httptest.NewServer(handler)
	defer relaySrv.Close()

	// Warm auth cache so both leader and follower share the same verified flight key.
	warmReq := mustReq(t, http.MethodGet, relaySrv.URL+"/api/v1/bundles/lynis/3.1.4/manifest", nil)
	warmReq.Header.Set("Authorization", "Bearer hg_agent_coalesce")
	warmResp, err := http.DefaultClient.Do(warmReq)
	if err != nil || warmResp.StatusCode != http.StatusOK {
		t.Fatalf("warm auth failed: resp=%+v err=%v", warmResp, err)
	}
	_ = warmResp.Body.Close()

	leaderCtx, cancelLeader := context.WithCancel(context.Background())
	defer cancelLeader()
	leaderDone := make(chan struct{})
	go func() {
		defer close(leaderDone)
		req, _ := http.NewRequestWithContext(leaderCtx, http.MethodGet, relaySrv.URL+"/api/v1/bundles/lynis/3.1.4/download", nil)
		req.Header.Set("Authorization", "Bearer hg_agent_coalesce")
		resp, reqErr := http.DefaultClient.Do(req)
		if reqErr == nil && resp != nil {
			_ = resp.Body.Close()
		}
	}()

	<-started

	type followerRes struct {
		status int
		body   []byte
		err    error
	}
	followerCh := make(chan followerRes, 1)
	go func() {
		req := mustReq(t, http.MethodGet, relaySrv.URL+"/api/v1/bundles/lynis/3.1.4/download", nil)
		req.Header.Set("Authorization", "Bearer hg_agent_coalesce")
		resp, reqErr := http.DefaultClient.Do(req)
		if reqErr != nil {
			followerCh <- followerRes{err: reqErr}
			return
		}
		defer func() { _ = resp.Body.Close() }()
		body, _ := io.ReadAll(resp.Body)
		followerCh <- followerRes{status: resp.StatusCode, body: body}
	}()

	// Allow follower to join the in-flight call, then cancel leader before upstream finishes.
	time.Sleep(40 * time.Millisecond)
	cancelLeader()
	<-leaderDone
	close(release)

	res := <-followerCh
	if res.err != nil || res.status != http.StatusOK || !bytes.Equal(res.body, payload) {
		t.Fatalf("follower must succeed when leader disconnects mid-flight, got status=%d err=%v len=%d", res.status, res.err, len(res.body))
	}
	if upstreamHits.Load() != 1 {
		t.Fatalf("expected exactly 1 coalesced upstream fetch, got %d", upstreamHits.Load())
	}

	// If committing to cacheDir fails (e.g. target path occupied by a non-empty directory),
	// relay must fail closed with 502 instead of sharing a tempPath across callers.
	badCacheDir := t.TempDir()
	blockerDir := filepath.Join(badCacheDir, "lynis__3.1.4.download")
	if err := os.MkdirAll(blockerDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(blockerDir, "keep"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	badHandler, err := relay.NewHandler(relay.Options{
		UpstreamURL: upstream.URL,
		CacheDir:    badCacheDir,
	})
	if err != nil {
		t.Fatal(err)
	}
	badSrv := httptest.NewServer(badHandler)
	defer badSrv.Close()

	badReq := mustReq(t, http.MethodGet, badSrv.URL+"/api/v1/bundles/lynis/3.1.4/download", nil)
	badReq.Header.Set("Authorization", "Bearer hg_agent_coalesce")
	badResp, err := http.DefaultClient.Do(badReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = badResp.Body.Close()
	if badResp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 when cache commit fails, got %d", badResp.StatusCode)
	}
}

func TestRelayRejectsDisallowedUpstreamSchemesControlCharsAndRedirects(t *testing.T) {
	if _, err := relay.NewHandler(relay.Options{UpstreamURL: "https://control.example.com:8443"}); err != nil {
		t.Fatalf("expected valid remote HTTPS upstream to succeed, got %v", err)
	}
	for _, badUpstream := range []string{
		"https://",
		"ftp://127.0.0.1:21",
		"file://localhost/etc/passwd",
		"gopher://127.0.0.1:70",
		"http://remote.example.com:8443",
		"https://control.internal:8443/\r\nX-Inject: 1",
		"http://127.0.0.1:8080\x00",
	} {
		if _, err := relay.NewHandler(relay.Options{UpstreamURL: badUpstream}); err == nil {
			t.Errorf("expected upstream %q to be rejected", badUpstream)
		}
	}

	var trapHits atomic.Int32
	trapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		trapHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer trapSrv.Close()

	redirectingUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, trapSrv.URL+"/stolen", http.StatusFound)
	}))
	defer redirectingUpstream.Close()

	handler, err := relay.NewHandler(relay.Options{
		UpstreamURL: redirectingUpstream.URL,
		CacheDir:    t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	relaySrv := httptest.NewServer(handler)
	defer relaySrv.Close()

	noRedirectClient := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	fwdReq := mustReq(t, http.MethodGet, relaySrv.URL+"/api/v1/agents/550e8400-e29b-41d4-a716-446655440001/patch-jobs", nil)
	fwdReq.Header.Set("Authorization", "Bearer hg_agent_secret")
	fwdResp, err := noRedirectClient.Do(fwdReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = fwdResp.Body.Close()
	if fwdResp.StatusCode != http.StatusFound {
		t.Fatalf("expected relay forward to return 302 without following redirect, got %d", fwdResp.StatusCode)
	}

	dlReq := mustReq(t, http.MethodGet, relaySrv.URL+"/api/v1/bundles/lynis/3.1.4/download", nil)
	dlReq.Header.Set("Authorization", "Bearer hg_agent_secret")
	dlResp, err := noRedirectClient.Do(dlReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = dlResp.Body.Close()
	if dlResp.StatusCode != http.StatusFound {
		t.Fatalf("expected relay bundle fetch to return 302 without following redirect, got %d", dlResp.StatusCode)
	}
	if trapHits.Load() != 0 {
		t.Fatalf("relay must NEVER follow upstream redirects, got %d trap hits", trapHits.Load())
	}
}

func TestRelayCoalescedVerifiedFlightPreventsCrossAgentAuthPoisoning(t *testing.T) {
	for _, rejectStatus := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		t.Run(fmt.Sprintf("status_%d", rejectStatus), func(t *testing.T) {
			payload := []byte("verified-bundle-after-poison-retry")
			sum := sha256.Sum256(payload)
			digest := hex.EncodeToString(sum[:])

			var revokeLeader atomic.Bool
			leaderStarted := make(chan struct{}, 1)
			releaseLeader := make(chan struct{})

			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				auth := r.Header.Get("Authorization")
				if r.URL.Path == "/api/v1/bundles/lynis/3.1.4/manifest" {
					if auth == "Bearer tok-leader" || auth == "Bearer tok-follower" {
						w.Header().Set("Content-Type", "application/json")
						_, _ = w.Write([]byte(`{"version":"3.1.4"}`))
						return
					}
					http.Error(w, "denied", rejectStatus)
					return
				}
				if r.URL.Path == "/api/v1/bundles/lynis/3.1.4/download" {
					if auth == "Bearer tok-leader" && revokeLeader.Load() {
						select {
						case leaderStarted <- struct{}{}:
						default:
						}
						<-releaseLeader
						http.Error(w, "leader token revoked", rejectStatus)
						return
					}
					if auth == "Bearer tok-follower" {
						w.Header().Set("Content-Type", "application/gzip")
						w.Header().Set("X-HostGrid-SHA256", digest)
						_, _ = w.Write(payload)
						return
					}
				}
				http.Error(w, "unauthorized", http.StatusUnauthorized)
			}))
			defer upstream.Close()

			handler, err := relay.NewHandler(relay.Options{
				UpstreamURL: upstream.URL,
				CacheDir:    t.TempDir(),
			})
			if err != nil {
				t.Fatal(err)
			}
			relaySrv := httptest.NewServer(handler)
			defer relaySrv.Close()

			// Warm auth cache for BOTH leader and follower so they share "verified|lynis__3.1.4.download".
			for _, tok := range []string{"tok-leader", "tok-follower"} {
				req := mustReq(t, http.MethodGet, relaySrv.URL+"/api/v1/bundles/lynis/3.1.4/manifest", nil)
				req.Header.Set("Authorization", "Bearer "+tok)
				resp, reqErr := http.DefaultClient.Do(req)
				if reqErr != nil || resp.StatusCode != http.StatusOK {
					t.Fatalf("warm auth for %s failed: resp=%+v err=%v", tok, resp, reqErr)
				}
				_ = resp.Body.Close()
			}

			// Now revoke leader's token upstream while follower's token stays valid.
			revokeLeader.Store(true)

			leaderStatusCh := make(chan int, 1)
			go func() {
				req := mustReq(t, http.MethodGet, relaySrv.URL+"/api/v1/bundles/lynis/3.1.4/download", nil)
				req.Header.Set("Authorization", "Bearer tok-leader")
				resp, reqErr := http.DefaultClient.Do(req)
				if reqErr != nil {
					t.Errorf("leader request error: %v", reqErr)
					leaderStatusCh <- 0
					return
				}
				defer func() { _ = resp.Body.Close() }()
				_, _ = io.ReadAll(resp.Body)
				leaderStatusCh <- resp.StatusCode
			}()

			<-leaderStarted

			type followerOutcome struct {
				status int
				body   []byte
				err    error
			}
			followerCh := make(chan followerOutcome, 1)
			go func() {
				req := mustReq(t, http.MethodGet, relaySrv.URL+"/api/v1/bundles/lynis/3.1.4/download", nil)
				req.Header.Set("Authorization", "Bearer tok-follower")
				resp, reqErr := http.DefaultClient.Do(req)
				if reqErr != nil {
					followerCh <- followerOutcome{err: reqErr}
					return
				}
				defer func() { _ = resp.Body.Close() }()
				body, _ := io.ReadAll(resp.Body)
				followerCh <- followerOutcome{status: resp.StatusCode, body: body}
			}()

			time.Sleep(30 * time.Millisecond)
			close(releaseLeader)

			if gotLeader := <-leaderStatusCh; gotLeader != rejectStatus {
				t.Fatalf("expected revoked leader to receive %d, got %d", rejectStatus, gotLeader)
			}
			fOut := <-followerCh
			if fOut.err != nil || fOut.status != http.StatusOK || !bytes.Equal(fOut.body, payload) {
				t.Fatalf("valid follower must retry with own token and succeed (not be poisoned by leader %d), got status=%d err=%v body=%q",
					rejectStatus, fOut.status, fOut.err, string(fOut.body))
			}
		})
	}
}

func TestRelayConcurrentTightQuotaEvictionAndOpenIsRaceFree(t *testing.T) {
	versions := []string{"1.0.0", "2.0.0", "3.0.0", "4.0.0"}
	payloads := make(map[string][]byte, len(versions))
	digests := make(map[string]string, len(versions))
	for i, ver := range versions {
		buf := bytes.Repeat([]byte{byte('A' + i)}, 160)
		sum := sha256.Sum256(buf)
		payloads[ver] = buf
		digests[ver] = hex.EncodeToString(sum[:])
	}

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer hg_agent_evict" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		for _, ver := range versions {
			if r.URL.Path == "/api/v1/bundles/lynis/"+ver+"/download" {
				w.Header().Set("Content-Type", "application/gzip")
				w.Header().Set("X-HostGrid-SHA256", digests[ver])
				_, _ = w.Write(payloads[ver])
				return
			}
		}
		http.NotFound(w, r)
	}))
	defer upstream.Close()

	// Very tight quota (~1 entry) forces aggressive evictions on every commit.
	handler, err := relay.NewHandler(relay.Options{
		UpstreamURL:   upstream.URL,
		CacheDir:      t.TempDir(),
		MaxCacheBytes: 250,
	})
	if err != nil {
		t.Fatal(err)
	}
	relaySrv := httptest.NewServer(handler)
	defer relaySrv.Close()

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ver := versions[idx%len(versions)]
			req := mustReq(t, http.MethodGet, relaySrv.URL+"/api/v1/bundles/lynis/"+ver+"/download", nil)
			req.Header.Set("Authorization", "Bearer hg_agent_evict")
			resp, reqErr := http.DefaultClient.Do(req)
			if reqErr != nil {
				t.Errorf("worker %d (%s) error: %v", idx, ver, reqErr)
				return
			}
			defer func() { _ = resp.Body.Close() }()
			body, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != http.StatusOK || !bytes.Equal(body, payloads[ver]) {
				t.Errorf("worker %d (%s) eviction race: status=%d len=%d", idx, ver, resp.StatusCode, len(body))
			}
		}(i)
	}
	wg.Wait()
}

func TestRelayEnforcesStrictCanonicalUUIDForHostID(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[]`))
	}))
	defer upstream.Close()

	handler, err := relay.NewHandler(relay.Options{
		UpstreamURL: upstream.URL,
		CacheDir:    t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	relaySrv := httptest.NewServer(handler)
	defer relaySrv.Close()

	for _, validUUID := range []string{
		"550e8400-e29b-41d4-a716-446655440001",
		"550E8400-E29B-41D4-A716-44665544000F",
	} {
		resp, reqErr := http.DefaultClient.Do(mustReq(t, http.MethodGet, relaySrv.URL+"/api/v1/agents/"+validUUID+"/patch-jobs", nil))
		if reqErr != nil {
			t.Fatal(reqErr)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected canonical UUID %q allowed (200), got %d", validUUID, resp.StatusCode)
		}
	}

	for _, badHostID := range []string{
		"------------------------------------",
		"000000000000000000000000000000000000",
		"550e8400e29b-41d4-a716-4466554400001",
		"550e8400-e29b-41d4-a716-44665544000g",
		"not-a-uuid",
	} {
		resp, reqErr := http.DefaultClient.Do(mustReq(t, http.MethodGet, relaySrv.URL+"/api/v1/agents/"+badHostID+"/patch-jobs", nil))
		if reqErr != nil {
			t.Fatal(reqErr)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected non-canonical hostID %q rejected with 403, got %d", badHostID, resp.StatusCode)
		}
	}
}
