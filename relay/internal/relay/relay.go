// Package relay implements the HostGrid DMZ Relay Node (ARCHITECTURE.md section 3.2).
// It forwards strictly allow-listed agent protocol requests to the Control Plane without mutating
// payloads and caches signed tool bundles (manifests + tarballs) while NEVER holding any Ed25519
// private signing key.
package relay

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultMaxForwardBytes caps forwarded agent request bodies (32 MiB).
	DefaultMaxForwardBytes int64 = 32 * 1024 * 1024
	// DefaultMaxBundleBytes caps cached tool bundle downloads (50 MiB).
	DefaultMaxBundleBytes int64 = 50 * 1024 * 1024
	// DefaultMaxCacheBytes caps total disk usage of the relay bundle cache (512 MiB).
	DefaultMaxCacheBytes int64 = 512 * 1024 * 1024
	// DefaultAuthCacheTTL caps how long an upstream-verified Bearer token hash remains cached.
	DefaultAuthCacheTTL      = 30 * time.Second
	coalescedUpstreamTimeout = 2 * time.Minute
	forwardWriteTimeout      = 60 * time.Second
	bundleWriteTimeout       = 5 * time.Minute
	maxAuthCacheEntries      = 4096
)

var (
	toolNameRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	toolVersionRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,31}$`)
	toolArchRe    = regexp.MustCompile(`^(noarch|amd64|arm64|386)$`)
	hostIDRe      = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	planIDRe      = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$`)
	sha256HexRe   = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Options configures the DMZ Relay reverse proxy and bundle cache.
// Notice there is intentionally NO signing key field: the Relay never possesses Ed25519 private keys.
type Options struct {
	UpstreamURL    string
	CacheDir       string
	CACertPath     string
	ClientCertPath string
	ClientKeyPath  string
	Timeout        time.Duration
	MaxForwardSize int64
	MaxBundleSize  int64
	MaxCacheBytes  int64
	AuthCacheTTL   time.Duration
}

// Handler implements http.Handler for the HostGrid DMZ Relay Node.
type Handler struct {
	upstream       *url.URL
	client         *http.Client
	downloadClient *http.Client
	cacheDir       string
	maxForwardSize int64
	maxBundleSize  int64
	maxCacheBytes  int64
	authCacheTTL   time.Duration
	mu             sync.RWMutex
	pinnedCache    map[string]int
	authMu         sync.RWMutex
	authCache      map[string]time.Time
	flights        flightGroup
}

func blockRedirects(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

// NewHandler constructs a hardened DMZ Relay HTTP handler enforcing TLS 1.3 upstream.
func NewHandler(opts Options) (*Handler, error) {
	parsed, err := parseAndValidateUpstream(opts.UpstreamURL)
	if err != nil {
		return nil, err
	}
	tlsCfg, err := buildUpstreamTLSConfig(opts)
	if err != nil {
		return nil, err
	}
	if err := ensureCacheDir(opts.CacheDir); err != nil {
		return nil, err
	}
	tr := cloneRelayTransport(tlsCfg)
	timeout := defaultDuration(opts.Timeout, 30*time.Second)
	return &Handler{
		upstream:       parsed,
		client:         &http.Client{Timeout: timeout, Transport: tr, CheckRedirect: blockRedirects},
		downloadClient: &http.Client{Timeout: 0, Transport: tr, CheckRedirect: blockRedirects},
		cacheDir:       opts.CacheDir,
		maxForwardSize: defaultInt64(opts.MaxForwardSize, DefaultMaxForwardBytes),
		maxBundleSize:  defaultInt64(opts.MaxBundleSize, DefaultMaxBundleBytes),
		maxCacheBytes:  defaultInt64(opts.MaxCacheBytes, DefaultMaxCacheBytes),
		authCacheTTL:   defaultDuration(opts.AuthCacheTTL, DefaultAuthCacheTTL),
		pinnedCache:    make(map[string]int),
		authCache:      make(map[string]time.Time),
	}, nil
}

func isPermittedUpstreamScheme(parsed *url.URL) bool {
	if parsed.Scheme == "https" {
		return true
	}
	return parsed.Scheme == "http" && isLoopbackHost(parsed.Hostname())
}

func validateRawUpstream(raw string) error {
	if strings.TrimSpace(raw) == "" {
		return errors.New("upstream URL is required")
	}
	if hasControlBytes(raw) {
		return errors.New("invalid upstream URL: control characters are not allowed")
	}
	return nil
}

func checkParsedUpstream(parsed *url.URL, parseErr error) error {
	if parseErr != nil || parsed.Host == "" {
		return errors.New("invalid upstream URL")
	}
	if !isPermittedUpstreamScheme(parsed) {
		return errors.New("HTTPS is mandatory for non-loopback Control Plane upstream URLs")
	}
	return nil
}

func parseAndValidateUpstream(raw string) (*url.URL, error) {
	if err := validateRawUpstream(raw); err != nil {
		return nil, err
	}
	parsed, err := url.Parse(strings.TrimRight(raw, "/"))
	if err := checkParsedUpstream(parsed, err); err != nil {
		return nil, err
	}
	return parsed, nil
}

func buildUpstreamTLSConfig(opts Options) (*tls.Config, error) {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS13}
	if err := loadUpstreamCA(tlsCfg, opts.CACertPath); err != nil {
		return nil, err
	}
	if err := loadUpstreamClientCert(tlsCfg, opts.ClientCertPath, opts.ClientKeyPath); err != nil {
		return nil, err
	}
	return tlsCfg, nil
}

func loadUpstreamCA(tlsCfg *tls.Config, caPath string) error {
	if caPath == "" {
		return nil
	}
	pemBytes, err := os.ReadFile(caPath) // #nosec G304 -- operator-configured upstream CA path
	if err != nil {
		return fmt.Errorf("read upstream CA cert: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return errors.New("failed to parse upstream CA PEM")
	}
	tlsCfg.RootCAs = pool
	return nil
}

func loadUpstreamClientCert(tlsCfg *tls.Config, certPath, keyPath string) error {
	if (certPath == "") != (keyPath == "") {
		return errors.New("both upstream client cert and key are required for mTLS")
	}
	if certPath == "" {
		return nil
	}
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return fmt.Errorf("load upstream mTLS keypair: %w", err)
	}
	tlsCfg.Certificates = []tls.Certificate{cert}
	return nil
}

func ensureCacheDir(dir string) error {
	if dir == "" {
		return nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create relay cache dir: %w", err)
	}
	return nil
}

func cloneRelayTransport(tlsCfg *tls.Config) *http.Transport {
	var tr *http.Transport
	if base, ok := http.DefaultTransport.(*http.Transport); ok && base != nil {
		tr = base.Clone()
	} else {
		tr = &http.Transport{}
	}
	tr.TLSClientConfig = tlsCfg
	return tr
}

func defaultDuration(v, fallback time.Duration) time.Duration {
	if v > 0 {
		return v
	}
	return fallback
}

func defaultInt64(v, fallback int64) int64 {
	if v > 0 {
		return v
	}
	return fallback
}

func isLoopbackHost(host string) bool {
	return host == "127.0.0.1" || host == "localhost" || host == "::1"
}

func hasUnsafePath(p string) bool {
	if strings.Contains(p, "..") || strings.Contains(p, "//") || strings.Contains(p, `\`) {
		return true
	}
	return hasControlBytes(p)
}

func hasControlBytes(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func extractBearerToken(headerVal string) (string, bool) {
	if !strings.HasPrefix(headerVal, "Bearer ") {
		return "", false
	}
	tok := strings.TrimSpace(strings.TrimPrefix(headerVal, "Bearer "))
	return tok, tok != ""
}

func authTokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func (h *Handler) isAuthVerified(token string) bool {
	key := authTokenHash(token)
	h.authMu.RLock()
	exp, ok := h.authCache[key]
	h.authMu.RUnlock()
	if !ok {
		return false
	}
	if time.Now().After(exp) {
		h.revokeAuthHash(key)
		return false
	}
	return true
}

func (h *Handler) markAuthVerified(token string) {
	key := authTokenHash(token)
	now := time.Now()
	h.authMu.Lock()
	defer h.authMu.Unlock()
	if len(h.authCache) >= maxAuthCacheEntries {
		h.pruneAuthCacheLocked(now)
	}
	h.authCache[key] = now.Add(h.authCacheTTL)
}

func (h *Handler) pruneAuthCacheLocked(now time.Time) {
	for k, exp := range h.authCache {
		if now.After(exp) {
			delete(h.authCache, k)
		}
	}
	if len(h.authCache) >= maxAuthCacheEntries {
		h.authCache = make(map[string]time.Time)
	}
}

func (h *Handler) revokeAuth(token string) {
	h.revokeAuthHash(authTokenHash(token))
}

func (h *Handler) revokeAuthHash(key string) {
	h.authMu.Lock()
	delete(h.authCache, key)
	h.authMu.Unlock()
}

// ServeHTTP enforces strict agent-only route allow-listing, bundle caching, and transparent forwarding.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if hasUnsafePath(r.URL.Path) || hasUnsafePath(r.URL.RawPath) {
		writeProblem(w, r, http.StatusForbidden, "Forbidden", "Path traversal or malformed path is not allowed.")
		return
	}
	if r.Method == http.MethodGet && r.URL.Path == "/healthz" {
		writeHealthz(w)
		return
	}
	h.dispatchAgentRoute(w, r)
}

func writeHealthz(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"status":"ok","role":"relay"}`))
}

func (h *Handler) dispatchAgentRoute(w http.ResponseWriter, r *http.Request) {
	if tool, ver, action, ok := parseBundleRoute(r.URL.Path); ok && r.Method == http.MethodGet {
		h.handleBundleRequest(w, r, tool, ver, action)
		return
	}
	if isAllowedForwardRoute(r.Method, r.URL.Path) {
		h.forwardRequest(w, r)
		return
	}
	writeProblem(w, r, http.StatusForbidden, "Forbidden", "Endpoint is not permitted on DMZ Relay (agent protocol endpoints only).")
}

func parseBundleRoute(path string) (tool, version, action string, ok bool) {
	trimmed := strings.TrimPrefix(path, "/api/v1/bundles/")
	parts := strings.Split(trimmed, "/")
	if trimmed == path || len(parts) != 3 {
		return "", "", "", false
	}
	tool, version, action = parts[0], parts[1], parts[2]
	if !isValidBundleRouteParts(tool, version, action) {
		return "", "", "", false
	}
	return tool, version, action, true
}

func isValidBundleRouteParts(tool, version, action string) bool {
	validAction := action == "manifest" || action == "download"
	return validAction && toolNameRe.MatchString(tool) && toolVersionRe.MatchString(version)
}

func isAllowedForwardRoute(method, path string) bool {
	if method == http.MethodPost && (path == "/api/v1/enrollments/register" || path == "/api/v1/snapshots") {
		return true
	}
	return isAllowedAgentSubroute(method, path)
}

func isAllowedAgentSubroute(method, path string) bool {
	trimmed := strings.TrimPrefix(path, "/api/v1/agents/")
	if trimmed == path {
		return false
	}
	parts := strings.Split(trimmed, "/")
	if len(parts) < 2 || !hostIDRe.MatchString(parts[0]) {
		return false
	}
	return isAllowedAgentAction(method, parts[1:])
}

func isPatchResultAction(method string, tail []string) bool {
	if len(tail) != 3 || method != http.MethodPost {
		return false
	}
	return tail[0] == "patch-jobs" && planIDRe.MatchString(tail[1]) && tail[2] == "result"
}

func isAllowedAgentAction(method string, tail []string) bool {
	if len(tail) == 1 {
		return isSingleSegmentAgentAction(method, tail[0])
	}
	return isPatchResultAction(method, tail)
}

func isSingleSegmentAgentAction(method, action string) bool {
	if method == http.MethodGet {
		return action == "patch-jobs"
	}
	return method == http.MethodPost && (action == "heartbeat" || action == "rotate-credential")
}

func parseArchQuery(r *http.Request) (string, string) {
	archParams := r.URL.Query()["arch"]
	if len(archParams) > 1 {
		return "", "Duplicate arch query parameters are not permitted."
	}
	if len(archParams) == 0 {
		return "", ""
	}
	arch := strings.TrimSpace(archParams[0])
	if arch != "" && !toolArchRe.MatchString(arch) {
		return "", "Invalid arch query parameter."
	}
	return arch, ""
}

func buildBundleCacheKey(tool, version, arch, action string) string {
	if arch != "" {
		return fmt.Sprintf("%s__%s__%s.%s", tool, version, arch, action)
	}
	return fmt.Sprintf("%s__%s.%s", tool, version, action)
}

func setHandlerWriteDeadline(w http.ResponseWriter, d time.Duration) {
	if d <= 0 {
		return
	}
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(d))
}

func (h *Handler) forwardWriteDeadline() time.Duration {
	if h.client != nil && h.client.Timeout > 0 {
		if d := h.client.Timeout + 30*time.Second; d > forwardWriteTimeout {
			return d
		}
	}
	return forwardWriteTimeout
}

func (h *Handler) handleBundleRequest(w http.ResponseWriter, r *http.Request, tool, version, action string) {
	setHandlerWriteDeadline(w, bundleWriteTimeout)
	token, hasToken := extractBearerToken(r.Header.Get("Authorization"))
	if !hasToken {
		writeProblem(w, r, http.StatusUnauthorized, "Unauthorized", "Missing or empty agent Bearer token.")
		return
	}
	arch, badArch := parseArchQuery(r)
	if badArch != "" {
		writeProblem(w, r, http.StatusBadRequest, "Bad Request", badArch)
		return
	}
	h.serveOrFetchBundle(w, r, token, tool, version, arch, action)
}

type bundleFetchParams struct {
	token     string
	arch      string
	action    string
	cacheKey  string
	cachePath string
	shaPath   string
	cacheable bool
}

func (h *Handler) serveOrFetchBundle(
	w http.ResponseWriter,
	r *http.Request,
	token, tool, version, arch, action string,
) {
	cacheable := h.cacheDir != "" && version != "latest"
	cacheKey := buildBundleCacheKey(tool, version, arch, action)
	cachePath := filepath.Join(h.cacheDir, cacheKey)
	shaPath := cachePath + ".sha256"

	if cacheable && h.isAuthVerified(token) && h.tryServeCachedBundle(w, r, action, cacheKey, cachePath, shaPath) {
		return
	}
	h.fetchAndServeUpstreamBundle(w, r, bundleFetchParams{
		token:     token,
		arch:      arch,
		action:    action,
		cacheKey:  cacheKey,
		cachePath: cachePath,
		shaPath:   shaPath,
		cacheable: cacheable,
	})
}

func (h *Handler) tryServeCachedBundle(
	w http.ResponseWriter,
	r *http.Request,
	action, cacheKey, cachePath, shaPath string,
) bool {
	f, info, digest, hit := h.openVerifiedCachedFile(cachePath, shaPath)
	if !hit {
		return false
	}
	defer func() { _ = f.Close() }()
	serveBundleStream(w, r, action, cacheKey, digest, "HIT", f, info.ModTime())
	return true
}

func (h *Handler) pinCacheBase(baseName string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.pinnedCache == nil {
		h.pinnedCache = make(map[string]int)
	}
	h.pinnedCache[baseName]++
}

func (h *Handler) unpinCacheBase(baseName string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.pinnedCache[baseName] <= 1 {
		delete(h.pinnedCache, baseName)
		h.evictCacheToQuotaLocked(baseName)
		return
	}
	h.pinnedCache[baseName]--
}

func shouldRetryPoisonedFlight(isFollower, isVerifiedFlight bool, statusCode int) bool {
	return isFollower && isVerifiedFlight && isAuthFailureStatus(statusCode)
}

func (h *Handler) fetchAndServeUpstreamBundle(w http.ResponseWriter, r *http.Request, p bundleFetchParams) {
	if p.cacheable {
		h.pinCacheBase(p.cacheKey)
		defer h.unpinCacheBase(p.cacheKey)
	}
	res, waitErr := h.resolveUpstreamBundleFetch(r, p)
	if waitErr != nil {
		writeProblem(w, r, http.StatusGatewayTimeout, "Gateway Timeout", "Request canceled while waiting for upstream bundle.")
		return
	}
	h.writeBundleFetchResult(w, r, p.action, p.cacheKey, res)
}

func (h *Handler) resolveUpstreamBundleFetch(r *http.Request, p bundleFetchParams) (bundleFetchResult, error) {
	if !p.cacheable {
		return h.executeUpstreamBundleFetch(r.Context(), r, p, false), nil
	}
	flightKey, isVerifiedFlight := h.buildFlightKey(p.token, p.cacheKey)
	res, isFollower, err := h.flights.Do(r.Context(), flightKey, func() bundleFetchResult {
		return h.executeCoalescedBundleFetch(r, p)
	})
	if err != nil {
		return bundleFetchResult{}, err
	}
	if shouldRetryPoisonedFlight(isFollower, isVerifiedFlight, res.statusCode) {
		return h.executeUpstreamBundleFetch(r.Context(), r, p, true), nil
	}
	return res, nil
}

func (h *Handler) executeCoalescedBundleFetch(r *http.Request, p bundleFetchParams) bundleFetchResult {
	upCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), coalescedUpstreamTimeout)
	defer cancel()
	return h.executeUpstreamBundleFetch(upCtx, r, p, true)
}

func (h *Handler) buildFlightKey(token, cacheKey string) (string, bool) {
	if h.isAuthVerified(token) {
		return "verified|" + cacheKey, true
	}
	return authTokenHash(token) + "|" + cacheKey, false
}

func (h *Handler) executeUpstreamBundleFetch(
	upCtx context.Context,
	r *http.Request,
	p bundleFetchParams,
	cacheable bool,
) bundleFetchResult {
	resp, err := h.doUpstreamBundleRequest(upCtx, r, p.arch)
	if err != nil {
		return bundleFetchResult{statusCode: http.StatusBadGateway, problemText: err.Error()}
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return h.handleNonOKBundleResponse(p.token, resp)
	}
	h.markAuthVerified(p.token)
	return h.streamAndValidateBundle(resp, p.action, p.cachePath, p.shaPath, cacheable)
}

func (h *Handler) doUpstreamBundleRequest(upCtx context.Context, r *http.Request, arch string) (*http.Response, error) {
	upstreamTarget := h.upstream.String() + r.URL.Path
	if arch != "" {
		upstreamTarget += "?arch=" + url.QueryEscape(arch)
	}
	upReq, err := http.NewRequestWithContext(upCtx, http.MethodGet, upstreamTarget, nil) // #nosec G704 -- pinned operator upstream + strictly allowlisted bundle route
	if err != nil {
		return nil, errors.New("failed to build upstream bundle request")
	}
	copyAgentHeaders(upReq.Header, r.Header)
	resp, err := h.downloadClient.Do(upReq) // #nosec G704 -- upstream validated by parseAndValidateUpstream
	if err != nil {
		return nil, errors.New("upstream Control Plane unreachable")
	}
	return resp, nil
}

func (h *Handler) handleNonOKBundleResponse(token string, resp *http.Response) bundleFetchResult {
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		h.revokeAuth(token)
	}
	errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	return bundleFetchResult{
		statusCode: resp.StatusCode,
		headers:    resp.Header.Clone(),
		errorBody:  errBody,
	}
}

func (h *Handler) streamAndValidateBundle(
	resp *http.Response,
	action, cachePath, shaPath string,
	cacheable bool,
) bundleFetchResult {
	tmpPath, actualSHA, err := streamBodyToTempFile(h.cacheDir, resp.Body, h.maxBundleSize)
	if err != nil {
		return bundleFetchResult{statusCode: http.StatusBadGateway, problemText: err.Error()}
	}
	if errMsg := validateBundleDigestHeader(action, resp.Header.Get("X-HostGrid-SHA256"), actualSHA); errMsg != "" {
		_ = os.Remove(tmpPath)
		return bundleFetchResult{statusCode: http.StatusBadGateway, problemText: errMsg}
	}
	return h.finalizeFetchedBundle(tmpPath, cachePath, shaPath, actualSHA, cacheable)
}

func validateBundleDigestHeader(action, rawExpected, actualSHA string) string {
	if action != "download" {
		return ""
	}
	expected := strings.ToLower(strings.TrimSpace(rawExpected))
	if !sha256HexRe.MatchString(expected) {
		return "Upstream bundle missing or invalid X-HostGrid-SHA256 header."
	}
	if expected != actualSHA {
		return "Upstream bundle SHA-256 mismatch."
	}
	return ""
}

func (h *Handler) finalizeFetchedBundle(
	tmpPath, cachePath, shaPath, actualSHA string,
	cacheable bool,
) bundleFetchResult {
	if !cacheable {
		return bundleFetchResult{statusCode: http.StatusOK, digest: actualSHA, tempPath: tmpPath}
	}
	if err := h.commitStreamedBundle(tmpPath, cachePath, shaPath, actualSHA); err != nil {
		_ = os.Remove(tmpPath)
		return bundleFetchResult{statusCode: http.StatusBadGateway, problemText: "Failed committing bundle to relay cache."}
	}
	return bundleFetchResult{statusCode: http.StatusOK, digest: actualSHA, cachePath: cachePath}
}

func (h *Handler) writeBundleFetchResult(
	w http.ResponseWriter,
	r *http.Request,
	action, cacheKey string,
	res bundleFetchResult,
) {
	if res.problemText != "" {
		writeProblem(w, r, res.statusCode, "Bad Gateway", res.problemText)
		return
	}
	if res.statusCode != http.StatusOK {
		copyResponseHeaders(w.Header(), res.headers)
		w.WriteHeader(res.statusCode)
		_, _ = w.Write(res.errorBody)
		return
	}
	h.streamBundleFileResult(w, r, action, cacheKey, res)
}

func (h *Handler) openFetchedBundleFile(res bundleFetchResult) (*os.File, error) {
	if res.cachePath != "" {
		h.mu.RLock()
		defer h.mu.RUnlock()
		return os.Open(res.cachePath) // #nosec G304 -- path created inside validated cacheDir
	}
	return os.Open(res.tempPath) // #nosec G304 -- path created inside validated TempDir
}

func (h *Handler) streamBundleFileResult(
	w http.ResponseWriter,
	r *http.Request,
	action, cacheKey string,
	res bundleFetchResult,
) {
	if res.cachePath == "" && res.tempPath != "" {
		defer func() { _ = os.Remove(res.tempPath) }()
	}
	f, err := h.openFetchedBundleFile(res)
	if err != nil {
		writeProblem(w, r, http.StatusBadGateway, "Bad Gateway", "Cached bundle unavailable.")
		return
	}
	defer func() { _ = f.Close() }()
	info, _ := f.Stat()
	serveBundleStream(w, r, action, cacheKey, res.digest, "MISS", f, safeModTime(info))
}

func safeModTime(info os.FileInfo) time.Time {
	if info != nil {
		return info.ModTime()
	}
	return time.Now()
}

func (h *Handler) readForwardPayload(r *http.Request) (io.Reader, int, string) {
	if r.Body == nil {
		return nil, 0, ""
	}
	defer func() { _ = r.Body.Close() }()
	payload, err := io.ReadAll(io.LimitReader(r.Body, h.maxForwardSize+1))
	if err != nil {
		return nil, http.StatusBadRequest, "Failed reading request payload."
	}
	if int64(len(payload)) > h.maxForwardSize {
		return nil, http.StatusRequestEntityTooLarge, "Request exceeds relay forward limit."
	}
	if len(payload) == 0 {
		return nil, 0, ""
	}
	return bytes.NewReader(payload), 0, ""
}

func (h *Handler) forwardRequest(w http.ResponseWriter, r *http.Request) {
	setHandlerWriteDeadline(w, h.forwardWriteDeadline())
	bodyReader, errStatus, errMsg := h.readForwardPayload(r)
	if errStatus != 0 {
		writeProblem(w, r, errStatus, http.StatusText(errStatus), errMsg)
		return
	}
	upReq, err := h.buildForwardRequest(r, bodyReader)
	if err != nil {
		writeProblem(w, r, http.StatusBadGateway, "Bad Gateway", "Failed building upstream request.")
		return
	}
	h.executeForwardRequest(w, r, upReq)
}

func (h *Handler) buildForwardRequest(r *http.Request, bodyReader io.Reader) (*http.Request, error) {
	target := h.upstream.String() + r.URL.Path
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}
	upReq, err := http.NewRequestWithContext(r.Context(), r.Method, target, bodyReader) // #nosec G704 -- pinned operator upstream + strictly allowlisted agent route
	if err != nil {
		return nil, err
	}
	copyAgentHeaders(upReq.Header, r.Header)
	if ct := r.Header.Get("Content-Type"); ct != "" {
		upReq.Header.Set("Content-Type", ct)
	}
	return upReq, nil
}

func (h *Handler) executeForwardRequest(w http.ResponseWriter, r *http.Request, upReq *http.Request) {
	resp, err := h.client.Do(upReq) // #nosec G704 -- upstream validated by parseAndValidateUpstream
	if err != nil {
		writeProblem(w, r, http.StatusBadGateway, "Bad Gateway", "Upstream Control Plane unreachable.")
		return
	}
	defer func() { _ = resp.Body.Close() }()

	h.updateAuthCacheFromForward(r, resp.StatusCode)
	copyResponseHeaders(w.Header(), resp.Header)
	w.Header().Set("X-HostGrid-Relay", "1")
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, io.LimitReader(resp.Body, h.maxForwardSize))
}

func isAuthFailureStatus(statusCode int) bool {
	return statusCode == http.StatusUnauthorized || statusCode == http.StatusForbidden
}

func (h *Handler) updateAuthCacheFromForward(r *http.Request, statusCode int) {
	tok, ok := extractBearerToken(r.Header.Get("Authorization"))
	if !ok {
		return
	}
	if statusCode >= 200 && statusCode < 300 {
		h.recordSuccessfulForwardAuth(r, tok)
		return
	}
	if isAuthFailureStatus(statusCode) {
		h.revokeAuth(tok)
	}
}

func (h *Handler) recordSuccessfulForwardAuth(r *http.Request, tok string) {
	if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/rotate-credential") {
		h.revokeAuth(tok)
		return
	}
	h.markAuthVerified(tok)
}

func copyAgentHeaders(dst, src http.Header) {
	for _, key := range []string{"Authorization", "Idempotency-Key", "User-Agent", "X-HostGrid-Protocol-Version", "X-Request-ID"} {
		if val := src.Get(key); val != "" {
			dst.Set(key, val)
		}
	}
}

func copyResponseHeaders(dst, src http.Header) {
	for _, key := range []string{"Content-Type", "X-HostGrid-SHA256", "Content-Disposition"} {
		if val := src.Get(key); val != "" {
			dst.Set(key, val)
		}
	}
}

func resolveTraceID(r *http.Request) string {
	if r != nil {
		if existing := strings.TrimSpace(r.Header.Get("X-Request-ID")); existing != "" && !hasControlBytes(existing) {
			return existing
		}
	}
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func writeProblem(w http.ResponseWriter, r *http.Request, status int, title, detail string) {
	instance := ""
	if r != nil && r.URL != nil {
		instance = r.URL.Path
	}
	traceID := resolveTraceID(r)
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("X-Request-ID", traceID)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"type":     "urn:hostgrid:error:relay",
		"title":    title,
		"status":   status,
		"detail":   detail,
		"instance": instance,
		"trace_id": traceID,
	})
}
