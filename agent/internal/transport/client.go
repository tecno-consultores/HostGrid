package transport

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/tecno-consultores/HostGrid/agent/internal/collectors"
	"github.com/tecno-consultores/HostGrid/agent/internal/probe"
	"github.com/tecno-consultores/HostGrid/agent/internal/tools"
)

const (
	maxJSONResponseBytes int64 = 16 << 20 // 16 MiB cap for JSON API responses
	maxDrainBodyBytes    int64 = 64 << 10 // 64 KiB cap for draining response tails for keep-alive reuse
)

// SnapshotPayload matches SPEC.md section 4.5 snapshot ingestion payload.
type SnapshotPayload struct {
	HostID           string                    `json:"host_id,omitempty"`
	Hostname         string                    `json:"hostname,omitempty"`
	MachineIDHash    string                    `json:"machine_id_hash,omitempty"`
	Environment      string                    `json:"environment,omitempty"`
	CollectedAt      string                    `json:"collected_at"`
	AgentVersion     string                    `json:"agent_version"`
	ConnectivityMode string                    `json:"connectivity_mode"`
	Probe            probe.ProbeResult         `json:"probe"`
	Packages         []collectors.PackageItem  `json:"packages"`
	Network          collectors.NetworkPayload `json:"network"`
	Services         []collectors.ServiceItem  `json:"services"`
	Sysctl           map[string]string         `json:"sysctl"`
	Repos            collectors.ReposPayload   `json:"repos"`
	Lynis            tools.LynisPayload        `json:"lynis"`
}

// EnrollRequest matches SPEC.md section 4.2.
type EnrollRequest struct {
	EnrollmentToken  string `json:"enrollment_token"`
	Hostname         string `json:"hostname"`
	MachineIDHash    string `json:"machine_id_hash"`
	OSFamily         string `json:"os_family"`
	OSName           string `json:"os_name"`
	OSVersion        string `json:"os_version"`
	KernelVersion    string `json:"kernel_version"`
	Arch             string `json:"arch"`
	InitSystem       string `json:"init_system"`
	ConnectivityMode string `json:"connectivity_mode"`
	Environment      string `json:"environment,omitempty"`
}

// EnrollResponse matches SPEC.md section 4.2.
type EnrollResponse struct {
	HostID               string `json:"host_id"`
	AgentCredential      string `json:"agent_credential"`
	BundleSigningPubKey  string `json:"bundle_signing_pubkey_b64"`
	HeartbeatIntervalSec int    `json:"heartbeat_interval_sec"`
	ScanIntervalSec      int    `json:"scan_interval_sec"`
}

// HeartbeatRequest matches SPEC.md section 4.3.
type HeartbeatRequest struct {
	AgentVersion string `json:"agent_version"`
	LynisVersion string `json:"lynis_version,omitempty"`
	UptimeSec    int64  `json:"uptime_sec"`
	LastScanAt   string `json:"last_scan_at,omitempty"`
	RepoAccessOK *bool  `json:"repo_access_ok,omitempty"`
}

// RotateCredentialResponse represents a rotated agent secret returned by the Control Plane.
type RotateCredentialResponse struct {
	HostID          string `json:"host_id"`
	AgentCredential string `json:"agent_credential"`
	RotatedAt       string `json:"rotated_at"`
}

// PatchJob represents a pull-based dry-run or wave apply job returned by the Control Plane (Phase 3).
type PatchJob struct {
	PlanID            string   `json:"plan_id"`
	Title             string   `json:"title"`
	Mode              string   `json:"mode"`
	WaveNumber        *int     `json:"wave_number,omitempty"`
	Packages          []string `json:"packages"`
	SafeModeEnabled   bool     `json:"safe_mode_enabled"`
	RollbackOnFailure bool     `json:"rollback_on_failure"`
}

// PatchJobResult reports an agent's dry-run or Safe Mode wave execution outcome back to the Control Plane.
type PatchJobResult struct {
	Mode                string   `json:"mode"`
	Status              string   `json:"status"`
	Succeeded           bool     `json:"succeeded"`
	RepoVerified        bool     `json:"repo_verified"`
	PlannedChangesCount int      `json:"planned_changes_count"`
	HealthyAfterPatch   *bool    `json:"healthy_after_patch,omitempty"`
	RolledBack          bool     `json:"rolled_back"`
	RollbackCoverage    string   `json:"rollback_coverage,omitempty"`
	Detail              string   `json:"detail,omitempty"`
	Warnings            []string `json:"warnings,omitempty"`
}

// Client performs outbound-only pull HTTPS/TLS 1.3 communication with the Control Plane or Relay.
type Client struct {
	BaseURL        string
	Credential     string
	AgentVersion   string
	HTTPClient     *http.Client
	DownloadClient *http.Client
}

// ClientOptions configures TLS 1.3, custom CA pinning, optional mTLS client certs, and proxy/relay routing.
type ClientOptions struct {
	ServerURL      string
	Credential     string
	AgentVersion   string
	CACertPath     string
	ClientCertPath string
	ClientKeyPath  string
	ProxyURL       string
	Timeout        time.Duration
}

// NewClient constructs a hardened outbound-only HTTP/HTTPS client enforcing TLS 1.3.
func NewClient(opts ClientOptions) (*Client, error) {
	if err := validateServerURL(opts.ServerURL); err != nil {
		return nil, err
	}
	proxyFunc, err := resolveProxyFunc(opts.ProxyURL)
	if err != nil {
		return nil, err
	}
	tlsCfg, err := buildTLSConfig(opts)
	if err != nil {
		return nil, err
	}
	tr := cloneBaseTransport(proxyFunc, tlsCfg)
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	return &Client{
		BaseURL:      strings.TrimRight(opts.ServerURL, "/"),
		Credential:   opts.Credential,
		AgentVersion: opts.AgentVersion,
		HTTPClient: &http.Client{
			Timeout:       timeout,
			Transport:     tr,
			CheckRedirect: blockRedirects,
		},
		DownloadClient: &http.Client{
			Timeout:       0, // Bounded by caller ctx; never truncates large streaming downloads at 30s
			Transport:     tr,
			CheckRedirect: blockRedirects,
		},
	}, nil
}

func blockRedirects(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

func isPermittedServerScheme(parsed *url.URL) bool {
	if parsed.Scheme == "https" {
		return true
	}
	return parsed.Scheme == "http" && isLoopbackHost(parsed.Hostname())
}

func validateServerURL(raw string) error {
	if hasASCIIControlChar(raw) {
		return errors.New("invalid server URL: control characters are not allowed")
	}
	parsedURL, err := url.Parse(strings.TrimRight(raw, "/"))
	if err != nil || parsedURL.Host == "" {
		return errors.New("invalid server URL")
	}
	if !isPermittedServerScheme(parsedURL) {
		return errors.New("HTTPS is mandatory for non-loopback control plane URLs")
	}
	return nil
}

func resolveProxyFunc(raw string) (func(*http.Request) (*url.URL, error), error) {
	if raw == "" {
		return http.ProxyFromEnvironment, nil
	}
	if hasASCIIControlChar(raw) {
		return nil, errors.New("invalid proxy URL: control characters are not allowed")
	}
	trimmed := strings.Trim(raw, " ")
	if trimmed == "" {
		return http.ProxyFromEnvironment, nil
	}
	parsedProxy, err := parseProxyURL(trimmed)
	if err != nil {
		return nil, err
	}
	return http.ProxyURL(parsedProxy), nil
}

func buildTLSConfig(opts ClientOptions) (*tls.Config, error) {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS13}
	if err := attachCustomCA(tlsCfg, opts.CACertPath); err != nil {
		return nil, err
	}
	if err := attachClientMTLS(tlsCfg, opts.ClientCertPath, opts.ClientKeyPath); err != nil {
		return nil, err
	}
	return tlsCfg, nil
}

func attachCustomCA(tlsCfg *tls.Config, caPath string) error {
	if caPath == "" {
		return nil
	}
	pemBytes, err := os.ReadFile(caPath) // #nosec G304 -- operator-provided CA certificate path
	if err != nil {
		return fmt.Errorf("read CA cert: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return errors.New("failed to parse CA certificate PEM")
	}
	tlsCfg.RootCAs = pool
	return nil
}

func attachClientMTLS(tlsCfg *tls.Config, certPath, keyPath string) error {
	if (certPath == "") != (keyPath == "") {
		return errors.New("both client certificate and private key must be specified for mTLS")
	}
	if certPath == "" {
		return nil
	}
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return fmt.Errorf("load mTLS client certificate: %w", err)
	}
	tlsCfg.Certificates = []tls.Certificate{cert}
	return nil
}

func cloneBaseTransport(
	proxyFunc func(*http.Request) (*url.URL, error),
	tlsCfg *tls.Config,
) *http.Transport {
	var tr *http.Transport
	if base, ok := http.DefaultTransport.(*http.Transport); ok && base != nil {
		tr = base.Clone()
	} else {
		tr = &http.Transport{}
	}
	tr.Proxy = proxyFunc
	tr.TLSClientConfig = tlsCfg
	return tr
}

func hasASCIIControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func parseProxyURL(raw string) (*url.URL, error) {
	parsed, err := url.Parse(raw)
	if err != nil {
		return nil, errors.New("invalid proxy URL: malformed URL syntax")
	}
	if err := validateProxySchemeAndHost(parsed); err != nil {
		return nil, err
	}
	if err := validateProxyPortAndPath(parsed); err != nil {
		return nil, err
	}
	return parsed, nil
}

func hasProxyHost(parsed *url.URL) bool {
	return parsed.Opaque == "" && parsed.Host != "" && parsed.Hostname() != ""
}

func validateProxySchemeAndHost(parsed *url.URL) error {
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return errors.New("unsupported proxy URL scheme (must be http or https)")
	}
	if !hasProxyHost(parsed) {
		return errors.New("invalid proxy URL: host is required")
	}
	return nil
}

func validateProxyPort(portStr string) error {
	if portStr == "" {
		return nil
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return errors.New("invalid proxy URL: port must be between 1 and 65535")
	}
	return nil
}

func hasExtraProxyComponents(parsed *url.URL) bool {
	hasPath := parsed.Path != "" && parsed.Path != "/"
	return hasPath || parsed.RawQuery != "" || parsed.Fragment != ""
}

func validateProxyPortAndPath(parsed *url.URL) error {
	if err := validateProxyPort(parsed.Port()); err != nil {
		return err
	}
	if hasExtraProxyComponents(parsed) {
		return errors.New("invalid proxy URL: path, query, and fragment are not supported")
	}
	return nil
}

func isLoopbackHost(host string) bool {
	return host == "127.0.0.1" || host == "localhost" || host == "::1"
}

func (c *Client) buildJSONRequest(
	ctx context.Context,
	method, path string,
	reqBody any,
	withAuth bool,
	idempotencyKey string,
) (*http.Request, error) {
	var bodyReader io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return nil, err
		}
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, bodyReader)
	if err != nil {
		return nil, err
	}
	c.setCommonHeaders(req, reqBody != nil, withAuth, idempotencyKey)
	return req, nil
}

func (c *Client) setCommonHeaders(req *http.Request, hasBody, withAuth bool, idempotencyKey string) {
	req.Header.Set("User-Agent", "hostgrid-agent/"+c.AgentVersion)
	req.Header.Set("X-HostGrid-Protocol-Version", "1")
	if hasBody {
		req.Header.Set("Content-Type", "application/json")
	}
	if withAuth && c.Credential != "" {
		req.Header.Set("Authorization", "Bearer "+c.Credential)
	}
	if idempotencyKey != "" {
		req.Header.Set("Idempotency-Key", idempotencyKey)
	}
}

func decodeJSONResponse(resp *http.Response, respBody any) error {
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		errPayload, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("server returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(errPayload)))
	}
	if respBody == nil {
		return nil
	}
	return json.NewDecoder(io.LimitReader(resp.Body, maxJSONResponseBytes)).Decode(respBody)
}

func drainResponseBody(body io.Reader) {
	_, _ = io.Copy(io.Discard, io.LimitReader(body, maxDrainBodyBytes))
}

func (c *Client) doJSON(
	ctx context.Context,
	method, path string,
	reqBody any,
	respBody any,
	withAuth bool,
	idempotencyKey string,
) error {
	req, err := c.buildJSONRequest(ctx, method, path, reqBody, withAuth, idempotencyKey)
	if err != nil {
		return err
	}
	resp, err := c.HTTPClient.Do(req) // #nosec G704 -- BaseURL is validated by validateServerURL (TLS 1.3 enforced)
	if err != nil {
		return err
	}
	defer func() {
		drainResponseBody(resp.Body)
		_ = resp.Body.Close()
	}()
	return decodeJSONResponse(resp, respBody)
}

// Enroll registers the agent using a one-time enrollment token.
func (c *Client) Enroll(ctx context.Context, req EnrollRequest) (*EnrollResponse, error) {
	var out EnrollResponse
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/enrollments/register", req, &out, false, ""); err != nil {
		return nil, err
	}
	return &out, nil
}

// Heartbeat reports agent liveness to the Control Plane.
func (c *Client) Heartbeat(ctx context.Context, hostID string, req HeartbeatRequest) error {
	return c.doJSON(ctx, http.MethodPost, "/api/v1/agents/"+url.PathEscape(hostID)+"/heartbeat", req, nil, true, "")
}

// RotateCredential requests a new Bearer credential for this enrolled host and invalidates the old one.
func (c *Client) RotateCredential(ctx context.Context, hostID string) (*RotateCredentialResponse, error) {
	var out RotateCredentialResponse
	path := "/api/v1/agents/" + url.PathEscape(hostID) + "/rotate-credential"
	if err := c.doJSON(ctx, http.MethodPost, path, nil, &out, true, ""); err != nil {
		return nil, err
	}
	return &out, nil
}

// FetchPatchJobs pulls pending governed dry-run or active-wave apply jobs for this host.
func (c *Client) FetchPatchJobs(ctx context.Context, hostID string) ([]PatchJob, error) {
	var jobs []PatchJob
	path := "/api/v1/agents/" + url.PathEscape(hostID) + "/patch-jobs"
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &jobs, true, ""); err != nil {
		return nil, err
	}
	return jobs, nil
}

// ReportPatchJobResult posts a dry-run or wave execution outcome back to the Control Plane.
func (c *Client) ReportPatchJobResult(ctx context.Context, hostID, planID string, res PatchJobResult) error {
	path := "/api/v1/agents/" + url.PathEscape(hostID) + "/patch-jobs/" + url.PathEscape(planID) + "/result"
	return c.doJSON(ctx, http.MethodPost, path, res, nil, true, "")
}

// SendSnapshot pushes a collected snapshot to /api/v1/snapshots with an Idempotency-Key header.
func (c *Client) SendSnapshot(ctx context.Context, snap SnapshotPayload) error {
	return c.doJSON(ctx, http.MethodPost, "/api/v1/snapshots", snap, nil, true, newUUIDv4())
}

// FetchToolManifest retrieves a signed tool bundle manifest (e.g., lynis/latest).
func (c *Client) FetchToolManifest(ctx context.Context, tool, version string) (*tools.ToolManifest, error) {
	var out tools.ToolManifest
	path := fmt.Sprintf("/api/v1/bundles/%s/%s/manifest", url.PathEscape(tool), url.PathEscape(version))
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &out, true, ""); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) streamingClient() *http.Client {
	if c.DownloadClient != nil {
		return c.DownloadClient
	}
	return c.HTTPClient
}

var disallowedBundlePathSubstrings = []string{
	"..",
	"://",
	"\\",
	"%2e",
	"%2f",
	"%5c",
}

func hasDisallowedBundlePathSequence(downloadPath string) bool {
	lower := strings.ToLower(downloadPath)
	for _, seq := range disallowedBundlePathSubstrings {
		if strings.Contains(lower, seq) {
			return true
		}
	}
	return false
}

func isAllowedBundleDownloadPath(downloadPath string) bool {
	if !strings.HasPrefix(downloadPath, "/api/v1/bundles/") {
		return false
	}
	return !hasASCIIControlChar(downloadPath) && !hasDisallowedBundlePathSequence(downloadPath)
}

// DownloadToolStream opens an authenticated stream for downloading a tool tarball without a 30s cutoff.
func (c *Client) DownloadToolStream(ctx context.Context, downloadPath string) (io.ReadCloser, error) {
	if !isAllowedBundleDownloadPath(downloadPath) {
		return nil, fmt.Errorf("disallowed tool bundle download path %q", downloadPath)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+downloadPath, nil)
	if err != nil {
		return nil, err
	}
	c.setCommonHeaders(req, false, true, "")
	resp, err := c.streamingClient().Do(req) // #nosec G704 -- BaseURL and relative /api/v1/bundles/ path validated above
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		drainResponseBody(resp.Body)
		_ = resp.Body.Close()
		return nil, fmt.Errorf("bundle download failed with HTTP %d", resp.StatusCode)
	}
	return resp.Body, nil
}
