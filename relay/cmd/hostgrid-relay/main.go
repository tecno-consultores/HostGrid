package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"math"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/tecno-consultores/HostGrid/relay/internal/relay"
)

var version = "0.3.2"

const (
	maxRelayHeaderBytes       = 1 << 20 // 1 MiB
	bytesPerMiB         int64 = 1024 * 1024
	defaultMaxCacheMB   int64 = 512
	defaultMaxForwardMB int64 = 32
	defaultMaxBundleMB  int64 = 50
	defaultUpstreamTO         = 30 * time.Second
	maxSafeCacheMB      int64 = math.MaxInt64 / bytesPerMiB
	relayWriteTimeout         = 5 * time.Minute
)

type relayConfig struct {
	listenAddr         string
	upstreamURL        string
	cacheDir           string
	tlsCert            string
	tlsKey             string
	clientCA           string
	upstreamCA         string
	upstreamClientCert string
	upstreamClientKey  string
	allowInsecureHTTP  bool
	maxCacheMB         int64
	maxCacheBytes      int64
	authCacheTTL       time.Duration
	upstreamTimeout    time.Duration
	maxForwardMB       int64
	maxBundleMB        int64
}

func envOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func envBool(key string, fallback bool) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	if v == "" {
		return fallback
	}
	return v == "1" || v == "true" || v == "yes"
}

func isLoopbackListenAddr(listenAddr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(listenAddr))
	if err != nil {
		return false
	}
	return host == "127.0.0.1" || host == "localhost" || host == "::1"
}

func validateTLSConfigFlags(cfg relayConfig) (bool, error) {
	if (cfg.tlsCert == "") != (cfg.tlsKey == "") {
		return false, errors.New("both --tls-cert and --tls-key must be provided together")
	}
	if cfg.clientCA != "" && cfg.tlsCert == "" {
		return false, errors.New("--client-ca requires --tls-cert and --tls-key to enforce mTLS")
	}
	if cfg.tlsCert != "" {
		return true, nil
	}
	return false, validateInsecureFallback(cfg)
}

func validateInsecureFallback(cfg relayConfig) error {
	if !cfg.allowInsecureHTTP {
		return errors.New("inbound TLS 1.3 (--tls-cert and --tls-key) is mandatory; use --allow-insecure-http on loopback only for dev")
	}
	if !isLoopbackListenAddr(cfg.listenAddr) {
		return errors.New("--allow-insecure-http is only permitted on loopback addresses (127.0.0.1, ::1, localhost)")
	}
	return nil
}

func buildInboundTLSConfig(clientCAPath string) (*tls.Config, error) {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS13}
	if clientCAPath == "" {
		return tlsCfg, nil
	}
	pemBytes, err := os.ReadFile(clientCAPath) // #nosec G304 -- operator-configured mTLS client CA path
	if err != nil {
		return nil, fmt.Errorf("read client CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, errors.New("failed to parse client CA PEM")
	}
	tlsCfg.ClientCAs = pool
	tlsCfg.ClientAuth = tls.RequireAndVerifyClientCert
	return tlsCfg, nil
}

func mibToBytes(name string, mb int64) (int64, error) {
	if mb <= 0 {
		return 0, fmt.Errorf("%s must be > 0", name)
	}
	if mb > maxSafeCacheMB {
		return 0, fmt.Errorf("%s %d overflows int64 bytes", name, mb)
	}
	return mb * bytesPerMiB, nil
}

func optionalMiBToBytes(name string, mb int64) (int64, error) {
	if mb == 0 {
		return 0, nil
	}
	return mibToBytes(name, mb)
}

func mibToCacheBytes(mb int64) (int64, error) {
	return mibToBytes("max cache MiB", mb)
}

func resolveServerMaxCacheBytes(cfg relayConfig) (int64, error) {
	if cfg.maxCacheBytes < 0 {
		return 0, errors.New("max cache bytes must be >= 0")
	}
	if cfg.maxCacheMB == 0 {
		return cfg.maxCacheBytes, nil
	}
	mbBytes, err := mibToCacheBytes(cfg.maxCacheMB)
	if err != nil {
		return 0, err
	}
	return checkCacheQuotaConflict(mbBytes, cfg.maxCacheBytes, cfg.maxCacheBytes > 0)
}

func validateServerDurations(cfg relayConfig) error {
	if cfg.authCacheTTL < 0 {
		return errors.New("auth cache TTL must be >= 0")
	}
	if cfg.upstreamTimeout < 0 {
		return errors.New("upstream timeout must be >= 0")
	}
	return nil
}

func resolveServerSizeLimits(cfg relayConfig) (maxCache, maxForward, maxBundle int64, err error) {
	if maxCache, err = resolveServerMaxCacheBytes(cfg); err != nil {
		return 0, 0, 0, err
	}
	if maxForward, err = optionalMiBToBytes("max forward MiB", cfg.maxForwardMB); err != nil {
		return 0, 0, 0, err
	}
	maxBundle, err = optionalMiBToBytes("max bundle MiB", cfg.maxBundleMB)
	return maxCache, maxForward, maxBundle, err
}

func buildHandlerOptions(cfg relayConfig) (relay.Options, error) {
	if err := validateServerDurations(cfg); err != nil {
		return relay.Options{}, err
	}
	maxCacheBytes, maxForwardBytes, maxBundleBytes, err := resolveServerSizeLimits(cfg)
	if err != nil {
		return relay.Options{}, err
	}
	return relay.Options{
		UpstreamURL:    cfg.upstreamURL,
		CacheDir:       cfg.cacheDir,
		CACertPath:     cfg.upstreamCA,
		ClientCertPath: cfg.upstreamClientCert,
		ClientKeyPath:  cfg.upstreamClientKey,
		Timeout:        cfg.upstreamTimeout,
		MaxForwardSize: maxForwardBytes,
		MaxBundleSize:  maxBundleBytes,
		MaxCacheBytes:  maxCacheBytes,
		AuthCacheTTL:   cfg.authCacheTTL,
	}, nil
}

func buildRelayHandler(cfg relayConfig) (http.Handler, error) {
	opts, err := buildHandlerOptions(cfg)
	if err != nil {
		return nil, err
	}
	return relay.NewHandler(opts)
}

func attachInboundTLS(srv *http.Server, useTLS bool, clientCA string) error {
	if !useTLS {
		return nil
	}
	tlsCfg, err := buildInboundTLSConfig(clientCA)
	if err != nil {
		return err
	}
	srv.TLSConfig = tlsCfg
	return nil
}

func buildServer(cfg relayConfig) (*http.Server, bool, error) {
	useTLS, err := validateTLSConfigFlags(cfg)
	if err != nil {
		return nil, false, err
	}
	handler, err := buildRelayHandler(cfg)
	if err != nil {
		return nil, false, err
	}
	srv := &http.Server{
		Addr:              cfg.listenAddr,
		Handler:           handler,
		MaxHeaderBytes:    maxRelayHeaderBytes,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      relayWriteTimeout,
		IdleTimeout:       120 * time.Second,
	}
	if err := attachInboundTLS(srv, useTLS, cfg.clientCA); err != nil {
		return nil, false, err
	}
	return srv, useTLS, nil
}

func resolveHealthcheckURL(listenAddr string, useTLS bool) string {
	scheme := "http"
	if useTLS {
		scheme = "https"
	}
	host, port, err := net.SplitHostPort(listenAddr)
	if err != nil || port == "" {
		return scheme + "://127.0.0.1:8443/healthz"
	}
	return fmt.Sprintf("%s://%s/healthz", scheme, net.JoinHostPort(normalizeLoopbackHost(host), port))
}

func normalizeLoopbackHost(host string) string {
	if host == "" || host == "0.0.0.0" || host == "::" {
		return "127.0.0.1"
	}
	return host
}

func buildHealthcheckTLS(caCert, clientCert, clientKey string) (*tls.Config, error) {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS13}
	if err := attachHealthCA(tlsCfg, caCert); err != nil {
		return nil, err
	}
	if err := attachHealthClientCert(tlsCfg, clientCert, clientKey); err != nil {
		return nil, err
	}
	return tlsCfg, nil
}

func attachHealthCA(tlsCfg *tls.Config, caCert string) error {
	if caCert == "" {
		return nil
	}
	pemBytes, err := os.ReadFile(caCert) // #nosec G304,G703 -- operator-configured healthcheck CA PEM
	if err != nil {
		return fmt.Errorf("read healthcheck CA PEM: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return errors.New("failed to parse healthcheck CA PEM")
	}
	tlsCfg.RootCAs = pool
	return nil
}

func attachHealthClientCert(tlsCfg *tls.Config, clientCert, clientKey string) error {
	if (clientCert == "") != (clientKey == "") {
		return errors.New("both --client-cert and --client-key must be provided together")
	}
	if clientCert == "" {
		return nil
	}
	cert, err := tls.LoadX509KeyPair(clientCert, clientKey)
	if err != nil {
		return fmt.Errorf("load healthcheck client cert: %w", err)
	}
	tlsCfg.Certificates = []tls.Certificate{cert}
	return nil
}

func parseStrictFlags(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		return err
	}
	return rejectPositionalArgs(fs)
}

func rejectPositionalArgs(fs *flag.FlagSet) error {
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}
	return nil
}

func runHealthcheck(args []string) error {
	fs := flag.NewFlagSet("healthcheck", flag.ContinueOnError)
	defaultTLS := os.Getenv("HOSTGRID_RELAY_TLS_CERT") != ""
	defaultURL := resolveHealthcheckURL(envOrDefault("HOSTGRID_RELAY_LISTEN", ":8443"), defaultTLS)
	targetURL := fs.String("url", envOrDefault("HOSTGRID_RELAY_HEALTH_URL", defaultURL), "Local /healthz URL")
	caCert := fs.String("ca-cert", envOrDefault("HOSTGRID_RELAY_HEALTH_CA", os.Getenv("HOSTGRID_RELAY_TLS_CERT")), "CA or server cert PEM")
	clientCert := fs.String("client-cert", os.Getenv("HOSTGRID_RELAY_HEALTH_CLIENT_CERT"), "Optional mTLS client cert")
	clientKey := fs.String("client-key", os.Getenv("HOSTGRID_RELAY_HEALTH_CLIENT_KEY"), "Optional mTLS client key")
	if err := parseStrictFlags(fs, args); err != nil {
		return err
	}
	tlsCfg, err := buildHealthcheckTLS(*caCert, *clientCert, *clientKey)
	if err != nil {
		return err
	}
	return executeHealthcheckGET(*targetURL, tlsCfg)
}

func executeHealthcheckGET(targetURL string, tlsCfg *tls.Config) error {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return err
	}
	client := &http.Client{
		Timeout:       4 * time.Second,
		Transport:     &http.Transport{TLSClientConfig: tlsCfg},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req) // #nosec G704 -- local healthcheck URL configured by operator/Dockerfile
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthcheck returned HTTP %d", resp.StatusCode)
	}
	return nil
}

type cacheQuotaInputs struct {
	flagMB       int64
	flagMBSet    bool
	flagBytes    int64
	flagBytesSet bool
}

func collectVisitedFlags(fs *flag.FlagSet) map[string]bool {
	visited := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		visited[f.Name] = true
	})
	return visited
}

func parsePositiveEnvInt64(key string) (int64, bool, error) {
	raw, ok := os.LookupEnv(key)
	if !ok {
		return 0, false, nil
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, false, nil
	}
	return parseStrictPositiveInt64(key, trimmed)
}

func parseStrictPositiveInt64(name, raw string) (int64, bool, error) {
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || v <= 0 {
		return 0, true, fmt.Errorf("%s must be a positive integer", name)
	}
	return v, true, nil
}

func resolvePositiveFlagOrEnv(flagName, envKey string, flagVal int64, flagSet bool) (int64, bool, error) {
	envVal, envSet, envErr := parsePositiveEnvInt64(envKey)
	if envErr != nil {
		return 0, false, envErr
	}
	if !flagSet {
		return envVal, envSet, nil
	}
	if flagVal <= 0 {
		return 0, false, fmt.Errorf("--%s must be > 0", flagName)
	}
	return flagVal, true, nil
}

func defaultOrBytesQuota(bytesVal int64, bytesSet bool) int64 {
	if bytesSet {
		return bytesVal
	}
	return defaultMaxCacheMB * bytesPerMiB
}

func checkCacheQuotaConflict(mbBytes, bytesVal int64, bytesSet bool) (int64, error) {
	if bytesSet && mbBytes != bytesVal {
		return 0, fmt.Errorf("conflicting cache quota: max-cache-mb (%d bytes) != max-cache-bytes (%d bytes)", mbBytes, bytesVal)
	}
	return mbBytes, nil
}

func combineCacheQuotaSpecs(mbVal int64, mbSet bool, bytesVal int64, bytesSet bool) (int64, error) {
	if !mbSet {
		return defaultOrBytesQuota(bytesVal, bytesSet), nil
	}
	mbBytes, err := mibToCacheBytes(mbVal)
	if err != nil {
		return 0, err
	}
	return checkCacheQuotaConflict(mbBytes, bytesVal, bytesSet)
}

func resolveCacheQuotaBytes(in cacheQuotaInputs) (int64, error) {
	mbVal, mbSet, err := resolvePositiveFlagOrEnv("max-cache-mb", "HOSTGRID_RELAY_MAX_CACHE_MB", in.flagMB, in.flagMBSet)
	if err != nil {
		return 0, err
	}
	bytesVal, bytesSet, err := resolvePositiveFlagOrEnv("max-cache-bytes", "HOSTGRID_RELAY_MAX_CACHE_BYTES", in.flagBytes, in.flagBytesSet)
	if err != nil {
		return 0, err
	}
	return combineCacheQuotaSpecs(mbVal, mbSet, bytesVal, bytesSet)
}

func parsePositiveEnvDuration(key string) (time.Duration, bool, error) {
	raw, ok := os.LookupEnv(key)
	if !ok || strings.TrimSpace(raw) == "" {
		return 0, false, nil
	}
	return parseStrictPositiveDuration(key, strings.TrimSpace(raw))
}

func parseStrictPositiveDuration(name, raw string) (time.Duration, bool, error) {
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return 0, true, fmt.Errorf("%s must be a positive duration", name)
	}
	return d, true, nil
}

func defaultDurationOr(val time.Duration, set bool, fallback time.Duration) time.Duration {
	if set {
		return val
	}
	return fallback
}

func resolvePositiveDurationFlagOrEnv(
	flagName, envKey string,
	flagVal time.Duration,
	flagSet bool,
	fallback time.Duration,
) (time.Duration, error) {
	envVal, envSet, err := parsePositiveEnvDuration(envKey)
	if err != nil {
		return 0, err
	}
	if !flagSet {
		return defaultDurationOr(envVal, envSet, fallback), nil
	}
	if flagVal <= 0 {
		return 0, fmt.Errorf("--%s must be > 0", flagName)
	}
	return flagVal, nil
}

func resolvePositiveMiBFlagOrEnv(
	flagName, envKey string,
	flagVal int64,
	flagSet bool,
	fallback int64,
) (int64, error) {
	val, set, err := resolvePositiveFlagOrEnv(flagName, envKey, flagVal, flagSet)
	if err != nil {
		return 0, err
	}
	if !set {
		return fallback, nil
	}
	if _, err := mibToBytes("--"+flagName, val); err != nil {
		return 0, err
	}
	return val, nil
}

type relayLimitInputs struct {
	cacheMB         int64
	cacheBytes      int64
	forwardMB       int64
	bundleMB        int64
	authCacheTTL    time.Duration
	upstreamTimeout time.Duration
}

func applyRelayLimits(cfg *relayConfig, visited map[string]bool, raw relayLimitInputs) error {
	var err error
	cfg.maxCacheBytes, err = resolveCacheQuotaBytes(cacheQuotaInputs{
		flagMB:       raw.cacheMB,
		flagMBSet:    visited["max-cache-mb"],
		flagBytes:    raw.cacheBytes,
		flagBytesSet: visited["max-cache-bytes"],
	})
	if err != nil {
		return err
	}
	if err := applyRelaySizeLimits(cfg, visited, raw); err != nil {
		return err
	}
	return applyRelayDurationLimits(cfg, visited, raw)
}

func applyRelaySizeLimits(cfg *relayConfig, visited map[string]bool, raw relayLimitInputs) error {
	var err error
	cfg.maxForwardMB, err = resolvePositiveMiBFlagOrEnv(
		"max-forward-mb", "HOSTGRID_RELAY_MAX_FORWARD_MB", raw.forwardMB, visited["max-forward-mb"], defaultMaxForwardMB,
	)
	if err != nil {
		return err
	}
	cfg.maxBundleMB, err = resolvePositiveMiBFlagOrEnv(
		"max-bundle-mb", "HOSTGRID_RELAY_MAX_BUNDLE_MB", raw.bundleMB, visited["max-bundle-mb"], defaultMaxBundleMB,
	)
	return err
}

func applyRelayDurationLimits(cfg *relayConfig, visited map[string]bool, raw relayLimitInputs) error {
	var err error
	cfg.authCacheTTL, err = resolvePositiveDurationFlagOrEnv(
		"auth-cache-ttl", "HOSTGRID_RELAY_AUTH_CACHE_TTL", raw.authCacheTTL, visited["auth-cache-ttl"], relay.DefaultAuthCacheTTL,
	)
	if err != nil {
		return err
	}
	cfg.upstreamTimeout, err = resolvePositiveDurationFlagOrEnv(
		"upstream-timeout", "HOSTGRID_RELAY_UPSTREAM_TIMEOUT", raw.upstreamTimeout, visited["upstream-timeout"], defaultUpstreamTO,
	)
	return err
}

func parseRelayArgs(args []string) (relayConfig, error) {
	fs := flag.NewFlagSet("hostgrid-relay", flag.ContinueOnError)
	cfg := relayConfig{}
	raw := relayLimitInputs{}
	fs.StringVar(&cfg.listenAddr, "listen", envOrDefault("HOSTGRID_RELAY_LISTEN", ":8443"), "Listen address")
	fs.StringVar(&cfg.upstreamURL, "upstream", envOrDefault("HOSTGRID_RELAY_UPSTREAM", ""), "Control Plane HTTPS URL")
	fs.StringVar(&cfg.cacheDir, "cache-dir", envOrDefault("HOSTGRID_RELAY_CACHE_DIR", "/var/cache/hostgrid-relay"), "Signed bundle cache directory")
	fs.StringVar(&cfg.tlsCert, "tls-cert", envOrDefault("HOSTGRID_RELAY_TLS_CERT", ""), "Inbound TLS 1.3 certificate PEM")
	fs.StringVar(&cfg.tlsKey, "tls-key", envOrDefault("HOSTGRID_RELAY_TLS_KEY", ""), "Inbound TLS 1.3 private key PEM")
	fs.StringVar(&cfg.clientCA, "client-ca", envOrDefault("HOSTGRID_RELAY_CLIENT_CA", ""), "Optional CA PEM to enforce agent mTLS")
	fs.StringVar(&cfg.upstreamCA, "upstream-ca", envOrDefault("HOSTGRID_RELAY_UPSTREAM_CA", ""), "Optional custom CA PEM for upstream Control Plane")
	fs.StringVar(&cfg.upstreamClientCert, "upstream-client-cert", envOrDefault("HOSTGRID_RELAY_UPSTREAM_CLIENT_CERT", ""), "Optional mTLS client cert for upstream")
	fs.StringVar(&cfg.upstreamClientKey, "upstream-client-key", envOrDefault("HOSTGRID_RELAY_UPSTREAM_CLIENT_KEY", ""), "Optional mTLS client key for upstream")
	fs.BoolVar(&cfg.allowInsecureHTTP, "allow-insecure-http", envBool("HOSTGRID_RELAY_ALLOW_INSECURE_HTTP", false), "Allow plaintext HTTP on loopback only (dev)")
	fs.Int64Var(&raw.cacheMB, "max-cache-mb", defaultMaxCacheMB, "Max disk cache quota in MiB")
	fs.Int64Var(&raw.cacheBytes, "max-cache-bytes", 0, "Max disk cache quota in bytes (must not conflict with --max-cache-mb)")
	fs.DurationVar(&raw.authCacheTTL, "auth-cache-ttl", relay.DefaultAuthCacheTTL, "Agent Bearer auth cache TTL")
	fs.DurationVar(&raw.upstreamTimeout, "upstream-timeout", defaultUpstreamTO, "Upstream JSON request timeout")
	fs.Int64Var(&raw.forwardMB, "max-forward-mb", defaultMaxForwardMB, "Max forwarded request body in MiB")
	fs.Int64Var(&raw.bundleMB, "max-bundle-mb", defaultMaxBundleMB, "Max single cached tool bundle in MiB")
	if err := parseStrictFlags(fs, args); err != nil {
		return relayConfig{}, err
	}
	if err := applyRelayLimits(&cfg, collectVisitedFlags(fs), raw); err != nil {
		return relayConfig{}, err
	}
	cfg.listenAddr = strings.TrimSpace(cfg.listenAddr)
	return cfg, nil
}

func handleSubcommands() bool {
	if len(os.Args) <= 1 {
		return false
	}
	if os.Args[1] == "version" {
		fmt.Printf("hostgrid-relay %s\n", version)
		return true
	}
	if os.Args[1] == "healthcheck" {
		handleHealthcheckSubcommand(os.Args[2:])
		return true
	}
	return false
}

func handleHealthcheckSubcommand(args []string) {
	if err := runHealthcheck(args); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintf(os.Stderr, "hostgrid-relay healthcheck error: %v\n", err)
		exitProcess(1)
	}
}

func serveRelayGracefully(srv *http.Server, cfg relayConfig, useTLS bool) {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	errCh := make(chan error, 1)
	go startRelayListener(srv, cfg, useTLS, errCh)

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	case srvErr := <-errCh:
		if srvErr != nil && !errors.Is(srvErr, http.ErrServerClosed) {
			fmt.Fprintf(os.Stderr, "hostgrid-relay serve error: %v\n", srvErr)
			exitProcess(1)
		}
	}
}

func startRelayListener(srv *http.Server, cfg relayConfig, useTLS bool, errCh chan<- error) {
	fmt.Printf("hostgrid-relay %s listening on %s -> %s (tls=%v)\n", version, cfg.listenAddr, cfg.upstreamURL, useTLS)
	if useTLS {
		errCh <- srv.ListenAndServeTLS(cfg.tlsCert, cfg.tlsKey)
		return
	}
	errCh <- srv.ListenAndServe()
}

var exitProcess = os.Exit

func handleRelayStartupError(err error) {
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	fmt.Fprintf(os.Stderr, "hostgrid-relay config error: %v\n", err)
	exitProcess(2)
}

func main() {
	if handleSubcommands() {
		return
	}
	cfg, err := parseRelayArgs(os.Args[1:])
	if err != nil {
		handleRelayStartupError(err)
		return
	}
	srv, useTLS, err := buildServer(cfg)
	if err != nil {
		handleRelayStartupError(err)
		return
	}
	serveRelayGracefully(srv, cfg, useTLS)
}
