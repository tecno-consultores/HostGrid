package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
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

var version = "0.2.0"

const maxRelayHeaderBytes = 1 << 20 // 1 MiB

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
	maxCacheMB         int
	authCacheTTL       time.Duration
	upstreamTimeout    time.Duration
	maxForwardMB       int
	maxBundleMB        int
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

func envInt(key string, fallback int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(v)
	if err != nil || parsed <= 0 {
		return fallback
	}
	return parsed
}

func envDuration(key string, fallback time.Duration) time.Duration {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	parsed, err := time.ParseDuration(v)
	if err != nil || parsed <= 0 {
		return fallback
	}
	return parsed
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

func buildHandlerOptions(cfg relayConfig) relay.Options {
	return relay.Options{
		UpstreamURL:    cfg.upstreamURL,
		CacheDir:       cfg.cacheDir,
		CACertPath:     cfg.upstreamCA,
		ClientCertPath: cfg.upstreamClientCert,
		ClientKeyPath:  cfg.upstreamClientKey,
		Timeout:        cfg.upstreamTimeout,
		MaxForwardSize: int64(cfg.maxForwardMB) * 1024 * 1024,
		MaxBundleSize:  int64(cfg.maxBundleMB) * 1024 * 1024,
		MaxCacheBytes:  int64(cfg.maxCacheMB) * 1024 * 1024,
		AuthCacheTTL:   cfg.authCacheTTL,
	}
}

func buildServer(cfg relayConfig) (*http.Server, bool, error) {
	useTLS, err := validateTLSConfigFlags(cfg)
	if err != nil {
		return nil, false, err
	}
	handler, err := relay.NewHandler(buildHandlerOptions(cfg))
	if err != nil {
		return nil, false, err
	}
	srv := &http.Server{
		Addr:              cfg.listenAddr,
		Handler:           handler,
		MaxHeaderBytes:    maxRelayHeaderBytes,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	if useTLS {
		tlsCfg, tlsErr := buildInboundTLSConfig(cfg.clientCA)
		if tlsErr != nil {
			return nil, false, tlsErr
		}
		srv.TLSConfig = tlsCfg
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

func runHealthcheck(args []string) error {
	fs := flag.NewFlagSet("healthcheck", flag.ContinueOnError)
	defaultTLS := os.Getenv("HOSTGRID_RELAY_TLS_CERT") != ""
	defaultURL := resolveHealthcheckURL(envOrDefault("HOSTGRID_RELAY_LISTEN", ":8443"), defaultTLS)
	targetURL := fs.String("url", envOrDefault("HOSTGRID_RELAY_HEALTH_URL", defaultURL), "Local /healthz URL")
	caCert := fs.String("ca-cert", envOrDefault("HOSTGRID_RELAY_HEALTH_CA", os.Getenv("HOSTGRID_RELAY_TLS_CERT")), "CA or server cert PEM")
	clientCert := fs.String("client-cert", os.Getenv("HOSTGRID_RELAY_HEALTH_CLIENT_CERT"), "Optional mTLS client cert")
	clientKey := fs.String("client-key", os.Getenv("HOSTGRID_RELAY_HEALTH_CLIENT_KEY"), "Optional mTLS client key")
	if err := fs.Parse(args); err != nil {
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
	client := &http.Client{Timeout: 4 * time.Second, Transport: &http.Transport{TLSClientConfig: tlsCfg}}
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

func parseRelayFlags() relayConfig {
	cfg := relayConfig{}
	flag.StringVar(&cfg.listenAddr, "listen", envOrDefault("HOSTGRID_RELAY_LISTEN", ":8443"), "Listen address")
	flag.StringVar(&cfg.upstreamURL, "upstream", envOrDefault("HOSTGRID_RELAY_UPSTREAM", ""), "Control Plane HTTPS URL")
	flag.StringVar(&cfg.cacheDir, "cache-dir", envOrDefault("HOSTGRID_RELAY_CACHE_DIR", "/var/cache/hostgrid-relay"), "Signed bundle cache directory")
	flag.StringVar(&cfg.tlsCert, "tls-cert", envOrDefault("HOSTGRID_RELAY_TLS_CERT", ""), "Inbound TLS 1.3 certificate PEM")
	flag.StringVar(&cfg.tlsKey, "tls-key", envOrDefault("HOSTGRID_RELAY_TLS_KEY", ""), "Inbound TLS 1.3 private key PEM")
	flag.StringVar(&cfg.clientCA, "client-ca", envOrDefault("HOSTGRID_RELAY_CLIENT_CA", ""), "Optional CA PEM to enforce agent mTLS")
	flag.StringVar(&cfg.upstreamCA, "upstream-ca", envOrDefault("HOSTGRID_RELAY_UPSTREAM_CA", ""), "Optional custom CA PEM for upstream Control Plane")
	flag.StringVar(&cfg.upstreamClientCert, "upstream-client-cert", envOrDefault("HOSTGRID_RELAY_UPSTREAM_CLIENT_CERT", ""), "Optional mTLS client cert for upstream")
	flag.StringVar(&cfg.upstreamClientKey, "upstream-client-key", envOrDefault("HOSTGRID_RELAY_UPSTREAM_CLIENT_KEY", ""), "Optional mTLS client key for upstream")
	flag.BoolVar(&cfg.allowInsecureHTTP, "allow-insecure-http", envBool("HOSTGRID_RELAY_ALLOW_INSECURE_HTTP", false), "Allow plaintext HTTP on loopback only (dev)")
	flag.IntVar(&cfg.maxCacheMB, "max-cache-mb", envInt("HOSTGRID_RELAY_MAX_CACHE_MB", 512), "Max disk cache quota in MiB")
	flag.DurationVar(&cfg.authCacheTTL, "auth-cache-ttl", envDuration("HOSTGRID_RELAY_AUTH_CACHE_TTL", relay.DefaultAuthCacheTTL), "Agent Bearer auth cache TTL")
	flag.DurationVar(&cfg.upstreamTimeout, "upstream-timeout", envDuration("HOSTGRID_RELAY_UPSTREAM_TIMEOUT", 30*time.Second), "Upstream JSON request timeout")
	flag.IntVar(&cfg.maxForwardMB, "max-forward-mb", envInt("HOSTGRID_RELAY_MAX_FORWARD_MB", 32), "Max forwarded request body in MiB")
	flag.IntVar(&cfg.maxBundleMB, "max-bundle-mb", envInt("HOSTGRID_RELAY_MAX_BUNDLE_MB", 50), "Max single cached tool bundle in MiB")
	flag.Parse()
	cfg.listenAddr = strings.TrimSpace(cfg.listenAddr)
	return cfg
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
		if err := runHealthcheck(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "hostgrid-relay healthcheck error: %v\n", err)
			os.Exit(1)
		}
		return true
	}
	return false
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
			os.Exit(1)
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

func main() {
	if handleSubcommands() {
		return
	}
	cfg := parseRelayFlags()
	srv, useTLS, err := buildServer(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "hostgrid-relay config error: %v\n", err)
		os.Exit(2)
	}
	serveRelayGracefully(srv, cfg, useTLS)
}
