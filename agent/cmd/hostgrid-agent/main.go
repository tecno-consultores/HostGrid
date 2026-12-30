package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/tecno-consultores/HostGrid/agent/internal/collectors"
	"github.com/tecno-consultores/HostGrid/agent/internal/config"
	"github.com/tecno-consultores/HostGrid/agent/internal/probe"
	"github.com/tecno-consultores/HostGrid/agent/internal/tools"
	"github.com/tecno-consultores/HostGrid/agent/internal/transport"
	"github.com/tecno-consultores/HostGrid/agent/internal/updater"
)

var (
	version                  = "0.3.3"
	exitProcess              = os.Exit
	allowedConnectivityModes = map[string]bool{
		"lan":   true,
		"relay": true,
	}
	allowedEnvironments = map[string]bool{
		"prod":    true,
		"staging": true,
		"dev":     true,
		"dmz":     true,
	}
)

func main() {
	if code := runCLI(os.Args[1:]); code != 0 {
		exitProcess(code)
	}
}

func isHelpArg(arg string) bool {
	return arg == "-h" || arg == "--help" || arg == "help"
}

func runCLI(args []string) int {
	if len(args) == 0 {
		printUsage()
		return 2
	}
	if isHelpArg(args[0]) {
		printUsage()
		return 0
	}
	if args[0] == "version" {
		fmt.Printf("hostgrid-agent %s\n", version)
		return 0
	}
	return executeSubcommand(args[0], args[1:])
}

var subcommandHandlers = map[string]func([]string) error{
	"enroll":            runEnroll,
	"scan":              runScan,
	"run":               runDaemon,
	"patch":             runPatch,
	"rotate-credential": runRotateCredential,
}

func executeSubcommand(cmd string, args []string) int {
	handler, ok := subcommandHandlers[cmd]
	if !ok {
		printUsage()
		return 2
	}
	return handleCommandError(handler(args))
}

func handleCommandError(err error) int {
	if err == nil || errors.Is(err, flag.ErrHelp) {
		return 0
	}
	fmt.Fprintf(os.Stderr, "hostgrid-agent error: %v\n", err)
	return 1
}

func printUsage() {
	fmt.Fprintln(os.Stderr, "Usage: hostgrid-agent <version|enroll|scan|run|patch|rotate-credential> [flags]")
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

type enrollFlags struct {
	serverURL  string
	token      string
	cfgPath    string
	mode       string
	envName    string
	caCert     string
	clientCert string
	clientKey  string
	proxyURL   string
}

func parseEnrollFlags(args []string) (enrollFlags, error) {
	fs := flag.NewFlagSet("enroll", flag.ContinueOnError)
	var f enrollFlags
	fs.StringVar(&f.serverURL, "server", "", "Control Plane or Relay HTTPS URL")
	fs.StringVar(&f.token, "token", "", "Single-use enrollment token")
	fs.StringVar(&f.cfgPath, "config", config.DefaultConfigPath, "Path to persist agent.json (0600)")
	fs.StringVar(&f.mode, "mode", "lan", "Connectivity mode (lan|relay)")
	fs.StringVar(&f.envName, "env", "prod", "Host environment (prod|staging|dev|dmz)")
	fs.StringVar(&f.caCert, "ca-cert", "", "Optional custom CA certificate PEM path")
	fs.StringVar(&f.clientCert, "client-cert", "", "Optional mTLS client certificate PEM path")
	fs.StringVar(&f.clientKey, "client-key", "", "Optional mTLS client private key PEM path")
	fs.StringVar(&f.proxyURL, "proxy", "", "Optional HTTP/HTTPS proxy or Relay URL")
	if err := parseStrictFlags(fs, args); err != nil {
		return f, err
	}
	f.mode = strings.TrimSpace(f.mode)
	f.envName = strings.TrimSpace(f.envName)
	if err := validateEnrollFlags(f); err != nil {
		return f, err
	}
	f.proxyURL = strings.Trim(f.proxyURL, " ")
	return f, nil
}

func validateEnrollFlags(f enrollFlags) error {
	if f.serverURL == "" || f.token == "" {
		return fmt.Errorf("--server and --token are required")
	}
	return validateEnrollModeAndEnv(f.mode, f.envName)
}

func validateEnrollModeAndEnv(mode, envName string) error {
	if !allowedConnectivityModes[mode] {
		return fmt.Errorf("--mode must be one of: lan, relay")
	}
	if !allowedEnvironments[envName] {
		return fmt.Errorf("--env must be one of: prod, staging, dev, dmz")
	}
	return nil
}

func runEnroll(args []string) error {
	f, err := parseEnrollFlags(args)
	if err != nil {
		return err
	}
	client, err := transport.NewClient(transport.ClientOptions{
		ServerURL:      f.serverURL,
		AgentVersion:   version,
		CACertPath:     f.caCert,
		ClientCertPath: f.clientCert,
		ClientKeyPath:  f.clientKey,
		ProxyURL:       f.proxyURL,
	})
	if err != nil {
		return err
	}
	probeRes := probe.Run(probe.DefaultEnv())
	resp, err := enrollWithControlPlane(client, probeRes, f)
	if err != nil {
		return err
	}
	return persistEnrolledConfig(f, probeRes.Hostname, resp)
}

func enrollWithControlPlane(
	client *transport.Client,
	probeRes probe.ProbeResult,
	f enrollFlags,
) (*transport.EnrollResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return client.Enroll(ctx, transport.EnrollRequest{
		EnrollmentToken:  f.token,
		Hostname:         probeRes.Hostname,
		MachineIDHash:    probeRes.MachineIDHash,
		OSFamily:         probeRes.OSFamily,
		OSName:           probeRes.OSName,
		OSVersion:        probeRes.OSVersion,
		KernelVersion:    probeRes.KernelVersion,
		Arch:             probeRes.Arch,
		InitSystem:       probeRes.InitSystem,
		ConnectivityMode: f.mode,
		Environment:      f.envName,
	})
}

func persistEnrolledConfig(f enrollFlags, hostname string, resp *transport.EnrollResponse) error {
	cfg := &config.AgentConfig{
		ServerURL:            f.serverURL,
		HostID:               resp.HostID,
		AgentCredential:      resp.AgentCredential,
		BundleSigningPubKey:  resp.BundleSigningPubKey,
		ConnectivityMode:     f.mode,
		Environment:          f.envName,
		CACertPath:           f.caCert,
		ClientCertPath:       f.clientCert,
		ClientKeyPath:        f.clientKey,
		ProxyURL:             f.proxyURL,
		ToolsDir:             config.DefaultToolsDir,
		HeartbeatIntervalSec: resp.HeartbeatIntervalSec,
		ScanIntervalSec:      resp.ScanIntervalSec,
	}
	if err := config.Save(f.cfgPath, cfg); err != nil {
		return err
	}
	fmt.Printf("Enrolled host %s (%s). Config saved to %s (0600)\n", hostname, resp.HostID, f.cfgPath)
	return nil
}

func runScan(args []string) error {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	cfgPath := fs.String("config", config.DefaultConfigPath, "Path to agent.json")
	offlineExport := fs.String("offline-export", "", "Export signed air-gapped .bundle file path")
	lynisDir := fs.String("lynis-dir", "", "Optional local verified Lynis portable directory")
	skipLynis := fs.Bool("skip-lynis", false, "Skip portable Lynis execution")
	envName := fs.String("env", "prod", "Environment tag for unenrolled offline exports")
	if err := parseStrictFlags(fs, args); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	cfg, cfgErr := config.Load(*cfgPath)
	if *offlineExport != "" {
		return runOfflineBundleExport(ctx, cfg, cfgErr, *envName, *lynisDir, *skipLynis, *offlineExport)
	}
	if cfgErr != nil {
		return fmt.Errorf("agent config required for online scan (or use --offline-export): %w", cfgErr)
	}
	_, err := executeOnlineScan(ctx, cfg, *lynisDir, *skipLynis)
	return err
}

func runOfflineBundleExport(
	ctx context.Context,
	cfg *config.AgentConfig,
	cfgErr error,
	envName, lynisDir string,
	skipLynis bool,
	outputPath string,
) error {
	snap := collectSnapshot(ctx, cfg, envName, lynisDir, skipLynis)
	var cred string
	if cfgErr == nil && cfg != nil {
		cred = cfg.AgentCredential
	}
	digest, err := transport.ExportOfflineBundle(outputPath, snap, transport.ExportOptions{
		AgentCredential: cred,
	})
	if err != nil {
		return err
	}
	fmt.Printf("Exported air-gapped bundle to %s (sha256=%s)\n", outputPath, digest)
	return nil
}

type daemonOptions struct {
	cfg           *config.AgentConfig
	client        *transport.Client
	exec          *updater.Executor
	skipLynis     bool
	patchInterval time.Duration
	hbInterval    time.Duration
	scanInterval  time.Duration
	scanFn        func(ctx context.Context) (transport.SnapshotPayload, error)
}

type daemonTelemetry struct {
	mu           sync.RWMutex
	lastScanAt   string
	lastLynisVer string
	lastRepoOK   *bool
}

func (t *daemonTelemetry) update(snap transport.SnapshotPayload) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.lastScanAt = snap.CollectedAt
	t.lastLynisVer = snap.Lynis.LynisVersion
	t.lastRepoOK = snap.Repos.AccessOK
}

func (t *daemonTelemetry) heartbeatPayload() transport.HeartbeatRequest {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return transport.HeartbeatRequest{
		AgentVersion: version,
		LynisVersion: t.lastLynisVer,
		UptimeSec:    readHostUptimeSec(),
		LastScanAt:   t.lastScanAt,
		RepoAccessOK: t.lastRepoOK,
	}
}

func runDaemon(args []string) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	cfgPath := fs.String("config", config.DefaultConfigPath, "Path to agent.json")
	skipLynis := fs.Bool("skip-lynis", false, "Skip portable Lynis execution")
	allowMutation := fs.Bool("allow-mutation", false, "Permit live package upgrades for approved wave jobs")
	patchInterval := fs.Duration("patch-interval", 60*time.Second, "Interval to poll governed patch-jobs (0 disables)")
	if err := parseStrictFlags(fs, args); err != nil {
		return err
	}
	if *patchInterval < 0 {
		return fmt.Errorf("--patch-interval must be >= 0")
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	client, err := newClientFromConfig(cfg)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return runDaemonLoop(ctx, daemonOptions{
		cfg:           cfg,
		client:        client,
		exec:          newPatchExecutor(client, cfg.HostID, *allowMutation),
		skipLynis:     *skipLynis,
		patchInterval: *patchInterval,
	})
}

func resolveDaemonInterval(explicit time.Duration, cfgSec, defaultSec int) time.Duration {
	if explicit > 0 {
		return explicit
	}
	if cfgSec > 0 {
		return time.Duration(cfgSec) * time.Second
	}
	return time.Duration(defaultSec) * time.Second
}

// jitteredDuration applies +-10% cryptographic jitter for intervals >= 100ms to prevent fleet stampedes.
func jitteredDuration(base time.Duration) time.Duration {
	if base < 100*time.Millisecond {
		return base
	}
	span := base / 5 // 20% total range (-10%..+10%)
	if span <= 0 {
		return base
	}
	var b [8]byte
	_, _ = rand.Read(b[:])
	offset := int64(binary.LittleEndian.Uint64(b[:]) % uint64(span)) // #nosec G115 -- span > 0
	return base - (span / 2) + time.Duration(offset)
}

func runHeartbeatLoop(
	ctx context.Context,
	client *transport.Client,
	hostID string,
	interval time.Duration,
	telemetry *daemonTelemetry,
) {
	if client == nil {
		return
	}
	timer := time.NewTimer(jitteredDuration(interval))
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			sendOneHeartbeat(ctx, client, hostID, telemetry)
			timer.Reset(jitteredDuration(interval))
		}
	}
}

func sendOneHeartbeat(
	ctx context.Context,
	client *transport.Client,
	hostID string,
	telemetry *daemonTelemetry,
) {
	hbCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if err := client.Heartbeat(hbCtx, hostID, telemetry.heartbeatPayload()); err != nil {
		fmt.Fprintf(os.Stderr, "heartbeat error: %v\n", err)
	}
}

func runDaemonLoop(ctx context.Context, opts daemonOptions) error {
	scanFn := resolveScanFn(opts)
	hbInterval := resolveDaemonInterval(opts.hbInterval, opts.cfg.HeartbeatIntervalSec, 300)
	scanInterval := resolveDaemonInterval(opts.scanInterval, opts.cfg.ScanIntervalSec, 3600)
	telemetry := &daemonTelemetry{}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		runHeartbeatLoop(ctx, opts.client, opts.cfg.HostID, hbInterval, telemetry)
	}()
	defer wg.Wait()

	runBoundedScan(ctx, "initial", scanFn, telemetry)
	if opts.patchInterval > 0 {
		pollPatchJobs(ctx, opts)
	}
	return runScheduledWorkLoop(ctx, opts, scanFn, telemetry, scanInterval)
}

func resolveScanFn(opts daemonOptions) func(context.Context) (transport.SnapshotPayload, error) {
	if opts.scanFn != nil {
		return opts.scanFn
	}
	return func(sctx context.Context) (transport.SnapshotPayload, error) {
		if opts.client != nil {
			return executeOnlineScanWithClient(sctx, opts.client, opts.cfg, "", opts.skipLynis)
		}
		return executeOnlineScan(sctx, opts.cfg, "", opts.skipLynis)
	}
}

func runBoundedScan(
	ctx context.Context,
	label string,
	scanFn func(context.Context) (transport.SnapshotPayload, error),
	telemetry *daemonTelemetry,
) {
	if ctx.Err() != nil {
		return
	}
	scanCtx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	snap, err := scanFn(scanCtx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s scan error: %v\n", label, err)
		return
	}
	telemetry.update(snap)
}

func pollPatchJobs(ctx context.Context, opts daemonOptions) {
	if opts.exec == nil || opts.client == nil || ctx.Err() != nil {
		return
	}
	pollCtx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	if err := processPendingPatchJobs(pollCtx, opts.client, opts.cfg.HostID, opts.exec); err != nil {
		fmt.Fprintf(os.Stderr, "patch-jobs poll error: %v\n", err)
	}
}

func runScheduledWorkLoop(
	ctx context.Context,
	opts daemonOptions,
	scanFn func(context.Context) (transport.SnapshotPayload, error),
	telemetry *daemonTelemetry,
	scanInterval time.Duration,
) error {
	scanTimer := time.NewTimer(jitteredDuration(scanInterval))
	defer scanTimer.Stop()
	patchTimer, patchCh := startOptionalTimer(opts.patchInterval)
	defer stopOptionalTimer(patchTimer)

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-scanTimer.C:
			runBoundedScan(ctx, "scheduled", scanFn, telemetry)
			scanTimer.Reset(jitteredDuration(scanInterval))
		case <-patchCh:
			pollPatchJobs(ctx, opts)
			patchTimer.Reset(jitteredDuration(opts.patchInterval))
		}
	}
}

func startOptionalTimer(interval time.Duration) (*time.Timer, <-chan time.Time) {
	if interval <= 0 {
		return nil, nil
	}
	t := time.NewTimer(jitteredDuration(interval))
	return t, t.C
}

func stopOptionalTimer(t *time.Timer) {
	if t != nil {
		t.Stop()
	}
}

func readHostUptimeSec() int64 {
	raw, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(raw))
	if len(fields) == 0 {
		return 0
	}
	secs, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || secs < 0 {
		return 0
	}
	return int64(secs)
}

func newClientFromConfig(cfg *config.AgentConfig) (*transport.Client, error) {
	return transport.NewClient(transport.ClientOptions{
		ServerURL:      cfg.ServerURL,
		Credential:     cfg.AgentCredential,
		AgentVersion:   version,
		CACertPath:     cfg.CACertPath,
		ClientCertPath: cfg.ClientCertPath,
		ClientKeyPath:  cfg.ClientKeyPath,
		ProxyURL:       cfg.ProxyURL,
	})
}

func resolveManagedLynisDir(ctx context.Context, client *transport.Client, cfg *config.AgentConfig) string {
	manifest, mErr := client.FetchToolManifest(ctx, "lynis", "latest")
	if mErr != nil {
		fmt.Fprintf(os.Stderr, "lynis manifest fetch skipped: %v\n", mErr)
		return ""
	}
	cachedDir, hit, vErr := tools.ResolveCachedBundle(*manifest, cfg.BundleSigningPubKey, cfg.ToolsDir)
	if vErr != nil {
		fmt.Fprintf(os.Stderr, "lynis manifest verification rejected: %v\n", vErr)
		return ""
	}
	if hit {
		return cachedDir
	}
	return downloadAndInstallTool(ctx, client, *manifest, cfg)
}

func downloadAndInstallTool(
	ctx context.Context,
	client *transport.Client,
	manifest tools.ToolManifest,
	cfg *config.AgentConfig,
) string {
	stream, dlErr := client.DownloadToolStream(ctx, manifest.DownloadURL)
	if dlErr != nil {
		fmt.Fprintf(os.Stderr, "lynis bundle download error: %v\n", dlErr)
		return ""
	}
	defer func() { _ = stream.Close() }()
	dir, instErr := tools.InstallVerifiedBundle(manifest, cfg.BundleSigningPubKey, stream, cfg.ToolsDir)
	if instErr != nil {
		fmt.Fprintf(os.Stderr, "lynis bundle install rejected: %v\n", instErr)
		return ""
	}
	return dir
}

func shouldFetchManagedLynis(explicitLynisDir string, skipLynis bool, cfg *config.AgentConfig) bool {
	return !skipLynis && explicitLynisDir == "" && cfg.BundleSigningPubKey != ""
}

func executeOnlineScan(
	ctx context.Context,
	cfg *config.AgentConfig,
	explicitLynisDir string,
	skipLynis bool,
) (transport.SnapshotPayload, error) {
	client, err := newClientFromConfig(cfg)
	if err != nil {
		return transport.SnapshotPayload{}, err
	}
	return executeOnlineScanWithClient(ctx, client, cfg, explicitLynisDir, skipLynis)
}

func executeOnlineScanWithClient(
	ctx context.Context,
	client *transport.Client,
	cfg *config.AgentConfig,
	explicitLynisDir string,
	skipLynis bool,
) (transport.SnapshotPayload, error) {
	resolvedLynisDir := explicitLynisDir
	if shouldFetchManagedLynis(explicitLynisDir, skipLynis, cfg) {
		resolvedLynisDir = resolveManagedLynisDir(ctx, client, cfg)
	}
	snap := collectSnapshot(ctx, cfg, cfg.Environment, resolvedLynisDir, skipLynis)
	if err := client.SendSnapshot(ctx, snap); err != nil {
		return transport.SnapshotPayload{}, err
	}
	fmt.Printf("Snapshot uploaded for host %s (%d packages)\n", cfg.HostID, len(snap.Packages))
	return snap, nil
}

func collectActiveRepos(ctx context.Context, env probe.Env) collectors.ReposPayload {
	repos := collectors.CollectRepos(env)
	verifyCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	verifier := &updater.NativeRepoVerifier{Env: env}
	checkRes, err := verifier.VerifyRepos(verifyCtx)
	if err != nil {
		return repos
	}
	acc := checkRes.Accessible
	gpg := checkRes.SignedMetadataOK
	repos.AccessOK = &acc
	repos.GPGVerified = &gpg
	repos.CheckDetail = sanitizeSingleLine(checkRes.Detail, 255)
	return repos
}

func resolveEffectiveLynisDir(cfg *config.AgentConfig, lynisDir string) string {
	if lynisDir != "" || cfg == nil {
		return lynisDir
	}
	return tools.FindLatestInstalledTool(cfg.ToolsDir, "lynis")
}

func collectOptionalLynis(
	ctx context.Context,
	cfg *config.AgentConfig,
	lynisDir string,
	skipLynis bool,
) tools.LynisPayload {
	if skipLynis {
		return tools.LynisPayload{}
	}
	dirToRun := resolveEffectiveLynisDir(cfg, lynisDir)
	if dirToRun == "" {
		return tools.LynisPayload{}
	}
	out, err := tools.RunIsolatedLynis(ctx, dirToRun)
	if err != nil {
		fmt.Fprintf(os.Stderr, "isolated lynis execution warning: %v\n", err)
		return tools.LynisPayload{}
	}
	return out
}

func resolveHostIdentity(cfg *config.AgentConfig, envName string) (string, string, string) {
	if cfg == nil {
		return "", "airgapped", envName
	}
	return cfg.HostID, cfg.ConnectivityMode, cfg.Environment
}

func collectSnapshot(
	ctx context.Context,
	cfg *config.AgentConfig,
	envName string,
	lynisDir string,
	skipLynis bool,
) transport.SnapshotPayload {
	env := probe.DefaultEnv()
	probeRes := probe.Run(env)
	pkgs, err := collectors.CollectSBOM(ctx, env)
	if err != nil || pkgs == nil {
		pkgs = []collectors.PackageItem{}
	}
	hostID, mode, environment := resolveHostIdentity(cfg, envName)
	return transport.SnapshotPayload{
		HostID:           hostID,
		Hostname:         probeRes.Hostname,
		MachineIDHash:    probeRes.MachineIDHash,
		Environment:      environment,
		CollectedAt:      time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		AgentVersion:     version,
		ConnectivityMode: mode,
		Probe:            probeRes,
		Packages:         pkgs,
		Network:          collectors.CollectNetwork(ctx, env),
		Services:         collectors.CollectServices(ctx, env, probeRes.InitSystem),
		Sysctl:           collectors.CollectSysctl(env),
		Repos:            collectActiveRepos(ctx, env),
		Lynis:            collectOptionalLynis(ctx, cfg, lynisDir, skipLynis),
	}
}

func newPatchExecutor(client *transport.Client, hostID string, allowMutation bool) *updater.Executor {
	reachCheck := func(rctx context.Context) bool {
		return client.Heartbeat(rctx, hostID, transport.HeartbeatRequest{
			AgentVersion: version,
			UptimeSec:    readHostUptimeSec(),
		}) == nil
	}
	return updater.NewNativeExecutor(probe.DefaultEnv(), allowMutation, reachCheck)
}

func runPatch(args []string) error {
	fs := flag.NewFlagSet("patch", flag.ContinueOnError)
	cfgPath := fs.String("config", config.DefaultConfigPath, "Path to agent.json")
	allowMutation := fs.Bool("allow-mutation", false, "Permit live package upgrades for approved wave jobs")
	if err := parseStrictFlags(fs, args); err != nil {
		return err
	}
	cfg, client, err := loadConfigAndClient(*cfgPath)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	return processPendingPatchJobs(ctx, client, cfg.HostID, newPatchExecutor(client, cfg.HostID, *allowMutation))
}

func loadConfigAndClient(cfgPath string) (*config.AgentConfig, *transport.Client, error) {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return nil, nil, err
	}
	client, err := newClientFromConfig(cfg)
	if err != nil {
		return nil, nil, err
	}
	return cfg, client, nil
}

func runRotateCredential(args []string) error {
	fs := flag.NewFlagSet("rotate-credential", flag.ContinueOnError)
	cfgPath := fs.String("config", config.DefaultConfigPath, "Path to agent.json")
	if err := parseStrictFlags(fs, args); err != nil {
		return err
	}
	cfg, client, err := loadConfigAndClient(*cfgPath)
	if err != nil {
		return err
	}
	return executeCredentialRotation(client, cfg, *cfgPath)
}

func executeCredentialRotation(client *transport.Client, cfg *config.AgentConfig, cfgPath string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	resp, err := client.RotateCredential(ctx, cfg.HostID)
	if err != nil {
		return err
	}
	if strings.TrimSpace(resp.AgentCredential) == "" {
		return errors.New("server returned empty agent_credential")
	}
	cfg.AgentCredential = resp.AgentCredential
	if err := config.Save(cfgPath, cfg); err != nil {
		return err
	}
	fmt.Printf("Rotated credential for host %s (rotated_at=%s)\n", cfg.HostID, resp.RotatedAt)
	return nil
}

func processPendingPatchJobs(
	ctx context.Context,
	client *transport.Client,
	hostID string,
	exec *updater.Executor,
) error {
	jobs, err := client.FetchPatchJobs(ctx, hostID)
	if err != nil {
		return err
	}
	var jobErrs []error
	for _, job := range jobs {
		if ctx.Err() != nil {
			break
		}
		if jobErr := executeAndReportPatchJob(ctx, client, hostID, exec, job); jobErr != nil {
			jobErrs = append(jobErrs, jobErr)
		}
	}
	return errors.Join(jobErrs...)
}

const patchReportTimeout = 30 * time.Second

func executeAndReportPatchJob(
	ctx context.Context,
	client *transport.Client,
	hostID string,
	exec *updater.Executor,
	job transport.PatchJob,
) error {
	req, err := buildPatchRequest(job)
	if err != nil {
		return err
	}
	execStatus, report, execErr := exec.Apply(ctx, req)
	if execStatus == updater.StatusBlockedReadOnly {
		return handleReadOnlyPatchBlock(job.PlanID, execErr)
	}
	res := buildPatchJobResult(job, execStatus, report, execErr)
	reportCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), patchReportTimeout)
	defer cancel()
	if repErr := client.ReportPatchJobResult(reportCtx, hostID, job.PlanID, res); repErr != nil {
		return fmt.Errorf("plan %s report failed: %w", job.PlanID, repErr)
	}
	fmt.Printf("Reported patch job %s (mode=%s status=%s)\n", job.PlanID, job.Mode, execStatus)
	return nil
}

func parsePatchJobMode(mode string) (bool, error) {
	switch mode {
	case "dry_run":
		return true, nil
	case "apply":
		return false, nil
	default:
		return false, fmt.Errorf("unsupported patch job mode %q (expected dry_run or apply)", mode)
	}
}

func buildPatchRequest(job transport.PatchJob) (updater.PatchRequest, error) {
	dryRunOnly, err := parsePatchJobMode(job.Mode)
	if err != nil {
		return updater.PatchRequest{}, fmt.Errorf("plan %s: %w", job.PlanID, err)
	}
	policy := updater.DefaultSafeModePolicy()
	policy.Enabled = job.SafeModeEnabled
	policy.RollbackOnFailure = job.RollbackOnFailure
	return updater.PatchRequest{
		PlanID:     job.PlanID,
		Packages:   job.Packages,
		SafeMode:   policy,
		DryRunOnly: dryRunOnly,
	}, nil
}

func handleReadOnlyPatchBlock(planID string, execErr error) error {
	if errors.Is(execErr, updater.ErrMutationDisabled) {
		fmt.Printf("Patch job %s skipped (agent running in read-only mode)\n", planID)
		return nil
	}
	return fmt.Errorf("plan %s blocked before execution: %w", planID, execErr)
}

func buildPatchJobResult(
	job transport.PatchJob,
	execStatus updater.ExecutionStatus,
	report updater.DryRunReport,
	execErr error,
) transport.PatchJobResult {
	detail := "ok"
	if execErr != nil {
		detail = sanitizeSingleLine(execErr.Error(), 500)
	}
	res := transport.PatchJobResult{
		Mode:                job.Mode,
		Status:              string(execStatus),
		Succeeded:           execErr == nil,
		RepoVerified:        report.RepoVerified,
		PlannedChangesCount: len(report.PlannedChanges),
		RolledBack:          execStatus == updater.StatusRolledBack,
		RollbackCoverage:    string(report.RollbackCoverage),
		Detail:              detail,
		Warnings:            sanitizeWarnings(report.Warnings, 32, 255),
	}
	if job.Mode == "apply" {
		healthy := execStatus == updater.StatusCompleted
		res.HealthyAfterPatch = &healthy
	}
	return res
}

func sanitizeSingleLine(raw string, maxRunes int) string {
	var b strings.Builder
	b.Grow(len(raw))
	for _, r := range raw {
		writeSafeRune(&b, r)
	}
	return truncateRunes(strings.Join(strings.Fields(b.String()), " "), maxRunes)
}

func writeSafeRune(b *strings.Builder, r rune) {
	if r < 0x20 || r == 0x7f {
		b.WriteByte(' ')
		return
	}
	b.WriteRune(r)
}

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return s
	}
	runes := []rune(s)
	if len(runes) > maxRunes {
		return string(runes[:maxRunes])
	}
	return s
}

func sanitizeWarnings(raw []string, maxCount, maxRunes int) []string {
	if len(raw) == 0 {
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		if len(out) >= maxCount {
			break
		}
		if cleaned := sanitizeSingleLine(item, maxRunes); cleaned != "" {
			out = append(out, cleaned)
		}
	}
	return out
}
