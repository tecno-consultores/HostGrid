package collectors

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/tecno-consultores/HostGrid/agent/internal/probe"
)

// ServiceItem matches SPEC.md section 4.5 service inventory schema.
type ServiceItem struct {
	Name       string `json:"name"`
	State      string `json:"state"`
	InitSystem string `json:"init_system"`
}

// ReposPayload matches SPEC.md section 4.5 repository status schema.
type ReposPayload struct {
	AccessOK          *bool    `json:"access_ok"`
	GPGVerified       *bool    `json:"gpg_verified,omitempty"`
	ConfiguredSources []string `json:"configured_sources"`
	CheckDetail       string   `json:"check_detail"`
}

const (
	maxRepoFileBytes    = 4 << 20 // 4 MiB safety cap per repo config file
	serviceProbeTimeout = 5 * time.Second
)

var (
	sysctlKeys = []string{
		"net.ipv4.ip_forward",
		"kernel.kptr_restrict",
		"kernel.randomize_va_space",
		"net.ipv4.conf.all.accept_redirects",
		"net.ipv4.conf.all.send_redirects",
		"net.ipv4.conf.all.rp_filter",
		"net.ipv4.tcp_syncookies",
		"fs.suid_dumpable",
		"fs.protected_symlinks",
		"fs.protected_hardlinks",
	}
	sshHardeningDirectives = []struct {
		key       string
		directive string
	}{
		{key: "ssh.PermitRootLogin", directive: "permitrootlogin"},
		{key: "ssh.PasswordAuthentication", directive: "passwordauthentication"},
	}
	aptTrustedYesRe        = regexp.MustCompile(`(?i)\btrusted\s*[:=]\s*(yes|true|1)\b`)
	rpmGPGCheckOffRe       = regexp.MustCompile(`(?i)^\s*(repo_)?gpgcheck\s*=\s*(0|false|no|off)\s*$`)
	safeServiceRe          = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:@-]{0,127}$`)
	ignoredSysVInitScripts = map[string]struct{}{
		"README":         {},
		"halt":           {},
		"reboot":         {},
		"rc":             {},
		"rcS":            {},
		"single":         {},
		"sendsigs":       {},
		"killprocs":      {},
		"umountfs":       {},
		"umountnfs.sh":   {},
		"umountroot":     {},
		"functions":      {},
		"skeleton":       {},
		"bootlogs":       {},
		"bootmisc.sh":    {},
		"checkfs.sh":     {},
		"checkroot.sh":   {},
		"mountall.sh":    {},
		"mountkernfs.sh": {},
		"rc.local":       {},
	}
)

// CollectServices enumerates active services adapting to systemd, OpenRC, or SysVinit.
func CollectServices(ctx context.Context, env probe.Env, initSystem string) []ServiceItem {
	root := normalizeRoot(env.RootDir)
	env.RootDir = root
	if initSystem == "systemd" {
		if svcs, ok := collectSystemdServices(ctx, env); ok {
			return svcs
		}
	}
	return collectInitDServices(ctx, env, initSystem)
}

func normalizeRoot(root string) string {
	if root == "" {
		return "/"
	}
	return root
}

func collectSystemdServices(ctx context.Context, env probe.Env) ([]ServiceItem, bool) {
	if env.LookPath == nil {
		return nil, false
	}
	scBin, err := env.LookPath("systemctl")
	if err != nil {
		return nil, false
	}
	cmd := exec.CommandContext( // #nosec G204 -- systemctl resolved via LookPath with fixed args
		ctx, scBin, "list-units", "--type=service", "--state=running", "--no-pager", "--no-legend",
	)
	out, err := cmd.Output()
	if err != nil {
		return nil, false
	}
	return ParseSystemctlUnits(out), true
}

func collectInitDServices(ctx context.Context, env probe.Env, initSystem string) []ServiceItem {
	initDir := filepath.Join(env.RootDir, "etc/init.d")
	entries, err := os.ReadDir(initDir)
	if err != nil {
		return []ServiceItem{}
	}
	services := make([]ServiceItem, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if isIgnoredInitEntry(entry, name) {
			continue
		}
		state := probeInitServiceState(ctx, env, initSystem, initDir, name)
		services = append(services, ServiceItem{
			Name:       name,
			State:      state,
			InitSystem: initSystem,
		})
	}
	return services
}

func isIgnoredInitEntry(entry os.DirEntry, name string) bool {
	if entry.IsDir() || strings.HasPrefix(name, ".") || !safeServiceRe.MatchString(name) {
		return true
	}
	return isIgnoredSysVInitName(name)
}

func isIgnoredSysVInitName(name string) bool {
	if _, skip := ignoredSysVInitScripts[name]; skip {
		return true
	}
	return hasPackageBackupSuffix(name)
}

func hasPackageBackupSuffix(name string) bool {
	return strings.Contains(name, ".dpkg-") ||
		strings.HasSuffix(name, ".rpmsave") ||
		strings.HasSuffix(name, ".rpmnew")
}

func probeInitServiceState(
	ctx context.Context,
	env probe.Env,
	initSystem, initDir, name string,
) string {
	scriptPath := filepath.Join(initDir, name)
	if info, err := os.Stat(scriptPath); err == nil && info.Mode()&0o111 != 0 {
		return runStatusCommand(ctx, scriptPath, "status")
	}
	if bin, args, ok := resolveServiceManagerCmd(env, initSystem, name); ok {
		return runStatusCommand(ctx, bin, args...)
	}
	return probeProcServiceState(env.RootDir, name)
}

func lookupFirstBinary(lookPath func(string) (string, error), names []string) (string, bool) {
	for _, binName := range names {
		if bin, err := lookPath(binName); err == nil && bin != "" {
			return bin, true
		}
	}
	return "", false
}

func resolveServiceManagerCmd(env probe.Env, initSystem, name string) (string, []string, bool) {
	if env.RootDir != "/" || env.LookPath == nil {
		return "", nil, false
	}
	bin, ok := lookupFirstBinary(env.LookPath, serviceManagerCandidates(initSystem))
	if !ok {
		return "", nil, false
	}
	return bin, []string{name, "status"}, true
}

func serviceManagerCandidates(initSystem string) []string {
	if initSystem == "openrc" {
		return []string{"rc-service", "service"}
	}
	return []string{"service"}
}

func runStatusCommand(ctx context.Context, binary string, args ...string) string {
	probeCtx, cancel := context.WithTimeout(ctx, serviceProbeTimeout)
	defer cancel()
	cmd := exec.CommandContext(probeCtx, binary, args...) // #nosec G204 -- validated init.d script or service/rc-service binary
	if err := cmd.Run(); err == nil {
		return "running"
	}
	return "stopped"
}

func probeProcServiceState(rootDir, name string) string {
	entries, err := os.ReadDir(filepath.Join(rootDir, "proc"))
	if err != nil {
		return "stopped"
	}
	for _, entry := range entries {
		if isProcEntryMatchingService(rootDir, entry, name) {
			return "running"
		}
	}
	return "stopped"
}

func isProcEntryMatchingService(rootDir string, entry os.DirEntry, name string) bool {
	if !entry.IsDir() || !isNumericDir(entry.Name()) {
		return false
	}
	return procMatchesService(filepath.Join(rootDir, "proc", entry.Name()), name)
}

func isNumericDir(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func procMatchesService(pidDir, name string) bool {
	commRaw, err := os.ReadFile(filepath.Join(pidDir, "comm")) // #nosec G304 -- reading /proc/<pid>/comm
	if err == nil && strings.TrimSpace(string(commRaw)) == name {
		return true
	}
	return false
}

func isSystemctlGlyph(token string) bool {
	switch token {
	case "●", "*", "×", "○":
		return true
	default:
		return false
	}
}

// ParseSystemctlUnits parses `systemctl list-units` lines, tolerating leading status bullets (●).
func ParseSystemctlUnits(out []byte) []ServiceItem {
	scanner := bufio.NewScanner(bytes.NewReader(out))
	items := []ServiceItem{}
	for scanner.Scan() {
		if item, ok := parseSystemctlLine(scanner.Text()); ok {
			items = append(items, item)
		}
	}
	return items
}

func parseSystemctlLine(line string) (ServiceItem, bool) {
	fields := strings.Fields(line)
	if len(fields) > 0 && isSystemctlGlyph(fields[0]) {
		fields = fields[1:]
	}
	if len(fields) < 4 {
		return ServiceItem{}, false
	}
	return ServiceItem{
		Name:       strings.TrimSuffix(fields[0], ".service"),
		State:      fields[3],
		InitSystem: "systemd",
	}, true
}

// CollectSysctl reads selected hardening parameters from /proc/sys and non-secret SSH directives.
func CollectSysctl(env probe.Env) map[string]string {
	root := normalizeRoot(env.RootDir)
	values := make(map[string]string)
	for _, key := range sysctlKeys {
		relPath := filepath.Join("proc/sys", strings.ReplaceAll(key, ".", "/"))
		raw, err := os.ReadFile(filepath.Join(root, relPath)) // #nosec G304 -- fixed allowlisted sysctl keys under /proc/sys
		if err != nil {
			continue
		}
		values[key] = strings.TrimSpace(string(raw))
	}
	collectSSHHardeningDirectives(root, values)
	return values
}

func collectSSHHardeningDirectives(root string, values map[string]string) {
	paths := sshdConfigPaths(root)
	for _, item := range sshHardeningDirectives {
		if val, ok := findFirstSSHDirective(paths, item.directive); ok {
			values[item.key] = val
		}
	}
}

func sshdConfigPaths(root string) []string {
	paths := []string{}
	dropInDir := filepath.Join(root, "etc/ssh/sshd_config.d")
	if entries, err := os.ReadDir(dropInDir); err == nil {
		for _, entry := range entries {
			if isConfFile(entry) {
				paths = append(paths, filepath.Join(dropInDir, entry.Name()))
			}
		}
	}
	return append(paths, filepath.Join(root, "etc/ssh/sshd_config"))
}

func isConfFile(entry os.DirEntry) bool {
	return !entry.IsDir() && strings.HasSuffix(entry.Name(), ".conf")
}

func findFirstSSHDirective(paths []string, lowerDirective string) (string, bool) {
	for _, path := range paths {
		if val, ok := readSSHDirectiveFromFile(path, lowerDirective); ok {
			return val, true
		}
	}
	return "", false
}

func readSSHDirectiveFromFile(path, lowerDirective string) (string, bool) {
	f, err := os.Open(path) // #nosec G304 -- reading local host sshd_config under validated rootDir
	if err != nil {
		return "", false
	}
	defer func() { _ = f.Close() }()
	scanner := bufio.NewScanner(io.LimitReader(f, maxRepoFileBytes))
	for scanner.Scan() {
		if val, done, ok := parseSSHDirectiveLine(scanner.Text(), lowerDirective); done {
			return val, ok
		}
	}
	return "", false
}

func parseSSHDirectiveLine(line, lowerDirective string) (string, bool, bool) {
	normalized := strings.ReplaceAll(strings.TrimSpace(line), "=", " ")
	fields := strings.Fields(normalized)
	if isIgnorableConfigLine(fields) {
		return "", false, false
	}
	return matchSSHDirectiveFields(fields, lowerDirective)
}

func isIgnorableConfigLine(fields []string) bool {
	return len(fields) == 0 || strings.HasPrefix(fields[0], "#")
}

func matchSSHDirectiveFields(fields []string, lowerDirective string) (string, bool, bool) {
	keyword := strings.ToLower(fields[0])
	if keyword == "match" {
		return "", true, false
	}
	if keyword == lowerDirective && len(fields) >= 2 {
		return fields[1], true, true
	}
	return "", false, false
}

// CollectRepos inspects configured APT/YUM/DNF/Zypper/APK repository files and GPG policy read-only.
func CollectRepos(env probe.Env) ReposPayload {
	root := normalizeRoot(env.RootDir)
	sources := gatherAllRepoSources(root)
	if len(sources) == 0 {
		ok := false
		gpg := false
		return ReposPayload{
			AccessOK:          &ok,
			GPGVerified:       &gpg,
			ConfiguredSources: []string{},
			CheckDetail:       "no_repositories_configured",
		}
	}
	gpgOK := HasTrustedKeyring(root) && !HasUnsignedRepoDirective(root)
	return ReposPayload{
		AccessOK:          nil,
		GPGVerified:       &gpgOK,
		ConfiguredSources: sources,
		CheckDetail:       "configured_sources_detected_offline",
	}
}

func gatherAllRepoSources(root string) []string {
	sources := []string{}
	sources = append(sources, collectAptSources(root)...)
	sources = append(sources, collectIniRepoDir(filepath.Join(root, "etc/yum.repos.d"))...)
	sources = append(sources, collectIniRepoDir(filepath.Join(root, "etc/zypp/repos.d"))...)
	sources = append(sources, readNonCommentLines(filepath.Join(root, "etc/apk/repositories"))...)
	return sources
}

func collectAptSources(root string) []string {
	sources := readNonCommentLines(filepath.Join(root, "etc/apt/sources.list"))
	aptDir := filepath.Join(root, "etc/apt/sources.list.d")
	entries, err := os.ReadDir(aptDir)
	if err != nil {
		return sources
	}
	for _, e := range entries {
		sources = append(sources, readAptDirEntry(aptDir, e)...)
	}
	return sources
}

func readAptDirEntry(aptDir string, e os.DirEntry) []string {
	if e.IsDir() || strings.HasPrefix(e.Name(), ".") {
		return nil
	}
	fullPath := filepath.Join(aptDir, e.Name())
	if strings.HasSuffix(e.Name(), ".list") {
		return readNonCommentLines(fullPath)
	}
	if strings.HasSuffix(e.Name(), ".sources") {
		return readDeb822SourcesFile(fullPath)
	}
	return nil
}

func collectIniRepoDir(dir string) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".repo") {
			continue
		}
		out = append(out, extractIniRepoURLs(filepath.Join(dir, e.Name()))...)
	}
	return out
}

type iniRepoURLState struct {
	result     []string
	stanzaURLs []string
	disabled   bool
}

func (s *iniRepoURLState) flush() {
	if !s.disabled && len(s.stanzaURLs) > 0 {
		s.result = append(s.result, s.stanzaURLs...)
	}
	s.stanzaURLs = nil
	s.disabled = false
}

func (s *iniRepoURLState) feedLine(trimmed string) {
	if isIniCommentOrEmpty(trimmed) {
		return
	}
	if isIniSectionHeader(trimmed) {
		s.flush()
		return
	}
	s.feedKeyValue(trimmed)
}

func (s *iniRepoURLState) feedKeyValue(trimmed string) {
	key, val, ok := strings.Cut(trimmed, "=")
	if !ok {
		return
	}
	s.applyKeyValue(strings.ToLower(strings.TrimSpace(key)), val, trimmed)
}

func (s *iniRepoURLState) applyKeyValue(lowerKey, val, trimmed string) {
	if lowerKey == "enabled" {
		s.disabled = isIniDisabledValue(val)
		return
	}
	if isIniRepoURLKey(lowerKey) && strings.TrimSpace(val) != "" {
		s.stanzaURLs = append(s.stanzaURLs, trimmed)
	}
}

func isIniRepoURLKey(lowerKey string) bool {
	switch lowerKey {
	case "baseurl", "mirrorlist", "metalink":
		return true
	default:
		return false
	}
}

func parseIniRepoURLs(r io.Reader) []string {
	var state iniRepoURLState
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		state.feedLine(strings.TrimSpace(scanner.Text()))
	}
	state.flush()
	return state.result
}

func extractIniRepoURLs(path string) []string {
	f, err := os.Open(path) // #nosec G304 -- reading local host .repo file under validated rootDir
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	return parseIniRepoURLs(io.LimitReader(f, maxRepoFileBytes))
}

// HasTrustedKeyring checks for local GPG keyrings or inline DEB822 Signed-By blocks.
func HasTrustedKeyring(rootDir string) bool {
	if hasTrustedKeyringFile(rootDir) {
		return true
	}
	if hasTrustedKeyringDirEntry(rootDir) {
		return true
	}
	return hasInlineDeb822SignedBy(rootDir)
}

func hasTrustedKeyringFile(rootDir string) bool {
	info, err := os.Stat(filepath.Join(rootDir, "etc/apt/trusted.gpg"))
	return err == nil && !info.IsDir() && info.Size() > 0
}

func hasTrustedKeyringDirEntry(rootDir string) bool {
	dirs := []string{
		"etc/apt/trusted.gpg.d",
		"usr/share/keyrings",
		"etc/pki/rpm-gpg",
		"etc/apk/keys",
		"usr/lib/rpm/gnupg/keys",
	}
	for _, rel := range dirs {
		if dirHasVisibleFile(filepath.Join(rootDir, rel)) {
			return true
		}
	}
	return false
}

func dirHasVisibleFile(dir string) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, entry := range entries {
		if !entry.IsDir() && !strings.HasPrefix(entry.Name(), ".") {
			return true
		}
	}
	return false
}

func isDeb822SourcesEntry(e os.DirEntry) bool {
	return !e.IsDir() && !strings.HasPrefix(e.Name(), ".") && strings.HasSuffix(e.Name(), ".sources")
}

func isIniRepoEntry(e os.DirEntry) bool {
	return !e.IsDir() && strings.HasSuffix(e.Name(), ".repo")
}

func hasInlineDeb822SignedBy(rootDir string) bool {
	dir := filepath.Join(rootDir, "etc/apt/sources.list.d")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if isSignedDeb822Entry(dir, e) {
			return true
		}
	}
	return false
}

func isSignedDeb822Entry(dir string, e os.DirEntry) bool {
	return isDeb822SourcesEntry(e) && fileHasActiveDeb822SignedBy(filepath.Join(dir, e.Name()))
}

func fileHasActiveDeb822SignedBy(path string) bool {
	f, err := os.Open(path) // #nosec G304 -- reading local host .sources file under validated rootDir
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	return hasActiveDeb822SignedBy(io.LimitReader(f, maxRepoFileBytes))
}

type deb822SignedByState struct {
	signedFound bool
	disabled    bool
	signedBy    bool
	activeField string
}

func (s *deb822SignedByState) flush() {
	if !s.disabled && s.signedBy {
		s.signedFound = true
	}
	s.disabled = false
	s.signedBy = false
	s.activeField = ""
}

func applyDeb822SignedBy(val string, signedBy *bool) {
	if val != "" && val != "." {
		*signedBy = true
	}
}

func (s *deb822SignedByState) feedLine(raw string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		s.flush()
		return
	}
	if strings.HasPrefix(trimmed, "#") {
		return
	}
	if isContinuationLine(raw) {
		s.feedContinuation(trimmed)
		return
	}
	s.feedHeader(raw)
}

func (s *deb822SignedByState) feedContinuation(trimmed string) {
	switch s.activeField {
	case "signed-by":
		applyDeb822SignedBy(trimmed, &s.signedBy)
	case "enabled":
		applyDeb822Enabled(trimmed, &s.disabled)
	}
}

func (s *deb822SignedByState) feedHeader(raw string) {
	s.activeField = ""
	key, val, ok := strings.Cut(raw, ":")
	if !ok {
		return
	}
	val = strings.TrimSpace(val)
	switch strings.ToLower(strings.TrimSpace(key)) {
	case "signed-by":
		s.activeField = "signed-by"
		applyDeb822SignedBy(val, &s.signedBy)
	case "enabled":
		s.activeField = "enabled"
		applyDeb822Enabled(val, &s.disabled)
	}
}

func hasActiveDeb822SignedBy(r io.Reader) bool {
	var state deb822SignedByState
	reader := bufio.NewReader(r)
	firstLine := true
	for {
		raw, err := reader.ReadString('\n')
		if shouldStopReading(raw, err) {
			break
		}
		state.feedLine(cleanDeb822Line(raw, &firstLine))
		if err == io.EOF {
			break
		}
	}
	state.flush()
	return state.signedFound
}

// HasUnsignedRepoDirective returns true if any APT, YUM/DNF, or Zypper config disables GPG verification.
func HasUnsignedRepoDirective(rootDir string) bool {
	if hasUnsignedAptConfig(rootDir) {
		return true
	}
	if hasUnsignedRPMGlobalConfig(rootDir) {
		return true
	}
	return hasUnsignedRepoDir(filepath.Join(rootDir, "etc/yum.repos.d")) ||
		hasUnsignedRepoDir(filepath.Join(rootDir, "etc/zypp/repos.d"))
}

func hasUnsignedAptConfig(rootDir string) bool {
	if fileMatchesLinePattern(filepath.Join(rootDir, "etc/apt/sources.list"), aptTrustedYesRe) {
		return true
	}
	return hasUnsignedAptDir(filepath.Join(rootDir, "etc/apt/sources.list.d"))
}

func hasUnsignedAptDir(dir string) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if isUnsignedAptDirEntry(dir, e) {
			return true
		}
	}
	return false
}

func isVisibleFile(e os.DirEntry) bool {
	return !e.IsDir() && !strings.HasPrefix(e.Name(), ".")
}

func isUnsignedAptDirEntry(dir string, e os.DirEntry) bool {
	if !isVisibleFile(e) {
		return false
	}
	fullPath := filepath.Join(dir, e.Name())
	if strings.HasSuffix(e.Name(), ".list") {
		return fileMatchesLinePattern(fullPath, aptTrustedYesRe)
	}
	if strings.HasSuffix(e.Name(), ".sources") {
		return fileHasUnsignedDeb822Stanza(fullPath)
	}
	return false
}

func hasUnsignedRPMGlobalConfig(rootDir string) bool {
	globals := []string{
		"etc/dnf/dnf.conf",
		"etc/yum.conf",
		"etc/zypp/zypp.conf",
	}
	for _, rel := range globals {
		if fileMatchesLinePattern(filepath.Join(rootDir, rel), rpmGPGCheckOffRe) {
			return true
		}
	}
	return false
}

func hasUnsignedRepoDir(dir string) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if isUnsignedIniRepoEntry(dir, e) {
			return true
		}
	}
	return false
}

func isUnsignedIniRepoEntry(dir string, e os.DirEntry) bool {
	return isIniRepoEntry(e) && fileHasUnsignedIniStanza(filepath.Join(dir, e.Name()))
}

func fileHasUnsignedIniStanza(path string) bool {
	f, err := os.Open(path) // #nosec G304 -- reading local host .repo file under validated rootDir
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	return hasUnsignedIniStanza(io.LimitReader(f, maxRepoFileBytes))
}

type iniRepoStanza struct {
	disabled   bool
	gpgOff     bool
	repoGPGOff bool
}

func (s *iniRepoStanza) isUnsignedActive() bool {
	return !s.disabled && (s.gpgOff || s.repoGPGOff)
}

func (s *iniRepoStanza) reset() {
	*s = iniRepoStanza{}
}

func isIniDisabledValue(val string) bool {
	switch strings.ToLower(strings.TrimSpace(val)) {
	case "0", "false", "no", "off":
		return true
	default:
		return false
	}
}

func (s *iniRepoStanza) applyKeyValue(key, val string) {
	switch strings.ToLower(strings.TrimSpace(key)) {
	case "enabled":
		s.disabled = isIniDisabledValue(val)
	case "gpgcheck":
		s.gpgOff = isIniDisabledValue(val)
	case "repo_gpgcheck":
		s.repoGPGOff = isIniDisabledValue(val)
	}
}

func isIniSectionHeader(trimmed string) bool {
	return strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]")
}

func isIniCommentOrEmpty(trimmed string) bool {
	return trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";")
}

func hasUnsignedIniStanza(r io.Reader) bool {
	var stanza iniRepoStanza
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		if processIniRepoLine(&stanza, strings.TrimSpace(scanner.Text())) {
			return true
		}
	}
	return stanza.isUnsignedActive()
}

func processIniRepoLine(stanza *iniRepoStanza, trimmed string) bool {
	if isIniCommentOrEmpty(trimmed) {
		return false
	}
	if isIniSectionHeader(trimmed) {
		unsigned := stanza.isUnsignedActive()
		stanza.reset()
		return unsigned
	}
	if key, val, ok := strings.Cut(trimmed, "="); ok {
		stanza.applyKeyValue(key, val)
	}
	return false
}

func fileHasUnsignedDeb822Stanza(path string) bool {
	f, err := os.Open(path) // #nosec G304 -- reading local host .sources file under validated rootDir
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	return hasUnsignedDeb822Stanza(io.LimitReader(f, maxRepoFileBytes))
}

type deb822TrustState struct {
	unsignedFound bool
	disabled      bool
	trusted       bool
	activeField   string
}

func (s *deb822TrustState) flush() {
	if !s.disabled && s.trusted {
		s.unsignedFound = true
	}
	s.disabled = false
	s.trusted = false
	s.activeField = ""
}

func applyDeb822Trusted(val string, trusted *bool) {
	switch strings.ToLower(strings.TrimSpace(val)) {
	case "yes", "true", "1", "on", "enable", "with":
		*trusted = true
	case "no", "false", "0", "off", "disable", "without":
		*trusted = false
	}
}

func isContinuationLine(raw string) bool {
	return raw[0] == ' ' || raw[0] == '\t'
}

func (s *deb822TrustState) feedLine(raw string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		s.flush()
		return
	}
	if strings.HasPrefix(trimmed, "#") {
		return
	}
	if isContinuationLine(raw) {
		s.feedContinuation(trimmed)
		return
	}
	s.feedHeader(raw)
}

func (s *deb822TrustState) feedContinuation(trimmed string) {
	switch s.activeField {
	case "trusted":
		applyDeb822Trusted(trimmed, &s.trusted)
	case "enabled":
		applyDeb822Enabled(trimmed, &s.disabled)
	}
}

func (s *deb822TrustState) feedHeader(raw string) {
	s.activeField = ""
	key, val, ok := strings.Cut(raw, ":")
	if !ok {
		return
	}
	val = strings.TrimSpace(val)
	switch strings.ToLower(strings.TrimSpace(key)) {
	case "trusted":
		s.activeField = "trusted"
		applyDeb822Trusted(val, &s.trusted)
	case "enabled":
		s.activeField = "enabled"
		applyDeb822Enabled(val, &s.disabled)
	}
}

func hasUnsignedDeb822Stanza(r io.Reader) bool {
	var state deb822TrustState
	reader := bufio.NewReader(r)
	firstLine := true
	for {
		raw, err := reader.ReadString('\n')
		if shouldStopReading(raw, err) {
			break
		}
		state.feedLine(cleanDeb822Line(raw, &firstLine))
		if err == io.EOF {
			break
		}
	}
	state.flush()
	return state.unsignedFound
}

func lineMatchesActivePattern(raw string, re *regexp.Regexp) bool {
	line := strings.TrimSpace(raw)
	return line != "" && !strings.HasPrefix(line, "#") && re.MatchString(line)
}

func fileMatchesLinePattern(path string, re *regexp.Regexp) bool {
	f, err := os.Open(path) // #nosec G304 -- reading local host repository config under validated rootDir
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	scanner := bufio.NewScanner(io.LimitReader(f, maxRepoFileBytes))
	for scanner.Scan() {
		if lineMatchesActivePattern(scanner.Text(), re) {
			return true
		}
	}
	return false
}

func readNonCommentLines(path string) []string {
	f, err := os.Open(path) // #nosec G304 -- reading local host repository config under validated rootDir
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	var lines []string
	scanner := bufio.NewScanner(io.LimitReader(f, maxRepoFileBytes))
	for scanner.Scan() {
		trimmed := strings.TrimSpace(scanner.Text())
		if trimmed != "" && !strings.HasPrefix(trimmed, "#") {
			lines = append(lines, trimmed)
		}
	}
	return lines
}

func readDeb822SourcesFile(path string) []string {
	f, err := os.Open(path) // #nosec G304 -- reading local host .sources file under validated rootDir
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	return ParseDeb822Sources(io.LimitReader(f, maxRepoFileBytes))
}

func appendDeb822URIs(dst []string, raw string) []string {
	for _, field := range strings.Fields(raw) {
		if field != "." {
			dst = append(dst, field)
		}
	}
	return dst
}

func applyDeb822Enabled(val string, disabled *bool) {
	switch strings.ToLower(strings.TrimSpace(val)) {
	case "no", "false", "0", "off", "disable", "without":
		*disabled = true
	case "yes", "true", "1", "on", "enable", "with":
		*disabled = false
	}
}

type deb822State struct {
	result      []string
	stanzaURIs  []string
	disabled    bool
	activeField string
}

func (s *deb822State) flush() {
	if !s.disabled && len(s.stanzaURIs) > 0 {
		s.result = append(s.result, s.stanzaURIs...)
	}
	s.stanzaURIs = nil
	s.disabled = false
	s.activeField = ""
}

func (s *deb822State) feedLine(raw string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		s.flush()
		return
	}
	if strings.HasPrefix(trimmed, "#") {
		return
	}
	if raw[0] == ' ' || raw[0] == '\t' {
		s.feedContinuation(trimmed)
		return
	}
	s.feedHeader(raw)
}

func (s *deb822State) feedContinuation(trimmed string) {
	switch s.activeField {
	case "uris":
		s.stanzaURIs = appendDeb822URIs(s.stanzaURIs, trimmed)
	case "enabled":
		applyDeb822Enabled(trimmed, &s.disabled)
	}
}

func (s *deb822State) feedHeader(raw string) {
	s.activeField = ""
	key, val, ok := strings.Cut(raw, ":")
	if !ok {
		return
	}
	val = strings.TrimSpace(val)
	switch strings.ToLower(strings.TrimSpace(key)) {
	case "uris":
		s.activeField = "uris"
		s.stanzaURIs = appendDeb822URIs(s.stanzaURIs, val)
	case "enabled":
		s.activeField = "enabled"
		applyDeb822Enabled(val, &s.disabled)
	}
}

// ParseDeb822Sources extracts enabled repository URIs from a DEB822 APT .sources stream.
func ParseDeb822Sources(r io.Reader) []string {
	var state deb822State
	reader := bufio.NewReader(r)
	firstLine := true
	for {
		raw, err := reader.ReadString('\n')
		if shouldStopReading(raw, err) {
			break
		}
		raw = cleanDeb822Line(raw, &firstLine)
		state.feedLine(raw)
		if err == io.EOF {
			break
		}
	}
	state.flush()
	return state.result
}

func shouldStopReading(raw string, err error) bool {
	if err != nil && err != io.EOF {
		return true
	}
	return err == io.EOF && raw == ""
}

func cleanDeb822Line(raw string, firstLine *bool) string {
	raw = strings.TrimRight(raw, "\r\n")
	if *firstLine {
		raw = strings.TrimPrefix(raw, "\xef\xbb\xbf")
		*firstLine = false
	}
	return raw
}
