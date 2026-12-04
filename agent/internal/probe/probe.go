package probe

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// CapabilityItem describes whether a host inspection feature is supported or degraded.
type CapabilityItem struct {
	Status       string `json:"status"`
	Binary       string `json:"binary,omitempty"`
	Reason       string `json:"reason,omitempty"`
	FallbackUsed bool   `json:"fallback_used"`
}

// ProbeResult captures OS identity, init system, architecture, and detected capabilities.
type ProbeResult struct {
	Hostname      string                    `json:"-"`
	MachineIDHash string                    `json:"-"`
	OSFamily      string                    `json:"os_family"`
	OSName        string                    `json:"os_name"`
	OSVersion     string                    `json:"os_version"`
	KernelVersion string                    `json:"kernel_version"`
	Arch          string                    `json:"arch"`
	InitSystem    string                    `json:"init_system"`
	Capabilities  map[string]CapabilityItem `json:"capabilities"`
}

// Env abstracts host filesystem root and binary lookup for deterministic testing.
type Env struct {
	RootDir  string
	LookPath func(file string) (string, error)
	Hostname func() (string, error)
	Arch     string
}

// DefaultEnv returns an Env pointing at the live Linux host filesystem.
func DefaultEnv() Env {
	return Env{
		RootDir:  "/",
		LookPath: exec.LookPath,
		Hostname: os.Hostname,
		Arch:     runtime.GOARCH,
	}
}

func (e Env) join(rel string) string {
	cleaned := strings.TrimPrefix(rel, "/")
	if e.RootDir == "" || e.RootDir == "/" {
		return "/" + cleaned
	}
	return filepath.Join(e.RootDir, cleaned)
}

func (e Env) pathExists(rel string) bool {
	_, err := os.Stat(e.join(rel))
	return err == nil
}

func (e Env) readTrimmed(rel string) string {
	data, err := os.ReadFile(e.join(rel)) // #nosec G304 -- reading fixed system metadata files under RootDir
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func (e Env) hasBinary(name string) (string, bool) {
	if e.LookPath == nil {
		return "", false
	}
	p, err := e.LookPath(name)
	if err != nil {
		return "", false
	}
	return p, true
}

func fillEnvDefaults(env Env) Env {
	if env.RootDir == "" {
		env.RootDir = "/"
	}
	if env.LookPath == nil {
		env.LookPath = exec.LookPath
	}
	if env.Hostname == nil {
		env.Hostname = os.Hostname
	}
	if env.Arch == "" {
		env.Arch = runtime.GOARCH
	}
	return env
}

// Run executes the Capability Probe without failing on missing modern binaries.
func Run(env Env) ProbeResult {
	env = fillEnvDefaults(env)
	hostname := resolveHostname(env)
	osFamily, osName, osVersion := detectOS(env)
	kernel := fallbackString(env.readTrimmed("/proc/sys/kernel/osrelease"), "unknown")
	initSystem := detectInitSystem(env)

	return ProbeResult{
		Hostname:      hostname,
		MachineIDHash: computeMachineIDHash(env, hostname),
		OSFamily:      osFamily,
		OSName:        osName,
		OSVersion:     osVersion,
		KernelVersion: kernel,
		Arch:          normalizeArch(env.Arch),
		InitSystem:    initSystem,
		Capabilities:  probeAllCapabilities(env, initSystem),
	}
}

func resolveHostname(env Env) string {
	hostname, err := env.Hostname()
	if err != nil || strings.TrimSpace(hostname) == "" {
		return "unknown-host"
	}
	return hostname
}

func fallbackString(val, fallback string) string {
	if val == "" {
		return fallback
	}
	return val
}

func probeAllCapabilities(env Env, initSystem string) map[string]CapabilityItem {
	return map[string]CapabilityItem{
		"network_inspector":  probeNetworkInspector(env),
		"firewall_inspector": probeFirewallInspector(env),
		"systemd_security":   probeSystemdSecurity(env, initSystem),
		"mac_framework":      probeMACFramework(env),
		"package_manager":    probePackageManager(env),
	}
}

func normalizeArch(goarch string) string {
	switch goarch {
	case "amd64", "arm64", "386":
		return goarch
	default:
		return "amd64"
	}
}

func computeMachineIDHash(env Env, fallbackHostname string) string {
	raw := env.readTrimmed("/etc/machine-id")
	if raw == "" {
		raw = env.readTrimmed("/var/lib/dbus/machine-id")
	}
	if raw == "" {
		raw = "hostgrid-fallback:" + fallbackHostname
	}
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func detectOS(env Env) (string, string, string) {
	if content := env.readTrimmed("/etc/os-release"); content != "" {
		return parseOSFromRelease(content)
	}
	return detectLegacyOS(env)
}

func parseOSFromRelease(content string) (string, string, string) {
	kv := parseOSRelease(content)
	family := normalizeOSFamily(kv["ID"], kv["ID_LIKE"])
	name := fallbackString(fallbackString(kv["NAME"], kv["PRETTY_NAME"]), "Linux")
	ver := fallbackString(kv["VERSION_ID"], "unknown")
	return family, name, ver
}

func detectLegacyOS(env Env) (string, string, string) {
	if debVer := env.readTrimmed("/etc/debian_version"); debVer != "" {
		return "debian", "Debian GNU/Linux", strings.Split(debVer, ".")[0]
	}
	if rh := env.readTrimmed("/etc/redhat-release"); rh != "" {
		return parseRedHatRelease(rh)
	}
	if alp := env.readTrimmed("/etc/alpine-release"); alp != "" {
		return "alpine", "Alpine Linux", alp
	}
	return "other", "Unknown Linux", "unknown"
}

func parseRedHatRelease(rh string) (string, string, string) {
	family := "rhel"
	if strings.Contains(strings.ToLower(rh), "centos") {
		family = "centos"
	}
	return family, rh, extractFirstVersion(rh)
}

func parseOSRelease(content string) map[string]string {
	out := make(map[string]string)
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if k, v, ok := strings.Cut(trimmed, "="); ok {
			out[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), "\"'")
		}
	}
	return out
}

func normalizeOSFamily(id, idLike string) string {
	if family := exactOSFamily(strings.ToLower(strings.TrimSpace(id))); family != "" {
		return family
	}
	return likeOSFamily(strings.ToLower(idLike))
}

func exactOSFamily(id string) string {
	switch id {
	case "debian", "ubuntu", "centos", "rhel", "alpine":
		return id
	case "sles", "opensuse", "opensuse-leap", "opensuse-tumbleweed":
		return "suse"
	case "rocky", "almalinux", "ol", "fedora":
		return "rhel"
	default:
		return ""
	}
}

var osLikeMappings = []struct{ token, family string }{
	{"ubuntu", "ubuntu"},
	{"debian", "debian"},
	{"rhel", "rhel"},
	{"centos", "rhel"},
	{"suse", "suse"},
}

func likeOSFamily(like string) string {
	for _, m := range osLikeMappings {
		if strings.Contains(like, m.token) {
			return m.family
		}
	}
	return "other"
}

func extractFirstVersion(text string) string {
	for _, field := range strings.Fields(text) {
		if len(field) > 0 && field[0] >= '0' && field[0] <= '9' {
			return field
		}
	}
	return "unknown"
}

func detectInitSystem(env Env) string {
	checks := []struct{ path, init string }{
		{"/run/systemd/system", "systemd"},
		{"/run/openrc", "openrc"},
		{"/sbin/initctl", "upstart"},
		{"/etc/init.d", "sysvinit"},
	}
	for _, c := range checks {
		if env.pathExists(c.path) {
			return c.init
		}
	}
	return "unknown"
}

func probeNetworkInspector(env Env) CapabilityItem {
	if _, ok := env.hasBinary("ss"); ok {
		return CapabilityItem{Status: "supported", Binary: "ss", FallbackUsed: false}
	}
	if _, ok := env.hasBinary("netstat"); ok {
		return CapabilityItem{Status: "supported", Binary: "netstat", FallbackUsed: true}
	}
	if env.pathExists("/proc/net/tcp") {
		return CapabilityItem{Status: "supported", Binary: "/proc/net/tcp", FallbackUsed: true}
	}
	return CapabilityItem{Status: "not_supported_on_os", Reason: "no_ss_netstat_or_proc_net_tcp"}
}

func probeFirewallInspector(env Env) CapabilityItem {
	if _, ok := env.hasBinary("nft"); ok {
		return CapabilityItem{Status: "supported", Binary: "nft", FallbackUsed: false}
	}
	if _, ok := env.hasBinary("iptables"); ok {
		return CapabilityItem{Status: "supported", Binary: "iptables", FallbackUsed: true}
	}
	return CapabilityItem{Status: "not_supported_on_os", Reason: "no_nftables_or_iptables_detected"}
}

func probeSystemdSecurity(env Env, initSystem string) CapabilityItem {
	if initSystem != "systemd" {
		return CapabilityItem{Status: "not_supported_on_os", Reason: "init_system_is_" + initSystem}
	}
	if _, ok := env.hasBinary("systemctl"); ok {
		return CapabilityItem{Status: "supported", Binary: "systemctl", FallbackUsed: false}
	}
	return CapabilityItem{Status: "not_supported_on_os", Reason: "systemctl_binary_missing"}
}

func probeMACFramework(env Env) CapabilityItem {
	if _, ok := env.hasBinary("aa-status"); ok {
		return CapabilityItem{Status: "supported", Binary: "aa-status", FallbackUsed: false}
	}
	if _, ok := env.hasBinary("getenforce"); ok {
		return CapabilityItem{Status: "supported", Binary: "getenforce", FallbackUsed: false}
	}
	return CapabilityItem{Status: "not_supported_on_os", Reason: "no_selinux_or_apparmor_detected"}
}

func probePackageManager(env Env) CapabilityItem {
	if env.pathExists("/var/lib/dpkg/status") {
		return CapabilityItem{Status: "supported", Binary: "/var/lib/dpkg/status"}
	}
	if _, ok := env.hasBinary("rpm"); ok {
		return CapabilityItem{Status: "supported", Binary: "rpm"}
	}
	if env.pathExists("/lib/apk/db/installed") {
		return CapabilityItem{Status: "supported", Binary: "/lib/apk/db/installed"}
	}
	return CapabilityItem{Status: "not_supported_on_os", Reason: "no_supported_package_database"}
}
