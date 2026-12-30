package collectors

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/tecno-consultores/HostGrid/agent/internal/probe"
)

// PackageItem matches SPEC.md section 4.5 package inventory schema.
type PackageItem struct {
	PackageManager string `json:"package_manager"`
	Name           string `json:"name"`
	SourcePackage  string `json:"source_package,omitempty"`
	Epoch          string `json:"epoch"`
	Version        string `json:"version"`
	Release        string `json:"release"`
	Arch           string `json:"arch"`
}

// CollectSBOM extracts installed packages from dpkg, rpm, or apk without running package managers mutatively.
func CollectSBOM(ctx context.Context, env probe.Env) ([]PackageItem, error) {
	root := normalizeRoot(env.RootDir)
	if pkgs, ok, err := tryCollectDpkg(root); ok {
		return pkgs, err
	}
	if pkgs, ok, err := tryCollectRPM(ctx, env); ok {
		return pkgs, err
	}
	if pkgs, ok, err := tryCollectApk(root); ok {
		return pkgs, err
	}
	return []PackageItem{}, nil
}

func tryCollectDpkg(root string) ([]PackageItem, bool, error) {
	f, err := os.Open(filepath.Join(root, "var/lib/dpkg/status")) // #nosec G304 -- reading system dpkg status file
	if err != nil {
		return nil, false, nil
	}
	defer func() { _ = f.Close() }()
	pkgs, parseErr := ParseDpkgStatus(f)
	return pkgs, true, parseErr
}

func tryCollectRPM(ctx context.Context, env probe.Env) ([]PackageItem, bool, error) {
	if env.LookPath == nil {
		return nil, false, nil
	}
	rpmBin, err := env.LookPath("rpm")
	if err != nil {
		return nil, false, nil
	}
	pkgs, rpmErr := collectRPM(ctx, rpmBin)
	return pkgs, true, rpmErr
}

func tryCollectApk(root string) ([]PackageItem, bool, error) {
	f, err := os.Open(filepath.Join(root, "lib/apk/db/installed")) // #nosec G304 -- reading system apk db file
	if err != nil {
		return nil, false, nil
	}
	defer func() { _ = f.Close() }()
	pkgs, parseErr := ParseApkInstalled(f)
	return pkgs, true, parseErr
}

// ParseDpkgStatus parses /var/lib/dpkg/status stanzas and keeps only installed packages.
func ParseDpkgStatus(r io.Reader) ([]PackageItem, error) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)

	var packages []PackageItem
	stanza := make(map[string]string)

	for scanner.Scan() {
		line := scanner.Text()
		if strings.TrimSpace(line) == "" {
			packages = appendDpkgStanza(packages, stanza)
			stanza = make(map[string]string)
			continue
		}
		recordDpkgHeader(stanza, line)
	}
	packages = appendDpkgStanza(packages, stanza)
	return packages, scanner.Err()
}

func recordDpkgHeader(stanza map[string]string, line string) {
	if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
		return
	}
	k, v, ok := strings.Cut(line, ":")
	if ok {
		stanza[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
}

func isDpkgInstalledStatus(status string) bool {
	fields := strings.Fields(status)
	return len(fields) == 3 && fields[2] == "installed"
}

func appendDpkgStanza(packages []PackageItem, stanza map[string]string) []PackageItem {
	if !isDpkgInstalledStatus(stanza["Status"]) || stanza["Package"] == "" || stanza["Version"] == "" {
		return packages
	}
	epoch, version := splitEpoch(stanza["Version"])
	srcPkg := defaultIfEmpty(parseDpkgSource(stanza["Source"]), stanza["Package"])
	arch := defaultIfEmpty(stanza["Architecture"], "unknown")
	return append(packages, PackageItem{
		PackageManager: "dpkg",
		Name:           stanza["Package"],
		SourcePackage:  srcPkg,
		Epoch:          epoch,
		Version:        version,
		Release:        "",
		Arch:           arch,
	})
}

func defaultIfEmpty(val, fallback string) string {
	if val == "" {
		return fallback
	}
	return val
}

func splitEpoch(rawVersion string) (string, string) {
	idx := strings.IndexByte(rawVersion, ':')
	if idx > 0 && isNumericDir(rawVersion[:idx]) {
		return rawVersion[:idx], rawVersion[idx+1:]
	}
	return "", rawVersion
}

func parseDpkgSource(raw string) string {
	fields := strings.Fields(raw)
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}

func collectRPM(ctx context.Context, rpmBin string) ([]PackageItem, error) {
	cmd := exec.CommandContext( // #nosec G204 -- rpm binary resolved via LookPath with fixed query args
		ctx, rpmBin, "-qa", "--qf",
		"%{NAME}\t%{SOURCERPM}\t%{EPOCH}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\n",
	)
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	return ParseRPMOutput(bytes.NewReader(out))
}

// ParseRPMOutput parses tab-delimited rpm -qa --qf output.
func ParseRPMOutput(r io.Reader) ([]PackageItem, error) {
	scanner := bufio.NewScanner(r)
	var packages []PackageItem
	for scanner.Scan() {
		if item, ok := parseRPMLine(scanner.Text()); ok {
			packages = append(packages, item)
		}
	}
	return packages, scanner.Err()
}

func parseRPMLine(raw string) (PackageItem, bool) {
	fields := strings.Split(strings.TrimSpace(raw), "\t")
	if len(fields) < 6 {
		return PackageItem{}, false
	}
	name := strings.TrimSpace(fields[0])
	if name == "" || name == "gpg-pubkey" {
		return PackageItem{}, false
	}
	return PackageItem{
		PackageManager: "rpm",
		Name:           name,
		SourcePackage:  cleanSourceRPM(fields[1], name),
		Epoch:          stripRPMNone(fields[2], ""),
		Version:        strings.TrimSpace(fields[3]),
		Release:        strings.TrimSpace(fields[4]),
		Arch:           stripRPMNone(fields[5], "unknown"),
	}, true
}

func stripRPMNone(val, fallback string) string {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" || trimmed == "(none)" {
		return fallback
	}
	return trimmed
}

func cleanSourceRPM(srcRPM, fallbackName string) string {
	trimmed := stripRPMNone(srcRPM, "")
	if trimmed == "" {
		return fallbackName
	}
	trimmed = strings.TrimSuffix(trimmed, ".src.rpm")
	parts := strings.Split(trimmed, "-")
	if len(parts) >= 3 {
		return strings.Join(parts[:len(parts)-2], "-")
	}
	return fallbackName
}

// ParseApkInstalled parses Alpine Linux /lib/apk/db/installed records.
func ParseApkInstalled(r io.Reader) ([]PackageItem, error) {
	scanner := bufio.NewScanner(r)
	var packages []PackageItem
	cur := newApkItem()

	for scanner.Scan() {
		line := scanner.Text()
		if strings.TrimSpace(line) == "" {
			packages = appendApkItem(packages, cur)
			cur = newApkItem()
			continue
		}
		applyApkField(&cur, line)
	}
	packages = appendApkItem(packages, cur)
	return packages, scanner.Err()
}

func newApkItem() PackageItem {
	return PackageItem{PackageManager: "apk", Arch: "unknown"}
}

func appendApkItem(packages []PackageItem, cur PackageItem) []PackageItem {
	if cur.Name == "" || cur.Version == "" {
		return packages
	}
	cur.SourcePackage = defaultIfEmpty(cur.SourcePackage, cur.Name)
	return append(packages, cur)
}

var apkFieldSetters = map[byte]func(*PackageItem, string){
	'P': func(cur *PackageItem, val string) { cur.Name = val },
	'V': func(cur *PackageItem, val string) { cur.Version = val },
	'A': func(cur *PackageItem, val string) { cur.Arch = val },
	'o': func(cur *PackageItem, val string) { cur.SourcePackage = val },
}

func applyApkField(cur *PackageItem, line string) {
	if len(line) < 2 || line[1] != ':' {
		return
	}
	if set, ok := apkFieldSetters[line[0]]; ok {
		set(cur, strings.TrimSpace(line[2:]))
	}
}
