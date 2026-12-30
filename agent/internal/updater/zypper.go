package updater

import (
	"regexp"
	"strings"
)

var (
	zypperArrowRe        = regexp.MustCompile(`^([a-zA-Z0-9][a-zA-Z0-9.+_-]*)\s+\(([^\s)]+)\s+->\s+([^\s)]+)\)`)
	zypperVerboseArrowRe = regexp.MustCompile(`^([a-zA-Z0-9][a-zA-Z0-9.+_-]*)\s+([^\s()]+)\s+->\s+([^\s()]+)(?:\s|$)`)
	validZypperStatuses  = map[string]bool{"v": true, "i": true, "i+": true}
	zypperHeaderTokens   = map[string]bool{"s": true, "status": true, "name": true, "repository": true}
)

func zypperRepoCheckArgs() []string {
	return []string{"--non-interactive", "lr", "-E"}
}

func zypperDryRunArgs(packages []string) []string {
	return append([]string{"--non-interactive", "update", "-v", "--dry-run", "--"}, packages...)
}

func zypperApplyArgs(packages []string) []string {
	return append([]string{"--non-interactive", "update", "--"}, packages...)
}

func zypperRollbackArgs(specs []string) []string {
	return append([]string{"--non-interactive", "install", "--oldpackage", "--force", "--"}, specs...)
}

func zypperRemoveArgs(packages []string) []string {
	return append([]string{"--non-interactive", "remove", "--"}, packages...)
}

func parseZypperDryRunLine(line string) (PackageChange, bool) {
	if ch, ok := parseZypperArrowMatch(zypperArrowRe.FindStringSubmatch(line)); ok {
		return ch, true
	}
	if ch, ok := parseZypperArrowMatch(zypperVerboseArrowRe.FindStringSubmatch(line)); ok {
		return ch, true
	}
	return parseZypperTableLine(line)
}

func parseZypperArrowMatch(m []string) (PackageChange, bool) {
	if len(m) != 4 || !isValidZypperVersion(m[2]) || !isValidZypperVersion(m[3]) {
		return PackageChange{}, false
	}
	return PackageChange{
		Name:           m[1],
		CurrentVersion: m[2],
		TargetVersion:  m[3],
		Action:         "upgrade",
	}, true
}

func parseZypperTableLine(line string) (PackageChange, bool) {
	if !strings.Contains(line, "|") {
		return PackageChange{}, false
	}
	parts := strings.Split(line, "|")
	status, name, current, target, ok := extractZypperTableFields(parts)
	if !ok || isZypperTableHeaderOrDivider(status, name) {
		return PackageChange{}, false
	}
	return buildZypperTableChange(status, name, current, target)
}

func extractZypperTableFields(parts []string) (status, name, current, target string, ok bool) {
	if len(parts) >= 6 {
		return strings.TrimSpace(parts[0]), strings.TrimSpace(parts[2]),
			strings.TrimSpace(parts[3]), strings.TrimSpace(parts[4]), true
	}
	if len(parts) == 5 {
		return strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1]),
			strings.TrimSpace(parts[2]), strings.TrimSpace(parts[3]), true
	}
	return "", "", "", "", false
}

func isZypperTableHeaderOrDivider(status, name string) bool {
	if zypperHeaderTokens[strings.ToLower(status)] || zypperHeaderTokens[strings.ToLower(name)] {
		return true
	}
	return strings.Contains(status, "--") || strings.Contains(name, "---")
}

func buildZypperTableChange(status, name, current, target string) (PackageChange, bool) {
	if !validZypperStatuses[status] || !validPackageNameRe.MatchString(name) || !isValidZypperVersion(target) {
		return PackageChange{}, false
	}
	return PackageChange{
		Name:           name,
		CurrentVersion: current,
		TargetVersion:  target,
		Action:         "upgrade",
	}, true
}

func isValidZypperVersion(v string) bool {
	return validVersionRe.MatchString(v) && containsDigit(v)
}

func containsDigit(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			return true
		}
	}
	return false
}
