package updater

import (
	"regexp"
	"strings"
)

var zypperArrowRe = regexp.MustCompile(`^([a-zA-Z0-9][a-zA-Z0-9.+_-]*)\s+\(([^\s)]+)\s+->\s+([^\s)]+)\)`)

func zypperRepoCheckArgs() []string {
	return []string{"--non-interactive", "lr", "-E"}
}

func zypperDryRunArgs(packages []string) []string {
	return append([]string{"--non-interactive", "update", "--dry-run", "--"}, packages...)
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
	if m := zypperArrowRe.FindStringSubmatch(line); len(m) == 4 {
		return PackageChange{
			Name:           m[1],
			CurrentVersion: m[2],
			TargetVersion:  m[3],
			Action:         "upgrade",
		}, true
	}
	return parseZypperTableLine(line)
}

func parseZypperTableLine(line string) (PackageChange, bool) {
	if !strings.Contains(line, "|") {
		return PackageChange{}, false
	}
	parts := strings.Split(line, "|")
	if len(parts) < 5 {
		return PackageChange{}, false
	}
	name := strings.TrimSpace(parts[1])
	target := strings.TrimSpace(parts[3])
	if !validPackageNameRe.MatchString(name) || !validVersionRe.MatchString(target) {
		return PackageChange{}, false
	}
	return PackageChange{
		Name:           name,
		CurrentVersion: strings.TrimSpace(parts[2]),
		TargetVersion:  target,
		Action:         "upgrade",
	}, true
}
