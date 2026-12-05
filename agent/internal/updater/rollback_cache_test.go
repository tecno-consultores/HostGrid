package updater

import (
	"errors"
	"strings"
	"testing"
)

func TestBuildLocalRPMRollbackCmdBranches(t *testing.T) {
	files := []string{"/tmp/openssh-8.4.rpm"}

	// 1. When rpm is present, all RPM-family managers prefer rpm -Uvh --oldpackage.
	rpmLookPath := func(bin string) (string, error) {
		if bin == "rpm" {
			return "/usr/bin/rpm", nil
		}
		return "", errors.New("not found")
	}
	cmdBin, args, _, err := buildLocalRPMRollbackCmd(rpmLookPath, PackageManagerZypper, "/usr/bin/zypper", files)
	if err != nil || cmdBin != "/usr/bin/rpm" || !strings.Contains(strings.Join(args, " "), "-Uvh --oldpackage") {
		t.Fatalf("expected /usr/bin/rpm -Uvh --oldpackage, got bin=%q args=%v err=%v", cmdBin, args, err)
	}

	// 2. When lookPath is nil on DNF/YUM, fall back to pmBin -y downgrade.
	cmdBin, args, _, err = buildLocalRPMRollbackCmd(nil, PackageManagerDNF, "/usr/bin/dnf", files)
	if err != nil || cmdBin != "/usr/bin/dnf" || !strings.Contains(strings.Join(args, " "), "-y downgrade") {
		t.Fatalf("expected /usr/bin/dnf -y downgrade, got bin=%q args=%v err=%v", cmdBin, args, err)
	}
}
