package probe

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestProbeDistroInitAndArchFallbacks(t *testing.T) {
	// 1. Debian legacy without /etc/os-release + SysVinit + /etc/machine-id fallback
	debRoot := t.TempDir()
	for _, p := range []string{"etc", "etc/init.d", "proc/sys/kernel"} {
		if err := os.MkdirAll(filepath.Join(debRoot, p), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(debRoot, "etc/debian_version"), []byte("8.11\n"), 0o600)
	_ = os.WriteFile(filepath.Join(debRoot, "proc/sys/kernel/osrelease"), []byte("3.16.0-4-amd64\n"), 0o600)
	res := Run(Env{
		RootDir:  debRoot,
		Arch:     "386",
		Hostname: func() (string, error) { return "", errors.New("no host") },
		LookPath: func(string) (string, error) { return "", errors.New("missing") },
	})
	if res.OSFamily != "debian" || res.OSVersion != "8" || res.InitSystem != "sysvinit" || res.Arch != "386" {
		t.Fatalf("unexpected legacy debian probe result: %+v", res)
	}

	// 2. RHEL/CentOS legacy /etc/redhat-release + OpenRC
	rhelRoot := t.TempDir()
	for _, p := range []string{"etc", "run/openrc"} {
		if err := os.MkdirAll(filepath.Join(rhelRoot, p), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(rhelRoot, "etc/redhat-release"), []byte("CentOS Linux release 7.9.2009 (Core)\n"), 0o600)
	res2 := Run(Env{
		RootDir:  rhelRoot,
		Arch:     "arm64",
		Hostname: func() (string, error) { return "centos7-node", nil },
		LookPath: func(bin string) (string, error) {
			if bin == "rc-service" || bin == "netstat" {
				return "/sbin/" + bin, nil
			}
			return "", errors.New("missing")
		},
	})
	if res2.OSFamily != "centos" || res2.InitSystem != "openrc" || res2.Arch != "arm64" {
		t.Fatalf("unexpected legacy centos/openrc probe: %+v", res2)
	}

	// 3. SUSE os-release normalization
	suseRoot := t.TempDir()
	_ = os.MkdirAll(filepath.Join(suseRoot, "etc"), 0o755)
	_ = os.WriteFile(filepath.Join(suseRoot, "etc/os-release"), []byte("ID=\"sles\"\nNAME=\"SLES\"\nVERSION_ID=\"15.5\"\n"), 0o600)
	res3 := Run(Env{
		RootDir:  suseRoot,
		Hostname: func() (string, error) { return "suse-box", nil },
		LookPath: func(string) (string, error) { return "", errors.New("missing") },
	})
	if res3.OSFamily != "suse" || res3.OSVersion != "15.5" {
		t.Fatalf("unexpected suse probe: %+v", res3)
	}
}
