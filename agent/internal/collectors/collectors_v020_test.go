package collectors_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/tecno-consultores/HostGrid/agent/internal/collectors"
	"github.com/tecno-consultores/HostGrid/agent/internal/probe"
)

func TestCollectReposGPGAndMetalinkAndZypper(t *testing.T) {
	root := t.TempDir()
	mustWrite := func(rel, content string) {
		t.Helper()
		full := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite("etc/yum.repos.d/rhel.repo", "[baseos]\nmetalink=https://mirrors.example.com/metalink?repo=baseos\ngpgcheck=1\n")
	mustWrite("etc/zypp/repos.d/sles.repo", "[oss]\nbaseurl=https://download.opensuse.org/distribution/leap/15.6/repo/oss/\ngpgcheck=1\n")
	mustWrite("etc/pki/rpm-gpg/RPM-GPG-KEY-redhat-release", "fake-gpg-key")

	repos := collectors.CollectRepos(probe.Env{RootDir: root})
	if len(repos.ConfiguredSources) != 2 {
		t.Fatalf("expected 2 sources (metalink + zypper baseurl), got %+v", repos.ConfiguredSources)
	}
	if repos.GPGVerified == nil || !*repos.GPGVerified {
		t.Fatalf("expected GPGVerified=true with trusted keyring and gpgcheck=1, got %+v", repos.GPGVerified)
	}

	// Global dnf.conf with gpgcheck=0 must mark GPGVerified=false.
	mustWrite("etc/dnf/dnf.conf", "[main]\ngpgcheck=0\n")
	unsignedRepos := collectors.CollectRepos(probe.Env{RootDir: root})
	if unsignedRepos.GPGVerified == nil || *unsignedRepos.GPGVerified {
		t.Fatalf("expected GPGVerified=false when dnf.conf sets gpgcheck=0, got %+v", unsignedRepos.GPGVerified)
	}
}

func TestCollectServicesSysVinitLiveStatusAndSystemctlBullet(t *testing.T) {
	root := t.TempDir()
	initDir := filepath.Join(root, "etc/init.d")
	if err := os.MkdirAll(initDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(initDir, "sshd"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(initDir, "nginx"), []byte("#!/bin/sh\nexit 3\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	svcs := collectors.CollectServices(context.Background(), probe.Env{RootDir: root}, "sysvinit")
	states := make(map[string]string, len(svcs))
	for _, s := range svcs {
		states[s.Name] = s.State
	}
	if states["sshd"] != "running" {
		t.Fatalf("expected sshd state=running, got %q (all=%+v)", states["sshd"], svcs)
	}
	if states["nginx"] != "stopped" {
		t.Fatalf("expected nginx state=stopped, got %q (all=%+v)", states["nginx"], svcs)
	}

	// Verify systemctl output with leading status bullet glyph ● parses unit name and state cleanly.
	raw := []byte("● sshd.service loaded active running OpenSSH Daemon\n  cron.service loaded active running Cron Daemon\n")
	parsed := collectors.ParseSystemctlUnits(raw)
	if len(parsed) != 2 || parsed[0].Name != "sshd" || parsed[0].State != "running" || parsed[1].Name != "cron" {
		t.Fatalf("unexpected ParseSystemctlUnits with bullet glyph: %+v", parsed)
	}
}
