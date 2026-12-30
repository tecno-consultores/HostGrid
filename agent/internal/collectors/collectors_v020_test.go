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

func TestCollectSysctlIncludesAllHardeningKeysAndSSHDirectives(t *testing.T) {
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
	mustWrite("proc/sys/net/ipv4/conf/all/accept_redirects", "1\n")
	mustWrite("proc/sys/net/ipv4/conf/all/send_redirects", "1\n")
	mustWrite("proc/sys/fs/suid_dumpable", "2\n")
	mustWrite("proc/sys/net/ipv4/conf/all/rp_filter", "0\n")
	mustWrite("etc/ssh/sshd_config.d/01-override.conf", "# comment\nPermitRootLogin yes\n")
	mustWrite("etc/ssh/sshd_config", "PermitRootLogin no\nPasswordAuthentication=yes\nMatch User backup\nPasswordAuthentication no\n")

	got := collectors.CollectSysctl(probe.Env{RootDir: root})
	expected := map[string]string{
		"net.ipv4.conf.all.accept_redirects": "1",
		"net.ipv4.conf.all.send_redirects":   "1",
		"fs.suid_dumpable":                   "2",
		"net.ipv4.conf.all.rp_filter":        "0",
		"ssh.PermitRootLogin":                "yes",
		"ssh.PasswordAuthentication":         "yes",
	}
	for k, want := range expected {
		if got[k] != want {
			t.Fatalf("expected sysctl[%q]=%q, got %q (all=%+v)", k, want, got[k], got)
		}
	}

	// Directives placed exclusively inside a Match block must not be collected as global policy.
	matchRoot := t.TempDir()
	matchPath := filepath.Join(matchRoot, "etc/ssh/sshd_config")
	if err := os.MkdirAll(filepath.Dir(matchPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(matchPath, []byte("Match User backup\nPermitRootLogin yes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	matchGot := collectors.CollectSysctl(probe.Env{RootDir: matchRoot})
	if _, exists := matchGot["ssh.PermitRootLogin"]; exists {
		t.Fatalf("expected Match-scoped PermitRootLogin to be ignored, got %+v", matchGot)
	}
}

func TestHasUnsignedRepoDirectiveIgnoresDisabledStanzasInIniAndDeb822(t *testing.T) {
	writeFile := func(base, rel, content string) {
		t.Helper()
		full := filepath.Join(base, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// 1. INI .repo files with gpgcheck=0 / repo_gpgcheck=0 inside enabled=0 stanzas must be ignored.
	rpmRoot := t.TempDir()
	writeFile(rpmRoot, "etc/pki/rpm-gpg/RPM-GPG-KEY-test", "key")
	writeFile(rpmRoot, "etc/yum.repos.d/rhel.repo",
		"[baseos]\nbaseurl=https://mirror.internal/baseos\ngpgcheck=1\nenabled=1\n\n"+
			"[baseos-debuginfo]\nbaseurl=https://mirror.internal/debug\ngpgcheck=0\nenabled=0\n\n"+
			"[media-disabled]\nenabled = false\nrepo_gpgcheck = 0\n")
	writeFile(rpmRoot, "etc/zypp/repos.d/sles.repo",
		"[oss-source]\nenabled=0\ngpgcheck=0\n\n[oss]\nbaseurl=https://mirror.internal/oss\ngpgcheck=1\n")

	if collectors.HasUnsignedRepoDirective(rpmRoot) {
		t.Fatal("expected disabled INI stanzas with gpgcheck=0 to be ignored")
	}
	rpmRepos := collectors.CollectRepos(probe.Env{RootDir: rpmRoot})
	if rpmRepos.GPGVerified == nil || !*rpmRepos.GPGVerified {
		t.Fatalf("expected GPGVerified=true when only disabled stanzas have gpgcheck=0, got %+v", rpmRepos.GPGVerified)
	}

	// Adding an active stanza with gpgcheck=0 MUST be detected.
	writeFile(rpmRoot, "etc/yum.repos.d/unsigned.repo",
		"[disabled-ok]\nenabled=0\ngpgcheck=0\n\n[active-unsafe]\nbaseurl=https://mirror.internal/unsafe\ngpgcheck=0\n")
	if !collectors.HasUnsignedRepoDirective(rpmRoot) {
		t.Fatal("expected active INI stanza with gpgcheck=0 to be detected as unsigned")
	}

	// 2. DEB822 .sources files with Trusted: yes inside Enabled: no stanzas must be ignored.
	debRoot := t.TempDir()
	writeFile(debRoot, "etc/apt/trusted.gpg.d/debian.gpg", "key")
	writeFile(debRoot, "etc/apt/sources.list.d/ubuntu.sources",
		"Types: deb\nURIs: https://mirror.internal/ubuntu\nSuites: noble\nComponents: main\n\n"+
			"Types: deb\nURIs: http://disabled-local.internal/ubuntu\nSuites: noble\nComponents: main\nTrusted: yes\nEnabled: no\n\n"+
			"Types: deb\nEnabled:\n no\nTrusted:\n yes\nURIs: http://folded-disabled.internal/ubuntu\nSuites: noble\nComponents: main\n")

	if collectors.HasUnsignedRepoDirective(debRoot) {
		t.Fatal("expected disabled DEB822 stanzas with Trusted: yes to be ignored")
	}
	debRepos := collectors.CollectRepos(probe.Env{RootDir: debRoot})
	if debRepos.GPGVerified == nil || !*debRepos.GPGVerified {
		t.Fatalf("expected GPGVerified=true when Trusted: yes is only in Enabled: no DEB822 stanzas, got %+v", debRepos.GPGVerified)
	}

	// Enabling a stanza with Trusted: yes MUST be detected.
	writeFile(debRoot, "etc/apt/sources.list.d/unsafe.sources",
		"Types: deb\nURIs: http://active-unsafe.internal/ubuntu\nSuites: noble\nComponents: main\nTrusted: yes\nEnabled: yes\n")
	if !collectors.HasUnsignedRepoDirective(debRoot) {
		t.Fatal("expected active DEB822 stanza with Trusted: yes to be detected as unsigned")
	}

	// Edge cases: subdirs, dotfiles, non-apt extensions, comments, malformed lines, Trusted: no, multi-stanza INI, unreadable files.
	edgeRoot := t.TempDir()
	if err := os.MkdirAll(filepath.Join(edgeRoot, "etc/apt/sources.list.d/subdir"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeFile(edgeRoot, "etc/apt/sources.list.d/.hidden.list", "deb [trusted=yes] http://hidden.invalid/ stable main\n")
	writeFile(edgeRoot, "etc/apt/sources.list.d/README.txt", "[trusted=yes]\n")
	writeFile(edgeRoot, "etc/apt/sources.list.d/clean.sources",
		"# comment line\nmalformed-line-without-colon\nTypes: deb\nURIs: https://deb.debian.org/debian\nSuites: bookworm\nComponents: main\nTrusted: no")
	unreadableSources := filepath.Join(edgeRoot, "etc/apt/sources.list.d/unreadable.sources")
	writeFile(edgeRoot, "etc/apt/sources.list.d/unreadable.sources", "Trusted: yes\n")
	if err := os.Chmod(unreadableSources, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(unreadableSources, 0o600) })

	unreadableRepo := filepath.Join(edgeRoot, "etc/yum.repos.d/unreadable.repo")
	writeFile(edgeRoot, "etc/yum.repos.d/unreadable.repo", "[r]\ngpgcheck=0\n")
	if err := os.Chmod(unreadableRepo, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(unreadableRepo, 0o600) })

	if collectors.HasUnsignedRepoDirective(edgeRoot) {
		t.Fatal("expected clean/ignored/unreadable apt+rpm entries to report false")
	}

	// Unsigned .list file inside sources.list.d MUST be detected.
	writeFile(edgeRoot, "etc/apt/sources.list.d/bad.list", "deb [trusted=yes] http://unsigned.internal/ bookworm main\n")
	if !collectors.HasUnsignedRepoDirective(edgeRoot) {
		t.Fatal("expected unsigned .list in sources.list.d to be detected")
	}

	// Multi-stanza .repo where FIRST stanza is unsigned and followed by a second stanza header.
	iniRoot := t.TempDir()
	writeFile(iniRoot, "etc/yum.repos.d/multi.repo",
		"[first-unsigned]\nenabled=1\ngpgcheck=0\n\n[second-safe]\nenabled=1\ngpgcheck=1\n")
	if !collectors.HasUnsignedRepoDirective(iniRoot) {
		t.Fatal("expected first unsigned INI stanza followed by another section header to be detected")
	}
}

func TestCollectServicesSysVinitSkipsControlAndBackupScriptsWithoutExecuting(t *testing.T) {
	root := t.TempDir()
	initDir := filepath.Join(root, "etc/init.d")
	markerDir := filepath.Join(root, "markers")
	if err := os.MkdirAll(initDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(markerDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(initDir, "subdir"), 0o755); err != nil {
		t.Fatal(err)
	}

	sentinelScripts := []string{
		"halt",
		"reboot",
		"rc",
		"rcS",
		"single",
		"sendsigs",
		"killprocs",
		"umountfs",
		"umountnfs.sh",
		"umountroot",
		"functions",
		"skeleton",
		"bootlogs",
		"bootmisc.sh",
		"checkfs.sh",
		"checkroot.sh",
		"mountall.sh",
		"mountkernfs.sh",
		"rc.local",
		"README",
		".hidden-svc",
		"bad!svc",
		"sshd.dpkg-old",
		"sshd.dpkg-dist",
		"sshd.rpmsave",
		"sshd.rpmnew",
	}
	for _, name := range sentinelScripts {
		markerPath := filepath.Join(markerDir, name+".executed")
		script := "#!/bin/sh\necho executed > '" + markerPath + "'\nexit 0\n"
		if err := os.WriteFile(filepath.Join(initDir, name), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(initDir, "sshd"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	svcs := collectors.CollectServices(context.Background(), probe.Env{RootDir: root}, "sysvinit")
	if len(svcs) != 1 || svcs[0].Name != "sshd" || svcs[0].State != "running" {
		t.Fatalf("expected ONLY sshd running, got %+v", svcs)
	}
	markers, err := os.ReadDir(markerDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(markers) != 0 {
		t.Fatalf("ignored SysVinit control/backup scripts MUST NEVER be executed, found markers: %+v", markers)
	}
}

func TestCollectReposStanzaAwareIniDeb822SignedByAndGpgCheckOff(t *testing.T) {
	writeFile := func(base, rel, content string) {
		t.Helper()
		full := filepath.Join(base, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Stanza-aware INI .repo URL extraction ignores disabled stanzas, comments, and unreadable files.
	iniRoot := t.TempDir()
	writeFile(iniRoot, "etc/pki/rpm-gpg/RPM-GPG-KEY-test", "key")
	writeFile(iniRoot, "etc/yum.repos.d/mixed.repo",
		"# comment\n; semicolon comment\nmalformed_line_without_equals\n\n"+
			"[disabled-before]\nenabled=0\nbaseurl=https://disabled-before.invalid/el9\n\n"+
			"[disabled-after]\nbaseurl=https://disabled-after.invalid/el9\nmirrorlist=https://disabled-mirror.invalid/el9\nenabled=false\n\n"+
			"[active-main]\nbaseurl=https://active-base.internal/el9\nmirrorlist=https://active-mirror.internal/el9\nmetalink=https://active-metalink.internal/el9\ngpgcheck=1\nbaseurl=\n")
	unreadableRepo := filepath.Join(iniRoot, "etc/yum.repos.d/unreadable.repo")
	writeFile(iniRoot, "etc/yum.repos.d/unreadable.repo", "[r]\nbaseurl=https://unreadable.invalid/\n")
	if err := os.Chmod(unreadableRepo, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(unreadableRepo, 0o600) })

	repos := collectors.CollectRepos(probe.Env{RootDir: iniRoot})
	if len(repos.ConfiguredSources) != 3 {
		t.Fatalf("expected exactly 3 active INI URLs (disabled stanzas excluded), got %+v", repos.ConfiguredSources)
	}
	if repos.GPGVerified == nil || !*repos.GPGVerified {
		t.Fatalf("expected GPGVerified=true, got %+v", repos.GPGVerified)
	}

	// 2. Global dnf.conf with gpgcheck=off and repo_gpgcheck=off MUST be detected as unsigned.
	for _, directive := range []string{"gpgcheck=off", "repo_gpgcheck = OFF"} {
		offRoot := t.TempDir()
		writeFile(offRoot, "etc/pki/rpm-gpg/RPM-GPG-KEY-test", "key")
		writeFile(offRoot, "etc/yum.repos.d/base.repo", "[base]\nbaseurl=https://mirror.internal/el9\ngpgcheck=1\n")
		writeFile(offRoot, "etc/dnf/dnf.conf", "[main]\n"+directive+"\n")
		if !collectors.HasUnsignedRepoDirective(offRoot) {
			t.Fatalf("expected %q in dnf.conf to be detected as unsigned", directive)
		}
		got := collectors.CollectRepos(probe.Env{RootDir: offRoot})
		if got.GPGVerified == nil || *got.GPGVerified {
			t.Fatalf("expected GPGVerified=false for %q, got %+v", directive, got.GPGVerified)
		}
	}

	// 3. DEB822 Signed-By: only counts as a trusted keyring when in an ENABLED stanza.
	// Missing sources.list.d directory returns false.
	if collectors.HasTrustedKeyring(t.TempDir()) {
		t.Fatal("expected HasTrustedKeyring=false for empty root without sources.list.d")
	}

	disabledSignedRoot := t.TempDir()
	writeFile(disabledSignedRoot, "etc/apt/sources.list.d/only-disabled-signed.sources",
		"# comment\nmalformed-line\nTypes: deb\nURIs: https://disabled.internal/ubuntu\nSuites: noble\nComponents: main\nSigned-By: /usr/share/keyrings/disabled.gpg\nEnabled:\n no\n\n"+
			"Types: deb\nURIs: https://unsigned-active.internal/ubuntu\nSuites: noble\nComponents: main\n")
	unreadableSources := filepath.Join(disabledSignedRoot, "etc/apt/sources.list.d/unreadable.sources")
	writeFile(disabledSignedRoot, "etc/apt/sources.list.d/unreadable.sources", "Signed-By: /key.gpg\n")
	if err := os.Chmod(unreadableSources, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(unreadableSources, 0o600) })

	if collectors.HasTrustedKeyring(disabledSignedRoot) {
		t.Fatal("expected Signed-By inside Enabled: no stanza NOT to count as a trusted keyring")
	}
	debDisabledRepos := collectors.CollectRepos(probe.Env{RootDir: disabledSignedRoot})
	if debDisabledRepos.GPGVerified == nil || *debDisabledRepos.GPGVerified {
		t.Fatalf("expected GPGVerified=false when Signed-By is only in disabled stanza, got %+v", debDisabledRepos.GPGVerified)
	}

	// Active stanza with folded inline Signed-By block (no trailing newline) MUST count as trusted keyring.
	foldedSignedRoot := t.TempDir()
	writeFile(foldedSignedRoot, "etc/apt/sources.list.d/folded.sources",
		"Types: deb\nURIs: https://signed.internal/ubuntu\nSuites: noble\nComponents: main\nEnabled: yes\nSigned-By:\n .\n -----BEGIN PGP PUBLIC KEY BLOCK-----")
	if !collectors.HasTrustedKeyring(foldedSignedRoot) {
		t.Fatal("expected active stanza with folded Signed-By block to satisfy HasTrustedKeyring")
	}

	// Active stanza with single-line Signed-By and trailing newline MUST count as trusted keyring.
	inlineSignedRoot := t.TempDir()
	writeFile(inlineSignedRoot, "etc/apt/sources.list.d/inline.sources",
		"Types: deb\nURIs: https://signed.internal/ubuntu\nSuites: noble\nComponents: main\nSigned-By: /usr/share/keyrings/ubuntu.gpg\n")
	if !collectors.HasTrustedKeyring(inlineSignedRoot) {
		t.Fatal("expected active stanza with single-line Signed-By to satisfy HasTrustedKeyring")
	}
}
