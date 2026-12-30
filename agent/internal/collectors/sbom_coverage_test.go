package collectors

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tecno-consultores/HostGrid/agent/internal/probe"
)

func TestCollectSBOMApkFallbackAndEdgeCases(t *testing.T) {
	// 1. APK fallback when dpkg and rpm are absent
	tmp := t.TempDir()
	apkDir := filepath.Join(tmp, "lib", "apk", "db")
	if err := os.MkdirAll(apkDir, 0o755); err != nil {
		t.Fatal(err)
	}
	apkData := strings.Join([]string{
		"P:openssl",
		"V:3.3.2-r0",
		"A:x86_64",
		"o:openssl",
		"",
		"P:busybox",
		"V:1.36.1-r29",
		"A:x86_64",
		"",
	}, "\n")
	if err := os.WriteFile(filepath.Join(apkDir, "installed"), []byte(apkData), 0o600); err != nil {
		t.Fatal(err)
	}
	pkgs, err := CollectSBOM(context.Background(), probe.Env{
		RootDir:  tmp,
		LookPath: func(string) (string, error) { return "", errors.New("none") },
	})
	if err != nil || len(pkgs) != 2 {
		t.Fatalf("expected 2 apk packages, got len=%d err=%v", len(pkgs), err)
	}
	if pkgs[0].PackageManager != "apk" || pkgs[0].Name != "openssl" {
		t.Fatalf("unexpected apk package: %+v", pkgs[0])
	}

	// 2. Empty root returns empty slice without error
	emptyPkgs, err := CollectSBOM(context.Background(), probe.Env{
		RootDir:  t.TempDir(),
		LookPath: func(string) (string, error) { return "", errors.New("none") },
	})
	if err != nil || len(emptyPkgs) != 0 {
		t.Fatalf("expected empty slice on empty root, got %v err=%v", emptyPkgs, err)
	}

	// 3. DPKG epoch, revision, Source with version, and deinstalled filtering
	dpkgData := strings.Join([]string{
		"Package: openssh-server",
		"Status: install ok installed",
		"Architecture: amd64",
		"Source: openssh (1:9.2p1-2+deb12u3)",
		"Version: 1:9.2p1-2+deb12u3",
		"",
		"Package: removed-pkg",
		"Status: deinstall ok config-files",
		"Architecture: amd64",
		"Version: 1.0-1",
		"",
	}, "\n")
	dpkgPkgs, err := ParseDpkgStatus(strings.NewReader(dpkgData))
	if err != nil || len(dpkgPkgs) != 1 {
		t.Fatalf("expected 1 installed dpkg package, got %+v err=%v", dpkgPkgs, err)
	}
	if dpkgPkgs[0].Epoch != "1" || dpkgPkgs[0].SourcePackage != "openssh" || dpkgPkgs[0].Version != "9.2p1-2+deb12u3" {
		t.Fatalf("unexpected parsed dpkg item: %+v", dpkgPkgs[0])
	}

	// 4. isDpkgInstalledStatus accepts install/hold ok installed and rejects non-installed/malformed states
	for _, tc := range []struct {
		status string
		want   bool
	}{
		{"install ok installed", true},
		{"hold ok installed", true},
		{"deinstall ok config-files", false},
		{"purge ok not-installed", false},
		{"install ok half-installed", false},
		{"install ok unpacked", false},
		{"installed", false},
		{"install ok installed extra", false},
		{"", false},
	} {
		if got := isDpkgInstalledStatus(tc.status); got != tc.want {
			t.Fatalf("isDpkgInstalledStatus(%q) = %v, want %v", tc.status, got, tc.want)
		}
	}
}
