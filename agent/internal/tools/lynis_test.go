package tools_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tecno-consultores/HostGrid/agent/internal/tools"
)

func buildTestTarGz(t *testing.T, entries map[string]struct {
	content  string
	typeflag byte
	mode     int64
}) []byte {
	t.Helper()
	var buf bytes.Buffer
	gzw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gzw)
	for name, e := range entries {
		tf := e.typeflag
		if tf == 0 {
			tf = tar.TypeReg
		}
		mode := e.mode
		if mode == 0 {
			mode = 0o700
		}
		hdr := &tar.Header{
			Name:     name,
			Typeflag: tf,
			Mode:     mode,
			Size:     int64(len(e.content)),
		}
		if tf == tar.TypeSymlink {
			hdr.Linkname = "/etc/passwd"
			hdr.Size = 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if tf == tar.TypeReg {
			if _, err := tw.Write([]byte(e.content)); err != nil {
				t.Fatal(err)
			}
		}
	}
	_ = tw.Close()
	_ = gzw.Close()
	return buf.Bytes()
}

func makeSignedManifest(t *testing.T, priv ed25519.PrivateKey, archive []byte) tools.ToolManifest {
	t.Helper()
	sum := sha256.Sum256(archive)
	hashHex := hex.EncodeToString(sum[:])
	canonicalMap := map[string]any{
		"arch":       "noarch",
		"filename":   "lynis-3.1.4-portable.tar.gz",
		"sha256":     hashHex,
		"size_bytes": len(archive),
		"tool_name":  "lynis",
		"version":    "3.1.4",
	}
	canonBytes, err := json.Marshal(canonicalMap)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(priv, canonBytes)
	return tools.ToolManifest{
		ToolName:              "lynis",
		Version:               "3.1.4",
		Arch:                  "noarch",
		Filename:              "lynis-3.1.4-portable.tar.gz",
		SHA256:                hashHex,
		SizeBytes:             int64(len(archive)),
		ManifestCanonicalJSON: string(canonBytes),
		SignatureB64:          base64.StdEncoding.EncodeToString(sig),
		DownloadURL:           "/api/v1/bundles/lynis/3.1.4/download",
	}
}

func TestInstallVerifiedBundleAndRunIsolatedLynis(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubB64 := base64.StdEncoding.EncodeToString(pub)

	fakeLynisScript := "#!/bin/sh\n" +
		"REPORT=\"\"\n" +
		"while [ \"$#\" -gt 0 ]; do\n" +
		"  if [ \"$1\" = \"--report-file\" ]; then shift; REPORT=\"$1\"; fi\n" +
		"  shift\n" +
		"done\n" +
		"printf 'lynis_version=3.1.4\\nhardening_index=75\\n' > \"$REPORT\"\n"

	archive := buildTestTarGz(t, map[string]struct {
		content  string
		typeflag byte
		mode     int64
	}{
		"lynis": {content: fakeLynisScript, mode: 0o700},
	})
	manifest := makeSignedManifest(t, priv, archive)

	toolsDir := t.TempDir()
	installedDir, err := tools.InstallVerifiedBundle(manifest, pubB64, bytes.NewReader(archive), toolsDir)
	if err != nil {
		t.Fatalf("InstallVerifiedBundle failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(installedDir, "lynis")); err != nil {
		t.Fatalf("expected installed lynis binary: %v", err)
	}

	// Verified cache hit should succeed without re-downloading
	cachedDir, hit, err := tools.ResolveCachedBundle(manifest, pubB64, toolsDir)
	if err != nil || !hit || cachedDir != installedDir {
		t.Fatalf("expected verified cache hit, got dir=%q hit=%v err=%v", cachedDir, hit, err)
	}

	// Tampered integrity marker must invalidate cache and reinstall cleanly
	if err := os.WriteFile(filepath.Join(installedDir, ".hostgrid-sha256"), []byte("0000\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, hitAfterTamper, err := tools.ResolveCachedBundle(manifest, pubB64, toolsDir); err != nil || hitAfterTamper {
		t.Fatalf("expected cache miss on tampered marker, got hit=%v err=%v", hitAfterTamper, err)
	}
	if _, err := tools.InstallVerifiedBundle(manifest, pubB64, bytes.NewReader(archive), toolsDir); err != nil {
		t.Fatalf("expected clean reinstall over stale dir, got %v", err)
	}
	if found := tools.FindLatestInstalledTool(toolsDir, "lynis"); found != installedDir {
		t.Fatalf("expected FindLatestInstalledTool=%q, got %q", installedDir, found)
	}

	// Tampering with the lynis binary itself (even if .hostgrid-sha256 is untouched) must fail cache & lookup!
	if err := os.WriteFile(filepath.Join(installedDir, "lynis"), []byte("#!/bin/sh\necho pwned\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, hitBinTamper, err := tools.ResolveCachedBundle(manifest, pubB64, toolsDir); err != nil || hitBinTamper {
		t.Fatalf("expected ResolveCachedBundle miss on tampered binary, got hit=%v err=%v", hitBinTamper, err)
	}
	if found := tools.FindLatestInstalledTool(toolsDir, "lynis"); found != "" {
		t.Fatalf("expected FindLatestInstalledTool to reject tampered binary, got %q", found)
	}
	// Reinstall cleanly before RunIsolatedLynis
	if _, err := tools.InstallVerifiedBundle(manifest, pubB64, bytes.NewReader(archive), toolsDir); err != nil {
		t.Fatalf("reinstall after binary tamper failed: %v", err)
	}

	payload, err := tools.RunIsolatedLynis(context.Background(), installedDir)
	if err != nil {
		t.Fatalf("RunIsolatedLynis failed: %v", err)
	}
	if !payload.Executed || payload.LynisVersion != "3.1.4" || !strings.Contains(payload.ReportDat, "hardening_index=75") {
		t.Fatalf("unexpected lynis payload: %+v", payload)
	}
}

func TestInstallVerifiedBundleRejectsTamperAndZipSlip(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubB64 := base64.StdEncoding.EncodeToString(pub)

	goodArchive := buildTestTarGz(t, map[string]struct {
		content  string
		typeflag byte
		mode     int64
	}{"lynis": {content: "ok"}})
	manifest := makeSignedManifest(t, priv, goodArchive)

	tampered := append([]byte{}, goodArchive...)
	tampered[len(tampered)-1] ^= 0xff
	if _, err := tools.InstallVerifiedBundle(manifest, pubB64, bytes.NewReader(tampered), t.TempDir()); err == nil {
		t.Fatal("expected SHA-256 tamper error, got nil")
	}

	badSigManifest := manifest
	badSigManifest.SignatureB64 = base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	if _, err := tools.InstallVerifiedBundle(badSigManifest, pubB64, bytes.NewReader(goodArchive), t.TempDir()); err == nil {
		t.Fatal("expected Ed25519 signature error, got nil")
	}

	slipArchive := buildTestTarGz(t, map[string]struct {
		content  string
		typeflag byte
		mode     int64
	}{"../../etc/evil": {content: "pwn"}})
	slipManifest := makeSignedManifest(t, priv, slipArchive)
	if _, err := tools.InstallVerifiedBundle(slipManifest, pubB64, bytes.NewReader(slipArchive), t.TempDir()); err == nil {
		t.Fatal("expected zip-slip rejection, got nil")
	}

	symArchive := buildTestTarGz(t, map[string]struct {
		content  string
		typeflag byte
		mode     int64
	}{"evil-link": {typeflag: tar.TypeSymlink}})
	symManifest := makeSignedManifest(t, priv, symArchive)
	if _, err := tools.InstallVerifiedBundle(symManifest, pubB64, bytes.NewReader(symArchive), t.TempDir()); err == nil {
		t.Fatal("expected symlink rejection, got nil")
	}

	// Tar archive exceeding maxTarEntries (2000) MUST be rejected during extraction.
	manyEntries := make(map[string]struct {
		content  string
		typeflag byte
		mode     int64
	}, 2002)
	manyEntries["lynis"] = struct {
		content  string
		typeflag byte
		mode     int64
	}{content: "#!/bin/sh\n"}
	for i := 0; i < 2001; i++ {
		manyEntries[fmt.Sprintf("include/f-%04d", i)] = struct {
			content  string
			typeflag byte
			mode     int64
		}{content: "x", mode: 0o600}
	}
	bombArchive := buildTestTarGz(t, manyEntries)
	bombManifest := makeSignedManifest(t, priv, bombArchive)
	if _, err := tools.InstallVerifiedBundle(bombManifest, pubB64, bytes.NewReader(bombArchive), t.TempDir()); err == nil || !strings.Contains(err.Error(), "entry count") {
		t.Fatalf("expected tar entry count cap error, got %v", err)
	}
}

func TestBundleIntegrityCoversIncludesPluginsAndFailsOnContextTimeout(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubB64 := base64.StdEncoding.EncodeToString(pub)

	fakeLynis := "#!/bin/sh\n" +
		"REPORT=\"\"\n" +
		"while [ \"$#\" -gt 0 ]; do\n" +
		"  if [ \"$1\" = \"--report-file\" ]; then shift; REPORT=\"$1\"; fi\n" +
		"  shift\n" +
		"done\n" +
		"printf 'lynis_version=3.1.4\\n' > \"$REPORT\"\n"

	archive := buildTestTarGz(t, map[string]struct {
		content  string
		typeflag byte
		mode     int64
	}{
		"lynis":            {content: fakeLynis, mode: 0o700},
		"include/consts":   {content: "CONST=1\n", mode: 0o600},
		"plugins/plugin_a": {content: "PLUGIN=1\n", mode: 0o600},
	})
	manifest := makeSignedManifest(t, priv, archive)
	toolsDir := t.TempDir()

	installedDir, err := tools.InstallVerifiedBundle(manifest, pubB64, bytes.NewReader(archive), toolsDir)
	if err != nil {
		t.Fatalf("InstallVerifiedBundle failed: %v", err)
	}

	assertTamperRejected := func(label string, tamper func(), restore func()) {
		t.Helper()
		tamper()
		if _, hit, err := tools.ResolveCachedBundle(manifest, pubB64, toolsDir); err != nil || hit {
			t.Fatalf("%s: expected ResolveCachedBundle miss, got hit=%v err=%v", label, hit, err)
		}
		if found := tools.FindLatestInstalledTool(toolsDir, "lynis"); found != "" {
			t.Fatalf("%s: expected FindLatestInstalledTool empty, got %q", label, found)
		}
		if _, err := tools.RunIsolatedLynis(context.Background(), installedDir); err == nil {
			t.Fatalf("%s: expected RunIsolatedLynis to reject tampered bundle", label)
		}
		restore()
	}

	includePath := filepath.Join(installedDir, "include", "consts")
	pluginPath := filepath.Join(installedDir, "plugins", "plugin_a")
	roguePath := filepath.Join(installedDir, "plugins", "rogue.sh")

	assertTamperRejected("tamper include/*",
		func() { _ = os.WriteFile(includePath, []byte("CONST=PWNED\n"), 0o600) },
		func() { _ = os.WriteFile(includePath, []byte("CONST=1\n"), 0o600) },
	)
	assertTamperRejected("tamper plugins/*",
		func() { _ = os.WriteFile(pluginPath, []byte("PLUGIN=PWNED\n"), 0o600) },
		func() { _ = os.WriteFile(pluginPath, []byte("PLUGIN=1\n"), 0o600) },
	)
	assertTamperRejected("drop rogue file in plugins/",
		func() { _ = os.WriteFile(roguePath, []byte("evil\n"), 0o600) },
		func() { _ = os.Remove(roguePath) },
	)
	assertTamperRejected("delete include/*",
		func() { _ = os.Remove(includePath) },
		func() { _ = os.WriteFile(includePath, []byte("CONST=1\n"), 0o600) },
	)
	assertTamperRejected("replace plugin with symlink",
		func() {
			_ = os.Remove(pluginPath)
			_ = os.Symlink(includePath, pluginPath)
		},
		func() {
			_ = os.Remove(pluginPath)
			_ = os.WriteFile(pluginPath, []byte("PLUGIN=1\n"), 0o600)
		},
	)

	// Slow lynis writing a partial report then sleeping past context deadline MUST fail (Executed: false).
	slowDir := t.TempDir()
	slowScript := "#!/bin/sh\n" +
		"REPORT=\"\"\n" +
		"while [ \"$#\" -gt 0 ]; do\n" +
		"  if [ \"$1\" = \"--report-file\" ]; then shift; REPORT=\"$1\"; fi\n" +
		"  shift\n" +
		"done\n" +
		"printf 'lynis_version=3.1.4\\n' > \"$REPORT\"\n" +
		"sleep 5\n"
	if err := os.WriteFile(filepath.Join(slowDir, "lynis"), []byte(slowScript), 0o700); err != nil {
		t.Fatal(err)
	}
	timeoutCtx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	payload, runErr := tools.RunIsolatedLynis(timeoutCtx, slowDir)
	if runErr == nil || !errors.Is(runErr, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded on timed-out lynis, got payload=%+v err=%v", payload, runErr)
	}
	if payload.Executed {
		t.Fatalf("timed-out lynis must NOT return Executed=true, got %+v", payload)
	}
}
