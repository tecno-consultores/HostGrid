// SPDX-License-Identifier: GPL-3.0-only
package tools

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBundleIntegrityAndExtractEdgeErrors(t *testing.T) {
	// Empty directory contains no regular files.
	emptyDir := t.TempDir()
	if _, err := collectBundleRegularFiles(emptyDir); err == nil {
		t.Fatal("expected error for empty bundle directory")
	}
	if err := writeBinaryIntegrityMarker(emptyDir, "lynis"); err == nil {
		t.Fatal("expected error when tool binary is missing")
	}

	// Walk error propagates directly.
	var files []string
	walkBoom := errors.New("walk failed")
	if err := visitBundleIntegrityEntry(emptyDir, emptyDir, nil, walkBoom, &files); !errors.Is(err, walkBoom) {
		t.Fatalf("expected walkBoom, got %v", err)
	}

	// Relative vs absolute base triggers filepath.Rel error.
	if err := appendBundleRelativeFile("relative/base", "/abs/path/file", &files); err == nil {
		t.Fatal("expected filepath.Rel error for mismatched relative/absolute paths")
	}

	// Unreadable helper file fails computeBundleIntegrityManifest and writeBinaryIntegrityMarker.
	badDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(badDir, "lynis"), []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	unreadable := filepath.Join(badDir, "secret.prf")
	if err := os.WriteFile(unreadable, []byte("data\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(unreadable, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(unreadable, 0o600) })

	if _, err := computeBundleIntegrityManifest(badDir); err == nil {
		t.Fatal("expected computeBundleIntegrityManifest to fail on unreadable file")
	}
	if err := writeBinaryIntegrityMarker(badDir, "lynis"); err == nil {
		t.Fatal("expected writeBinaryIntegrityMarker to fail when manifest hashing fails")
	}

	// checkAndExtractTarEntry propagates tar read error.
	var total int64
	if err := checkAndExtractTarEntry(nil, nil, errors.New("corrupt tar"), 1, emptyDir, &total); err == nil {
		t.Fatal("expected checkAndExtractTarEntry to propagate readErr")
	}
}

func TestComputeFileSHA256BoundedAndOptionalLynisMarkerFailClosed(t *testing.T) {
	tmp := t.TempDir()

	// 1. Exact-limit file succeeds; oversized file fails closed; directory triggers io.Copy error.
	okFile := filepath.Join(tmp, "ok.bin")
	if err := os.WriteFile(okFile, []byte("12345678"), 0o600); err != nil {
		t.Fatal(err)
	}
	wantSum := sha256.Sum256([]byte("12345678"))
	gotHash, err := computeFileSHA256Bounded(okFile, 8)
	if err != nil || gotHash != hex.EncodeToString(wantSum[:]) {
		t.Fatalf("expected exact-limit hash %x, got %q err=%v", wantSum, gotHash, err)
	}

	bigFile := filepath.Join(tmp, "oversized.bin")
	if err := os.WriteFile(bigFile, []byte("123456789"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := computeFileSHA256Bounded(bigFile, 8); err == nil || !strings.Contains(err.Error(), "exceeds maximum integrity size") {
		t.Fatalf("expected oversized file rejection, got %v", err)
	}

	if _, err := computeFileSHA256Bounded(tmp, 128); err == nil {
		t.Fatal("expected io.Copy read error when hashing a directory")
	}

	// 2. Unmanaged directory (neither marker present) passes verifyOptionalLynisMarker.
	unmanagedDir := filepath.Join(tmp, "unmanaged")
	if err := os.MkdirAll(unmanagedDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := verifyOptionalLynisMarker(unmanagedDir); err != nil {
		t.Fatalf("expected unmanaged dir without markers to pass, got %v", err)
	}

	// 3. Managed bundle (.hostgrid-sha256 present) with deleted .hostgrid-bin-sha256 MUST fail closed.
	managedDir := filepath.Join(tmp, "managed-missing-bin-manifest")
	if err := os.MkdirAll(managedDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(managedDir, "lynis"), []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(managedDir, integrityMarkerFile), []byte(strings.Repeat("a", 64)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := verifyOptionalLynisMarker(managedDir); err == nil || !strings.Contains(err.Error(), "missing binary integrity manifest") {
		t.Fatalf("expected fail-closed error for managed bundle missing .hostgrid-bin-sha256, got %v", err)
	}
	if payload, err := RunIsolatedLynis(context.Background(), managedDir); err == nil || payload.Executed {
		t.Fatalf("expected RunIsolatedLynis to fail closed when binary integrity manifest was deleted, got payload=%+v err=%v", payload, err)
	}

	// 4. Non-ErrNotExist stat error (file path used as parent directory -> ENOTDIR) MUST fail closed.
	if err := verifyOptionalLynisMarker(okFile); err == nil || !strings.Contains(err.Error(), "stat lynis integrity marker") {
		t.Fatalf("expected fail-closed stat error for non-directory path, got %v", err)
	}
}
