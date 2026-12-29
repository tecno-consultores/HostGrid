// SPDX-License-Identifier: GPL-3.0-only
package tools

import (
	"errors"
	"os"
	"path/filepath"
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
