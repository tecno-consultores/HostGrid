package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestConfigSaveLoadErrorAndDefaultBranches(t *testing.T) {
	if err := Save(filepath.Join(t.TempDir(), "agent.json"), nil); err == nil {
		t.Fatal("expected error for nil config")
	}
	if _, err := Load(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Fatal("expected error for missing config file")
	}
	badJSON := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(badJSON, []byte("{bad-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(badJSON); err == nil {
		t.Fatal("expected parse error for invalid JSON")
	}

	minPath := filepath.Join(t.TempDir(), "nested", "agent.json")
	if err := Save(minPath, &AgentConfig{ServerURL: "https://cp.local:8443"}); err != nil {
		t.Fatalf("Save failed: %v", err)
	}
	loaded, err := Load(minPath)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if loaded.ToolsDir != DefaultToolsDir || loaded.HeartbeatIntervalSec != 300 || loaded.ScanIntervalSec != 3600 {
		t.Fatalf("expected default intervals/toolsDir, got %+v", loaded)
	}
	if loaded.ConnectivityMode != "lan" || loaded.Environment != "prod" {
		t.Fatalf("expected default mode/env, got %+v", loaded)
	}
}
