package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// AgentConfig holds persisted agent identity and server connection settings.
type AgentConfig struct {
	ServerURL            string `json:"server_url"`
	HostID               string `json:"host_id"`
	AgentCredential      string `json:"agent_credential"`
	BundleSigningPubKey  string `json:"bundle_signing_pubkey_b64"`
	ConnectivityMode     string `json:"connectivity_mode"`
	Environment          string `json:"environment"`
	CACertPath           string `json:"ca_cert_path,omitempty"`
	ClientCertPath       string `json:"client_cert_path,omitempty"`
	ClientKeyPath        string `json:"client_key_path,omitempty"`
	ProxyURL             string `json:"proxy_url,omitempty"`
	ToolsDir             string `json:"tools_dir"`
	HeartbeatIntervalSec int    `json:"heartbeat_interval_sec"`
	ScanIntervalSec      int    `json:"scan_interval_sec"`
}

const (
	DefaultConfigPath = "/etc/hostgrid/agent.json"
	DefaultToolsDir   = "/opt/hostgrid/tools"
	maxConfigBytes    = 1 << 20 // 1 MiB safety cap
)

// Load reads and parses AgentConfig from disk.
func Load(path string) (*AgentConfig, error) {
	f, err := os.Open(path) // #nosec G304 -- config path is explicitly configured by operator CLI flag
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	defer func() { _ = f.Close() }()

	data, err := io.ReadAll(io.LimitReader(f, maxConfigBytes))
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	var cfg AgentConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	applyDefaults(&cfg)
	return &cfg, nil
}

func applyDefaults(cfg *AgentConfig) {
	if cfg.ToolsDir == "" {
		cfg.ToolsDir = DefaultToolsDir
	}
	if cfg.HeartbeatIntervalSec <= 0 {
		cfg.HeartbeatIntervalSec = 300
	}
	if cfg.ScanIntervalSec <= 0 {
		cfg.ScanIntervalSec = 3600
	}
	applyModeDefaults(cfg)
}

func applyModeDefaults(cfg *AgentConfig) {
	if cfg.ConnectivityMode == "" {
		cfg.ConnectivityMode = "lan"
	}
	if cfg.Environment == "" {
		cfg.Environment = "prod"
	}
}

// Save writes AgentConfig atomically with unique temp file, Sync(), and strict 0600 permissions.
func Save(path string, cfg *AgentConfig) error {
	if cfg == nil {
		return errors.New("config cannot be nil")
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create config directory %s: %w", dir, err)
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	return writeAtomic0600(dir, path, append(raw, '\n'))
}

func writeAtomic0600(dir, targetPath string, raw []byte) error {
	tmpFile, err := os.CreateTemp(dir, ".agent-config-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp config in %s: %w", dir, err)
	}
	tmpPath := tmpFile.Name()
	if err := persistTempFile(tmpFile, raw); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("rename config %s: %w", targetPath, err)
	}
	return nil
}

func persistTempFile(f *os.File, raw []byte) error {
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return fmt.Errorf("chmod temp config: %w", err)
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		return fmt.Errorf("write temp config: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("sync temp config: %w", err)
	}
	return f.Close()
}
