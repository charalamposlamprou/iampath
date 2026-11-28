package config

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadDefaultsAndEnv(t *testing.T) {
	t.Setenv("IAMPATH_AWS_REGION", "eu-west-1")
	t.Setenv("IAMPATH_OUTPUT", "json")

	cfg, err := Load("")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.AWSRegion != "eu-west-1" {
		t.Errorf("expected region eu-west-1, got %q", cfg.AWSRegion)
	}
	if cfg.Output != "json" {
		t.Errorf("expected output json, got %q", cfg.Output)
	}
	if cfg.LogLevel != "info" {
		t.Errorf("expected default log level info, got %q", cfg.LogLevel)
	}
}

func TestLoadFromFile(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "iampath.yaml")
	content := "aws_profile: sec-audit\naws_region: us-west-2\nseverity: high\n"
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatalf("write temp config: %v", err)
	}

	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if cfg.AWSProfile != "sec-audit" || cfg.AWSRegion != "us-west-2" || cfg.Severity != "high" {
		t.Errorf("unexpected loaded config: %+v", cfg)
	}
}

func TestNewLogger(t *testing.T) {
	var buf bytes.Buffer
	logger := NewLogger("debug", "json", &buf)
	logger.Debug("discovery started", "component", "snapshot")

	out := buf.String()
	if !strings.Contains(out, `"msg":"discovery started"`) || !strings.Contains(out, `"level":"DEBUG"`) {
		t.Errorf("unexpected log output: %s", out)
	}
}
