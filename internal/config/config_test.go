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
	if len(cfg.AWSRegions) != 1 || cfg.AWSRegions[0] != "eu-west-1" {
		t.Errorf("expected regions [eu-west-1], got %q", cfg.AWSRegions)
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
	if cfg.AWSProfile != "sec-audit" || len(cfg.AWSRegions) != 1 || cfg.AWSRegions[0] != "us-west-2" || cfg.Severity != "high" {
		t.Errorf("unexpected loaded config: %+v", cfg)
	}
}

func TestLoadMultipleRegions(t *testing.T) {
	want := []string{"us-east-1", "eu-west-1"}
	same := func(got []string) bool {
		return len(got) == len(want) && got[0] == want[0] && got[1] == want[1]
	}

	t.Run("comma-separated env var", func(t *testing.T) {
		t.Setenv("IAMPATH_AWS_REGION", "us-east-1, eu-west-1,us-east-1")
		cfg, err := Load("")
		if err != nil {
			t.Fatalf("Load failed: %v", err)
		}
		if !same(cfg.AWSRegions) {
			t.Errorf("expected %v, got %q", want, cfg.AWSRegions)
		}
	})

	t.Run("YAML list", func(t *testing.T) {
		cfgPath := filepath.Join(t.TempDir(), "iampath.yaml")
		if err := os.WriteFile(cfgPath, []byte("aws_region: [us-east-1, eu-west-1]\nkube_context: prod\n"), 0o600); err != nil {
			t.Fatalf("write temp config: %v", err)
		}
		cfg, err := Load(cfgPath)
		if err != nil {
			t.Fatalf("Load failed: %v", err)
		}
		if !same(cfg.AWSRegions) || cfg.KubeContext != "prod" {
			t.Errorf("unexpected config: %+v", cfg)
		}
	})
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
