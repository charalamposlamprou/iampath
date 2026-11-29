package config

import (
	"fmt"
	"strings"

	"github.com/spf13/viper"
)

// Config holds runtime CLI and scan configuration.
// Never store AWS access keys, secret keys, or tokens in configuration.
type Config struct {
	AWSProfile  string   `mapstructure:"aws_profile"`
	AWSRegions  []string `mapstructure:"aws_region"` // one or more regions; IAM is global, the rest is scanned per region
	Kubeconfig  string   `mapstructure:"kubeconfig"`
	KubeContext string   `mapstructure:"kube_context"`
	Namespaces  []string `mapstructure:"namespaces"`
	Severity    string   `mapstructure:"severity"`
	Output      string   `mapstructure:"output"`
	LogLevel    string   `mapstructure:"log_level"`
	LogFormat   string   `mapstructure:"log_format"`
}

// Default returns a Config populated with safe, read-only defaults.
func Default() Config {
	return Config{
		Output:    "text",
		LogLevel:  "info",
		LogFormat: "text",
	}
}

// Load reads configuration from defaults, an optional config file, and IAMPATH_* environment variables.
func Load(configFile string) (Config, error) {
	v := viper.New()
	v.SetDefault("aws_profile", "")
	v.SetDefault("aws_region", []string{})
	v.SetDefault("kubeconfig", "")
	v.SetDefault("kube_context", "")
	v.SetDefault("namespaces", []string{})
	v.SetDefault("severity", "")
	v.SetDefault("output", "text")
	v.SetDefault("log_level", "info")
	v.SetDefault("log_format", "text")

	v.SetEnvPrefix("IAMPATH")
	v.SetEnvKeyReplacer(strings.NewReplacer(".", "_", "-", "_"))
	v.AutomaticEnv()

	if configFile != "" {
		v.SetConfigFile(configFile)
		if err := v.ReadInConfig(); err != nil {
			return Config{}, fmt.Errorf("read config file %q: %w", configFile, err)
		}
	}

	var cfg Config
	if err := v.Unmarshal(&cfg); err != nil {
		return Config{}, fmt.Errorf("unmarshal config: %w", err)
	}
	cfg.AWSRegions = NormalizeRegions(cfg.AWSRegions)
	return cfg, nil
}

// NormalizeRegions splits comma-separated entries, trims spaces, and drops blanks and duplicates,
// keeping the first-seen order.
func NormalizeRegions(in []string) []string {
	var out []string
	seen := make(map[string]bool)
	for _, entry := range in {
		for _, r := range strings.Split(entry, ",") {
			r = strings.TrimSpace(r)
			if r != "" && !seen[r] {
				seen[r] = true
				out = append(out, r)
			}
		}
	}
	return out
}
