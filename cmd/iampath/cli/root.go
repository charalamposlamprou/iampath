package cli

import (
	"log/slog"

	"github.com/spf13/cobra"

	"github.com/iampath/iampath/internal/config"
)

type rootOptions struct {
	configFile  string
	output      string
	logLevel    string
	logFormat   string
	awsProfile  string
	awsRegions  []string
	kubeconfig  string
	kubeContext string
	namespaces  []string
	severity    string
	cfg         config.Config
	logger      *slog.Logger
}

// NewRootCmd builds the root iampath CLI command tree.
func NewRootCmd() *cobra.Command {
	opts := &rootOptions{}

	cmd := &cobra.Command{
		Use:           "iampath",
		Short:         "Read-only AWS & Kubernetes attack-path explorer",
		Long:          "IAMPath discovers and analyzes potential attack paths between Kubernetes workloads and AWS resources using read-only discovery or offline snapshots.",
		SilenceUsage:  true,
		SilenceErrors: false,
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := config.Load(opts.configFile)
			if err != nil {
				return err
			}
			applyOverrides(cmd, opts, &cfg)
			opts.cfg = cfg
			opts.logger = config.NewLogger(cfg.LogLevel, cfg.LogFormat, cmd.ErrOrStderr())
			return nil
		},
	}

	pf := cmd.PersistentFlags()
	pf.StringVar(&opts.configFile, "config", "", "Path to YAML/JSON config file")
	pf.StringVarP(&opts.output, "output", "o", "text", "Output format (text|json)")
	pf.StringVar(&opts.logLevel, "log-level", "info", "Log level (debug|info|warn|error)")
	pf.StringVar(&opts.logFormat, "log-format", "text", "Log format (text|json)")
	pf.StringVar(&opts.awsProfile, "aws-profile", "", "AWS profile name (standard credential chain)")
	pf.StringSliceVar(&opts.awsRegions, "aws-region", nil, "AWS region(s) to scan (repeatable or comma-separated); IAM is global")
	pf.StringVar(&opts.kubeconfig, "kubeconfig", "", "Path to kubeconfig file")
	pf.StringVar(&opts.kubeContext, "kube-context", "", "Kubeconfig context to scan (defaults to the current context)")
	pf.StringSliceVarP(&opts.namespaces, "namespace", "n", nil, "Filter Kubernetes namespaces (repeatable or comma-separated)")
	pf.StringVar(&opts.severity, "severity", "", "Minimum finding severity (CRITICAL|HIGH|MEDIUM|LOW|INFO)")

	cmd.AddCommand(
		newDashboardCmd(opts),
		newScanCmd(opts),
		newGraphCmd(opts),
		newFindingsCmd(opts),
		newVersionCmd(),
	)

	return cmd
}

func applyOverrides(cmd *cobra.Command, opts *rootOptions, cfg *config.Config) {
	pf := cmd.Flags()
	if pf.Changed("output") || cfg.Output == "" {
		cfg.Output = opts.output
	}
	if pf.Changed("log-level") || cfg.LogLevel == "" {
		cfg.LogLevel = opts.logLevel
	}
	if pf.Changed("log-format") || cfg.LogFormat == "" {
		cfg.LogFormat = opts.logFormat
	}
	if pf.Changed("aws-profile") {
		cfg.AWSProfile = opts.awsProfile
	}
	if pf.Changed("aws-region") {
		cfg.AWSRegions = config.NormalizeRegions(opts.awsRegions)
	}
	if pf.Changed("kubeconfig") {
		cfg.Kubeconfig = opts.kubeconfig
	}
	if pf.Changed("kube-context") {
		cfg.KubeContext = opts.kubeContext
	}
	if pf.Changed("namespace") {
		cfg.Namespaces = opts.namespaces
	}
	if pf.Changed("severity") {
		cfg.Severity = opts.severity
	}
}
