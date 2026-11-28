package cli

import (
	"time"

	"github.com/spf13/cobra"

	"github.com/iampath/iampath/internal/analyzer"
	awsdiscovery "github.com/iampath/iampath/internal/aws"
	"github.com/iampath/iampath/internal/correlate"
	"github.com/iampath/iampath/internal/graph"
	"github.com/iampath/iampath/internal/kubernetes"
	"github.com/iampath/iampath/internal/output"
	"github.com/iampath/iampath/internal/snapshot"
	"github.com/iampath/iampath/pkg/models"
)

func newScanCmd(root *rootOptions) *cobra.Command {
	var fixturePath string
	var saveSnapshotPath string

	scanCmd := &cobra.Command{
		Use:   "scan",
		Short: "Run read-only discovery and attack-path analysis",
	}

	allCmd := &cobra.Command{
		Use:   "all",
		Short: "Scan both Kubernetes and AWS (or an offline snapshot fixture)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			root.logger.Info("starting IAMPath scan", "source", sourceLabel(fixturePath))
			if fixturePath == "" {
				return runLiveAllScan(cmd, root, saveSnapshotPath)
			}
			res, err := runSnapshotPipeline(cmd.Context(), fixturePath, root.cfg.Namespaces, root.cfg.Severity)
			if err != nil {
				return err
			}
			return output.RenderReport(cmd.OutOrStdout(), res.Report, root.cfg.Output)
		},
	}
	allCmd.Flags().StringVar(&fixturePath, "fixture", "", "Path to synthetic EnvironmentSnapshot JSON fixture")
	allCmd.Flags().StringVar(&saveSnapshotPath, "save-snapshot", "", "Save discovered environment snapshot to JSON file")

	awsCmd := &cobra.Command{
		Use:   "aws",
		Short: "Discover AWS IAM and EKS identity metadata (read-only)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			disc, err := awsdiscovery.NewDiscoverer(cmd.Context(), awsdiscovery.DiscoverOptions{Profile: root.cfg.AWSProfile, Region: root.cfg.AWSRegion}, root.logger)
			if err != nil {
				return err
			}
			awsSnap, warnings, err := disc.Discover(cmd.Context())
			if err != nil {
				return err
			}
			env := &models.EnvironmentSnapshot{SchemaVersion: models.SchemaVersion, CollectedAt: time.Now().UTC(), Source: models.SourceLive, AWS: awsSnap, Warnings: warnings}
			if saveSnapshotPath != "" {
				return snapshot.NewFileStore().Save(cmd.Context(), saveSnapshotPath, env)
			}
			return output.RenderJSON(cmd.OutOrStdout(), env)
		},
	}
	awsCmd.Flags().StringVar(&saveSnapshotPath, "save-snapshot", "", "Save discovered AWS snapshot to JSON file")

	var kubeContext string
	var clusterName string
	kubeCmd := &cobra.Command{
		Use:   "kubernetes",
		Short: "Discover Kubernetes workloads, ServiceAccounts, and RBAC (read-only)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			root.logger.Info("starting read-only Kubernetes discovery", "kubeconfig", root.cfg.Kubeconfig)
			disc, err := kubernetes.NewDiscovererFromConfig(root.cfg.Kubeconfig, kubeContext, root.logger)
			if err != nil {
				return err
			}
			kres, err := disc.Discover(cmd.Context(), kubernetes.DiscoverOptions{
				Kubeconfig:  root.cfg.Kubeconfig,
				Context:     kubeContext,
				Namespaces:  root.cfg.Namespaces,
				ClusterName: clusterName,
			})
			if err != nil {
				return err
			}

			env := &models.EnvironmentSnapshot{
				SchemaVersion: models.SchemaVersion,
				CollectedAt:   time.Now().UTC(),
				Source:        models.SourceLive,
				Kubernetes:    kres.Snapshot,
				Warnings:      kres.Warnings,
				Limitations: []string{
					"AWS discovery was not included in kubernetes-only scan; run 'scan all' or correlate against an AWS snapshot for end-to-end AWS paths.",
				},
			}

			if saveSnapshotPath != "" {
				if err := snapshot.NewFileStore().Save(cmd.Context(), saveSnapshotPath, env); err != nil {
					return err
				}
				root.logger.Info("saved Kubernetes snapshot", "path", saveSnapshotPath)
			}

			corr, err := correlate.NewCorrelator().Correlate(cmd.Context(), env)
			if err != nil {
				return err
			}
			g, err := graph.NewBuilder().Build(cmd.Context(), env, corr)
			if err != nil {
				return err
			}
			report, err := analyzer.NewAnalyzer().Analyze(cmd.Context(), g, env, corr)
			if err != nil {
				return err
			}
			if root.cfg.Severity != "" {
				if err := filterReportSeverity(report, root.cfg.Severity); err != nil {
					return err
				}
			}
			return output.RenderReport(cmd.OutOrStdout(), report, root.cfg.Output)
		},
	}
	kubeCmd.Flags().StringVar(&kubeContext, "kube-context", "", "Kubeconfig context name override")
	kubeCmd.Flags().StringVar(&clusterName, "cluster-name", "", "Cluster name override")
	kubeCmd.Flags().StringVar(&saveSnapshotPath, "save-snapshot", "", "Save discovered Kubernetes snapshot to JSON file")

	scanCmd.AddCommand(allCmd, awsCmd, kubeCmd)
	return scanCmd
}

func sourceLabel(fixturePath string) string {
	if fixturePath != "" {
		return "fixture"
	}
	return "live"
}

func runLiveAllScan(cmd *cobra.Command, root *rootOptions, saveSnapshotPath string) error {
	kubeDisc, err := kubernetes.NewDiscovererFromConfig(root.cfg.Kubeconfig, root.cfg.KubeContext, root.logger)
	if err != nil {
		return err
	}
	kube, err := kubeDisc.Discover(cmd.Context(), kubernetes.DiscoverOptions{Kubeconfig: root.cfg.Kubeconfig, Context: root.cfg.KubeContext, Namespaces: root.cfg.Namespaces})
	if err != nil {
		return err
	}
	awsDisc, err := awsdiscovery.NewDiscoverer(cmd.Context(), awsdiscovery.DiscoverOptions{Profile: root.cfg.AWSProfile, Region: root.cfg.AWSRegion}, root.logger)
	if err != nil {
		return err
	}
	awsSnapshot, awsWarnings, err := awsDisc.Discover(cmd.Context())
	if err != nil {
		return err
	}
	env := &models.EnvironmentSnapshot{SchemaVersion: models.SchemaVersion, CollectedAt: time.Now().UTC(), Source: models.SourceLive, AWS: awsSnapshot, Kubernetes: kube.Snapshot, Warnings: append(kube.Warnings, awsWarnings...)}
	if saveSnapshotPath != "" {
		if err := snapshot.NewFileStore().Save(cmd.Context(), saveSnapshotPath, env); err != nil {
			return err
		}
	}
	corr, err := correlate.NewCorrelator().Correlate(cmd.Context(), env)
	if err != nil {
		return err
	}
	g, err := graph.NewBuilder().Build(cmd.Context(), env, corr)
	if err != nil {
		return err
	}
	report, err := analyzer.NewAnalyzer().Analyze(cmd.Context(), g, env, corr)
	if err != nil {
		return err
	}
	if root.cfg.Severity != "" {
		if err := filterReportSeverity(report, root.cfg.Severity); err != nil {
			return err
		}
	}
	return output.RenderReport(cmd.OutOrStdout(), report, root.cfg.Output)
}
