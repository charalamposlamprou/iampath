package cli

import (
	"context"
	"fmt"
	"strings"

	"github.com/iampath/iampath/internal/analyzer"
	"github.com/iampath/iampath/internal/correlate"
	"github.com/iampath/iampath/internal/graph"
	"github.com/iampath/iampath/internal/snapshot"
	"github.com/iampath/iampath/pkg/models"
)

type pipelineResult struct {
	Snapshot    *models.EnvironmentSnapshot
	Correlation *correlate.CorrelationResult
	Graph       *models.Graph
	Report      *models.AnalysisReport
}

func runSnapshotPipeline(ctx context.Context, fixturePath string, namespaces []string, minSeverity string) (*pipelineResult, error) {
	if strings.TrimSpace(fixturePath) == "" {
		return nil, fmt.Errorf("no input source specified: provide --fixture <path> (live AWS/Kubernetes discovery is scheduled for Milestones 2-3)")
	}

	env, err := snapshot.NewFileStore().Load(ctx, fixturePath)
	if err != nil {
		return nil, err
	}

	if len(namespaces) > 0 {
		filterSnapshotNamespaces(env, namespaces)
	}

	corr, err := correlate.NewCorrelator().Correlate(ctx, env)
	if err != nil {
		return nil, fmt.Errorf("identity correlation: %w", err)
	}

	g, err := graph.NewBuilder().Build(ctx, env, corr)
	if err != nil {
		return nil, fmt.Errorf("graph build: %w", err)
	}

	report, err := analyzer.NewAnalyzer().Analyze(ctx, g, env, corr)
	if err != nil {
		return nil, fmt.Errorf("analysis: %w", err)
	}

	if minSeverity != "" {
		if err := filterReportSeverity(report, minSeverity); err != nil {
			return nil, err
		}
	}

	return &pipelineResult{
		Snapshot:    env,
		Correlation: corr,
		Graph:       g,
		Report:      report,
	}, nil
}

func filterSnapshotNamespaces(env *models.EnvironmentSnapshot, namespaces []string) {
	allowed := make(map[string]struct{}, len(namespaces))
	for _, ns := range namespaces {
		if trimmed := strings.TrimSpace(ns); trimmed != "" {
			allowed[trimmed] = struct{}{}
		}
	}
	if len(allowed) == 0 {
		return
	}

	var filteredNS []models.Namespace
	for _, ns := range env.Kubernetes.Namespaces {
		if _, ok := allowed[ns.Name]; ok {
			filteredNS = append(filteredNS, ns)
		}
	}
	env.Kubernetes.Namespaces = filteredNS

	var filteredWorkloads []models.Workload
	for _, w := range env.Kubernetes.Workloads {
		if _, ok := allowed[w.Namespace]; ok {
			filteredWorkloads = append(filteredWorkloads, w)
		}
	}
	env.Kubernetes.Workloads = filteredWorkloads

	var filteredSAs []models.ServiceAccount
	for _, sa := range env.Kubernetes.ServiceAccounts {
		if _, ok := allowed[sa.Namespace]; ok {
			filteredSAs = append(filteredSAs, sa)
		}
	}
	env.Kubernetes.ServiceAccounts = filteredSAs
}

func filterReportSeverity(report *models.AnalysisReport, minSeverity string) error {
	norm := models.Severity(strings.ToUpper(strings.TrimSpace(minSeverity)))
	minRank := models.SeverityRank(norm)
	if minRank == 0 {
		return fmt.Errorf("invalid severity %q: expected CRITICAL, HIGH, MEDIUM, LOW, or INFO", minSeverity)
	}

	filtered := make([]models.Finding, 0, len(report.Findings))
	bySev := map[string]int{
		string(models.SeverityCritical): 0,
		string(models.SeverityHigh):     0,
		string(models.SeverityMedium):   0,
		string(models.SeverityLow):      0,
		string(models.SeverityInfo):     0,
	}
	for _, f := range report.Findings {
		if models.SeverityRank(f.Severity) >= minRank {
			filtered = append(filtered, f)
			bySev[string(f.Severity)]++
		}
	}
	report.Findings = filtered
	report.Summary.TotalFindings = len(filtered)
	report.Summary.BySeverity = bySev
	return nil
}
