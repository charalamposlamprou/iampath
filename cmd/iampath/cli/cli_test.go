package cli_test

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iampath/iampath/cmd/iampath/cli"
	"github.com/iampath/iampath/internal/graph"
	"github.com/iampath/iampath/pkg/models"
)

func fixturePath(t *testing.T) string {
	t.Helper()
	return filepath.Join("..", "..", "..", "test", "fixtures", "eks-irsa-and-pod-identity.json")
}

func TestCLIScanAllJSONAndFiltering(t *testing.T) {
	t.Parallel()

	var stdout, stderr bytes.Buffer
	cmd := cli.NewRootCmd()
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	cmd.SetArgs([]string{"scan", "all", "--fixture", fixturePath(t), "--output", "json"})

	if err := cmd.Execute(); err != nil {
		t.Fatalf("scan all failed: %v (stderr=%s)", err, stderr.String())
	}

	var report models.AnalysisReport
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("decode report JSON: %v", err)
	}
	if report.Summary.TotalFindings == 0 {
		t.Fatal("expected findings from synthetic fixture")
	}
	if report.Summary.BySeverity["CRITICAL"] != 1 {
		t.Errorf("expected 1 CRITICAL finding, got %d", report.Summary.BySeverity["CRITICAL"])
	}
}

func TestCLIFindingsListSeverityAndNamespaceFilter(t *testing.T) {
	t.Parallel()

	var stdout bytes.Buffer
	cmd := cli.NewRootCmd()
	cmd.SetOut(&stdout)
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs([]string{
		"findings", "list",
		"--fixture", fixturePath(t),
		"--namespace", "prod",
		"--severity", "critical",
		"--output", "json",
	})

	if err := cmd.Execute(); err != nil {
		t.Fatalf("findings list failed: %v", err)
	}

	var report models.AnalysisReport
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("decode report JSON: %v", err)
	}
	if len(report.Findings) != 1 {
		t.Fatalf("expected 1 CRITICAL finding in prod namespace, got %d", len(report.Findings))
	}
	if report.Findings[0].AffectedResource.Name != "prod/payments/db" {
		t.Errorf("unexpected affected resource: %q", report.Findings[0].AffectedResource.Name)
	}
}

func TestCLIGraphExportCytoscape(t *testing.T) {
	t.Parallel()

	var stdout bytes.Buffer
	cmd := cli.NewRootCmd()
	cmd.SetOut(&stdout)
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs([]string{
		"graph", "export",
		"--fixture", fixturePath(t),
		"--format", "cytoscape",
	})

	if err := cmd.Execute(); err != nil {
		t.Fatalf("graph export failed: %v", err)
	}

	var cy graph.CytoscapeGraph
	if err := json.Unmarshal(stdout.Bytes(), &cy); err != nil {
		t.Fatalf("decode cytoscape JSON: %v", err)
	}
	if len(cy.Elements.Nodes) == 0 || len(cy.Elements.Edges) == 0 {
		t.Fatalf("expected non-empty cytoscape graph, got %d nodes, %d edges", len(cy.Elements.Nodes), len(cy.Elements.Edges))
	}
}

func TestCLIVersion(t *testing.T) {
	t.Parallel()

	var stdout bytes.Buffer
	cmd := cli.NewRootCmd()
	cmd.SetOut(&stdout)
	cmd.SetArgs([]string{"version"})

	if err := cmd.Execute(); err != nil {
		t.Fatalf("version failed: %v", err)
	}
	if !strings.Contains(stdout.String(), "iampath version") {
		t.Errorf("unexpected version output: %q", stdout.String())
	}
}

func TestCLIAcceptsKubeContextAndRegionList(t *testing.T) {
	t.Parallel()

	var stdout, stderr bytes.Buffer
	cmd := cli.NewRootCmd()
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	cmd.SetArgs([]string{"scan", "all", "--fixture", fixturePath(t), "--kube-context", "prod-eu",
		"--aws-region", "us-east-1,eu-west-1", "--aws-region", "ap-south-1", "--output", "json"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("scan all with --kube-context and multiple --aws-region values failed: %v (stderr=%s)", err, stderr.String())
	}
}
