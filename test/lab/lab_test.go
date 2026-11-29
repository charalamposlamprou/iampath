//go:build lab

// Package lab checks that a live scan of the Terraform lab (test/lab/terraform) reports every planted
// scenario and none of the decoys. Run it with test/lab/verify.sh, which sets the variables below.
package lab

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/iampath/iampath/internal/analyzer"
	"github.com/iampath/iampath/internal/correlate"
	"github.com/iampath/iampath/internal/graph"
	"github.com/iampath/iampath/internal/snapshot"
	"github.com/iampath/iampath/pkg/models"
)

func TestLabFindings(t *testing.T) {
	snapPath := os.Getenv("IAMPATH_LAB_SNAPSHOT")
	if snapPath == "" {
		t.Skip("set IAMPATH_LAB_SNAPSHOT (run test/lab/verify.sh)")
	}
	bucketARN := mustEnv(t, "IAMPATH_LAB_BUCKET_ARN")
	secretARN := mustEnv(t, "IAMPATH_LAB_SECRET_ARN")
	keyARN := mustEnv(t, "IAMPATH_LAB_KEY_ARN")
	cluster := mustEnv(t, "IAMPATH_LAB_CLUSTER")

	ctx := context.Background()
	env, err := snapshot.NewFileStore().Load(ctx, snapPath)
	if err != nil {
		t.Fatalf("load snapshot: %v", err)
	}
	corr, err := correlate.NewCorrelator().Correlate(ctx, env)
	if err != nil {
		t.Fatalf("correlate: %v", err)
	}
	g, err := graph.NewBuilder().Build(ctx, env, corr)
	if err != nil {
		t.Fatalf("build graph: %v", err)
	}
	report, err := analyzer.NewAnalyzer().Analyze(ctx, g, env, corr)
	if err != nil {
		t.Fatalf("analyze: %v", err)
	}
	for _, w := range env.Warnings {
		t.Logf("discovery warning: %s %s: %s", w.Component, w.Target, w.Message)
	}

	workload := func(ns, name string) string {
		return "k8s:" + cluster + ":ns/" + ns + ":deployment/" + name
	}
	findings := report.Findings
	start := func(f models.Finding) string {
		if len(f.AttackPath) == 0 {
			return ""
		}
		return f.AttackPath[0].FromNodeID
	}
	find := func(rule, from, target string, extra func(models.Finding) bool) *models.Finding {
		for i := range findings {
			f := findings[i]
			if f.RuleID == rule && (from == "" || start(f) == from) && (target == "" || f.AffectedResource.ID == target) && (extra == nil || extra(f)) {
				return &f
			}
		}
		return nil
	}
	hasEdge := func(t models.EdgeType) func(models.Finding) bool {
		return func(f models.Finding) bool {
			for _, s := range f.AttackPath {
				if s.EdgeType == t {
					return true
				}
			}
			return false
		}
	}
	roleChain := func(f models.Finding) bool {
		n := 0
		for _, s := range f.AttackPath {
			if s.EdgeType == models.EdgeAssumesRole {
				n++
			}
		}
		return n >= 3
	}
	resourcePolicyEvidence := func(f models.Finding) bool {
		for _, ev := range f.Evidence {
			if ev.Source == "Resource Policy Statement" {
				return true
			}
		}
		return false
	}

	expected := []struct {
		name  string
		found *models.Finding
	}{
		{"IRSA: payments-api reads the payments secret", find("IAMPATH-001", workload("prod", "payments-api"), secretARN, nil)},
		{"RBAC pivot: public-web reaches the payments secret", find("IAMPATH-001", workload("prod", "public-web"), secretARN, hasEdge(models.EdgeCanPivotTo))},
		{"RBAC: web-sa can mint ServiceAccount tokens", find("IAMPATH-005", "", "", func(f models.Finding) bool { return strings.Contains(f.Title, "web-sa") })},
		{"Pod Identity: analytics-worker has wildcard S3", find("IAMPATH-002", workload("data", "analytics-worker"), "", nil)},
		{"Pod Identity: trust policy lacks a source guard", find("IAMPATH-003", workload("data", "analytics-worker"), "", nil)},
		{"Role chain: orders-api reaches the payments secret", find("IAMPATH-001", workload("prod", "orders-api"), secretARN, roleChain)},
		{"PassRole escalation: ci-runner reaches the payments secret", find("IAMPATH-001", workload("build", "ci-runner"), secretARN, hasEdge(models.EdgeCanEscalateTo))},
		{"Self-escalation: report-builder can become admin", find("IAMPATH-006", workload("analytics", "report-builder"), "", nil)},
		{"Bucket policy: batch-export reaches the exports bucket", find("IAMPATH-001", workload("data", "batch-export"), bucketARN, resourcePolicyEvidence)},
		{"Misconfigured IRSA: dev/broken-sa", find("IAMPATH-004", "", "", func(f models.Finding) bool { return strings.Contains(f.Title, "dev/broken-sa") })},
	}
	for _, e := range expected {
		if e.found == nil {
			t.Errorf("missing expected finding: %s", e.name)
		} else {
			t.Logf("found %s [%s %s]: %s", e.found.RuleID, e.found.Severity, e.found.AccessStatus, e.name)
		}
	}

	decoys := []struct {
		name string
		bad  func(models.Finding) bool
	}{
		{"KMS key policy ignores IAM, so payments-api must not reach the key", func(f models.Finding) bool {
			return f.AffectedResource.ID == keyARN && start(f) == workload("prod", "payments-api")
		}},
		{"frontend can pass a role but not create functions", func(f models.Finding) bool {
			return start(f) == workload("prod", "frontend") && (f.RuleID == "IAMPATH-001" || f.RuleID == "IAMPATH-006")
		}},
		{"broken-app's IRSA link is invalid, so it must reach nothing", func(f models.Finding) bool {
			return start(f) == workload("dev", "broken-app") && f.RuleID == "IAMPATH-001"
		}},
	}
	for _, d := range decoys {
		for _, f := range findings {
			if d.bad(f) {
				t.Errorf("decoy flagged (%s): %s %q", d.name, f.RuleID, f.Title)
			}
		}
	}
}

func mustEnv(t *testing.T, key string) string {
	t.Helper()
	v := os.Getenv(key)
	if v == "" {
		t.Fatalf("%s must be set", key)
	}
	return v
}
