package output

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/iampath/iampath/pkg/models"
)

func TestRenderReportTextAndJSON(t *testing.T) {
	t.Parallel()

	report := &models.AnalysisReport{
		SchemaVersion: models.SchemaVersion,
		Source:        models.SourceFixture,
		ClusterName:   "eks-prod",
		AccountID:     "123456789012",
		Summary: models.AnalysisSummary{
			TotalWorkloads:    1,
			TotalIAMRoles:     1,
			TotalAWSResources: 1,
			TotalFindings:     1,
			BySeverity:        map[string]int{"CRITICAL": 1},
		},
		Findings: []models.Finding{{
			ID:               "IAMPATH-001-123",
			RuleID:           "IAMPATH-001",
			Title:            "Workload Deployment prod/api can access SecretsManagerSecret prod-db",
			Severity:         models.SeverityCritical,
			AccessStatus:     models.AccessEffectivePotential,
			Description:      "Test finding description",
			AffectedResource: models.NodeRef{ID: "arn:aws:secretsmanager:us-east-1:123456789012:secret:prod-db", Type: models.NodeSecretsManagerSecret, Name: "prod-db"},
			Remediation:      models.Remediation{Summary: "Scope down IAM role"},
		}},
	}

	var textBuf bytes.Buffer
	if err := RenderReport(&textBuf, report, "text"); err != nil {
		t.Fatalf("RenderReport text failed: %v", err)
	}
	if !strings.Contains(textBuf.String(), "CRITICAL") || !strings.Contains(textBuf.String(), "Scope down IAM role") {
		t.Errorf("unexpected text output:\n%s", textBuf.String())
	}

	var jsonBuf bytes.Buffer
	if err := RenderReport(&jsonBuf, report, "json"); err != nil {
		t.Fatalf("RenderReport json failed: %v", err)
	}
	var decoded models.AnalysisReport
	if err := json.Unmarshal(jsonBuf.Bytes(), &decoded); err != nil {
		t.Fatalf("invalid JSON output: %v", err)
	}
	if decoded.Summary.TotalFindings != 1 {
		t.Errorf("expected 1 finding in JSON output, got %d", decoded.Summary.TotalFindings)
	}
}
