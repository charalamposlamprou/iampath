package output

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/iampath/iampath/pkg/models"
)

// RenderReport writes an AnalysisReport to w in "json" or "text" format.
func RenderReport(w io.Writer, report *models.AnalysisReport, format string) error {
	if strings.EqualFold(format, "json") {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(report)
	}
	return renderTextReport(w, report)
}

// RenderJSON encodes any structured payload (e.g., graph or Cytoscape export) as pretty JSON.
func RenderJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

type errWriter struct {
	w   io.Writer
	err error
}

func (ew *errWriter) printf(format string, args ...any) {
	if ew.err != nil {
		return
	}
	_, ew.err = fmt.Fprintf(ew.w, format, args...)
}

func (ew *errWriter) println(args ...any) {
	if ew.err != nil {
		return
	}
	_, ew.err = fmt.Fprintln(ew.w, args...)
}

func renderTextReport(w io.Writer, r *models.AnalysisReport) error {
	ew := &errWriter{w: w}
	ew.println("IAMPath Security Analysis Report")
	ew.printf("Source: %s | Cluster: %s | AWS Account: %s\n",
		nonEmpty(string(r.Source), "unknown"),
		nonEmpty(r.ClusterName, "n/a"),
		nonEmpty(r.AccountID, "n/a"),
	)
	ew.printf("Workloads: %d | IAM Roles: %d | AWS Resources: %d | Findings: %d\n",
		r.Summary.TotalWorkloads, r.Summary.TotalIAMRoles, r.Summary.TotalAWSResources, r.Summary.TotalFindings)
	ew.printf("Severity Breakdown: CRITICAL=%d HIGH=%d MEDIUM=%d LOW=%d INFO=%d\n\n",
		r.Summary.BySeverity[string(models.SeverityCritical)],
		r.Summary.BySeverity[string(models.SeverityHigh)],
		r.Summary.BySeverity[string(models.SeverityMedium)],
		r.Summary.BySeverity[string(models.SeverityLow)],
		r.Summary.BySeverity[string(models.SeverityInfo)],
	)

	if len(r.Findings) == 0 {
		ew.println("No findings matched the active filters.")
	}

	for i, f := range r.Findings {
		ew.printf("[%d] [%s] %s (%s) — %s\n", i+1, f.Severity, f.RuleID, f.AccessStatus, f.Title)
		ew.printf("    Target: %s (%s)\n", f.AffectedResource.ID, f.AffectedResource.Type)
		ew.printf("    Description: %s\n", f.Description)
		if len(f.AttackPath) > 0 {
			ew.println("    Attack Path:")
			for _, step := range f.AttackPath {
				ew.printf("      %s --[%s]--> %s\n", step.FromNodeID, step.EdgeType, step.ToNodeID)
			}
		}
		if len(f.Evidence) > 0 {
			ew.println("    Evidence:")
			for _, ev := range f.Evidence {
				ew.printf("      - [%s] %s: %s\n", ev.Source, ev.Subject, ev.Detail)
			}
		}
		ew.printf("    Remediation: %s\n", f.Remediation.Summary)
		for _, step := range f.Remediation.Steps {
			ew.printf("      * %s\n", step)
		}
		ew.println()
	}

	if len(r.Warnings) > 0 {
		ew.println("Warnings:")
		for _, warn := range r.Warnings {
			ew.printf("  - [%s] %s: %s\n", warn.Component, warn.Target, warn.Message)
		}
		ew.println()
	}

	if len(r.Limitations) > 0 {
		ew.println("Analysis Limitations:")
		for _, lim := range r.Limitations {
			ew.printf("  - %s\n", lim)
		}
	}
	return ew.err
}

func nonEmpty(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}
