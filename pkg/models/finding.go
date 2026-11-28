package models

import "time"

// Severity ranks security findings from highest to lowest impact.
type Severity string

const (
	SeverityCritical Severity = "CRITICAL"
	SeverityHigh     Severity = "HIGH"
	SeverityMedium   Severity = "MEDIUM"
	SeverityLow      Severity = "LOW"
	SeverityInfo     Severity = "INFO"
)

// SeverityRank returns a numeric priority for sorting (higher = more severe).
func SeverityRank(s Severity) int {
	switch s {
	case SeverityCritical:
		return 5
	case SeverityHigh:
		return 4
	case SeverityMedium:
		return 3
	case SeverityLow:
		return 2
	case SeverityInfo:
		return 1
	default:
		return 0
	}
}

// Evidence provides verifiable configuration proof backing a graph edge or finding.
type Evidence struct {
	Source  string `json:"source"`
	Subject string `json:"subject"`
	Detail  string `json:"detail"`
}

// PathStep describes one hop in a discovered attack path.
type PathStep struct {
	FromNodeID string   `json:"fromNodeId"`
	EdgeID     string   `json:"edgeId"`
	EdgeType   EdgeType `json:"edgeType"`
	ToNodeID   string   `json:"toNodeId"`
	Reason     string   `json:"reason"`
}

// Remediation describes actionable steps to eliminate or scope down an exposure.
type Remediation struct {
	Summary    string   `json:"summary"`
	Steps      []string `json:"steps"`
	References []string `json:"references,omitempty"`
}

// Finding represents a concrete security exposure or misconfiguration identified by IAMPath.
type Finding struct {
	ID               string       `json:"id"`
	RuleID           string       `json:"ruleId"`
	Title            string       `json:"title"`
	Severity         Severity     `json:"severity"`
	AccessStatus     AccessStatus `json:"accessStatus"`
	Description      string       `json:"description"`
	AffectedResource NodeRef      `json:"affectedResource"`
	AttackPath       []PathStep   `json:"attackPath,omitempty"`
	Evidence         []Evidence   `json:"evidence"`
	Explanation      string       `json:"explanation"`
	Limitations      []string     `json:"limitations,omitempty"`
	Remediation      Remediation  `json:"remediation"`
}

// AnalysisSummary aggregates counts by severity and entity totals.
type AnalysisSummary struct {
	TotalWorkloads    int            `json:"totalWorkloads"`
	TotalIAMRoles     int            `json:"totalIamRoles"`
	TotalAWSResources int            `json:"totalAwsResources"`
	TotalFindings     int            `json:"totalFindings"`
	BySeverity        map[string]int `json:"bySeverity"`
}

// AnalysisReport is the complete structured output of an IAMPath scan.
type AnalysisReport struct {
	SchemaVersion string            `json:"schemaVersion"`
	GeneratedAt   time.Time         `json:"generatedAt"`
	Source        SourceType        `json:"source"`
	ClusterName   string            `json:"clusterName,omitempty"`
	AccountID     string            `json:"accountId,omitempty"`
	Summary       AnalysisSummary   `json:"summary"`
	Findings      []Finding         `json:"findings"`
	Warnings      []AnalysisWarning `json:"warnings,omitempty"`
	Limitations   []string          `json:"limitations,omitempty"`
}
