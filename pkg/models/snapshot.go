package models

import "time"

// SchemaVersion is the current canonical snapshot schema version.
const SchemaVersion = "v1alpha1"

// SourceType identifies whether a snapshot came from live API discovery or a synthetic fixture.
type SourceType string

const (
	SourceLive    SourceType = "live"
	SourceFixture SourceType = "fixture"
)

// AnalysisWarning records a non-fatal discovery or evaluation gap (e.g., AccessDenied on a secondary API).
type AnalysisWarning struct {
	Component string `json:"component"`
	Target    string `json:"target,omitempty"`
	Message   string `json:"message"`
}

// EnvironmentSnapshot is the canonical SDK-agnostic representation of discovered AWS and Kubernetes state.
type EnvironmentSnapshot struct {
	SchemaVersion string            `json:"schemaVersion"`
	CollectedAt   time.Time         `json:"collectedAt"`
	Source        SourceType        `json:"source"`
	AWS           AWSSnapshot       `json:"aws"`
	Kubernetes    KubeSnapshot      `json:"kubernetes"`
	Warnings      []AnalysisWarning `json:"warnings,omitempty"`
	Limitations   []string          `json:"limitations,omitempty"`
}
