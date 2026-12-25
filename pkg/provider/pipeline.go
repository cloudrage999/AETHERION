package provider

import "context"

// PipelineDef is a CI job read from a CI server in a neutral form for a CI/CD pipeline
// migration (CAP-MIG-027). Unsupported lists every part of the source definition that the
// neutral form does not carry, so an assessment can show what will not be migrated.
type PipelineDef struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	Kind        string          `json:"kind"` // e.g. jenkins.freestyle
	Disabled    bool            `json:"disabled"`
	Params      []PipelineParam `json:"params"`
	Steps       []PipelineStep  `json:"steps"`
	Unsupported []string        `json:"unsupported"`
	SourceSHA   string          `json:"source_sha256"` // of the raw definition
}

// PipelineParam is a build parameter.
type PipelineParam struct {
	Name    string   `json:"name"`
	Type    string   `json:"type"` // string, bool, choice
	Default string   `json:"default"`
	Choices []string `json:"choices,omitempty"`
}

// PipelineStep is one shell step.
type PipelineStep struct {
	Name  string `json:"name"`
	Shell string `json:"shell"`
}

// PipelineSource exports CI job definitions.
type PipelineSource interface {
	ExportPipeline(ctx context.Context, cn Connection, job string) (*PipelineDef, error)
}
