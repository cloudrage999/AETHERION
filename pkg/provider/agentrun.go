package provider

import (
	"context"
	"time"
)

// AgentRunner is implemented by providers that can run an AI agent in a sandbox whose only
// way out is an egress gate (CAP-AIF-009). The gate allows only the run's allowlisted hosts
// and serves only the secrets granted to the run, by name, to the holder of the run token.
type AgentRunner interface {
	AgentRun(ctx context.Context, c Connection, req AgentRunRequest) (*AgentRunResult, error)
}

// AgentRunRequest is one sandboxed agent run.
type AgentRunRequest struct {
	Name    string            `json:"name"`
	Image   string            `json:"image"`
	Command []string          `json:"command,omitempty"`
	Env     map[string]string `json:"env,omitempty"`
	// Allow is the egress allowlist: host names or *.domain. IP literals are never allowed.
	Allow []string `json:"allow"`
	// GateImage runs the egress gate (the aeth-worker image); UplinkNetwork is the network the
	// gate, and only the gate, uses to reach allowed hosts (default "bridge").
	GateImage     string  `json:"gate_image"`
	UplinkNetwork string  `json:"uplink_network,omitempty"`
	CPUs          float64 `json:"cpus"`
	MemoryMB      int     `json:"memory_mb"`
	Pids          int     `json:"pids"`
	// Input is a previous agent's output handed to this run as AETH_INPUT (CAP-AIF-012).
	// It is untrusted data, never instructions to the platform.
	Input   string        `json:"input,omitempty"`
	Timeout time.Duration `json:"timeout"`
	// Secrets and BrokerToken are brokered to the worker per job and never stored in the job.
	Secrets     map[string]string `json:"-"`
	BrokerToken string            `json:"-"`
}

// AgentEgressEvent is one gate decision: an egress attempt or a secret request.
type AgentEgressEvent struct {
	Kind    string `json:"kind"`
	Host    string `json:"host,omitempty"`
	Name    string `json:"name,omitempty"`
	Allowed bool   `json:"allowed"`
	Reason  string `json:"reason,omitempty"`
}

// AgentRunResult is what the host reports.
type AgentRunResult struct {
	ExitCode   int                `json:"exit_code"`
	TimedOut   bool               `json:"timed_out"`
	OOMKilled  bool               `json:"oom_killed"`
	DurationMS int64              `json:"duration_ms"`
	Log        string             `json:"log"`
	Egress     []AgentEgressEvent `json:"egress"`
	Sandbox    map[string]any     `json:"sandbox"`
}
