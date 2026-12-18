package provider

import (
	"context"
	"time"
)

// Isolated builds (CAP-EXT-006, CAP-DEL-016). A Builder runs one command over a source tree in
// a sandbox that treats the tree as untrusted: no network, no credentials, an unprivileged user,
// a read-only root filesystem and hard limits. Only the declared output directory comes back.

// BuildRequest is one sandboxed build step.
type BuildRequest struct {
	Image     string            `json:"image"`
	Command   []string          `json:"command"`
	Env       map[string]string `json:"env,omitempty"` // never secrets
	Source    []byte            `json:"-"`             // tar of the tree, extracted at /work/src
	OutputDir string            `json:"output_dir"`    // collected from /work/<output_dir>
	Timeout   time.Duration     `json:"timeout"`
	MemoryMB  int               `json:"memory_mb"`
	CPUs      float64           `json:"cpus"`
	Pids      int               `json:"pids"`
	MaxOutput int64             `json:"max_output_bytes"`
}

// BuildResult is what the sandbox reports. Output is a tar of the output directory.
type BuildResult struct {
	ExitCode    int            `json:"exit_code"`
	TimedOut    bool           `json:"timed_out"`
	OOMKilled   bool           `json:"oom_killed"`
	Log         string         `json:"log"`
	LogTruncate bool           `json:"log_truncated"`
	Output      []byte         `json:"-"`
	ImageDigest string         `json:"image_digest"`
	DurationMS  int64          `json:"duration_ms"`
	Sandbox     map[string]any `json:"sandbox"` // the isolation actually applied
}

// Builder runs sandboxed builds.
type Builder interface {
	Build(ctx context.Context, c Connection, req BuildRequest) (*BuildResult, error)
}
