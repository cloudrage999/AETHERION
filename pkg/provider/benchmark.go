package provider

import (
	"context"

	"github.com/aetherion/aetherion/pkg/provider/bench"
)

// Benchmarker is implemented by providers that can measure their target (CAP-NEX-031). The
// harness in pkg/provider/bench runs the operation and records the conditions.
type Benchmarker interface {
	BenchWorkloads() []BenchWorkload
	Bench(ctx context.Context, c Connection, req bench.Request) (*bench.Result, error)
}

// BenchWorkload describes one workload a provider can run.
type BenchWorkload struct {
	Name        string      `json:"name"`
	Kind        string      `json:"kind"` // api | database | broker | network | cpu | memory | storage
	Description string      `json:"description"`
	Params      []ParamSpec `json:"params,omitempty"`
	// Writes is true when the workload writes to the target (for example produce to a topic).
	Writes bool `json:"writes"`
	// OpenLoopOnly workloads need a rate, so the target's ceilings hold.
	OpenLoopOnly bool `json:"open_loop_only,omitempty"`
}
