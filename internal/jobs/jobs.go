// Package jobs defines the job payload contracts shared by the control plane and the
// execution plane. Inputs carry secret references, never secret values.
package jobs

import "github.com/aetherion/aetherion/pkg/provider"

// Job kinds and pools.
const (
	KindDiscovery    = "discovery.run"
	KindChangePlan   = "change.plan"
	KindChangeApply  = "change.apply"
	KindChangeVerify = "change.verify"

	PoolDiscovery = "discovery"
	PoolChanges   = "changes"
)

// ConnectionRef identifies a connection for the worker.
type ConnectionRef struct {
	ID        string         `json:"id"`
	Provider  string         `json:"provider"`
	Config    map[string]any `json:"config"`
	SecretRef string         `json:"secret_ref,omitempty"`
}

// DiscoveryInput is the input of discovery.run.
type DiscoveryInput struct {
	Connection ConnectionRef `json:"connection"`
}

// ChangeInput is the input of change.plan / change.apply / change.verify.
type ChangeInput struct {
	ChangeID   string                 `json:"change_id"`
	Connection ConnectionRef          `json:"connection"`
	Request    provider.ChangeRequest `json:"request"`
}
