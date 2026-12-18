package provider

import "context"

// Fault injection (CAP-NEX-029). A FaultInjector applies one bounded fault to a target that has
// opted in, and returns the function that reverts it. Callers revert on every path: when the
// fault's time is up, when the experiment auto-aborts, and when they fail.

// FaultOptInLabel is the label (or tag) a target carries to accept fault injection. A target
// without it is refused, so an experiment can only touch systems their owners prepared for it.
const FaultOptInLabel = "io.aetherion.chaos"

// Fault is one fault to inject.
type Fault struct {
	Kind    string `json:"kind"`              // pause | stop | disconnect
	Target  string `json:"target"`            // container name or ID
	Network string `json:"network,omitempty"` // disconnect: the network to detach from
}

// FaultInjector injects bounded faults.
type FaultInjector interface {
	InjectFault(ctx context.Context, c Connection, f Fault) (revert func(context.Context) error, err error)
}
