// Package hybrid is private and hybrid cloud orchestration (CAP-INF-005): one fleet view of the
// virtual machines discovered on every compute connection, private (Proxmox VE, vSphere,
// OpenStack, libvirt) and public (AWS, Azure, Google Cloud), with their power state normalized,
// and fleet actions (start, stop, snapshot) that become ordinary changes on each machine's own
// connection. Every action still goes through the change pipeline: policy, approvals, apply in
// a worker and independent verification. Nothing here talks to a cloud directly.
package hybrid

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/change"
	"github.com/aetherion/aetherion/internal/inventory"
)

// Actions are the fleet actions.
var Actions = []string{"start", "stop", "snapshot"}

// kind describes how one provider's machine entities map to fleet fields and operations.
type kind struct {
	cloud     string // private | public
	types     []string
	powerKey  string
	running   []string
	stopped   []string
	powerOp   string
	startVal  string
	stopVal   string
	target    func(e inventory.Entity) (map[string]any, error)
	snapOp    string
	snapParam string
	region    func(e inventory.Entity) string
}

func attr(e inventory.Entity, k string) string {
	if v, ok := e.Attrs[k]; ok && v != nil {
		return fmt.Sprint(v)
	}
	return ""
}

func need(e inventory.Entity, pairs ...string) (map[string]any, error) {
	out := map[string]any{}
	for i := 0; i < len(pairs); i += 2 {
		v := attr(e, pairs[i+1])
		if pairs[i+1] == "@name" {
			v = e.Name
		}
		if v == "" {
			return nil, fmt.Errorf("%s has no %s in its last discovery", e.Name, pairs[i+1])
		}
		out[pairs[i]] = v
	}
	return out, nil
}

var awsRegionRe = regexp.MustCompile(`^aws://[^/]+/([a-z0-9-]+)/instance/`)

// kinds is the mapping per provider. It names only operations the providers declare; a test
// checks every one against the registry so the table cannot drift from the providers.
var kinds = map[string]kind{
	"aws": {cloud: "public", types: []string{"aws.instance"}, powerKey: "state", running: []string{"running"}, stopped: []string{"stopped"},
		powerOp: "aws.set_instance_state", startVal: "running", stopVal: "stopped",
		target: func(e inventory.Entity) (map[string]any, error) {
			m := awsRegionRe.FindStringSubmatch(e.ProviderRef)
			if m == nil {
				return nil, fmt.Errorf("%s: region not in its reference", e.Name)
			}
			p, err := need(e, "instance_id", "id")
			if err == nil {
				p["region"] = m[1]
			}
			return p, err
		},
		region: func(e inventory.Entity) string {
			if m := awsRegionRe.FindStringSubmatch(e.ProviderRef); m != nil {
				return m[1]
			}
			return ""
		}},
	"azure": {cloud: "public", types: []string{"azure.vm"}, powerKey: "power", running: []string{"running"}, stopped: []string{"deallocated", "stopped"},
		powerOp: "azure.set_vm_power", startVal: "running", stopVal: "deallocated",
		target: func(e inventory.Entity) (map[string]any, error) {
			return need(e, "resource_group", "resource_group", "vm", "@name")
		},
		region: func(e inventory.Entity) string { return attr(e, "location") }},
	"gcp": {cloud: "public", types: []string{"gcp.instance"}, powerKey: "status", running: []string{"RUNNING"}, stopped: []string{"TERMINATED", "STOPPED"},
		powerOp: "gcp.set_instance_state", startVal: "running", stopVal: "terminated",
		target: func(e inventory.Entity) (map[string]any, error) { return need(e, "zone", "zone", "instance", "@name") },
		region: func(e inventory.Entity) string { return attr(e, "zone") }},
	"proxmox": {cloud: "private", types: []string{"proxmox.vm", "proxmox.container"}, powerKey: "status", running: []string{"running"}, stopped: []string{"stopped"},
		powerOp: "proxmox.set_power", startVal: "running", stopVal: "stopped",
		target: func(e inventory.Entity) (map[string]any, error) {
			p, err := need(e, "vmid", "vmid")
			if err == nil {
				var n int
				fmt.Sscan(fmt.Sprint(p["vmid"]), &n)
				p["vmid"] = n
			}
			return p, err
		},
		snapOp: "proxmox.create_snapshot", snapParam: "name", region: func(e inventory.Entity) string { return attr(e, "node") }},
	"vsphere": {cloud: "private", types: []string{"vsphere.vm"}, powerKey: "power", running: []string{"running"}, stopped: []string{"stopped"},
		powerOp: "vsphere.set_power", startVal: "running", stopVal: "stopped",
		target: func(e inventory.Entity) (map[string]any, error) { return need(e, "vm", "@name") },
		snapOp: "vsphere.create_snapshot", snapParam: "name", region: func(inventory.Entity) string { return "" }},
	"openstack": {cloud: "private", types: []string{"openstack.server"}, powerKey: "status", running: []string{"ACTIVE"}, stopped: []string{"SHUTOFF"},
		powerOp: "openstack.set_power", startVal: "running", stopVal: "stopped",
		target: func(e inventory.Entity) (map[string]any, error) { return need(e, "server", "@name") },
		snapOp: "openstack.create_image", snapParam: "image_name", region: func(inventory.Entity) string { return "" }},
	"libvirt": {cloud: "private", types: []string{"libvirt.domain"}, powerKey: "state", running: []string{"running"}, stopped: []string{"shutoff"},
		powerOp: "libvirt.set_power", startVal: "running", stopVal: "shutoff",
		target: func(e inventory.Entity) (map[string]any, error) { return need(e, "name", "@name") },
		region: func(inventory.Entity) string { return "" }},
}

// Operations lists every operation the mapping uses, by provider (for the drift test).
func Operations() map[string][]string {
	out := map[string][]string{}
	for p, k := range kinds {
		out[p] = append(out[p], k.powerOp)
		if k.snapOp != "" {
			out[p] = append(out[p], k.snapOp)
		}
	}
	return out
}

// Machine is one virtual machine in the fleet view.
type Machine struct {
	EntityID     string   `json:"entity_id"`
	ConnectionID string   `json:"connection_id"`
	Provider     string   `json:"provider"`
	Cloud        string   `json:"cloud"`
	Type         string   `json:"type"`
	Name         string   `json:"name"`
	Power        string   `json:"power"`     // running | stopped | other
	PowerRaw     string   `json:"power_raw"` // as the provider reported it
	Region       string   `json:"region"`    // region, zone, location or node, when known
	Residency    string   `json:"residency"` // from governance
	Simulated    bool     `json:"simulated"` // from a SIMULATED provider
	Actions      []string `json:"actions"`   // fleet actions this machine supports
	ObservedAt   string   `json:"observed_at"`
}

// Fleet is the view with its summary.
type Fleet struct {
	Machines []Machine                 `json:"machines"`
	Summary  map[string]map[string]int `json:"summary"` // cloud|provider|power -> value -> count
	Notes    []string                  `json:"notes"`
}

func machine(e inventory.Entity) (Machine, bool) {
	k, ok := kinds[e.Provider]
	if !ok || !slices.Contains(k.types, e.Type) || e.LifecycleState == "deleted" {
		return Machine{}, false
	}
	raw := fmt.Sprint(e.ObservedState[k.powerKey])
	power := "other"
	if slices.Contains(k.running, raw) {
		power = "running"
	} else if slices.Contains(k.stopped, raw) {
		power = "stopped"
	}
	acts := []string{"start", "stop"}
	if k.snapOp != "" {
		acts = append(acts, "snapshot")
	}
	m := Machine{EntityID: e.ID, Provider: e.Provider, Cloud: k.cloud, Type: e.Type, Name: e.Name, Power: power, PowerRaw: raw,
		Region: k.region(e), Residency: e.Location.Residency, Simulated: e.Simulated, Actions: acts, ObservedAt: e.LastSeen.UTC().Format("2006-01-02T15:04:05Z")}
	if e.ConnectionID != nil {
		m.ConnectionID = *e.ConnectionID
	}
	if m.Region == "" {
		m.Region = e.Location.Region
	}
	return m, true
}

// Selector picks machines for a fleet action. Empty fields match everything; at least one of
// entity_ids or another field is required, so an action never targets the whole fleet by accident.
type Selector struct {
	EntityIDs  []string `json:"entity_ids"`
	Cloud      string   `json:"cloud"`
	Provider   string   `json:"provider"`
	Region     string   `json:"region"`
	Power      string   `json:"power"`
	NamePrefix string   `json:"name_prefix"`
}

func (s Selector) empty() bool {
	return len(s.EntityIDs) == 0 && s.Cloud == "" && s.Provider == "" && s.Region == "" && s.Power == "" && s.NamePrefix == ""
}

func (s Selector) match(m Machine) bool {
	return (len(s.EntityIDs) == 0 || slices.Contains(s.EntityIDs, m.EntityID)) && (s.Cloud == "" || s.Cloud == m.Cloud) &&
		(s.Provider == "" || s.Provider == m.Provider) && (s.Region == "" || strings.EqualFold(s.Region, m.Region)) &&
		(s.Power == "" || s.Power == m.Power) && (s.NamePrefix == "" || strings.HasPrefix(m.Name, s.NamePrefix))
}

// List builds the fleet view from the inventory, filtered by the selector.
func List(ctx context.Context, tx pgx.Tx, sel Selector) (*Fleet, error) {
	f := &Fleet{Machines: []Machine{}, Summary: map[string]map[string]int{"cloud": {}, "provider": {}, "power": {}}}
	for p, k := range kinds {
		for _, typ := range k.types {
			for off := 0; ; off += 500 {
				items, total, err := inventory.List(ctx, tx, inventory.Filter{Type: typ, Limit: 500, Offset: off})
				if err != nil {
					return nil, err
				}
				for _, e := range items {
					if e.Provider != p {
						continue
					}
					m, ok := machine(e)
					if !ok || !sel.match(m) {
						continue
					}
					f.Machines = append(f.Machines, m)
					f.Summary["cloud"][m.Cloud]++
					f.Summary["provider"][m.Provider]++
					f.Summary["power"][m.Power]++
				}
				if off+500 >= total {
					break
				}
			}
		}
	}
	sort.Slice(f.Machines, func(i, j int) bool {
		a, b := f.Machines[i], f.Machines[j]
		if a.Cloud != b.Cloud {
			return a.Cloud < b.Cloud
		}
		if a.Provider != b.Provider {
			return a.Provider < b.Provider
		}
		return a.Name < b.Name
	})
	f.Notes = append(f.Notes, "Power states are as of each connection's last discovery (observed_at); run discovery for fresher state.")
	return f, nil
}

// ActionInput is a fleet action request.
type ActionInput struct {
	Action       string   `json:"action"`
	Selector     Selector `json:"selector"`
	SnapshotName string   `json:"snapshot_name"`
	Environment  string   `json:"environment"`
	ProjectID    string   `json:"project_id"`
	DryRun       bool     `json:"dry_run"`
	// Force powers machines off instead of asking the guest to shut down (vSphere, Proxmox,
	// libvirt; the public clouds always ask the guest first).
	Force bool `json:"force"`
}

// Outcome is what happened to one machine.
type Outcome struct {
	EntityID  string         `json:"entity_id"`
	Name      string         `json:"name"`
	Provider  string         `json:"provider"`
	Operation string         `json:"operation,omitempty"`
	Params    map[string]any `json:"params,omitempty"`
	ChangeID  string         `json:"change_id,omitempty"`
	Status    string         `json:"status"` // change_created | already | unsupported | invalid | would_create
	Detail    string         `json:"detail,omitempty"`
}

// MaxMachines bounds one fleet action.
const MaxMachines = 50

var snapNameRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)

// ErrInvalid is a request error.
type ErrInvalid struct{ Msg string }

func (e *ErrInvalid) Error() string { return e.Msg }

// Plan turns a fleet action into one change request per machine (without creating them).
func Plan(ctx context.Context, tx pgx.Tx, in ActionInput) ([]Outcome, []change.Request, error) {
	if !slices.Contains(Actions, in.Action) {
		return nil, nil, &ErrInvalid{"action must be start, stop or snapshot"}
	}
	if in.Selector.empty() {
		return nil, nil, &ErrInvalid{"selector is required: name entity_ids, or a cloud, provider, region, power or name_prefix"}
	}
	if in.Action == "snapshot" && !snapNameRe.MatchString(in.SnapshotName) {
		return nil, nil, &ErrInvalid{"snapshot_name must be a lowercase name (letters, digits, -)"}
	}
	f, err := List(ctx, tx, in.Selector)
	if err != nil {
		return nil, nil, err
	}
	if len(f.Machines) == 0 {
		return nil, nil, &ErrInvalid{"the selector matches no machine"}
	}
	if len(f.Machines) > MaxMachines {
		return nil, nil, &ErrInvalid{fmt.Sprintf("the selector matches %d machines; one action takes at most %d", len(f.Machines), MaxMachines)}
	}
	env := in.Environment
	if env == "" {
		env = "production"
	}
	var outs []Outcome
	var reqs []change.Request
	for _, m := range f.Machines {
		k := kinds[m.Provider]
		o := Outcome{EntityID: m.EntityID, Name: m.Name, Provider: m.Provider}
		e, err := inventory.Get(ctx, tx, m.EntityID)
		if err != nil {
			return nil, nil, err
		}
		params, err := k.target(*e)
		if err != nil {
			o.Status, o.Detail = "invalid", err.Error()
			outs = append(outs, o)
			continue
		}
		switch in.Action {
		case "start", "stop":
			if (in.Action == "start" && m.Power == "running") || (in.Action == "stop" && m.Power == "stopped") {
				o.Status, o.Detail = "already", "already "+m.Power+" at the last discovery"
				outs = append(outs, o)
				continue
			}
			o.Operation = k.powerOp
			params["state"] = map[bool]string{true: k.startVal, false: k.stopVal}[in.Action == "start"]
			if in.Action == "stop" && in.Force {
				switch m.Provider {
				case "vsphere", "proxmox":
					params["graceful"] = false
				case "libvirt":
					params["state"] = "off"
				}
			}
		case "snapshot":
			if k.snapOp == "" {
				o.Status, o.Detail = "unsupported", m.Provider+" snapshots disks, not machines: use its disk snapshot operation on the machine's disks"
				outs = append(outs, o)
				continue
			}
			o.Operation = k.snapOp
			params[k.snapParam] = in.SnapshotName
		}
		o.Params, o.Status = params, "would_create"
		outs = append(outs, o)
		reqs = append(reqs, change.Request{ConnectionID: m.ConnectionID, Operation: o.Operation, Params: params, Environment: env, ProjectID: in.ProjectID,
			Title: fmt.Sprintf("fleet %s: %s (%s)", in.Action, m.Name, m.Provider)})
	}
	return outs, reqs, nil
}
