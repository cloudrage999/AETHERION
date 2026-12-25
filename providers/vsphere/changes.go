package vsphere

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/vmware/govmomi/object"
	"github.com/vmware/govmomi/vim25/mo"
	"github.com/vmware/govmomi/vim25/types"

	"github.com/aetherion/aetherion/pkg/provider"
)

var nameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._()-]{0,79}$`)

type change struct {
	op, vm, state, name, desc string
	template, datastore       string
	graceful, memory, quiesce bool
	timeout                   int
}

func parse(cn provider.Connection, r provider.ChangeRequest) (change, error) {
	p := r.Params
	ch := change{op: r.Operation, vm: provider.StringParam(p, "vm"), name: provider.StringParam(p, "name"), desc: provider.StringParam(p, "description")}
	switch r.Operation {
	case "vsphere.set_power":
		ch.state, ch.graceful, ch.timeout = provider.StringParam(p, "state"), provider.BoolParam(p, "graceful", true), provider.IntParam(p, "timeout_s", 300)
		if ch.state != "running" && ch.state != "stopped" && ch.state != "suspended" {
			return ch, provider.Business("state must be running, stopped or suspended")
		}
		if ch.timeout < 10 || ch.timeout > 3600 {
			return ch, provider.Business("timeout_s must be 10 to 3600")
		}
	case "vsphere.create_snapshot", "vsphere.delete_snapshot":
		ch.memory, ch.quiesce = provider.BoolParam(p, "memory", false), provider.BoolParam(p, "quiesce", false)
		if !nameRe.MatchString(ch.name) {
			return ch, provider.Business("snapshot name must be 1-80 letters, digits, spaces, . _ ( ) -")
		}
	case "vsphere.clone_template":
		ch.template, ch.datastore = provider.StringParam(p, "template"), provider.StringParam(p, "datastore")
		if !nameRe.MatchString(ch.template) || !nameRe.MatchString(ch.name) {
			return ch, provider.Business("template and name are required machine names")
		}
		ch.vm = ch.name
	default:
		return ch, provider.Business("unknown operation %q", r.Operation)
	}
	if !nameRe.MatchString(ch.vm) {
		return ch, provider.Business("vm must be a machine name")
	}
	if pre := provider.StringParam(cn.Config, "vm_prefix"); pre != "" && !strings.HasPrefix(ch.vm, pre) {
		return ch, provider.WithCode(provider.Business("machine %s is outside the connection's vm_prefix %q", ch.vm, pre), provider.CodeAuth)
	}
	return ch, nil
}

func findSnap(vm *mo.VirtualMachine, name string) ([]types.VirtualMachineSnapshotTree, error) {
	var hits []types.VirtualMachineSnapshotTree
	for _, s := range snapshots(vm) {
		if s.Name == name {
			hits = append(hits, s)
		}
	}
	return hits, nil
}

type state struct {
	vm, tmpl *mo.VirtualMachine
	snaps    []types.VirtualMachineSnapshotTree
}

func (k *conn) read(ctx context.Context, ch change) (state, error) {
	var st state
	var err error
	if st.vm, err = k.vm(ctx, ch.vm); err != nil {
		return st, err
	}
	if ch.template != "" {
		if st.tmpl, err = k.vm(ctx, ch.template); err != nil {
			return st, err
		}
	}
	if st.vm != nil && ch.name != "" && ch.op != "vsphere.clone_template" {
		st.snaps, _ = findSnap(st.vm, ch.name)
	}
	return st, nil
}

func (ch change) done(st state) bool {
	switch ch.op {
	case "vsphere.set_power":
		return st.vm != nil && power(st.vm) == ch.state
	case "vsphere.create_snapshot":
		return len(st.snaps) > 0
	case "vsphere.delete_snapshot":
		return st.vm != nil && len(st.snaps) == 0
	case "vsphere.clone_template":
		return st.vm != nil
	}
	return false
}

// Plan states the exact change.
func (p *Provider) Plan(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.Plan, error) {
	ch, err := parse(cn, r)
	if err != nil {
		return nil, err
	}
	k, err := connect(ctx, cn)
	if err != nil {
		return nil, err
	}
	defer k.close()
	st, err := k.read(ctx, ch)
	if err != nil {
		return nil, err
	}
	return p.plan(ch, st, "vsphere://"+k.url.Host)
}

func (p *Provider) plan(ch change, st state, root string) (*provider.Plan, error) {
	pl := &provider.Plan{Exact: true, Facts: map[string]any{}, TargetRef: root + "/vm/" + ch.vm}
	add := func(action, typ, detail string) {
		pl.Changes = append(pl.Changes, provider.PlannedChange{Action: action, Type: typ, ProviderRef: pl.TargetRef, Detail: detail})
	}
	if ch.op == "vsphere.clone_template" {
		if st.tmpl == nil || !isTemplate(st.tmpl) {
			return nil, provider.WithCode(provider.Business("%s is not a template", ch.template), provider.CodeNotFound)
		}
		if st.vm != nil {
			pl.Noop = true
			return pl, nil
		}
		add("create", "vsphere.vm", fmt.Sprintf("clone of template %s, powered off", ch.template))
		return pl, nil
	}
	if st.vm == nil {
		return nil, provider.WithCode(provider.Business("machine %s does not exist", ch.vm), provider.CodeNotFound)
	}
	pl.TargetRef = root + "/" + st.vm.Self.Type + "/" + st.vm.Self.Value
	if isTemplate(st.vm) {
		return nil, provider.Business("%s is a template; templates are not powered or snapshotted", ch.vm)
	}
	pl.Facts["previous_power"] = power(st.vm)
	switch ch.op {
	case "vsphere.set_power":
		how := "power on"
		switch {
		case ch.state == "suspended":
			how = "suspend"
		case ch.state == "stopped" && ch.graceful:
			how = fmt.Sprintf("guest shutdown through VMware Tools (up to %d s)", ch.timeout)
			if power(st.vm) == "running" && st.vm.Guest.ToolsRunningStatus != string(types.VirtualMachineToolsRunningStatusGuestToolsRunning) {
				return nil, provider.Business("VMware Tools are not running on %s, so it cannot shut down gracefully; use graceful false to power off", ch.vm)
			}
		case ch.state == "stopped":
			how = "power off (no guest shutdown)"
		}
		if ch.state != "running" {
			pl.Warnings = append(pl.Warnings, "services on the machine become unavailable")
		}
		add("update", "vsphere.vm", fmt.Sprintf("%s: %s -> %s", how, power(st.vm), ch.state))
	case "vsphere.create_snapshot":
		if ch.memory && power(st.vm) != "running" {
			return nil, provider.Business("a memory snapshot needs a running machine")
		}
		pl.Facts["snapshots"] = len(snapshots(st.vm))
		add("create", "vsphere.snapshot", ch.name)
	case "vsphere.delete_snapshot":
		if len(st.snaps) > 1 {
			return nil, provider.WithCode(provider.Business("%d snapshots are named %s; delete them in vSphere", len(st.snaps), ch.name), provider.CodeConflict)
		}
		add("delete", "vsphere.snapshot", ch.name)
	}
	if ch.done(st) {
		pl.Noop, pl.Changes, pl.Warnings = true, nil, nil
	}
	return pl, nil
}

// Apply runs the vSphere task and waits for it.
func (p *Provider) Apply(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.ApplyResult, error) {
	ch, err := parse(cn, r)
	if err != nil {
		return nil, err
	}
	k, err := connect(ctx, cn)
	if err != nil {
		return nil, err
	}
	defer k.close()
	st, err := k.read(ctx, ch)
	if err != nil {
		return nil, err
	}
	pl, err := p.plan(ch, st, "vsphere://"+k.url.Host)
	if err != nil {
		return nil, err
	}
	if pl.Noop {
		return &provider.ApplyResult{Applied: false, Output: []string{"already in the requested state"}}, nil
	}
	var t *object.Task
	switch ch.op {
	case "vsphere.set_power":
		vm := object.NewVirtualMachine(k.c, st.vm.Self)
		switch {
		case ch.state == "running":
			t, err = vm.PowerOn(ctx)
		case ch.state == "suspended":
			t, err = vm.Suspend(ctx)
		case ch.graceful && power(st.vm) == "running":
			if err = vm.ShutdownGuest(ctx); err == nil {
				err = p.waitPower(ctx, k, st.vm.Self, "stopped", time.Duration(ch.timeout)*time.Second)
			}
		default:
			t, err = vm.PowerOff(ctx)
		}
	case "vsphere.create_snapshot":
		t, err = object.NewVirtualMachine(k.c, st.vm.Self).CreateSnapshot(ctx, ch.name, ch.desc, ch.memory, ch.quiesce)
	case "vsphere.delete_snapshot":
		consolidate := true
		t, err = object.NewVirtualMachine(k.c, st.vm.Self).RemoveSnapshot(ctx, st.snaps[0].Snapshot.Value, false, &consolidate)
	case "vsphere.clone_template":
		t, err = k.clone(ctx, ch, st.tmpl)
	}
	if err == nil && t != nil {
		err = waitTask(ctx, t)
	}
	if err != nil {
		if _, ok := err.(*provider.Error); !ok {
			err = provider.Business("vSphere refused %s: %s", ch.op, err.Error())
		}
		return nil, err
	}
	return &provider.ApplyResult{Applied: true, Output: []string{ch.op + " " + ch.vm}}, nil
}

func (k *conn) clone(ctx context.Context, ch change, tmpl *mo.VirtualMachine) (*object.Task, error) {
	if tmpl.Parent == nil {
		return nil, provider.Business("template %s has no folder", ch.template)
	}
	spec := types.VirtualMachineCloneSpec{PowerOn: false, Template: false}
	pool := tmpl.ResourcePool
	if pool == nil && tmpl.Runtime.Host != nil {
		// Templates have no pool: use the root pool of the template's host's compute resource.
		var h mo.HostSystem
		if err := k.retrieve(ctx, *tmpl.Runtime.Host, []string{"parent"}, &h); err != nil {
			return nil, err
		}
		var cr mo.ComputeResource
		if err := k.retrieve(ctx, *h.Parent, []string{"resourcePool"}, &cr); err != nil {
			return nil, err
		}
		pool = cr.ResourcePool
	}
	if pool == nil {
		return nil, provider.Business("no resource pool found for template %s", ch.template)
	}
	spec.Location.Pool = pool
	if ch.datastore != "" {
		ds, err := k.datastore(ctx, ch.datastore)
		if err != nil {
			return nil, err
		}
		spec.Location.Datastore = ds
	}
	return object.NewVirtualMachine(k.c, tmpl.Self).Clone(ctx, object.NewFolder(k.c, *tmpl.Parent), ch.name, spec)
}

func (k *conn) retrieve(ctx context.Context, r types.ManagedObjectReference, props []string, dst any) error {
	return newCollector(k).RetrieveOne(ctx, r, props, dst)
}

func (k *conn) datastore(ctx context.Context, name string) (*types.ManagedObjectReference, error) {
	var dss []mo.Datastore
	m := newView(k)
	v, err := m.CreateContainerView(ctx, k.c.ServiceContent.RootFolder, []string{"Datastore"}, true)
	if err != nil {
		return nil, err
	}
	defer v.Destroy(context.Background())
	if err := v.Retrieve(ctx, []string{"Datastore"}, []string{"name"}, &dss); err != nil {
		return nil, err
	}
	for _, d := range dss {
		if d.Name == name {
			r := d.Self
			return &r, nil
		}
	}
	return nil, provider.WithCode(provider.Business("datastore %s does not exist", name), provider.CodeNotFound)
}

// waitPower polls until the machine reaches state (guest shutdown has no task).
func (p *Provider) waitPower(ctx context.Context, k *conn, r types.ManagedObjectReference, want string, limit time.Duration) error {
	deadline := time.Now().Add(limit)
	for {
		vm, err := k.refresh(ctx, r)
		if err != nil {
			return err
		}
		if power(vm) == want {
			return nil
		}
		if time.Now().After(deadline) {
			return provider.WithCode(provider.Transient(fmt.Sprintf("the guest did not shut down within %s; it is still %s", limit, power(vm)), nil), provider.CodeTimeout)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(p.Poll):
		}
	}
}

// Verify reads the machine back.
func (p *Provider) Verify(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.VerifyResult, error) {
	ch, err := parse(cn, r)
	if err != nil {
		return nil, err
	}
	k, err := connect(ctx, cn)
	if err != nil {
		return nil, err
	}
	defer k.close()
	st, err := k.read(ctx, ch)
	if err != nil {
		return nil, err
	}
	ok, detail := ch.done(st), "machine not found"
	if st.vm != nil {
		detail = fmt.Sprintf("%s is %s with %d snapshots", st.vm.Name, power(st.vm), len(snapshots(st.vm)))
		if ch.op == "vsphere.clone_template" {
			ok = ok && power(st.vm) == "stopped" && !isTemplate(st.vm)
		}
	}
	out := provider.Verified
	if !ok {
		out = provider.VerifyFailed
	}
	return &provider.VerifyResult{Outcome: out, Checks: []provider.Check{{Name: ch.op, Passed: ok, Detail: detail}}}, nil
}
