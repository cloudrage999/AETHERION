package proxmox

import (
	"context"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/restclient"
)

type change struct {
	op                string
	vmid, template    int
	state, name, desc string
	graceful, ram     bool
	full              bool
	timeout           int
	node, storage     string
}

func parse(r provider.ChangeRequest) (change, error) {
	p := r.Params
	ch := change{op: r.Operation, vmid: provider.IntParam(p, "vmid", 0), name: provider.StringParam(p, "name"), desc: provider.StringParam(p, "description")}
	switch r.Operation {
	case "proxmox.set_power":
		ch.state, ch.graceful, ch.timeout = provider.StringParam(p, "state"), provider.BoolParam(p, "graceful", true), provider.IntParam(p, "timeout_s", 180)
		if ch.state != "running" && ch.state != "stopped" {
			return ch, provider.Business("state must be running or stopped")
		}
		if ch.timeout < 10 || ch.timeout > 3600 {
			return ch, provider.Business("timeout_s must be 10 to 3600")
		}
	case "proxmox.create_snapshot", "proxmox.delete_snapshot":
		ch.ram = provider.BoolParam(p, "include_ram", false)
		if !snapRe.MatchString(ch.name) || ch.name == "current" {
			return ch, provider.Business("snapshot name must start with a letter: 2-40 letters, digits, _ or -")
		}
	case "proxmox.clone_template":
		ch.template, ch.full = provider.IntParam(p, "template_vmid", 0), provider.BoolParam(p, "full", true)
		ch.node, ch.storage = provider.StringParam(p, "target_node"), provider.StringParam(p, "storage")
		if ch.template < 100 {
			return ch, provider.Business("template_vmid is required")
		}
		if !vmName.MatchString(ch.name) {
			return ch, provider.Business("name must be a DNS-style host name")
		}
		return ch, nil
	default:
		return ch, provider.Business("unknown operation %q", r.Operation)
	}
	if ch.vmid < 100 {
		return ch, provider.Business("vmid is required (Proxmox guest ids start at 100)")
	}
	return ch, nil
}

func allowedNode(cn provider.Connection, node string) bool {
	l := provider.StringListParam(cn.Config, "nodes")
	return len(l) == 0 || slices.Contains(l, node)
}

type snapshot struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	SnapTime    int64  `json:"snaptime"`
	VMState     int    `json:"vmstate"`
}

func snapshots(ctx context.Context, c *restclient.Client, g guest) ([]snapshot, error) {
	var ss []snapshot
	_, err := get(ctx, c, g.path()+"/snapshot", &ss)
	return slices.DeleteFunc(ss, func(s snapshot) bool { return s.Name == "current" }), err
}

type state struct {
	g     *guest
	snaps []snapshot
	tmpl  *guest
	clone *guest // clone_template: an existing guest with the name
}

func read(ctx context.Context, c *restclient.Client, ch change) (state, error) {
	var st state
	gs, err := guests(ctx, c)
	if err != nil {
		return st, err
	}
	for i := range gs {
		switch {
		case ch.vmid != 0 && gs[i].VMID == ch.vmid:
			st.g = &gs[i]
		case ch.template != 0 && gs[i].VMID == ch.template:
			st.tmpl = &gs[i]
		case ch.op == "proxmox.clone_template" && gs[i].Name == ch.name:
			st.clone = &gs[i]
		}
	}
	if st.g != nil && (ch.op == "proxmox.create_snapshot" || ch.op == "proxmox.delete_snapshot") {
		st.snaps, err = snapshots(ctx, c, *st.g)
	}
	return st, err
}

func (st state) hasSnap(name string) bool {
	return slices.ContainsFunc(st.snaps, func(s snapshot) bool { return s.Name == name })
}

func (ch change) done(st state) bool {
	switch ch.op {
	case "proxmox.set_power":
		return st.g != nil && st.g.Status == ch.state
	case "proxmox.create_snapshot":
		return st.hasSnap(ch.name)
	case "proxmox.delete_snapshot":
		return st.g != nil && !st.hasSnap(ch.name)
	case "proxmox.clone_template":
		return st.clone != nil
	}
	return false
}

// Plan reads the guest and states the exact change.
func (p *Provider) Plan(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.Plan, error) {
	ch, err := parse(r)
	if err != nil {
		return nil, err
	}
	c, err := client(cn)
	if err != nil {
		return nil, err
	}
	st, err := read(ctx, c, ch)
	if err != nil {
		return nil, err
	}
	u, _ := url.Parse(c.Base)
	root := "proxmox://" + u.Host + "/guest/"
	pl := &provider.Plan{Exact: true, Facts: map[string]any{}}
	add := func(action, typ, detail string) {
		pl.Changes = append(pl.Changes, provider.PlannedChange{Action: action, Type: typ, ProviderRef: pl.TargetRef, Detail: detail})
	}
	if ch.op == "proxmox.clone_template" {
		if st.tmpl == nil || st.tmpl.Template != 1 {
			return nil, provider.WithCode(provider.Business("guest %d is not a template", ch.template), provider.CodeNotFound)
		}
		node := ch.node
		if node == "" {
			node = st.tmpl.Node
		}
		if !allowedNode(cn, node) {
			return nil, provider.WithCode(provider.Business("node %s is outside the connection's nodes", node), provider.CodeAuth)
		}
		if st.clone != nil {
			pl.TargetRef, pl.Noop = root+strconv.Itoa(st.clone.VMID), true
			pl.Facts["vmid"] = st.clone.VMID
			return pl, nil
		}
		var next string
		if _, err := get(ctx, c, "/cluster/nextid", &next); err != nil {
			return nil, err
		}
		pl.TargetRef = root + next
		pl.Facts["vmid"], pl.Facts["node"] = next, node
		mode := "linked"
		if ch.full {
			mode = "full"
		}
		add("create", "proxmox.vm", fmt.Sprintf("%s clone of template %d as %s (vmid %s) on %s, stopped", mode, ch.template, ch.name, next, node))
		return pl, nil
	}
	if st.g == nil {
		return nil, provider.WithCode(provider.Business("guest %d does not exist", ch.vmid), provider.CodeNotFound)
	}
	pl.TargetRef = root + strconv.Itoa(ch.vmid)
	if !allowedNode(cn, st.g.Node) {
		return nil, provider.WithCode(provider.Business("guest %d is on node %s, outside the connection's nodes", ch.vmid, st.g.Node), provider.CodeAuth)
	}
	if st.g.Template == 1 && ch.op == "proxmox.set_power" {
		return nil, provider.Business("guest %d is a template and cannot be started or stopped", ch.vmid)
	}
	if st.g.Lock != "" && !ch.done(st) {
		return nil, provider.WithCode(provider.Business("guest %d is locked (%s); wait for the running task", ch.vmid, st.g.Lock), provider.CodeConflict)
	}
	pl.Facts["node"], pl.Facts["previous_status"] = st.g.Node, st.g.Status
	switch ch.op {
	case "proxmox.set_power":
		how := "start"
		if ch.state == "stopped" {
			how = "hard stop"
			if ch.graceful {
				how = fmt.Sprintf("guest shutdown (up to %d s)", ch.timeout)
			}
			pl.Warnings = append(pl.Warnings, "services on the guest become unavailable")
		}
		add("update", "proxmox."+st.g.Type, fmt.Sprintf("%s: %s -> %s", how, st.g.Status, ch.state))
	case "proxmox.create_snapshot":
		if ch.ram && st.g.Type == "lxc" {
			return nil, provider.Business("containers have no RAM state to snapshot")
		}
		pl.Facts["snapshots"] = len(st.snaps)
		add("create", "proxmox.snapshot", ch.name)
	case "proxmox.delete_snapshot":
		add("delete", "proxmox.snapshot", ch.name)
	}
	if ch.done(st) {
		pl.Noop, pl.Changes, pl.Warnings = true, nil, nil
	}
	return pl, nil
}

// wait follows a task (UPID) until it stops and checks its exit status.
func (p *Provider) wait(ctx context.Context, c *restclient.Client, node, upid string, limit time.Duration) error {
	if upid == "" {
		return nil
	}
	deadline := time.Now().Add(limit)
	for {
		var ts struct {
			Status     string `json:"status"`
			ExitStatus string `json:"exitstatus"`
		}
		if _, err := get(ctx, c, "/nodes/"+url.PathEscape(node)+"/tasks/"+url.PathEscape(upid)+"/status", &ts); err != nil {
			return err
		}
		if ts.Status == "stopped" {
			if ts.ExitStatus != "OK" {
				return provider.Business("Proxmox task failed: %s", ts.ExitStatus)
			}
			return nil
		}
		if time.Now().After(deadline) {
			return provider.WithCode(provider.Transient("Proxmox task "+upid+" still running", nil), provider.CodeTimeout)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(p.Poll):
		}
	}
}

// Apply runs the Proxmox task and waits for it.
func (p *Provider) Apply(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.ApplyResult, error) {
	pl, err := p.Plan(ctx, cn, r)
	if err != nil {
		return nil, err
	}
	if pl.Noop {
		return &provider.ApplyResult{Applied: false, Output: []string{"already in the requested state"}}, nil
	}
	ch, _ := parse(r)
	c, _ := client(cn)
	st, err := read(ctx, c, ch)
	if err != nil {
		return nil, err
	}
	var upid, node string
	limit := 10 * time.Minute
	switch ch.op {
	case "proxmox.set_power":
		node = st.g.Node
		action, form := "start", url.Values(nil)
		if ch.state == "stopped" {
			action = "stop"
			if ch.graceful {
				action, form = "shutdown", url.Values{"timeout": {strconv.Itoa(ch.timeout)}}
				limit = time.Duration(ch.timeout+60) * time.Second
			}
		}
		upid, err = post(ctx, c, "POST", st.g.path()+"/status/"+action, form)
	case "proxmox.create_snapshot":
		node = st.g.Node
		form := url.Values{"snapname": {ch.name}}
		if ch.desc != "" {
			form.Set("description", ch.desc)
		}
		if ch.ram {
			form.Set("vmstate", "1")
		}
		upid, err = post(ctx, c, "POST", st.g.path()+"/snapshot", form)
	case "proxmox.delete_snapshot":
		node = st.g.Node
		upid, err = post(ctx, c, "DELETE", st.g.path()+"/snapshot/"+url.PathEscape(ch.name), nil)
	case "proxmox.clone_template":
		node = st.tmpl.Node
		form := url.Values{"newid": {fmt.Sprint(pl.Facts["vmid"])}, "name": {ch.name}, "full": {"0"}}
		if ch.full {
			form.Set("full", "1")
		}
		if ch.node != "" && ch.node != st.tmpl.Node {
			form.Set("target", ch.node)
		}
		if ch.storage != "" {
			form.Set("storage", ch.storage)
		}
		upid, err = post(ctx, c, "POST", st.tmpl.path()+"/clone", form)
	}
	if err != nil {
		return nil, err
	}
	if err := p.wait(ctx, c, node, upid, limit); err != nil {
		return nil, err
	}
	return &provider.ApplyResult{Applied: true, Output: []string{ch.op + " task " + upid}}, nil
}

// Verify reads the guest back.
func (p *Provider) Verify(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.VerifyResult, error) {
	ch, err := parse(r)
	if err != nil {
		return nil, err
	}
	c, err := client(cn)
	if err != nil {
		return nil, err
	}
	st, err := read(ctx, c, ch)
	if err != nil {
		return nil, err
	}
	ok, detail := ch.done(st), ""
	switch {
	case ch.op == "proxmox.clone_template" && st.clone != nil:
		ok = ok && st.clone.Status == "stopped" && st.clone.Template == 0
		detail = fmt.Sprintf("VM %d %s exists, %s", st.clone.VMID, st.clone.Name, st.clone.Status)
	case st.g != nil:
		detail = fmt.Sprintf("guest %d is %s, %d snapshots", st.g.VMID, st.g.Status, len(st.snaps))
	default:
		detail = "guest not found"
	}
	out := provider.Verified
	if !ok {
		out = provider.VerifyFailed
	}
	return &provider.VerifyResult{Outcome: out, Checks: []provider.Check{{Name: ch.op, Passed: ok, Detail: detail}}}, nil
}
