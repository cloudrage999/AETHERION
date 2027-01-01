package azure

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
)

var nameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._()-]{0,79}$`)

type change struct {
	op, rg, vm, state, disk, name string
}

func parse(cn provider.Connection, r provider.ChangeRequest) (change, error) {
	p := r.Params
	ch := change{op: r.Operation, rg: provider.StringParam(p, "resource_group"), vm: provider.StringParam(p, "vm"), state: provider.StringParam(p, "state"),
		disk: provider.StringParam(p, "disk"), name: provider.StringParam(p, "name")}
	if !nameRe.MatchString(ch.rg) {
		return ch, provider.Business("resource_group is required")
	}
	if l := provider.StringListParam(cn.Config, "resource_groups"); len(l) > 0 && !slices.ContainsFunc(l, func(s string) bool { return strings.EqualFold(s, ch.rg) }) {
		return ch, provider.WithCode(provider.Business("resource group %s is outside the connection's resource_groups", ch.rg), provider.CodeAuth)
	}
	switch r.Operation {
	case "azure.set_vm_power":
		if !nameRe.MatchString(ch.vm) {
			return ch, provider.Business("vm is required")
		}
		if ch.state != "running" && ch.state != "deallocated" && ch.state != "stopped" {
			return ch, provider.Business("state must be running, deallocated or stopped")
		}
	case "azure.create_disk_snapshot":
		if !nameRe.MatchString(ch.disk) || !nameRe.MatchString(ch.name) {
			return ch, provider.Business("disk and name are required")
		}
	default:
		return ch, provider.Business("unknown operation %q", r.Operation)
	}
	return ch, nil
}

func (c *client) snapPath(rg, name string) string {
	return "/subscriptions/" + c.sub + "/resourceGroups/" + url.PathEscape(rg) + "/providers/Microsoft.Compute/snapshots/" + url.PathEscape(name)
}

func (c *client) diskPath(rg, name string) string {
	return "/subscriptions/" + c.sub + "/resourceGroups/" + url.PathEscape(rg) + "/providers/Microsoft.Compute/disks/" + url.PathEscape(name)
}

type state struct {
	exists     bool
	power      string
	diskID     string
	location   string
	snapState  string // provisioningState of the snapshot, "" when absent
	snapSource string
}

func (c *client) read(ctx context.Context, ch change) (state, error) {
	var st state
	switch ch.op {
	case "azure.set_vm_power":
		var err error
		st.power, st.exists, err = c.powerState(ctx, ch.rg, ch.vm)
		return st, err
	case "azure.create_disk_snapshot":
		var d struct {
			ID       string `json:"id"`
			Location string `json:"location"`
		}
		code, err := c.arm.Do(ctx, "GET", c.path(c.diskPath(ch.rg, ch.disk), diskAPI), nil, &d)
		if err != nil {
			return st, err
		}
		st.exists, st.diskID, st.location = code == 200, d.ID, d.Location
		var s struct {
			Properties struct {
				ProvisioningState string `json:"provisioningState"`
				CreationData      struct {
					SourceResourceID string `json:"sourceResourceId"`
				} `json:"creationData"`
			} `json:"properties"`
		}
		code, err = c.arm.Do(ctx, "GET", c.path(c.snapPath(ch.rg, ch.name), diskAPI), nil, &s)
		if err != nil {
			return st, err
		}
		if code == 200 {
			st.snapState, st.snapSource = s.Properties.ProvisioningState, s.Properties.CreationData.SourceResourceID
		}
	}
	return st, nil
}

func (ch change) done(st state) bool {
	switch ch.op {
	case "azure.set_vm_power":
		return st.exists && st.power == ch.state
	case "azure.create_disk_snapshot":
		return st.snapState != ""
	}
	return false
}

// Plan states the exact change.
func (p *Provider) Plan(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.Plan, error) {
	ch, err := parse(cn, r)
	if err != nil {
		return nil, err
	}
	c, err := newClient(ctx, cn)
	if err != nil {
		return nil, err
	}
	st, err := c.read(ctx, ch)
	if err != nil {
		return nil, err
	}
	return plan(c, ch, st)
}

func plan(c *client, ch change, st state) (*provider.Plan, error) {
	pl := &provider.Plan{Exact: true, Facts: map[string]any{}}
	add := func(action, typ, detail string) {
		pl.Changes = append(pl.Changes, provider.PlannedChange{Action: action, Type: typ, ProviderRef: pl.TargetRef, Detail: detail})
	}
	switch ch.op {
	case "azure.set_vm_power":
		pl.TargetRef = "azure:/" + strings.ToLower(c.vmPath(ch.rg, ch.vm))
		if !st.exists {
			return nil, provider.WithCode(provider.Business("VM %s does not exist in %s", ch.vm, ch.rg), provider.CodeNotFound)
		}
		pl.Facts["previous_state"] = st.power
		if !slices.Contains([]string{"running", "deallocated", "stopped"}, st.power) && !ch.done(st) {
			return nil, provider.WithCode(provider.Business("VM %s is %s; wait until it settles", ch.vm, st.power), provider.CodeConflict)
		}
		switch ch.state {
		case "stopped":
			pl.Warnings = append(pl.Warnings, "a stopped (not deallocated) VM keeps its host and is still billed for compute")
		case "deallocated":
			pl.Warnings = append(pl.Warnings, "services on the VM become unavailable and a dynamic public IP is released")
		}
		add("update", "azure.vm", st.power+" -> "+ch.state)
	case "azure.create_disk_snapshot":
		pl.TargetRef = "azure:/" + strings.ToLower(c.snapPath(ch.rg, ch.name))
		if st.snapState != "" {
			if !strings.EqualFold(st.snapSource, st.diskID) {
				return nil, provider.WithCode(provider.Business("snapshot %s exists but was taken from another disk", ch.name), provider.CodeConflict)
			}
			pl.Noop = true
			return pl, nil
		}
		if !st.exists {
			return nil, provider.WithCode(provider.Business("disk %s does not exist in %s", ch.disk, ch.rg), provider.CodeNotFound)
		}
		add("create", "azure.snapshot", fmt.Sprintf("full copy of %s in %s", ch.disk, st.location))
	}
	if ch.done(st) {
		pl.Noop, pl.Changes, pl.Warnings = true, nil, nil
	}
	return pl, nil
}

// Apply makes the change and follows the long-running operation.
func (p *Provider) Apply(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.ApplyResult, error) {
	ch, err := parse(cn, r)
	if err != nil {
		return nil, err
	}
	c, err := newClient(ctx, cn)
	if err != nil {
		return nil, err
	}
	st, err := c.read(ctx, ch)
	if err != nil {
		return nil, err
	}
	pl, err := plan(c, ch, st)
	if err != nil {
		return nil, err
	}
	if pl.Noop {
		return &provider.ApplyResult{Applied: false, Output: []string{"already in the requested state"}}, nil
	}
	var path, method string
	var body any
	switch ch.op {
	case "azure.set_vm_power":
		action := map[string]string{"running": "start", "deallocated": "deallocate", "stopped": "powerOff"}[ch.state]
		method, path = "POST", c.path(c.vmPath(ch.rg, ch.vm)+"/"+action, computeAPI)
	case "azure.create_disk_snapshot":
		method, path = "PUT", c.path(c.snapPath(ch.rg, ch.name), diskAPI)
		body = map[string]any{"location": st.location, "tags": map[string]string{"created-by": "aetherion"},
			"properties": map[string]any{"creationData": map[string]any{"createOption": "Copy", "sourceResourceId": st.diskID}, "incremental": false}}
	}
	code, hdr, b, err := c.arm.Full(ctx, method, path, body, "application/json")
	if err != nil {
		return nil, err
	}
	if code != 200 && code != 201 && code != 202 {
		return nil, provider.Business("Azure answered %d: %s", code, strings.TrimSpace(string(b)))
	}
	if err := p.waitAsync(ctx, c, hdr, 30*time.Minute); err != nil {
		return nil, err
	}
	// The power state can trail the operation; wait for it to read back.
	deadline := time.Now().Add(5 * time.Minute)
	for {
		st, err := c.read(ctx, ch)
		if err != nil {
			return nil, err
		}
		if ch.done(st) && (ch.op != "azure.create_disk_snapshot" || st.snapState == "Succeeded") {
			break
		}
		if st.snapState == "Failed" {
			return nil, provider.Business("snapshot %s failed", ch.name)
		}
		if time.Now().After(deadline) {
			return nil, provider.WithCode(provider.Transient("Azure did not report the new state", nil), provider.CodeTimeout)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(p.Poll):
		}
	}
	return &provider.ApplyResult{Applied: true, Output: []string{ch.op + " " + ch.vm + ch.name}}, nil
}

// Verify reads the resource back.
func (p *Provider) Verify(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.VerifyResult, error) {
	ch, err := parse(cn, r)
	if err != nil {
		return nil, err
	}
	c, err := newClient(ctx, cn)
	if err != nil {
		return nil, err
	}
	st, err := c.read(ctx, ch)
	if err != nil {
		return nil, err
	}
	ok, detail := ch.done(st), ""
	if ch.op == "azure.set_vm_power" {
		detail = "power state " + st.power
	} else {
		ok = st.snapState == "Succeeded" && strings.EqualFold(st.snapSource, st.diskID)
		detail = "snapshot provisioning " + st.snapState
	}
	out := provider.Verified
	if !ok && (slices.Contains([]string{"starting", "stopping", "deallocating"}, st.power) || slices.Contains([]string{"Creating", "Updating"}, st.snapState)) {
		return nil, provider.Settling(detail)
	}
	if !ok {
		out = provider.VerifyFailed
	}
	return &provider.VerifyResult{Outcome: out, Checks: []provider.Check{{Name: ch.op, Passed: ok, Detail: detail}}}, nil
}
