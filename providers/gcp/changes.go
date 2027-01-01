package gcp

import (
	"context"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
)

type change struct {
	op, zone, instance, state, disk, name string
}

func parse(cn provider.Connection, r provider.ChangeRequest) (change, error) {
	p := r.Params
	ch := change{op: r.Operation, zone: provider.StringParam(p, "zone"), instance: provider.StringParam(p, "instance"), state: provider.StringParam(p, "state"),
		disk: provider.StringParam(p, "disk"), name: provider.StringParam(p, "name")}
	if !zoneRe.MatchString(ch.zone) {
		return ch, provider.Business("zone is required")
	}
	_, zones, err := cfg(cn.Config)
	if err != nil {
		return ch, err
	}
	if len(zones) > 0 && !slices.Contains(zones, ch.zone) {
		return ch, provider.WithCode(provider.Business("zone %s is outside the connection's zones", ch.zone), provider.CodeAuth)
	}
	switch r.Operation {
	case "gcp.set_instance_state":
		if !nameRe.MatchString(ch.instance) {
			return ch, provider.Business("instance must be a Compute Engine name")
		}
		if ch.state != "running" && ch.state != "terminated" {
			return ch, provider.Business("state must be running or terminated")
		}
	case "gcp.create_snapshot":
		if !nameRe.MatchString(ch.disk) || !nameRe.MatchString(ch.name) {
			return ch, provider.Business("disk and name must be Compute Engine names")
		}
	default:
		return ch, provider.Business("unknown operation %q", r.Operation)
	}
	return ch, nil
}

type state struct {
	exists     bool
	status     string // instance status
	diskLink   string
	snapStatus string
	snapSource string
}

func (c *client) read(ctx context.Context, ch change) (state, error) {
	var st state
	switch ch.op {
	case "gcp.set_instance_state":
		var in instance
		code, err := c.get(ctx, c.p("/zones/"+ch.zone+"/instances/"+ch.instance), &in)
		if err != nil {
			return st, err
		}
		st.exists, st.status = code == 200, in.Status
	case "gcp.create_snapshot":
		var d struct {
			SelfLink string `json:"selfLink"`
		}
		code, err := c.get(ctx, c.p("/zones/"+ch.zone+"/disks/"+ch.disk), &d)
		if err != nil {
			return st, err
		}
		st.exists, st.diskLink = code == 200, d.SelfLink
		var s struct {
			Status     string `json:"status"`
			SourceDisk string `json:"sourceDisk"`
		}
		code, err = c.get(ctx, c.p("/global/snapshots/"+ch.name), &s)
		if err != nil {
			return st, err
		}
		if code == 200 {
			st.snapStatus, st.snapSource = s.Status, s.SourceDisk
		}
	}
	return st, nil
}

func want(ch change) string {
	if ch.state == "running" {
		return "RUNNING"
	}
	return "TERMINATED"
}

// sameDisk compares disk references that may be full URLs or project-relative paths.
func sameDisk(a, b string) bool {
	cut := func(s string) string {
		if i := strings.Index(s, "projects/"); i >= 0 {
			return s[i:]
		}
		return s
	}
	return a != "" && cut(a) == cut(b)
}

func plan(ch change, st state, project string) (*provider.Plan, error) {
	pl := &provider.Plan{Exact: true, Facts: map[string]any{}}
	switch ch.op {
	case "gcp.set_instance_state":
		pl.TargetRef = "gcp://" + project + "/zones/" + ch.zone + "/instances/" + ch.instance
		if !st.exists {
			return nil, provider.WithCode(provider.Business("instance %s does not exist in %s", ch.instance, ch.zone), provider.CodeNotFound)
		}
		pl.Facts["previous_state"] = st.status
		if st.status == want(ch) {
			pl.Noop = true
			return pl, nil
		}
		if st.status != "RUNNING" && st.status != "TERMINATED" {
			return nil, provider.WithCode(provider.Business("instance %s is %s; wait until it settles", ch.instance, st.status), provider.CodeConflict)
		}
		if ch.state == "terminated" {
			pl.Warnings = append(pl.Warnings, "services on the instance stop and an ephemeral external IP is released; local SSD data is lost")
		}
		pl.Changes = []provider.PlannedChange{{Action: "update", Type: "gcp.instance", ProviderRef: pl.TargetRef, Detail: st.status + " -> " + want(ch)}}
	case "gcp.create_snapshot":
		pl.TargetRef = "gcp://" + project + "/global/snapshots/" + ch.name
		if st.snapStatus != "" {
			if !sameDisk(st.snapSource, st.diskLink) {
				return nil, provider.WithCode(provider.Business("snapshot %s exists but was taken from another disk", ch.name), provider.CodeConflict)
			}
			pl.Noop = true
			return pl, nil
		}
		if !st.exists {
			return nil, provider.WithCode(provider.Business("disk %s does not exist in %s", ch.disk, ch.zone), provider.CodeNotFound)
		}
		pl.Changes = []provider.PlannedChange{{Action: "create", Type: "gcp.snapshot", ProviderRef: pl.TargetRef, Detail: "snapshot of " + ch.disk + " in " + ch.zone}}
	}
	return pl, nil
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
	return plan(ch, st, c.project)
}

// Apply makes the change and waits for the zone operation and the resulting state.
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
	pl, err := plan(ch, st, c.project)
	if err != nil {
		return nil, err
	}
	if pl.Noop {
		return &provider.ApplyResult{Applied: false, Output: []string{"already in the requested state"}}, nil
	}
	var path string
	var body any
	switch ch.op {
	case "gcp.set_instance_state":
		verb := map[string]string{"running": "start", "terminated": "stop"}[ch.state]
		path = c.p("/zones/" + ch.zone + "/instances/" + ch.instance + "/" + verb)
	case "gcp.create_snapshot":
		path = c.p("/zones/" + ch.zone + "/disks/" + ch.disk + "/createSnapshot")
		body = map[string]any{"name": ch.name, "labels": map[string]string{"created-by": "aetherion"}}
	}
	// requestId makes a retried call idempotent on Google's side (it must be a UUID).
	path += "?requestId=" + url.QueryEscape(requestID(ch))
	var op struct {
		Name string `json:"name"`
	}
	code, err := c.api.Do(ctx, "POST", path, body, &op)
	if err != nil {
		return nil, err
	}
	if code != 200 {
		return nil, provider.Business("Compute Engine answered %d", code)
	}
	if err := p.wait(ctx, c, ch.zone, op.Name, 30*time.Minute); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(10 * time.Minute)
	for {
		st, err := c.read(ctx, ch)
		if err != nil {
			return nil, err
		}
		if done(ch, st) {
			break
		}
		if st.snapStatus == "FAILED" {
			return nil, provider.Business("snapshot %s failed", ch.name)
		}
		if time.Now().After(deadline) {
			return nil, provider.WithCode(provider.Transient("Compute Engine did not report the new state", nil), provider.CodeTimeout)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(p.Poll):
		}
	}
	return &provider.ApplyResult{Applied: true, Output: []string{fmt.Sprintf("%s %s%s", ch.op, ch.instance, ch.name)}}, nil
}

func done(ch change, st state) bool {
	if ch.op == "gcp.set_instance_state" {
		return st.exists && st.status == want(ch)
	}
	return st.snapStatus == "READY" && sameDisk(st.snapSource, st.diskLink)
}

// requestID derives a stable UUID-shaped id from the change, so a retry is deduplicated.
func requestID(ch change) string {
	h := sha(ch.op + "|" + ch.zone + "|" + ch.instance + "|" + ch.state + "|" + ch.disk + "|" + ch.name)
	return h[0:8] + "-" + h[8:12] + "-5" + h[13:16] + "-a" + h[17:20] + "-" + h[20:32]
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
	ok := done(ch, st)
	detail := "status " + st.status
	if ch.op == "gcp.create_snapshot" {
		detail = "snapshot " + st.snapStatus
	}
	out := provider.Verified
	if !ok && slices.Contains([]string{"PROVISIONING", "STAGING", "STOPPING", "CREATING", "UPLOADING"}, strings.TrimPrefix(strings.TrimPrefix(detail, "status "), "snapshot ")) {
		return nil, provider.Settling(detail)
	}
	if !ok {
		out = provider.VerifyFailed
	}
	return &provider.VerifyResult{Outcome: out, Checks: []provider.Check{{Name: ch.op, Passed: ok, Detail: detail}}}, nil
}
