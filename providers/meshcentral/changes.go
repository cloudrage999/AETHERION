package meshcentral

import (
	"context"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/aetherion/aetherion/pkg/provider"
)

type request struct {
	op, name, kind, desc, group, host, os string
}

func cleanName(s string) bool {
	return s != "" && utf8.RuneCountInString(s) <= 64 && strings.TrimSpace(s) == s && !strings.ContainsAny(s, "<>\"'&/\\\x00\r\n\t")
}

func parse(r provider.ChangeRequest) (request, error) {
	q := request{op: r.Operation, name: provider.StringParam(r.Params, "name"), kind: provider.StringParam(r.Params, "kind"),
		desc: provider.StringParam(r.Params, "description"), group: provider.StringParam(r.Params, "group"),
		host: provider.StringParam(r.Params, "host"), os: provider.StringParam(r.Params, "os")}
	if !cleanName(q.name) {
		return q, provider.Business("name must be 1 to 64 characters without quotes, slashes, angle brackets or control characters")
	}
	switch r.Operation {
	case "meshcentral.create_device_group":
		if q.kind != "agent" && q.kind != "local" {
			return q, provider.Business("kind must be agent or local")
		}
		if len(q.desc) > 1024 || strings.ContainsAny(q.desc, "<>\x00") {
			return q, provider.Business("description must be at most 1024 characters without angle brackets")
		}
	case "meshcentral.delete_device_group":
	case "meshcentral.add_local_device", "meshcentral.remove_local_device":
		if !cleanName(q.group) {
			return q, provider.Business("group is required")
		}
		if r.Operation == "meshcentral.add_local_device" {
			if !hostRe.MatchString(q.host) {
				return q, provider.Business("host must be an address or host name")
			}
			if _, ok := localOS[q.os]; !ok {
				return q, provider.Business("os must be windows, linux or macos")
			}
		}
	default:
		return q, provider.Business("unknown operation %q", r.Operation)
	}
	return q, nil
}

type state struct {
	group  *group
	nodes  []node // devices in the group
	device *node  // the named device, for device operations
}

func one[T any](xs []T, match func(T) bool, what string) (*T, error) {
	var found *T
	for i := range xs {
		if match(xs[i]) {
			if found != nil {
				return nil, provider.WithCode(provider.Business("more than one %s has this name; rename one in MeshCentral first", what), provider.CodeConflict)
			}
			found = &xs[i]
		}
	}
	return found, nil
}

func (q request) groupName() string {
	if q.op == "meshcentral.add_local_device" || q.op == "meshcentral.remove_local_device" {
		return q.group
	}
	return q.name
}

func read(s *session, q request) (state, error) {
	var st state
	gs, err := s.groups()
	if err != nil {
		return st, err
	}
	if st.group, err = one(gs, func(g group) bool { return g.Name == q.groupName() }, "device group"); err != nil || st.group == nil {
		return st, err
	}
	ns, err := s.nodes()
	if err != nil {
		return st, err
	}
	for _, n := range ns {
		if n.Group == st.group.ID {
			st.nodes = append(st.nodes, n)
		}
	}
	if q.op == "meshcentral.add_local_device" || q.op == "meshcentral.remove_local_device" {
		st.device, err = one(st.nodes, func(n node) bool { return n.Name == q.name }, "device in the group")
	}
	return st, err
}

func (q request) ref(root string) string {
	if q.op == "meshcentral.add_local_device" || q.op == "meshcentral.remove_local_device" {
		return root + "/group/" + q.group + "/device/" + q.name
	}
	return root + "/group/" + q.name
}

// check refuses what MeshCentral would refuse or what must not happen, for both plan and apply.
func check(q request, st state) (noop string, err error) {
	switch q.op {
	case "meshcentral.create_device_group":
		if st.group != nil {
			if groupKinds[st.group.Type] == q.kind {
				return "group exists with this kind", nil
			}
			return "", provider.WithCode(provider.Business("group %s exists as a %s group", q.name, groupKinds[st.group.Type]), provider.CodeConflict)
		}
	case "meshcentral.delete_device_group":
		if st.group == nil {
			return "already absent", nil
		}
		if !st.group.Admin {
			return "", provider.WithCode(provider.Business("the account does not administer group %s", q.name), provider.CodeAuth)
		}
		if len(st.nodes) > 0 {
			return "", provider.Business("group %s holds %d devices; only empty groups are deleted", q.name, len(st.nodes))
		}
	case "meshcentral.add_local_device", "meshcentral.remove_local_device":
		if st.group == nil {
			return "", provider.WithCode(provider.Business("device group %s not found", q.group), provider.CodeNotFound)
		}
		if st.group.Type != 3 {
			return "", provider.Business("group %s is a %s group; agentless devices go in local groups", q.group, groupKinds[st.group.Type])
		}
		if q.op == "meshcentral.add_local_device" {
			if st.device != nil {
				if st.device.Host == q.host && st.device.AgentID == localOS[q.os] {
					return "device exists with this host", nil
				}
				return "", provider.WithCode(provider.Business("device %s exists with another host or os", q.name), provider.CodeConflict)
			}
		} else {
			if st.device == nil {
				return "already absent", nil
			}
			if st.device.Type != 3 {
				return "", provider.Business("device %s has an agent; only agentless devices are removed", q.name)
			}
		}
	}
	return "", nil
}

// Plan reads the group and devices and states the exact step.
func (pv *Provider) Plan(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.Plan, error) {
	q, err := parse(r)
	if err != nil {
		return nil, err
	}
	s, c, err := open(ctx, cn)
	if err != nil {
		return nil, err
	}
	defer s.close()
	st, err := read(s, q)
	if err != nil {
		return nil, err
	}
	ref := q.ref(c.root(s))
	pl := &provider.Plan{Exact: true, TargetRef: ref, Facts: map[string]any{"group_exists": st.group != nil}}
	if st.group != nil {
		pl.Facts["group_kind"], pl.Facts["group_devices"], pl.Facts["group_description"] = groupKinds[st.group.Type], len(st.nodes), st.group.Desc
	}
	if st.device != nil {
		pl.Facts["previous"] = map[string]any{"host": st.device.Host, "os": osName(st.device.AgentID)}
	}
	noop, err := check(q, st)
	if err != nil {
		return nil, err
	}
	typ := "meshcentral.device_group"
	if strings.Contains(q.op, "device") && !strings.Contains(q.op, "device_group") {
		typ = "meshcentral.device"
	}
	if noop != "" {
		pl.Noop = true
		pl.Changes = []provider.PlannedChange{{Action: "noop", Type: typ, ProviderRef: ref, Detail: noop}}
		return pl, nil
	}
	switch q.op {
	case "meshcentral.create_device_group":
		pl.Changes = []provider.PlannedChange{{Action: "create", Type: typ, ProviderRef: ref, Detail: q.kind}}
		pl.Statements = []string{"createmesh " + q.name}
	case "meshcentral.delete_device_group":
		pl.Changes = []provider.PlannedChange{{Action: "delete", Type: typ, ProviderRef: ref, Detail: "empty"}}
		pl.Statements = []string{"deletemesh " + q.name}
	case "meshcentral.add_local_device":
		pl.Changes = []provider.PlannedChange{{Action: "create", Type: typ, ProviderRef: ref, Detail: q.host}}
		pl.Statements = []string{"addlocaldevice " + q.name}
	case "meshcentral.remove_local_device":
		pl.Changes = []provider.PlannedChange{{Action: "delete", Type: typ, ProviderRef: ref, Detail: st.device.Host}}
		pl.Statements = []string{"removedevices " + q.name}
	}
	return pl, nil
}

// Apply re-reads and acts.
func (pv *Provider) Apply(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.ApplyResult, error) {
	q, err := parse(r)
	if err != nil {
		return nil, err
	}
	s, _, err := open(ctx, cn)
	if err != nil {
		return nil, err
	}
	defer s.close()
	st, err := read(s, q)
	if err != nil {
		return nil, err
	}
	noop, err := check(q, st)
	if err != nil {
		return nil, err
	}
	if noop != "" {
		return &provider.ApplyResult{Applied: false, Output: []string{noop}}, nil
	}
	var cmd map[string]any
	switch q.op {
	case "meshcentral.create_device_group":
		t := 2
		if q.kind == "local" {
			t = 3
		}
		cmd = map[string]any{"action": "createmesh", "meshname": q.name, "meshtype": t, "desc": q.desc}
	case "meshcentral.delete_device_group":
		cmd = map[string]any{"action": "deletemesh", "meshid": st.group.ID}
	case "meshcentral.add_local_device":
		cmd = map[string]any{"action": "addlocaldevice", "meshid": st.group.ID, "devicename": q.name, "hostname": q.host, "type": localOS[q.os]}
	case "meshcentral.remove_local_device":
		cmd = map[string]any{"action": "removedevices", "nodeids": []string{st.device.ID}}
	}
	m, err := s.call(cmd, false)
	if err != nil {
		return nil, err
	}
	if err := result(m); err != nil {
		return nil, err
	}
	return &provider.ApplyResult{Applied: true, Output: []string{fmt.Sprintf("%s %s", cmd["action"], q.name)}}, nil
}

// Verify reads the result back.
func (pv *Provider) Verify(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.VerifyResult, error) {
	q, err := parse(r)
	if err != nil {
		return nil, err
	}
	s, _, err := open(ctx, cn)
	if err != nil {
		return nil, err
	}
	defer s.close()
	st, err := read(s, q)
	if err != nil {
		return nil, err
	}
	var ch provider.Check
	switch q.op {
	case "meshcentral.create_device_group":
		ch = provider.Check{Name: "group exists with the kind", Passed: st.group != nil && groupKinds[st.group.Type] == q.kind}
	case "meshcentral.delete_device_group":
		ch = provider.Check{Name: "group is gone", Passed: st.group == nil}
	case "meshcentral.add_local_device":
		ch = provider.Check{Name: "device is registered with the host", Passed: st.device != nil && st.device.Host == q.host}
	case "meshcentral.remove_local_device":
		ch = provider.Check{Name: "device is gone", Passed: st.device == nil}
	}
	out := provider.Verified
	if !ch.Passed {
		out = provider.VerifyFailed
	}
	return &provider.VerifyResult{Outcome: out, Checks: []provider.Check{ch}}, nil
}
