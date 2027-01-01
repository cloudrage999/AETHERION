// Package haproxy is the first-party HAProxy provider (CAP-INF-011). Through the HAProxy
// Runtime API it discovers frontends, backends and servers with their state, weight and
// sessions, and changes load balancer pools: drain, maintenance and ready states, weights,
// and adding and removing servers. Plans refuse to leave a backend without a ready server.
// Verification reads the state back and, for drains, waits until sessions reach zero.
//
// The Runtime API has no authentication of its own: the connection must acknowledge that and
// the socket must only be reachable from the worker's network (for example through an edge
// agent). Changes are runtime changes; HAProxy's configuration file is not edited, so a reload
// restores the configured state, which the next verification reports.
package haproxy

import (
	"bufio"
	"context"
	"encoding/csv"
	"fmt"
	"io"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/netguard"
)

// Name is the provider identifier.
const Name = "haproxy"

// Provider implements provider.Provider for HAProxy.
type Provider struct{}

// New returns a provider.
func New() *Provider { return &Provider{} }

var nameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$`)

type config struct {
	addr     string
	backends []string
}

func parseConfig(m map[string]any) (config, error) {
	c := config{addr: provider.StringParam(m, "address"), backends: provider.StringListParam(m, "backends")}
	h, port, err := net.SplitHostPort(c.addr)
	if err != nil || h == "" || port == "" || strings.ContainsAny(h, "/?#@ ") {
		return c, provider.Business("address must be host:port of the HAProxy Runtime API (a TCP stats socket)")
	}
	if b, _ := m["allow_unauthenticated"].(bool); !b {
		return c, provider.Business("the HAProxy Runtime API has no authentication: set allow_unauthenticated after making sure only the worker's network reaches it")
	}
	for _, b := range c.backends {
		if !nameRe.MatchString(b) {
			return c, provider.Business("backends must be backend names")
		}
	}
	return c, nil
}

// Describe declares capabilities honestly.
func (p *Provider) Describe() provider.Capabilities {
	bk := provider.ParamSpec{Name: "backend", Type: "string", Required: true}
	sv := provider.ParamSpec{Name: "server", Type: "string", Required: true}
	return provider.Capabilities{
		Name: Name, DisplayName: "HAProxy", Category: "network", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"HAProxy 3.0"}, Discover: provider.Supported,
		Config: []provider.ParamSpec{{Name: "address", Type: "string", Required: true, Description: "host:port of a stats socket with level admin"},
			{Name: "allow_unauthenticated", Type: "bool", Required: true, Description: "Acknowledge that the Runtime API has no authentication"},
			{Name: "backends", Type: "string_list", Description: "Backends AETHERION may change; empty means all"}},
		SecretHint: "None: the Runtime API has no credentials. Restrict it by network.",
		Operations: []provider.OperationSpec{
			{Name: "haproxy.set_server_state", Title: "Set server state (ready, drain, maint)", Support: provider.Supported, BaseRisk: "medium", Idempotent: true, PlanExact: true,
				Description: "drain stops new connections to the server while existing ones finish; maint also stops health checks and sends no traffic; ready returns it to the pool. The plan refuses to leave the backend without a ready server unless allow_empty_backend is set. With wait_seconds, verification waits until the server has no sessions.",
				Rollback:    "haproxy.set_server_state with the previous state from the plan",
				Undo:        provider.UndoBy("haproxy.set_server_state", "backend", "server", "state=$fact:previous_state"),
				Params: []provider.ParamSpec{bk, sv, {Name: "state", Type: "string", Required: true, Enum: []string{"ready", "drain", "maint"}},
					{Name: "wait_seconds", Type: "int", Default: 0, Description: "For drain and maint: wait up to this long for sessions to reach zero"},
					{Name: "allow_empty_backend", Type: "bool", Default: false}}},
			{Name: "haproxy.set_server_weight", Title: "Set server weight", Support: provider.Supported, BaseRisk: "medium", Idempotent: true, PlanExact: true,
				Description: "Sets the server's weight (0-256) for weighted balancing; 0 sends it no new traffic.",
				Rollback:    "haproxy.set_server_weight with the previous weight from the plan",
				Undo:        provider.UndoBy("haproxy.set_server_weight", "backend", "server", "weight=$fact:previous_weight"),
				Params:      []provider.ParamSpec{bk, sv, {Name: "weight", Type: "int", Required: true}}},
			{Name: "haproxy.add_server", Title: "Add server to backend", Support: provider.SupportedWithLimits, BaseRisk: "medium", Idempotent: true, PlanExact: true,
				Description: "Adds a dynamic server by IP address and port and enables it. Dynamic servers exist until HAProxy reloads.",
				Rollback:    "haproxy.remove_server",
				Undo:        provider.UndoBy("haproxy.remove_server", "backend", "server"),
				Params:      []provider.ParamSpec{bk, sv, {Name: "address", Type: "string", Required: true, Description: "ip:port"}, {Name: "weight", Type: "int", Default: 1}}},
			{Name: "haproxy.remove_server", Title: "Remove server from backend", Support: provider.Supported, BaseRisk: "high", Destructive: true, Idempotent: true, PlanExact: true,
				Description: "Puts the server in maintenance and deletes it. Refused while it has sessions (drain it first) or when it is the last ready server.",
				Rollback:    "haproxy.add_server with the address from the plan",
				Undo:        provider.UndoBy("haproxy.add_server", "backend", "server", "address=$fact:address", "weight=$fact:previous_weight"),
				Params:      []provider.ParamSpec{bk, sv}},
		},
		Limitations: []string{"Runtime changes only: haproxy.cfg is not edited and a reload restores the configured pool, which verification then reports as drift.",
			"Servers configured in haproxy.cfg can only be removed by HAProxy if they were added dynamically; others are put in maintenance instead.",
			"Frontends, ACLs, maps and certificates are discovered (frontends) or not managed (the rest).",
			"The Runtime API is unauthenticated; access control is the network."},
		CatalogIDs: []string{"CAP-INF-011"},
	}
}

// ValidateConfig checks configuration.
func (p *Provider) ValidateConfig(m map[string]any) error {
	_, err := parseConfig(m)
	return err
}

// cmd sends one Runtime API command and returns the response.
func cmd(ctx context.Context, addr, line string) (string, error) {
	if strings.ContainsAny(line, "\n\r;") {
		return "", provider.Business("invalid runtime command")
	}
	d := net.Dialer{Timeout: 5 * time.Second, Control: netguard.Control}
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", provider.WithCode(provider.Transient("HAProxy Runtime API unreachable", err), provider.CodeUnavailable)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := io.WriteString(c, line+"\n"); err != nil {
		return "", provider.Transient("write to the Runtime API failed", err)
	}
	b, err := io.ReadAll(bufio.NewReader(io.LimitReader(c, 8<<20)))
	if err != nil {
		return "", provider.Transient("read from the Runtime API failed", err)
	}
	out := strings.TrimSpace(string(b))
	low := strings.ToLower(out)
	if strings.HasPrefix(low, "unknown command") || strings.HasPrefix(low, "permission denied") {
		return "", provider.Business("HAProxy refused %q: %s", strings.Fields(line)[0], firstLine(out))
	}
	return out, nil
}

func firstLine(s string) string {
	l, _, _ := strings.Cut(s, "\n")
	return l
}

// row is one line of `show stat`.
type row map[string]string

func (r row) int(k string) int {
	n, _ := strconv.Atoi(r[k])
	return n
}

func stats(ctx context.Context, addr string) ([]row, error) {
	out, err := cmd(ctx, addr, "show stat")
	if err != nil {
		return nil, err
	}
	out = strings.TrimPrefix(out, "# ")
	rd := csv.NewReader(strings.NewReader(out))
	rd.FieldsPerRecord = -1
	recs, err := rd.ReadAll()
	if err != nil || len(recs) == 0 {
		return nil, provider.Business("unexpected show stat output")
	}
	hdr := recs[0]
	var rows []row
	for _, rec := range recs[1:] {
		r := row{}
		for i, v := range rec {
			if i < len(hdr) {
				r[hdr[i]] = v
			}
		}
		rows = append(rows, r)
	}
	return rows, nil
}

// server state as the plan and verification see it.
type server struct {
	Backend, Name, Status, Addr string
	Weight, Sessions            int
}

func (s server) state() string {
	switch {
	case strings.HasPrefix(s.Status, "MAINT"):
		return "maint"
	case s.Status == "DRAIN":
		return "drain"
	default:
		return "ready"
	}
}

// up reports whether the server takes new traffic.
func (s server) up() bool {
	return s.state() == "ready" && (strings.HasPrefix(s.Status, "UP") || s.Status == "no check") && s.Weight > 0
}

func servers(rows []row, backend string) []server {
	var out []server
	for _, r := range rows {
		if r["pxname"] == backend && r["svname"] != "BACKEND" && r["svname"] != "FRONTEND" {
			out = append(out, server{Backend: backend, Name: r["svname"], Status: r["status"], Addr: r["addr"], Weight: r.int("weight"), Sessions: r.int("scur")})
		}
	}
	return out
}

// Health runs show info.
func (p *Provider) Health(ctx context.Context, cn provider.Connection) error {
	c, err := parseConfig(cn.Config)
	if err != nil {
		return err
	}
	_, err = cmd(ctx, c.addr, "show info")
	return err
}

// Discover lists frontends, backends and servers.
func (p *Provider) Discover(ctx context.Context, cn provider.Connection) (*provider.Observation, error) {
	c, err := parseConfig(cn.Config)
	if err != nil {
		return nil, err
	}
	ver, err := cmd(ctx, c.addr, "show version")
	if err != nil {
		return nil, err
	}
	rows, err := stats(ctx, c.addr)
	if err != nil {
		return nil, err
	}
	root := "haproxy://" + c.addr
	o := &provider.Observation{ObservedAt: time.Now().UTC(), Coverage: map[string]any{"inspected": []string{"frontends", "backends", "servers"},
		"not_inspected": []string{"ACLs", "maps", "certificates", "stick tables"}}}
	o.Entities = append(o.Entities, provider.EntityObservation{Type: "haproxy.instance", Name: c.addr, ProviderRef: root, Attrs: map[string]any{"version": firstLine(ver)}})
	rel := func(src, dst, typ string) {
		o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: src, DstRef: dst, Type: typ, Method: provider.MethodObservedRuntime, Confidence: 1})
	}
	for _, r := range rows {
		px := r["pxname"]
		switch r["svname"] {
		case "FRONTEND":
			ref := root + "/frontend/" + px
			o.Entities = append(o.Entities, provider.EntityObservation{Type: "haproxy.frontend", Name: px, ProviderRef: ref, Attrs: map[string]any{"mode": r["mode"]},
				ObservedState: map[string]any{"status": r["status"], "sessions": r.int("scur"), "requests_total": r.int("req_tot")}})
			rel(root, ref, "contains")
		case "BACKEND":
			ref := root + "/backend/" + px
			ready := 0
			for _, s := range servers(rows, px) {
				if s.up() {
					ready++
				}
			}
			o.Entities = append(o.Entities, provider.EntityObservation{Type: "haproxy.backend", Name: px, ProviderRef: ref, Attrs: map[string]any{"mode": r["mode"], "algorithm": r["algo"]},
				ObservedState: map[string]any{"status": r["status"], "ready_servers": ready, "sessions": r.int("scur")}})
			rel(root, ref, "contains")
		default:
			ref := root + "/backend/" + px + "/" + r["svname"]
			o.Entities = append(o.Entities, provider.EntityObservation{Type: "haproxy.server", Name: px + "/" + r["svname"], ProviderRef: ref, Attrs: map[string]any{"address": r["addr"]},
				ObservedState: map[string]any{"status": r["status"], "weight": r.int("weight"), "sessions": r.int("scur"), "check": r["check_status"]}})
			rel(root+"/backend/"+px, ref, "contains")
		}
	}
	return o, nil
}

type req struct {
	backend, server, state, address string
	weight, wait                    int
	allowEmpty                      bool
}

func parseReq(c config, r provider.ChangeRequest) (req, error) {
	q := req{backend: provider.StringParam(r.Params, "backend"), server: provider.StringParam(r.Params, "server"), state: provider.StringParam(r.Params, "state"),
		address: provider.StringParam(r.Params, "address"), weight: provider.IntParam(r.Params, "weight", -1), wait: provider.IntParam(r.Params, "wait_seconds", 0),
		allowEmpty: provider.BoolParam(r.Params, "allow_empty_backend", false)}
	if !nameRe.MatchString(q.backend) || !nameRe.MatchString(q.server) || strings.Contains(q.backend+q.server, "/") {
		return q, provider.Business("backend and server must be names")
	}
	if len(c.backends) > 0 && !slices.Contains(c.backends, q.backend) {
		return q, provider.Business("backend %s is not in this connection's backends", q.backend)
	}
	switch r.Operation {
	case "haproxy.set_server_state":
		if q.state != "ready" && q.state != "drain" && q.state != "maint" {
			return q, provider.Business("state must be ready, drain or maint")
		}
		if q.wait < 0 || q.wait > 3600 {
			return q, provider.Business("wait_seconds must be 0-3600")
		}
	case "haproxy.set_server_weight":
		if q.weight < 0 || q.weight > 256 {
			return q, provider.Business("weight must be 0-256")
		}
	case "haproxy.add_server":
		if q.weight == -1 {
			q.weight = 1
		}
		if q.weight < 0 || q.weight > 256 {
			return q, provider.Business("weight must be 0-256")
		}
		ap, err := netip.ParseAddrPort(q.address)
		if err != nil || ap.Port() == 0 {
			return q, provider.Business("address must be ip:port")
		}
	case "haproxy.remove_server":
	default:
		return q, provider.Business("unknown operation %q", r.Operation)
	}
	return q, nil
}

func find(ss []server, name string) *server {
	for i := range ss {
		if ss[i].Name == name {
			return &ss[i]
		}
	}
	return nil
}

func readyOthers(ss []server, name string) int {
	n := 0
	for _, s := range ss {
		if s.Name != name && s.up() {
			n++
		}
	}
	return n
}

// Plan reads the backend and states the effect.
func (p *Provider) Plan(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.Plan, error) {
	c, err := parseConfig(cn.Config)
	if err != nil {
		return nil, err
	}
	q, err := parseReq(c, r)
	if err != nil {
		return nil, err
	}
	rows, err := stats(ctx, c.addr)
	if err != nil {
		return nil, err
	}
	ss := servers(rows, q.backend)
	hasBackend := slices.ContainsFunc(rows, func(r row) bool { return r["pxname"] == q.backend && r["svname"] == "BACKEND" })
	if !hasBackend {
		return nil, provider.WithCode(provider.Business("backend %s does not exist", q.backend), provider.CodeNotFound)
	}
	ref := "haproxy:" + c.addr + "/" + q.backend + "/" + q.server
	pl := &provider.Plan{Exact: true, TargetRef: ref, Facts: map[string]any{"ready_servers_before": readyOthers(ss, "")}}
	cur := find(ss, q.server)
	change := func(action, detail string) (*provider.Plan, error) {
		pl.Changes = []provider.PlannedChange{{Action: action, Type: "haproxy.server", ProviderRef: ref, Detail: detail}}
		pl.Noop = action == "noop"
		return pl, nil
	}
	if r.Operation == "haproxy.add_server" {
		if cur != nil {
			if cur.Addr != q.address {
				return nil, provider.WithCode(provider.Business("server %s/%s exists with address %s", q.backend, q.server, cur.Addr), provider.CodeConflict)
			}
			return change("noop", "exists")
		}
		return change("create", fmt.Sprintf("add %s at %s with weight %d and enable it", q.server, q.address, q.weight))
	}
	if cur == nil {
		if r.Operation == "haproxy.remove_server" {
			return change("noop", "already absent")
		}
		return nil, provider.WithCode(provider.Business("server %s/%s does not exist", q.backend, q.server), provider.CodeNotFound)
	}
	pl.Facts["previous_state"], pl.Facts["previous_weight"], pl.Facts["sessions"], pl.Facts["address"] = cur.state(), cur.Weight, cur.Sessions, cur.Addr
	others := readyOthers(ss, q.server)
	empty := func() error {
		if others == 0 && cur.up() {
			return provider.WithCode(provider.Business("%s is the last server taking traffic in backend %s; the backend would have no ready server", q.server, q.backend), provider.CodeConflict)
		}
		return nil
	}
	switch r.Operation {
	case "haproxy.set_server_state":
		if cur.state() == q.state {
			return change("noop", "already "+q.state)
		}
		if q.state != "ready" {
			if err := empty(); err != nil && !q.allowEmpty {
				return nil, err
			} else if err != nil {
				pl.Warnings = append(pl.Warnings, "the backend will have no ready server")
			}
			if cur.Sessions > 0 {
				pl.Warnings = append(pl.Warnings, fmt.Sprintf("%d sessions are open; %s", cur.Sessions, map[string]string{"drain": "they may finish", "maint": "they may be cut when the server's connections close"}[q.state]))
			}
		}
		return change("update", cur.state()+" -> "+q.state)
	case "haproxy.set_server_weight":
		if cur.Weight == q.weight {
			return change("noop", "weight already "+strconv.Itoa(q.weight))
		}
		if q.weight == 0 {
			if err := empty(); err != nil {
				return nil, err
			}
		}
		return change("update", fmt.Sprintf("weight %d -> %d", cur.Weight, q.weight))
	case "haproxy.remove_server":
		if err := empty(); err != nil {
			return nil, err
		}
		if cur.Sessions > 0 {
			return nil, provider.WithCode(provider.Business("%s has %d open sessions; drain it first", q.server, cur.Sessions), provider.CodeConflict)
		}
		return change("delete", "put "+q.server+" ("+cur.Addr+") in maintenance and delete it")
	}
	return nil, provider.Business("unknown operation %q", r.Operation)
}

// Apply runs the runtime commands.
func (p *Provider) Apply(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.ApplyResult, error) {
	pl, err := p.Plan(ctx, cn, r)
	if err != nil {
		return nil, err
	}
	if pl.Noop {
		return &provider.ApplyResult{Applied: false, Output: []string{"nothing to do"}}, nil
	}
	c, _ := parseConfig(cn.Config)
	q, _ := parseReq(c, r)
	id := q.backend + "/" + q.server
	var lines []string
	switch r.Operation {
	case "haproxy.set_server_state":
		lines = []string{"set server " + id + " state " + q.state}
	case "haproxy.set_server_weight":
		lines = []string{"set server " + id + " weight " + strconv.Itoa(q.weight)}
	case "haproxy.add_server":
		lines = []string{fmt.Sprintf("add server %s %s weight %d", id, q.address, q.weight), "enable server " + id}
	case "haproxy.remove_server":
		lines = []string{"set server " + id + " state maint", "del server " + id}
	}
	var out []string
	for _, l := range lines {
		resp, err := cmd(ctx, c.addr, l)
		if err != nil {
			return &provider.ApplyResult{Applied: len(out) > 0, Output: out}, err
		}
		low := strings.ToLower(resp)
		if strings.Contains(low, "no such") || strings.Contains(low, "error") || strings.Contains(low, "cannot") || strings.Contains(low, "invalid") || strings.Contains(low, "require") {
			return &provider.ApplyResult{Applied: len(out) > 0, Output: out}, provider.Business("HAProxy: %s", firstLine(resp))
		}
		out = append(out, l+": "+or(firstLine(resp), "ok"))
	}
	return &provider.ApplyResult{Applied: true, Output: out}, nil
}

func or(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// Verify reads the server back.
func (p *Provider) Verify(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.VerifyResult, error) {
	c, err := parseConfig(cn.Config)
	if err != nil {
		return nil, err
	}
	q, err := parseReq(c, r)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(time.Duration(q.wait) * time.Second)
	for {
		rows, err := stats(ctx, c.addr)
		if err != nil {
			return nil, err
		}
		cur := find(servers(rows, q.backend), q.server)
		var checks []provider.Check
		switch r.Operation {
		case "haproxy.set_server_state":
			checks = append(checks, provider.Check{Name: "server is " + q.state, Passed: cur != nil && cur.state() == q.state, Detail: status(cur)})
			if q.wait > 0 && q.state != "ready" {
				checks = append(checks, provider.Check{Name: "no open sessions", Passed: cur != nil && cur.Sessions == 0, Detail: sessions(cur)})
			}
		case "haproxy.set_server_weight":
			checks = append(checks, provider.Check{Name: "weight is " + strconv.Itoa(q.weight), Passed: cur != nil && cur.Weight == q.weight, Detail: status(cur)})
		case "haproxy.add_server":
			checks = append(checks, provider.Check{Name: "server present at " + q.address, Passed: cur != nil && cur.Addr == q.address, Detail: status(cur)},
				provider.Check{Name: "server is ready", Passed: cur != nil && cur.state() == "ready"})
		case "haproxy.remove_server":
			checks = append(checks, provider.Check{Name: "server is gone", Passed: cur == nil, Detail: status(cur)})
		}
		ok := true
		for _, ch := range checks {
			ok = ok && ch.Passed
		}
		if ok || time.Now().After(deadline) {
			out := provider.Verified
			if !ok {
				out = provider.VerifyFailed
			}
			return &provider.VerifyResult{Outcome: out, Checks: checks}, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

func status(s *server) string {
	if s == nil {
		return "absent"
	}
	return fmt.Sprintf("%s, weight %d, %d sessions, %s", s.Status, s.Weight, s.Sessions, s.Addr)
}

func sessions(s *server) string {
	if s == nil {
		return "absent"
	}
	return strconv.Itoa(s.Sessions) + " sessions"
}
