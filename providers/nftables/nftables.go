// Package nftables is the first-party host firewall provider (CAP-INF-012). Over SSH with a
// pinned host key it discovers a Linux host's nftables tables and chains, and manages exactly
// one table of its own (inet "aetherion" by default) from a declarative policy: input, forward
// and output chains with ordered rules. Other tables, such as Docker's, are reported but never
// changed.
//
// Every change is one atomic nft transaction, checked with nft -c first. Plans refuse a policy
// that would block the SSH connection AETHERION manages the host through. Apply is
// commit-confirmed: before the change, the previous table is saved and a timer on the host
// restores it unless a new SSH connection confirms within confirm_seconds, so a change that
// cuts the management path rolls itself back. Verification compares every rule on the host
// with the policy by fingerprint and can probe ports from the worker.
package nftables

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/netguard"
	"github.com/aetherion/aetherion/pkg/provider/sshexec"
)

// Name is the provider identifier.
const Name = "nftables"

// Provider implements provider.Provider for nftables hosts.
type Provider struct {
	// afterApply runs between the change and the confirming connection. Tests use it to
	// simulate a change that cuts the management path.
	afterApply func(ctx context.Context, s *sshexec.Session)
}

// New returns a provider.
func New() *Provider { return &Provider{} }

var (
	tableRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	dirRe   = regexp.MustCompile(`^/[A-Za-z0-9._/-]{1,120}$`)
)

type config struct {
	target  sshexec.Target
	host    string
	table   string
	sudo    bool
	confirm int
	dir     string
}

func parseConfig(m map[string]any) (config, error) {
	t, err := sshexec.ParseTarget(m, 22)
	if err != nil {
		return config{}, provider.Business("%v", err)
	}
	c := config{target: t, host: provider.StringParam(m, "host"), table: provider.StringParam(m, "table"), sudo: true,
		confirm: provider.IntParam(m, "confirm_seconds", 30), dir: provider.StringParam(m, "state_dir")}
	if b, ok := m["sudo"].(bool); ok {
		c.sudo = b
	}
	if c.table == "" {
		c.table = "aetherion"
	}
	if c.dir == "" {
		c.dir = "/var/lib/aetherion/nftables"
	}
	if !tableRe.MatchString(c.table) {
		return c, provider.Business("table must be a lower-case name")
	}
	if !dirRe.MatchString(c.dir) || strings.Contains(c.dir, "..") {
		return c, provider.Business("state_dir must be an absolute path")
	}
	if c.confirm < 5 || c.confirm > 600 {
		return c, provider.Business("confirm_seconds must be 5-600")
	}
	return c, nil
}

// Describe declares capabilities honestly.
func (p *Provider) Describe() provider.Capabilities {
	return provider.Capabilities{
		Name: Name, DisplayName: "nftables host firewall", Category: "network", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"nftables 1.0.9 on Ubuntu 24.04"}, Discover: provider.Supported,
		Config: []provider.ParamSpec{{Name: "host", Type: "string", Required: true}, {Name: "port", Type: "int", Default: 22}, {Name: "user", Type: "string", Required: true},
			{Name: "host_key", Type: "string", Required: true, Description: "The host's public key; unknown keys are never trusted"},
			{Name: "sudo", Type: "bool", Default: true, Description: "Run nft through sudo -n (needs NOPASSWD for nft, sh and setsid)"},
			{Name: "table", Type: "string", Default: "aetherion", Description: "The inet table AETHERION manages; no other table is changed"},
			{Name: "confirm_seconds", Type: "int", Default: 30, Description: "How long a change has to be confirmed over a new SSH connection before the host restores the previous table"},
			{Name: "state_dir", Type: "string", Default: "/var/lib/aetherion/nftables", Description: "Where the host keeps the rollback copy"}},
		SecretHint: "The SSH private key.",
		Operations: []provider.OperationSpec{
			{Name: "nftables.apply_policy", Title: "Apply firewall policy", Support: provider.SupportedWithLimits, BaseRisk: "high", Idempotent: true, PlanExact: true,
				Description: "Replaces the managed table with the policy in one atomic transaction. Each chain (input, forward, output) has a default policy (accept or drop), accepts established and related traffic unless allow_established is false, accepts loopback on input and output, and evaluates its rules in order. A rule matches proto (tcp, udp, icmp, icmpv6, any), destination ports, source and destination addresses (IPv4 and IPv6), and accepts, drops or rejects. The plan lists rules added and removed and refuses a policy that would block the management SSH connection.",
				Rollback:    "automatic: unless a new SSH connection confirms the change within confirm_seconds, the host restores the previous table; afterwards, apply the previous policy",
				Params: []provider.ParamSpec{{Name: "policy", Type: "object", Required: true, Description: "{input|forward|output: {policy, allow_established, rules: [{proto, ports, sources, destinations, action, comment}]}}"},
					{Name: "expect", Type: "array", Description: "Reachability probes from the worker after the change: [{port, open}] against the connection's host"}}},
			{Name: "nftables.remove_policy", Title: "Remove managed table", Support: provider.Supported, BaseRisk: "medium", Destructive: true, Idempotent: true, PlanExact: true,
				Description: "Deletes the managed table. Removing a table can only permit more traffic: other tables still apply.",
				Rollback:    "apply the previous policy"},
		},
		Limitations: []string{"Only the managed inet table is changed. Rules in other tables (Docker, firewalld, ufw) also apply, and a drop there still drops: the plan lists them but does not evaluate them.",
			"The lockout check evaluates this policy for the current SSH connection only; other management paths (consoles, other admins' addresses) are not known to AETHERION.",
			"Matching is limited to protocol, ports and addresses: no interfaces, rate limits, sets, NAT or connection marks.",
			"Probes report whether a port answers from the worker, not which rule decided it; a proxy or port forwarder between the worker and the host (such as docker-proxy) answers on the host's behalf.",
			"The policy is not persisted to /etc/nftables.conf: after a reboot the host loads its own configuration and the next verification reports the drift."},
		CatalogIDs: []string{"CAP-INF-012"},
	}
}

// ValidateConfig checks configuration.
func (p *Provider) ValidateConfig(m map[string]any) error {
	_, err := parseConfig(m)
	return err
}

type host struct {
	c config
	s *sshexec.Session
}

func open(ctx context.Context, cn provider.Connection) (*host, error) {
	c, err := parseConfig(cn.Config)
	if err != nil {
		return nil, err
	}
	s, err := sshexec.Dial(ctx, c.target, cn.Secret)
	if err != nil {
		return nil, err
	}
	return &host{c: c, s: s}, nil
}

func (h *host) close() { h.s.Close() }

func (h *host) root(cmd string) string {
	if h.c.sudo {
		return "sudo -n " + cmd
	}
	return cmd
}

func (h *host) sh(ctx context.Context, script string) (string, error) {
	return h.exec(ctx, h.root("sh -c "+sshexec.Quote(script)))
}

func (h *host) exec(ctx context.Context, cmd string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	out, errOut, code, err := h.s.Run(ctx, cmd)
	if err != nil {
		return "", err
	}
	if code != 0 {
		msg := strings.TrimSpace(errOut + "\n" + out)
		if len(msg) > 800 {
			msg = strings.ToValidUTF8(msg[:800], "")
		}
		return out, provider.Business("command exited %d: %s", code, msg)
	}
	return out, nil
}

// nftJSON is the subset of `nft -j list ruleset` AETHERION reads.
type nftJSON struct {
	Nftables []struct {
		Table *struct {
			Family string `json:"family"`
			Name   string `json:"name"`
		} `json:"table"`
		Chain *liveChain `json:"chain"`
		Rule  *struct {
			Family  string `json:"family"`
			Table   string `json:"table"`
			Chain   string `json:"chain"`
			Comment string `json:"comment"`
		} `json:"rule"`
	} `json:"nftables"`
}

type liveChain struct {
	Family string   `json:"family"`
	Table  string   `json:"table"`
	Name   string   `json:"name"`
	Type   string   `json:"type"`
	Hook   string   `json:"hook"`
	Prio   any      `json:"prio"`
	Policy string   `json:"policy"`
	rules  []string // aeth fingerprints; "" for a rule without one
	notes  []string // the comments as written
}

type liveTable struct {
	Family, Name string
	Chains       []*liveChain
}

func (t *liveTable) chain(n string) *liveChain {
	for _, c := range t.Chains {
		if c.Name == n {
			return c
		}
	}
	return nil
}

// ruleset reads every table with its chains and rule comments.
func (h *host) ruleset(ctx context.Context) ([]*liveTable, error) {
	out, err := h.exec(ctx, h.root("nft -j list ruleset"))
	if err != nil {
		return nil, err
	}
	var j nftJSON
	if err := json.Unmarshal([]byte(out), &j); err != nil {
		return nil, provider.Business("nft -j output is not JSON: %v", err)
	}
	var tables []*liveTable
	find := func(fam, name string) *liveTable {
		for _, t := range tables {
			if t.Family == fam && t.Name == name {
				return t
			}
		}
		return nil
	}
	for _, e := range j.Nftables {
		switch {
		case e.Table != nil:
			tables = append(tables, &liveTable{Family: e.Table.Family, Name: e.Table.Name})
		case e.Chain != nil:
			if t := find(e.Chain.Family, e.Chain.Table); t != nil {
				t.Chains = append(t.Chains, e.Chain)
			}
		case e.Rule != nil:
			if t := find(e.Rule.Family, e.Rule.Table); t != nil {
				if c := t.chain(e.Rule.Chain); c != nil {
					fp := ""
					if rest, ok := strings.CutPrefix(e.Rule.Comment, "aeth:"); ok {
						fp, _, _ = strings.Cut(rest, " ")
					}
					c.rules = append(c.rules, fp)
					c.notes = append(c.notes, e.Rule.Comment)
				}
			}
		}
	}
	return tables, nil
}

func (h *host) managed(tables []*liveTable) *liveTable {
	for _, t := range tables {
		if t.Family == "inet" && t.Name == h.c.table {
			return t
		}
	}
	return nil
}

// Health checks that nft runs with the needed privileges.
func (p *Provider) Health(ctx context.Context, cn provider.Connection) error {
	h, err := open(ctx, cn)
	if err != nil {
		return err
	}
	defer h.close()
	_, err = h.ruleset(ctx)
	return err
}

// Discover reports every table and base chain; the managed table also reports foreign rules.
func (p *Provider) Discover(ctx context.Context, cn provider.Connection) (*provider.Observation, error) {
	h, err := open(ctx, cn)
	if err != nil {
		return nil, err
	}
	defer h.close()
	tables, err := h.ruleset(ctx)
	if err != nil {
		return nil, err
	}
	ver, _ := h.exec(ctx, h.root("nft --version"))
	root := "nftables://" + h.c.target.Addr
	o := &provider.Observation{ObservedAt: time.Now().UTC(), Coverage: map[string]any{"inspected": []string{"tables", "chains", "rule comments"},
		"not_inspected": []string{"rule expressions of unmanaged tables", "sets and maps", "iptables-legacy rules"}}}
	o.Entities = append(o.Entities, provider.EntityObservation{Type: "nftables.host", Name: h.c.target.Addr, ProviderRef: root, Attrs: map[string]any{"version": strings.TrimSpace(ver)}})
	for _, t := range tables {
		tref := root + "/" + t.Family + "/" + t.Name
		managed := t.Family == "inet" && t.Name == h.c.table
		rules, foreign := 0, 0
		for _, c := range t.Chains {
			rules += len(c.rules)
			for _, fp := range c.rules {
				if fp == "" {
					foreign++
				}
			}
		}
		state := map[string]any{"chains": len(t.Chains), "rules": rules}
		if managed {
			state["rules_not_from_aetherion"] = foreign
		}
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "nftables.table", Name: t.Family + " " + t.Name, ProviderRef: tref,
			Attrs: map[string]any{"family": t.Family, "managed": managed}, ObservedState: state})
		o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: root, DstRef: tref, Type: "contains", Method: provider.MethodObservedConfig, Confidence: 1})
		for _, c := range t.Chains {
			cref := tref + "/" + c.Name
			attrs := map[string]any{"type": c.Type, "hook": c.Hook, "priority": c.Prio}
			st := map[string]any{"rules": len(c.rules)}
			if c.Policy != "" {
				st["policy"] = c.Policy
			}
			o.Entities = append(o.Entities, provider.EntityObservation{Type: "nftables.chain", Name: c.Name, ProviderRef: cref, Attrs: attrs, ObservedState: st})
			o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: tref, DstRef: cref, Type: "contains", Method: provider.MethodObservedConfig, Confidence: 1})
		}
	}
	return o, nil
}

// mgmt is the SSH connection AETHERION is using, as the host sees it.
type mgmt struct {
	client, server netip.Addr
	port           int
}

func (h *host) management(ctx context.Context) (mgmt, error) {
	out, err := h.exec(ctx, "echo $SSH_CONNECTION")
	f := strings.Fields(out)
	if err != nil || len(f) != 4 {
		return mgmt{}, provider.Business("cannot read SSH_CONNECTION on the host, so the lockout check cannot run")
	}
	c, e1 := netip.ParseAddr(f[0])
	s, e2 := netip.ParseAddr(f[2])
	port, e3 := strconv.Atoi(f[3])
	if e1 != nil || e2 != nil || e3 != nil {
		return mgmt{}, provider.Business("unexpected SSH_CONNECTION %q", out)
	}
	return mgmt{client: c.Unmap(), server: s.Unmap(), port: port}, nil
}

func policyParam(r provider.ChangeRequest) (Policy, error) {
	if r.Operation == "nftables.remove_policy" {
		return nil, nil
	}
	if r.Operation != "nftables.apply_policy" {
		return nil, provider.Business("unknown operation %q", r.Operation)
	}
	return parsePolicy(r.Params["policy"])
}

func diffChain(name string, want *Chain, have *liveChain) (changes []string, same bool) {
	e := expected{}
	if want != nil {
		e = want.expected(name)
	}
	var cur []string
	var notes map[string]string
	if have != nil {
		cur = have.rules
		notes = map[string]string{}
		for i, fp := range have.rules {
			notes[fp] = have.notes[i]
		}
	}
	text := map[string]string{}
	if want != nil {
		for _, b := range want.base(name) {
			text[fingerprint(b)] = b
		}
		for _, r := range want.Rules {
			for i, fp := range r.fps {
				text[fp] = r.rendered[i]
			}
		}
	}
	switch {
	case want == nil && have == nil:
		return nil, true
	case want == nil:
		return []string{fmt.Sprintf("delete chain %s (%d rules)", name, len(cur))}, false
	case have == nil:
		changes = append(changes, fmt.Sprintf("create chain %s with policy %s and %d rules", name, want.Policy, len(e.Rules)))
	default:
		if have.Policy != want.Policy {
			changes = append(changes, fmt.Sprintf("chain %s policy %s -> %s", name, have.Policy, want.Policy))
		}
		if have.Hook != name || have.Type != "filter" {
			changes = append(changes, fmt.Sprintf("chain %s is %s hook %s on the host: recreated as filter hook %s", name, have.Type, have.Hook, name))
		}
	}
	for _, fp := range e.Rules {
		if !slices.Contains(cur, fp) {
			changes = append(changes, "add to "+name+": "+text[fp])
		}
	}
	for _, fp := range cur {
		if fp == "" {
			changes = append(changes, "remove from "+name+": a rule not created by AETHERION")
		} else if !slices.Contains(e.Rules, fp) {
			changes = append(changes, "remove from "+name+": "+or(notes[fp], "aeth:"+fp))
		}
	}
	if len(changes) == 0 && !slices.Equal(cur, e.Rules) {
		changes = append(changes, "reorder the rules of "+name)
	}
	return changes, len(changes) == 0
}

func or(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// Plan diffs the managed table against the policy and runs the safety checks.
func (p *Provider) Plan(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.Plan, error) {
	pol, err := policyParam(r)
	if err != nil {
		return nil, err
	}
	if _, err := probes(r); err != nil {
		return nil, err
	}
	h, err := open(ctx, cn)
	if err != nil {
		return nil, err
	}
	defer h.close()
	tables, err := h.ruleset(ctx)
	if err != nil {
		return nil, err
	}
	cur := h.managed(tables)
	ref := "nftables:" + h.c.target.Addr + "/inet/" + h.c.table
	pl := &provider.Plan{Exact: true, TargetRef: ref, Facts: map[string]any{"table": "inet " + h.c.table}}
	if r.Operation == "nftables.remove_policy" {
		if cur == nil {
			pl.Noop = true
			return pl, nil
		}
		pl.Statements = []string{"delete table inet " + h.c.table}
		pl.Changes = []provider.PlannedChange{{Action: "delete", Type: "nftables.table", ProviderRef: ref, Detail: fmt.Sprintf("delete table inet %s with %d chains", h.c.table, len(cur.Chains))}}
		return pl, nil
	}
	m, err := h.management(ctx)
	if err != nil {
		return nil, err
	}
	pl.Facts["management_connection"] = fmt.Sprintf("%s -> %s:%d", m.client, m.server, m.port)
	if in := pol["input"]; in != nil {
		if ok, why := in.admits(m.client, m.server, m.port); !ok {
			return nil, provider.WithCode(provider.Business("refused: the input chain would block the SSH connection AETHERION manages this host through (%s to port %d, decided by %s); add a rule that accepts it", m.client, m.port, why), provider.CodeConflict)
		}
	}
	if out := pol["output"]; out != nil && out.Policy == "drop" && !out.established() {
		return nil, provider.WithCode(provider.Business("refused: an output chain with policy drop must allow established traffic, or replies to the management connection are dropped"), provider.CodeConflict)
	}
	script := pol.script(h.c.table)
	if _, err := h.exec(ctx, "printf '%s' "+sshexec.Quote(script)+" | "+h.root("nft -c -f -")); err != nil {
		return nil, provider.Business("nft rejected the rendered policy: %v", err)
	}
	pl.Statements = strings.Split(strings.TrimSpace(script), "\n")
	var all []string
	for _, name := range chainNames {
		var have *liveChain
		if cur != nil {
			have = cur.chain(name)
		}
		ch, same := diffChain(name, pol[name], have)
		if same {
			continue
		}
		all = append(all, ch...)
		action := "update"
		if have == nil {
			action = "create"
		} else if pol[name] == nil {
			action = "delete"
		}
		pl.Changes = append(pl.Changes, provider.PlannedChange{Action: action, Type: "nftables.chain", ProviderRef: ref + "/" + name, Detail: strings.Join(ch, "; ")})
	}
	if cur != nil {
		for _, c := range cur.Chains {
			if !slices.Contains(chainNames, c.Name) {
				pl.Changes = append(pl.Changes, provider.PlannedChange{Action: "delete", Type: "nftables.chain", ProviderRef: ref + "/" + c.Name, Detail: "delete chain " + c.Name + " (not part of the policy)"})
			}
		}
	}
	pl.Noop = len(pl.Changes) == 0
	var others []string
	for _, t := range tables {
		if t == cur {
			continue
		}
		for _, c := range t.Chains {
			if c.Hook != "" && pol[c.Hook] != nil {
				others = append(others, fmt.Sprintf("%s %s chain %s (hook %s, policy %s)", t.Family, t.Name, c.Name, c.Hook, or(c.Policy, "accept")))
			}
		}
	}
	if len(others) > 0 {
		pl.Warnings = append(pl.Warnings, "other tables also filter these hooks and are not managed; a drop there still drops: "+strings.Join(others, ", "))
	}
	if in := pol["input"]; in != nil && in.Policy == "drop" {
		pl.Warnings = append(pl.Warnings, "input policy drop: only the management connection was checked; other administrators and services must be allowed by rules")
	}
	return pl, nil
}

func token() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// Apply changes the managed table with an automatic rollback unless confirmed.
func (p *Provider) Apply(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.ApplyResult, error) {
	pl, err := p.Plan(ctx, cn, r)
	if err != nil {
		return nil, err
	}
	if pl.Noop {
		return &provider.ApplyResult{Applied: false, Output: []string{"the managed table already matches"}}, nil
	}
	pol, _ := policyParam(r)
	h, err := open(ctx, cn)
	if err != nil {
		return nil, err
	}
	defer h.close()
	t := h.c.table
	script := "table inet " + t + "\ndelete table inet " + t + "\n"
	if pol != nil {
		script = pol.script(t)
	}
	if r.Operation == "nftables.remove_policy" {
		if _, err := h.exec(ctx, "printf '%s' "+sshexec.Quote(script)+" | "+h.root("nft -f -")); err != nil {
			return nil, err
		}
		return &provider.ApplyResult{Applied: true, Output: []string{"deleted table inet " + t}}, nil
	}
	before, err := h.ruleset(ctx)
	if err != nil {
		return nil, err
	}
	prev := chainState(h.managed(before))
	tok := token()
	rb, ok := h.c.dir+"/rollback-"+tok+".nft", h.c.dir+"/confirm-"+tok
	// Save the current table as a rollback transaction, then arm the timer that restores it.
	save := fmt.Sprintf("umask 077; mkdir -p %s && { echo 'table inet %s'; echo 'delete table inet %s'; nft list table inet %s 2>/dev/null || true; } > %s", h.c.dir, t, t, t, rb)
	if _, err := h.sh(ctx, save); err != nil {
		return nil, provider.Business("could not save the current table for rollback: %v", err)
	}
	timer := fmt.Sprintf("sleep %d; [ -e %s ] || nft -f %s; rm -f %s %s", h.c.confirm, ok, rb, rb, ok)
	if _, err := h.sh(ctx, "setsid sh -c "+sshexec.Quote(timer)+" </dev/null >/dev/null 2>&1 &"); err != nil {
		return nil, provider.Business("could not arm the rollback timer, nothing was changed: %v", err)
	}
	armed := time.Now()
	if _, err := h.exec(ctx, "printf '%s' "+sshexec.Quote(script)+" | "+h.root("nft -f -")); err != nil {
		return nil, provider.Business("nft refused the change, nothing was changed (the armed rollback restores the same table): %v", err)
	}
	if p.afterApply != nil {
		p.afterApply(ctx, h.s)
	}
	out := []string{fmt.Sprintf("applied %d chain changes to table inet %s", len(pl.Changes), t)}
	// Confirm over a new connection: this proves the management path still works.
	cctx, cancel := context.WithTimeout(ctx, time.Duration(h.c.confirm)*time.Second/2)
	defer cancel()
	cerr := func() error {
		h2, err := open(cctx, cn)
		if err != nil {
			return err
		}
		defer h2.close()
		_, err = h2.sh(cctx, "touch "+ok)
		return err
	}()
	if cerr == nil && time.Since(armed) < time.Duration(h.c.confirm-2)*time.Second {
		out = append(out, fmt.Sprintf("confirmed over a new SSH connection after %s; rollback disarmed", time.Since(armed).Round(time.Millisecond)))
		return &provider.ApplyResult{Applied: true, Output: out}, nil
	}
	// Not confirmed: wait for the host to restore the previous table and say what happened.
	wait := time.Until(armed.Add(time.Duration(h.c.confirm+3) * time.Second))
	select {
	case <-ctx.Done():
		return nil, provider.Permanent("the change could not be confirmed over a new SSH connection; the host restores the previous table after confirm_seconds", cerr)
	case <-time.After(wait):
	}
	restored := "could not reconnect to check the rollback"
	if h3, err := open(ctx, cn); err == nil {
		if tables, err := h3.ruleset(ctx); err == nil {
			if slices.Equal(chainState(h3.managed(tables)), prev) {
				restored = "the previous table is back in place"
			} else {
				restored = "the table on the host does not match the previous one: inspect it"
			}
		}
		h3.close()
	}
	return nil, provider.Permanent(fmt.Sprintf("a new SSH connection failed after the change, so it was not confirmed and the host rolled it back after %d s (%s)", h.c.confirm, restored), cerr)
}

// chainState is a comparable summary of a live table.
func chainState(t *liveTable) []string {
	var out []string
	if t == nil {
		return out
	}
	for _, c := range t.Chains {
		out = append(out, c.Name+"="+c.Policy+":"+strings.Join(c.rules, ","))
	}
	return out
}

type probe struct {
	Port int
	Open bool
}

func probes(r provider.ChangeRequest) ([]probe, error) {
	var out []probe
	for _, v := range asList(r.Params["expect"]) {
		m, _ := v.(map[string]any)
		port := provider.IntParam(m, "port", 0)
		open, ok := m["open"].(bool)
		if port < 1 || port > 65535 || !ok {
			return nil, provider.Business("expect entries need port (1-65535) and open (true or false)")
		}
		out = append(out, probe{port, open})
	}
	if len(out) > 20 {
		return nil, provider.Business("at most 20 probes")
	}
	return out, nil
}

func reachable(ctx context.Context, host string, port int) bool {
	d := net.Dialer{Timeout: 3 * time.Second, Control: netguard.Control}
	c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// Verify compares the host's managed table with the policy and runs the probes.
func (p *Provider) Verify(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.VerifyResult, error) {
	pol, err := policyParam(r)
	if err != nil {
		return nil, err
	}
	pr, err := probes(r)
	if err != nil {
		return nil, err
	}
	h, err := open(ctx, cn)
	if err != nil {
		return nil, err
	}
	defer h.close()
	tables, err := h.ruleset(ctx)
	if err != nil {
		return nil, err
	}
	cur := h.managed(tables)
	var checks []provider.Check
	if r.Operation == "nftables.remove_policy" {
		checks = append(checks, provider.Check{Name: "table inet " + h.c.table + " is absent", Passed: cur == nil})
	} else {
		checks = append(checks, provider.Check{Name: "table inet " + h.c.table + " exists", Passed: cur != nil})
		if cur != nil {
			for _, name := range chainNames {
				var have *liveChain
				have = cur.chain(name)
				ch, same := diffChain(name, pol[name], have)
				if pol[name] == nil && have == nil {
					continue
				}
				checks = append(checks, provider.Check{Name: "chain " + name + " matches the policy", Passed: same, Detail: strings.Join(ch, "; ")})
			}
			for _, c := range cur.Chains {
				if !slices.Contains(chainNames, c.Name) {
					checks = append(checks, provider.Check{Name: "no extra chain " + c.Name, Passed: false})
				}
			}
		}
	}
	for _, x := range pr {
		got := reachable(ctx, h.c.host, x.Port)
		want := map[bool]string{true: "open", false: "closed"}
		checks = append(checks, provider.Check{Name: fmt.Sprintf("port %d is %s from the worker", x.Port, want[x.Open]), Passed: got == x.Open, Detail: "observed " + want[got]})
	}
	outcome := provider.Verified
	for _, c := range checks {
		if !c.Passed {
			outcome = provider.VerifyFailed
		}
	}
	return &provider.VerifyResult{Outcome: outcome, Checks: checks}, nil
}
