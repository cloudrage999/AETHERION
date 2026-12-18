package nftables

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/aetherion/aetherion/pkg/provider"
)

// The chains a policy may define, in rendering order, with their netfilter hooks.
var chainNames = []string{"input", "forward", "output"}

var commentRe = regexp.MustCompile(`^[A-Za-z0-9 _.,:/()-]{0,60}$`)

// Rule is one firewall rule of a policy.
type Rule struct {
	Proto        string   `json:"proto"` // tcp, udp, icmp, icmpv6 or any
	Ports        []string `json:"ports,omitempty"`
	Sources      []string `json:"sources,omitempty"`
	Destinations []string `json:"destinations,omitempty"`
	Action       string   `json:"action"` // accept, drop or reject
	Comment      string   `json:"comment,omitempty"`

	ports    [][2]int
	src, dst []netip.Prefix
	rendered []string // nft statements, one per address family, with their comment
	fps      []string
}

// Chain is one base chain of a policy.
type Chain struct {
	Policy      string `json:"policy"` // accept or drop
	Established *bool  `json:"allow_established,omitempty"`
	Rules       []Rule `json:"rules"`
}

func (c Chain) established() bool { return c.Established == nil || *c.Established }

// Policy is the desired content of the managed table.
type Policy map[string]*Chain

func asList(v any) []any {
	l, _ := v.([]any)
	return l
}

func strList(v any, what string) ([]string, error) {
	var out []string
	for _, x := range asList(v) {
		switch t := x.(type) {
		case string:
			out = append(out, strings.TrimSpace(t))
		case float64:
			out = append(out, strconv.Itoa(int(t)))
		case int:
			out = append(out, strconv.Itoa(t))
		default:
			return nil, provider.Business("%s must be a list of strings", what)
		}
	}
	return out, nil
}

// parsePolicy reads and validates the policy parameter.
func parsePolicy(v any) (Policy, error) {
	m, ok := v.(map[string]any)
	if !ok || len(m) == 0 {
		return nil, provider.Business("policy must be an object with input, forward and/or output chains")
	}
	p := Policy{}
	for name, cv := range m {
		if !slices.Contains(chainNames, name) {
			return nil, provider.Business("unknown chain %q: use input, forward or output", name)
		}
		cm, ok := cv.(map[string]any)
		if !ok {
			return nil, provider.Business("chain %s must be an object", name)
		}
		c := &Chain{Policy: provider.StringParam(cm, "policy")}
		if c.Policy != "accept" && c.Policy != "drop" {
			return nil, provider.Business("chain %s: policy must be accept or drop", name)
		}
		if b, ok := cm["allow_established"].(bool); ok {
			c.Established = &b
		}
		seen := map[string]bool{}
		for i, rv := range asList(cm["rules"]) {
			rm, ok := rv.(map[string]any)
			if !ok {
				return nil, provider.Business("chain %s rule %d must be an object", name, i+1)
			}
			r, err := parseRule(rm)
			if err != nil {
				return nil, provider.Business("chain %s rule %d: %v", name, i+1, err)
			}
			for _, f := range r.fps {
				if seen[f] {
					return nil, provider.Business("chain %s rule %d duplicates an earlier rule", name, i+1)
				}
				seen[f] = true
			}
			c.Rules = append(c.Rules, r)
		}
		if len(c.Rules) > 500 {
			return nil, provider.Business("chain %s has more than 500 rules", name)
		}
		p[name] = c
	}
	return p, nil
}

func parseRule(m map[string]any) (Rule, error) {
	r := Rule{Proto: provider.StringParam(m, "proto"), Action: provider.StringParam(m, "action"), Comment: provider.StringParam(m, "comment")}
	if r.Proto == "" {
		r.Proto = "any"
	}
	if !slices.Contains([]string{"tcp", "udp", "icmp", "icmpv6", "any"}, r.Proto) {
		return r, fmt.Errorf("proto must be tcp, udp, icmp, icmpv6 or any")
	}
	if !slices.Contains([]string{"accept", "drop", "reject"}, r.Action) {
		return r, fmt.Errorf("action must be accept, drop or reject")
	}
	if !commentRe.MatchString(r.Comment) {
		return r, fmt.Errorf("comment may hold up to 60 letters, digits, spaces and _.,:/()-")
	}
	var err error
	if r.Ports, err = strList(m["ports"], "ports"); err != nil {
		return r, err
	}
	if len(r.Ports) > 0 && r.Proto != "tcp" && r.Proto != "udp" {
		return r, fmt.Errorf("ports need proto tcp or udp")
	}
	for _, p := range r.Ports {
		lo, hi, ok := strings.Cut(p, "-")
		a, e1 := strconv.Atoi(lo)
		b := a
		var e2 error
		if ok {
			b, e2 = strconv.Atoi(hi)
		}
		if e1 != nil || e2 != nil || a < 1 || b > 65535 || a > b {
			return r, fmt.Errorf("port %q is not a port or range (1-65535)", p)
		}
		r.ports = append(r.ports, [2]int{a, b})
	}
	parse := func(key string) ([]string, []netip.Prefix, error) {
		l, err := strList(m[key], key)
		if err != nil {
			return nil, nil, err
		}
		var out []netip.Prefix
		for _, s := range l {
			pf, err := netip.ParsePrefix(s)
			if err != nil {
				a, err2 := netip.ParseAddr(s)
				if err2 != nil {
					return nil, nil, fmt.Errorf("%s: %q is not an address or CIDR", key, s)
				}
				pf = netip.PrefixFrom(a, a.BitLen())
			}
			out = append(out, pf.Masked())
		}
		return l, out, nil
	}
	if r.Sources, r.src, err = parse("sources"); err != nil {
		return r, err
	}
	if r.Destinations, r.dst, err = parse("destinations"); err != nil {
		return r, err
	}
	if len(r.src)+len(r.dst) > 256 {
		return r, fmt.Errorf("at most 256 addresses per rule")
	}
	return r, r.render()
}

// families splits addresses by IP family.
func families(ps []netip.Prefix) (v4, v6 []string) {
	for _, p := range ps {
		if p.Addr().Is4() {
			v4 = append(v4, p.String())
		} else {
			v6 = append(v6, p.String())
		}
	}
	return
}

func set(l []string) string {
	if len(l) == 1 {
		return l[0]
	}
	return "{ " + strings.Join(l, ", ") + " }"
}

// render produces the nft statements: one per address family the rule needs, each carrying
// a comment with a fingerprint of its match and action, which Plan and Verify compare.
func (r *Rule) render() error {
	s4, s6 := families(r.src)
	d4, d6 := families(r.dst)
	type fam struct{ name, kw string }
	var fams []fam
	switch {
	case len(r.src)+len(r.dst) == 0:
		fams = []fam{{"", ""}}
	default:
		if (len(s4) > 0 || len(r.src) == 0) && (len(d4) > 0 || len(r.dst) == 0) {
			fams = append(fams, fam{"4", "ip"})
		}
		if (len(s6) > 0 || len(r.src) == 0) && (len(d6) > 0 || len(r.dst) == 0) {
			fams = append(fams, fam{"6", "ip6"})
		}
		if len(fams) == 0 {
			return fmt.Errorf("sources and destinations share no address family")
		}
	}
	if r.Proto == "icmp" && len(fams) == 1 && fams[0].name == "6" || r.Proto == "icmpv6" && len(fams) == 1 && fams[0].name == "4" {
		return fmt.Errorf("proto %s does not match the address family", r.Proto)
	}
	var ports []string
	for _, p := range r.ports {
		if p[0] == p[1] {
			ports = append(ports, strconv.Itoa(p[0]))
		} else {
			ports = append(ports, fmt.Sprintf("%d-%d", p[0], p[1]))
		}
	}
	for _, f := range fams {
		var parts []string
		src, dst := r.src, r.dst
		if f.name != "" {
			if f.name == "4" {
				if len(src) > 0 {
					parts = append(parts, "ip saddr "+set(s4))
				}
				if len(dst) > 0 {
					parts = append(parts, "ip daddr "+set(d4))
				}
			} else {
				if len(src) > 0 {
					parts = append(parts, "ip6 saddr "+set(s6))
				}
				if len(dst) > 0 {
					parts = append(parts, "ip6 daddr "+set(d6))
				}
			}
		}
		switch r.Proto {
		case "tcp", "udp":
			if len(ports) > 0 {
				parts = append(parts, r.Proto+" dport "+set(ports))
			} else {
				parts = append(parts, "meta l4proto "+r.Proto)
			}
		case "icmp":
			parts = append(parts, "meta l4proto icmp")
		case "icmpv6":
			parts = append(parts, "meta l4proto ipv6-icmp")
		}
		parts = append(parts, r.Action)
		body := strings.Join(parts, " ")
		fp := fingerprint(body)
		r.fps = append(r.fps, fp)
		c := "aeth:" + fp
		if r.Comment != "" {
			c += " " + r.Comment
		}
		r.rendered = append(r.rendered, body+` comment "`+c+`"`)
	}
	return nil
}

func fingerprint(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:5])
}

const (
	baseEstablished = "ct state established,related accept"
	baseInvalid     = "ct state invalid drop"
	baseLoopback    = `iif "lo" accept`
)

// expected is what a chain should look like on the host: its hook policy and the ordered
// fingerprints of every rule.
type expected struct {
	Policy string
	Rules  []string
}

func (c *Chain) expected(name string) expected {
	e := expected{Policy: c.Policy}
	for _, b := range c.base(name) {
		e.Rules = append(e.Rules, fingerprint(b))
	}
	for _, r := range c.Rules {
		e.Rules = append(e.Rules, r.fps...)
	}
	return e
}

func (c *Chain) base(name string) []string {
	var out []string
	if c.established() {
		out = append(out, baseEstablished, baseInvalid)
	}
	if name == "input" || name == "output" {
		if name == "input" {
			out = append(out, baseLoopback)
		} else {
			out = append(out, `oif "lo" accept`)
		}
	}
	return out
}

// script renders the whole managed table as one atomic nft transaction: the table is created
// if absent, deleted, and recreated with the policy, so the host never sees a partial ruleset.
func (p Policy) script(table string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "table inet %s\ndelete table inet %s\ntable inet %s {\n", table, table, table)
	for _, name := range chainNames {
		c := p[name]
		if c == nil {
			continue
		}
		fmt.Fprintf(&b, "\tchain %s {\n\t\ttype filter hook %s priority filter; policy %s;\n", name, name, c.Policy)
		for _, s := range c.base(name) {
			fmt.Fprintf(&b, "\t\t%s comment \"aeth:%s\"\n", s, fingerprint(s))
		}
		for _, r := range c.Rules {
			for _, s := range r.rendered {
				fmt.Fprintf(&b, "\t\t%s\n", s)
			}
		}
		b.WriteString("\t}\n")
	}
	b.WriteString("}\n")
	return b.String()
}

// admits reports whether a new TCP connection from src to dst:port passes the chain, and
// which rule decided. Only rules of this policy are evaluated: other tables are reported
// separately by Plan.
func (c *Chain) admits(src, dst netip.Addr, port int) (bool, string) {
	for i, r := range c.Rules {
		if r.Proto != "tcp" && r.Proto != "any" {
			continue
		}
		if len(r.ports) > 0 && !slices.ContainsFunc(r.ports, func(p [2]int) bool { return port >= p[0] && port <= p[1] }) {
			continue
		}
		if len(r.src) > 0 && !slices.ContainsFunc(r.src, func(p netip.Prefix) bool { return p.Contains(src) }) {
			continue
		}
		if len(r.dst) > 0 && !slices.ContainsFunc(r.dst, func(p netip.Prefix) bool { return p.Contains(dst) }) {
			continue
		}
		return r.Action == "accept", fmt.Sprintf("rule %d (%s)", i+1, r.Action)
	}
	return c.Policy == "accept", "chain policy " + c.Policy
}
