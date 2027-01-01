// Package powerdns is the first-party DNS provider for PowerDNS Authoritative Server. Through
// the HTTP API it discovers zones and record sets, creates zones and replaces or deletes record
// sets, only in the zones the connection names. Verification reads the API back and, when a DNS
// address is configured, asks the server over DNS so the answer that clients see is checked too.
package powerdns

import (
	"context"
	"fmt"
	"github.com/aetherion/aetherion/pkg/provider/netguard"
	"net"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/restclient"
)

// Name is the provider identifier.
const Name = "powerdns"

// Provider implements provider.Provider for PowerDNS.
type Provider struct{}

// New returns a provider.
func New() *Provider { return &Provider{} }

var (
	labelRe   = regexp.MustCompile(`^(\*\.)?([A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?\.)+$`)
	serverRe  = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	managed   = []string{"A", "AAAA", "CNAME", "MX", "TXT", "NS", "SRV", "CAA", "PTR"}
	queryable = map[string]dnsmessage.Type{"A": dnsmessage.TypeA, "AAAA": dnsmessage.TypeAAAA, "CNAME": dnsmessage.TypeCNAME,
		"MX": dnsmessage.TypeMX, "TXT": dnsmessage.TypeTXT, "NS": dnsmessage.TypeNS}
)

// fqdn lower-cases a name and adds the trailing dot.
func fqdn(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if s != "" && !strings.HasSuffix(s, ".") {
		s += "."
	}
	return s
}

type config struct {
	server  string
	zones   []string
	dnsAddr string
}

func parseConfig(m map[string]any) (*restclient.Client, config, error) {
	c := config{server: provider.StringParam(m, "server_id"), dnsAddr: provider.StringParam(m, "dns_address")}
	if c.server == "" {
		c.server = "localhost"
	}
	if !serverRe.MatchString(c.server) {
		return nil, c, provider.Business("server_id is not a valid server id")
	}
	for _, z := range provider.StringListParam(m, "zones") {
		z = fqdn(z)
		if !labelRe.MatchString(z) || strings.HasPrefix(z, "*.") {
			return nil, c, provider.Business("zone %q is not a domain name", z)
		}
		c.zones = append(c.zones, z)
	}
	if len(c.zones) == 0 {
		return nil, c, provider.Business("zones must list the zones this connection may manage")
	}
	if c.dnsAddr != "" {
		if _, _, err := net.SplitHostPort(c.dnsAddr); err != nil {
			return nil, c, provider.Business("dns_address must be host:port")
		}
	}
	cl, err := restclient.New(provider.StringParam(m, "url"), provider.BoolParam(m, "allow_http", false))
	return cl, c, err
}

func client(cn provider.Connection) (*restclient.Client, config, error) {
	cl, c, err := parseConfig(cn.Config)
	if err != nil {
		return nil, c, err
	}
	if cn.Secret == "" {
		return nil, c, provider.WithCode(provider.Permanent("the secret must be the PowerDNS API key", nil), provider.CodeAuth)
	}
	cl.Header = map[string]string{"X-API-Key": cn.Secret}
	return cl, c, nil
}

// Describe declares capabilities honestly.
func (p *Provider) Describe() provider.Capabilities {
	rr := []provider.ParamSpec{{Name: "zone", Type: "string", Required: true}, {Name: "name", Type: "string", Required: true, Description: "Fully qualified record name"},
		{Name: "type", Type: "string", Required: true, Description: strings.Join(managed, ", ")}}
	return provider.Capabilities{
		Name: Name, DisplayName: "PowerDNS Authoritative", Category: "network", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"PowerDNS Authoritative 4.9 (gsqlite3)"}, Discover: provider.Supported,
		Config: []provider.ParamSpec{{Name: "url", Type: "string", Required: true, Description: "API base URL (webserver)"}, {Name: "allow_http", Type: "bool", Default: false},
			{Name: "server_id", Type: "string", Default: "localhost"},
			{Name: "zones", Type: "string_list", Required: true, Description: "Zones this connection may create or change"},
			{Name: "dns_address", Type: "string", Description: "host:port of the server's DNS listener, used to verify answers over DNS"}},
		SecretHint: "The API key (X-API-Key).",
		Operations: []provider.OperationSpec{
			{Name: "dns.create_zone", Title: "Create zone", Support: provider.Supported, BaseRisk: "low", Idempotent: true, PlanExact: true,
				Description: "Creates a native zone (one of the connection's zones) with the given name servers.", Rollback: "delete the zone in PowerDNS once nothing depends on it",
				Params: []provider.ParamSpec{{Name: "zone", Type: "string", Required: true}, {Name: "nameservers", Type: "string_list", Required: true}}},
			{Name: "dns.upsert_rrset", Title: "Set record set", Support: provider.Supported, BaseRisk: "medium", Idempotent: true, PlanExact: true,
				Description: "Replaces one record set (name and type) with the given records and TTL. The plan shows the current records; identical records and TTL are a noop.",
				Rollback:    "set the previous records shown in the plan, or delete the record set if it was new",
				Undo:        []provider.Undo{{Operation: "dns.upsert_rrset", Params: map[string]any{"zone": "$param:zone", "name": "$param:name", "type": "$param:type", "ttl": "$fact:current_ttl", "records": "$fact:current"}}, {Operation: "dns.delete_rrset", Params: map[string]any{"zone": "$param:zone", "name": "$param:name", "type": "$param:type"}, When: map[string]any{"$fact:current": nil}}},
				Params:      append(rr, provider.ParamSpec{Name: "ttl", Type: "int", Required: true}, provider.ParamSpec{Name: "records", Type: "string_list", Required: true, Description: "Record contents in zone-file form"})},
			{Name: "dns.import_zone", Title: "Import zone", Support: provider.SupportedWithLimits, BaseRisk: "medium", Idempotent: true, PlanExact: true,
				Description: "Sets many record sets of one zone in one change (a zone migration, CAP-MIG-033): creates the zone if it is missing, then replaces every listed record set in one PATCH. With prune, managed record sets the import does not list are deleted. The plan lists every record set created, updated or deleted; verification reads each back through the API and, when a DNS address is configured, asks the server over DNS.",
				Rollback:    "the plan records the previous records of every updated record set; set them again, and delete created ones",
				Params: []provider.ParamSpec{{Name: "zone", Type: "string", Required: true}, {Name: "nameservers", Type: "string_list", Description: "Needed when the zone does not exist yet"},
					{Name: "rrsets", Type: "array", Required: true, Description: "[{name, type, ttl, records}] (at most 2000)"},
					{Name: "prune", Type: "bool", Default: false, Description: "Delete managed record sets the import does not list (apex NS and SOA are kept)"}},
				Limitations: []string{"SOA, apex NS and DNSSEC records are not imported", "one zone per change"}},
			{Name: "dns.delete_rrset", Title: "Delete record set", Support: provider.Supported, BaseRisk: "high", Destructive: true, PlanExact: true,
				Description: "Deletes one record set. The plan lists the records that disappear.", Rollback: "set the records shown in the plan again",
				Undo: provider.UndoBy("dns.upsert_rrset", "zone", "name", "type", "ttl=$fact:ttl", "records=$fact:records"), Params: rr},
		},
		Limitations: []string{"SOA records and DNSSEC keys are not managed; NS at the zone apex is refused.",
			"Answers over DNS are checked for A, AAAA, CNAME, MX, TXT and NS; other types are verified through the API only.",
			"Changes reach secondaries through the server's normal notify and transfer; secondaries are not checked.",
			"Only PowerDNS; other DNS services are not supported yet."},
		CatalogIDs: []string{"CAP-INF-010", "CAP-MIG-033"},
	}
}

// ValidateConfig checks configuration.
func (p *Provider) ValidateConfig(m map[string]any) error {
	_, _, err := parseConfig(m)
	return err
}

func (c config) base() string { return "/api/v1/servers/" + c.server }

// Health reads the server.
func (p *Provider) Health(ctx context.Context, cn provider.Connection) error {
	cl, c, err := client(cn)
	if err != nil {
		return err
	}
	var s struct {
		DaemonType string `json:"daemon_type"`
	}
	code, err := cl.Do(ctx, "GET", c.base(), nil, &s)
	if err == nil && (code == 404 || s.DaemonType != "authoritative") {
		return provider.Permanent("not a PowerDNS Authoritative API", nil)
	}
	return err
}

type record struct {
	Content  string `json:"content"`
	Disabled bool   `json:"disabled"`
}

type rrset struct {
	Name       string   `json:"name"`
	Type       string   `json:"type"`
	TTL        int      `json:"ttl"`
	Records    []record `json:"records"`
	ChangeType string   `json:"changetype,omitempty"`
}

type zone struct {
	ID     string  `json:"id"`
	Name   string  `json:"name"`
	Kind   string  `json:"kind"`
	Serial int64   `json:"serial"`
	DNSSEC bool    `json:"dnssec"`
	RRsets []rrset `json:"rrsets"`
}

func getZone(ctx context.Context, cl *restclient.Client, c config, name string) (*zone, error) {
	var z zone
	code, err := cl.Do(ctx, "GET", c.base()+"/zones/"+url.PathEscape(name), nil, &z)
	if err != nil {
		if code == 422 || code == 404 {
			return nil, nil
		}
		return nil, err
	}
	if code == 404 {
		return nil, nil
	}
	return &z, nil
}

func contents(rs *rrset) []string {
	if rs == nil {
		return nil
	}
	var out []string
	for _, r := range rs.Records {
		if !r.Disabled {
			out = append(out, r.Content)
		}
	}
	sort.Strings(out)
	return out
}

func find(z *zone, name, typ string) *rrset {
	for i := range z.RRsets {
		if strings.EqualFold(z.RRsets[i].Name, name) && z.RRsets[i].Type == typ {
			return &z.RRsets[i]
		}
	}
	return nil
}

// Discover lists zones and record sets in the configured zones (others: zone entity only).
func (p *Provider) Discover(ctx context.Context, cn provider.Connection) (*provider.Observation, error) {
	cl, c, err := client(cn)
	if err != nil {
		return nil, err
	}
	var zones []zone
	if _, err := cl.Do(ctx, "GET", c.base()+"/zones", nil, &zones); err != nil {
		return nil, err
	}
	u, _ := url.Parse(cl.Base)
	root := "powerdns://" + u.Host + "/" + c.server
	o := &provider.Observation{ObservedAt: time.Now().UTC()}
	o.Entities = append(o.Entities, provider.EntityObservation{Type: "dns.server", Name: u.Host, ProviderRef: root})
	sort.Slice(zones, func(i, j int) bool { return zones[i].Name < zones[j].Name })
	for _, zz := range zones {
		zref := root + "/" + zz.Name
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "dns.zone", Name: zz.Name, ProviderRef: zref,
			Attrs: map[string]any{"kind": zz.Kind, "dnssec": zz.DNSSEC, "managed": slices.Contains(c.zones, zz.Name)}, ObservedState: map[string]any{"serial": zz.Serial}})
		o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: root, DstRef: zref, Type: "contains", Method: provider.MethodObservedConfig, Confidence: 1})
		if !slices.Contains(c.zones, zz.Name) {
			continue
		}
		z, err := getZone(ctx, cl, c, zz.Name)
		if err != nil || z == nil {
			return nil, err
		}
		for i, rs := range z.RRsets {
			if i >= 5000 {
				o.NotRead(zz.Name+": only the first 5000 record sets are listed", provider.Scope{Under: zref + "/"})
				break
			}
			ref := zref + "/" + rs.Name + "/" + rs.Type
			o.Entities = append(o.Entities, provider.EntityObservation{Type: "dns.record_set", Name: rs.Name + " " + rs.Type, ProviderRef: ref,
				Attrs: map[string]any{"type": rs.Type, "ttl": rs.TTL}, ObservedState: map[string]any{"records": contents(&rs)}})
			o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: zref, DstRef: ref, Type: "contains", Method: provider.MethodObservedConfig, Confidence: 1})
		}
	}
	return o, nil
}

type target struct {
	zone, name, typ string
	ttl             int
	records         []string
}

func parse(c config, op string, params map[string]any) (target, error) {
	t := target{zone: fqdn(provider.StringParam(params, "zone")), name: fqdn(provider.StringParam(params, "name")), typ: strings.ToUpper(provider.StringParam(params, "type"))}
	if !slices.Contains(c.zones, t.zone) {
		return t, provider.Business("zone %q is not one of the connection's zones", t.zone)
	}
	if op == "dns.create_zone" {
		return t, nil
	}
	if !labelRe.MatchString(t.name) || (t.name != t.zone && !strings.HasSuffix(t.name, "."+t.zone)) {
		return t, provider.Business("name %q is not inside zone %s", t.name, t.zone)
	}
	if !slices.Contains(managed, t.typ) {
		return t, provider.Business("type %q is not managed (allowed: %s)", t.typ, strings.Join(managed, ", "))
	}
	if t.typ == "NS" && t.name == t.zone {
		return t, provider.Business("NS records at the zone apex are not managed")
	}
	if t.typ == "CNAME" && t.name == t.zone {
		return t, provider.Business("a CNAME cannot sit at the zone apex")
	}
	if op == "dns.upsert_rrset" {
		t.ttl = provider.IntParam(params, "ttl", 0)
		if t.ttl < 30 || t.ttl > 604800 {
			return t, provider.Business("ttl must be between 30 and 604800 seconds")
		}
		for _, r := range provider.StringListParam(params, "records") {
			r = strings.TrimSpace(r)
			if r == "" || len(r) > 4096 || strings.ContainsAny(r, "\n\r") {
				return t, provider.Business("records must be single-line zone-file contents")
			}
			if err := checkContent(t.typ, r); err != nil {
				return t, err
			}
			t.records = append(t.records, r)
		}
		sort.Strings(t.records)
		t.records = slices.Compact(t.records)
		if len(t.records) == 0 || len(t.records) > 100 {
			return t, provider.Business("records must list 1 to 100 records")
		}
		if t.typ == "CNAME" && len(t.records) != 1 {
			return t, provider.Business("a CNAME record set has exactly one record")
		}
	}
	return t, nil
}

func checkContent(typ, r string) error {
	switch typ {
	case "A":
		if ip := net.ParseIP(r); ip == nil || ip.To4() == nil {
			return provider.Business("%q is not an IPv4 address", r)
		}
	case "AAAA":
		if ip := net.ParseIP(r); ip == nil || ip.To4() != nil {
			return provider.Business("%q is not an IPv6 address", r)
		}
	case "CNAME", "NS", "PTR":
		if !labelRe.MatchString(r) {
			return provider.Business("%q must be a fully qualified name ending in a dot", r)
		}
	case "MX":
		pref, host, ok := strings.Cut(r, " ")
		if n, err := strconv.Atoi(pref); !ok || err != nil || n < 0 || n > 65535 || !labelRe.MatchString(host) {
			return provider.Business("%q must be \"preference host.\"", r)
		}
	case "TXT":
		if !strings.HasPrefix(r, `"`) || !strings.HasSuffix(r, `"`) || len(r) < 2 {
			return provider.Business("TXT contents must be quoted")
		}
	}
	return nil
}

func (t target) ref() string { return "dns:" + t.name + "/" + t.typ }

func noop(ref, typ string) *provider.Plan {
	return &provider.Plan{Exact: true, Noop: true, TargetRef: ref, Changes: []provider.PlannedChange{{Action: "noop", Type: typ, ProviderRef: ref}}}
}

// Plan compares the request with the zone.
func (p *Provider) Plan(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.Plan, error) {
	if r.Operation == "dns.import_zone" {
		pl, _, _, err := p.planImport(ctx, cn, r)
		return pl, err
	}
	cl, c, err := client(cn)
	if err != nil {
		return nil, err
	}
	t, err := parse(c, r.Operation, r.Params)
	if err != nil {
		return nil, err
	}
	z, err := getZone(ctx, cl, c, t.zone)
	if err != nil {
		return nil, err
	}
	switch r.Operation {
	case "dns.create_zone":
		ns := provider.StringListParam(r.Params, "nameservers")
		if len(ns) == 0 {
			return nil, provider.Business("nameservers must list at least one name server")
		}
		for _, n := range ns {
			if !labelRe.MatchString(fqdn(n)) {
				return nil, provider.Business("name server %q is not a domain name", n)
			}
		}
		if z != nil {
			return noop("dns:"+t.zone, "dns.zone"), nil
		}
		return &provider.Plan{Exact: true, TargetRef: "dns:" + t.zone, Changes: []provider.PlannedChange{{Action: "create", Type: "dns.zone", ProviderRef: "dns:" + t.zone,
			Detail: "native zone, name servers " + strings.Join(ns, ", ")}}}, nil
	case "dns.upsert_rrset", "dns.delete_rrset":
		if z == nil {
			return nil, provider.WithCode(provider.Business("zone %s does not exist", t.zone), provider.CodeNotFound)
		}
		cur := find(z, t.name, t.typ)
		curRecs := contents(cur)
		if r.Operation == "dns.delete_rrset" {
			if cur == nil {
				return noop(t.ref(), "dns.record_set"), nil
			}
			return &provider.Plan{Exact: true, TargetRef: t.ref(), Facts: map[string]any{"records": curRecs, "ttl": cur.TTL},
				Changes: []provider.PlannedChange{{Action: "delete", Type: "dns.record_set", ProviderRef: t.ref(), Detail: strings.Join(curRecs, ", ")}}}, nil
		}
		// CNAME exclusivity: a name with a CNAME has no other data, and the other way round.
		for _, rs := range z.RRsets {
			if strings.EqualFold(rs.Name, t.name) && rs.Type != t.typ && rs.Type != "RRSIG" && rs.Type != "NSEC" &&
				(t.typ == "CNAME" || rs.Type == "CNAME") {
				return nil, provider.WithCode(provider.Business("%s already has a %s record set; CNAME cannot coexist with other types", t.name, rs.Type), provider.CodeConflict)
			}
		}
		if cur != nil && cur.TTL == t.ttl && slices.Equal(curRecs, t.records) {
			return noop(t.ref(), "dns.record_set"), nil
		}
		pl := &provider.Plan{Exact: true, TargetRef: t.ref(), Facts: map[string]any{"desired": t.records, "ttl": t.ttl}}
		ch := provider.PlannedChange{Action: "create", Type: "dns.record_set", ProviderRef: t.ref(), Detail: strings.Join(t.records, ", ") + fmt.Sprintf(" (ttl %d)", t.ttl)}
		if cur != nil {
			ch.Action = "update"
			ch.Detail = fmt.Sprintf("%s (ttl %d) -> %s", strings.Join(curRecs, ", "), cur.TTL, ch.Detail)
			pl.Facts["current"], pl.Facts["current_ttl"] = curRecs, cur.TTL
			pl.Warnings = append(pl.Warnings, fmt.Sprintf("resolvers may serve the old records for up to %d seconds (the current TTL)", cur.TTL))
		}
		pl.Changes = []provider.PlannedChange{ch}
		return pl, nil
	}
	return nil, provider.Business("unknown operation %q", r.Operation)
}

// Apply re-plans and performs the change.
func (p *Provider) Apply(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.ApplyResult, error) {
	if r.Operation == "dns.import_zone" {
		return p.applyImport(ctx, cn, r)
	}
	pl, err := p.Plan(ctx, cn, r)
	if err != nil {
		return nil, err
	}
	if pl.Noop {
		return &provider.ApplyResult{Applied: false, Output: []string{"already in the desired state"}}, nil
	}
	cl, c, _ := client(cn)
	t, _ := parse(c, r.Operation, r.Params)
	switch r.Operation {
	case "dns.create_zone":
		var ns []string
		for _, n := range provider.StringListParam(r.Params, "nameservers") {
			ns = append(ns, fqdn(n))
		}
		_, err = cl.Do(ctx, "POST", c.base()+"/zones", map[string]any{"name": t.zone, "kind": "Native", "nameservers": ns}, nil)
	case "dns.upsert_rrset":
		recs := make([]record, len(t.records))
		for i, x := range t.records {
			recs[i] = record{Content: x}
		}
		_, err = cl.Do(ctx, "PATCH", c.base()+"/zones/"+url.PathEscape(t.zone), map[string]any{"rrsets": []rrset{{Name: t.name, Type: t.typ, TTL: t.ttl, ChangeType: "REPLACE", Records: recs}}}, nil)
	case "dns.delete_rrset":
		_, err = cl.Do(ctx, "PATCH", c.base()+"/zones/"+url.PathEscape(t.zone), map[string]any{"rrsets": []rrset{{Name: t.name, Type: t.typ, ChangeType: "DELETE", Records: []record{}}}}, nil)
	}
	if err != nil {
		return nil, err
	}
	return &provider.ApplyResult{Applied: true, Output: []string{pl.Changes[0].Action + " " + pl.TargetRef}}, nil
}

// Verify reads the API back and, when configured, asks the server over DNS.
func (p *Provider) Verify(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.VerifyResult, error) {
	if r.Operation == "dns.import_zone" {
		return p.verifyImport(ctx, cn, r)
	}
	cl, c, err := client(cn)
	if err != nil {
		return nil, err
	}
	t, err := parse(c, r.Operation, r.Params)
	if err != nil {
		return nil, err
	}
	z, err := getZone(ctx, cl, c, t.zone)
	if err != nil {
		return nil, err
	}
	var checks []provider.Check
	switch r.Operation {
	case "dns.create_zone":
		checks = append(checks, provider.Check{Name: "zone exists", Passed: z != nil})
		if z != nil && c.dnsAddr != "" {
			ans, rcode, err := query(ctx, c.dnsAddr, t.zone, dnsmessage.TypeNS)
			checks = append(checks, provider.Check{Name: "server answers NS for the zone over DNS", Passed: err == nil && rcode == dnsmessage.RCodeSuccess && len(ans) > 0,
				Detail: dnsDetail(ans, rcode, err)})
		}
	case "dns.upsert_rrset", "dns.delete_rrset":
		var cur *rrset
		if z != nil {
			cur = find(z, t.name, t.typ)
		}
		want := t.records
		if r.Operation == "dns.delete_rrset" {
			want = nil
			checks = append(checks, provider.Check{Name: "record set is gone (API)", Passed: cur == nil})
		} else {
			got := contents(cur)
			checks = append(checks, provider.Check{Name: "record set matches (API)", Passed: cur != nil && cur.TTL == t.ttl && slices.Equal(got, want),
				Detail: strings.Join(got, ", ")})
		}
		if qt, ok := queryable[t.typ]; ok && c.dnsAddr != "" {
			ans, rcode, err := query(ctx, c.dnsAddr, t.name, qt)
			sort.Strings(ans)
			passed := err == nil && slices.Equal(ans, normalize(t.typ, want))
			if err == nil && want == nil {
				passed = len(ans) == 0 && (rcode == dnsmessage.RCodeNameError || rcode == dnsmessage.RCodeSuccess)
			}
			checks = append(checks, provider.Check{Name: "server answers with the records over DNS", Passed: passed, Detail: dnsDetail(ans, rcode, err)})
		}
	default:
		return nil, provider.Business("unknown operation %q", r.Operation)
	}
	out := provider.Verified
	for _, ch := range checks {
		if !ch.Passed {
			out = provider.VerifyFailed
		}
	}
	return &provider.VerifyResult{Outcome: out, Checks: checks}, nil
}

func dnsDetail(ans []string, rcode dnsmessage.RCode, err error) string {
	if err != nil {
		return err.Error()
	}
	return strings.TrimPrefix(rcode.String(), "RCode") + ": " + strings.Join(ans, ", ")
}

// normalize turns API contents into the form query returns.
func normalize(typ string, recs []string) []string {
	out := make([]string, 0, len(recs))
	for _, r := range recs {
		switch typ {
		case "A", "AAAA":
			r = net.ParseIP(r).String()
		case "CNAME", "NS":
			r = fqdn(r)
		case "MX":
			pref, host, _ := strings.Cut(r, " ")
			r = pref + " " + fqdn(host)
		}
		out = append(out, r)
	}
	sort.Strings(out)
	return out
}

// query asks addr one question over UDP and returns the answers of the asked type.
func query(ctx context.Context, addr, name string, qt dnsmessage.Type) ([]string, dnsmessage.RCode, error) {
	n, err := dnsmessage.NewName(name)
	if err != nil {
		return nil, 0, err
	}
	id := uint16(time.Now().UnixNano())
	msg := dnsmessage.Message{Header: dnsmessage.Header{ID: id}, Questions: []dnsmessage.Question{{Name: n, Type: qt, Class: dnsmessage.ClassINET}}}
	b, err := msg.Pack()
	if err != nil {
		return nil, 0, err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	d := net.Dialer{Control: netguard.Control}
	conn, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return nil, 0, err
	}
	defer conn.Close()
	dl, _ := ctx.Deadline()
	_ = conn.SetDeadline(dl)
	if _, err := conn.Write(b); err != nil {
		return nil, 0, err
	}
	buf := make([]byte, 65535)
	k, err := conn.Read(buf)
	if err != nil {
		return nil, 0, fmt.Errorf("no DNS answer from %s: %w", addr, err)
	}
	var resp dnsmessage.Message
	if err := resp.Unpack(buf[:k]); err != nil || resp.ID != id {
		return nil, 0, fmt.Errorf("bad DNS answer from %s", addr)
	}
	var out []string
	for _, a := range resp.Answers {
		if a.Header.Type != qt {
			continue
		}
		switch b := a.Body.(type) {
		case *dnsmessage.AResource:
			out = append(out, net.IP(b.A[:]).String())
		case *dnsmessage.AAAAResource:
			out = append(out, net.IP(b.AAAA[:]).String())
		case *dnsmessage.CNAMEResource:
			out = append(out, strings.ToLower(b.CNAME.String()))
		case *dnsmessage.NSResource:
			out = append(out, strings.ToLower(b.NS.String()))
		case *dnsmessage.MXResource:
			out = append(out, strconv.Itoa(int(b.Pref))+" "+strings.ToLower(b.MX.String()))
		case *dnsmessage.TXTResource:
			out = append(out, `"`+strings.Join(b.TXT, "")+`"`)
		}
	}
	return out, resp.RCode, nil
}
