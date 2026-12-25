package powerdns

import (
	"context"
	"fmt"
	"net/url"
	"slices"
	"sort"
	"strings"

	"github.com/aetherion/aetherion/pkg/provider"
)

// Zone import (CAP-MIG-033): many record sets in one change, planned as a diff against the
// zone, applied in one PATCH and verified through the API and over DNS.

const maxImport = 2000

type importReq struct {
	zone        string
	nameservers []string
	sets        []target
	prune       bool
}

func parseImport(c config, params map[string]any) (*importReq, error) {
	zt, err := parse(c, "dns.create_zone", params)
	if err != nil {
		return nil, err
	}
	in := &importReq{zone: zt.zone, prune: provider.BoolParam(params, "prune", false)}
	for _, n := range provider.StringListParam(params, "nameservers") {
		if !labelRe.MatchString(fqdn(n)) {
			return nil, provider.Business("name server %q is not a domain name", n)
		}
		in.nameservers = append(in.nameservers, fqdn(n))
	}
	raw, _ := params["rrsets"].([]any)
	if len(raw) == 0 || len(raw) > maxImport {
		return nil, provider.Business("rrsets must list 1 to %d record sets", maxImport)
	}
	seen := map[string]bool{}
	for i, x := range raw {
		m, ok := x.(map[string]any)
		if !ok {
			return nil, provider.Business("rrsets[%d] must be an object", i)
		}
		p := map[string]any{"zone": in.zone, "name": m["name"], "type": m["type"], "ttl": m["ttl"], "records": m["records"]}
		t, err := parse(c, "dns.upsert_rrset", p)
		if err != nil {
			return nil, fmt.Errorf("rrsets[%d] (%v %v): %w", i, m["name"], m["type"], err)
		}
		if seen[t.ref()] {
			return nil, provider.Business("rrsets[%d]: %s is listed twice", i, t.ref())
		}
		seen[t.ref()] = true
		in.sets = append(in.sets, t)
	}
	// CNAME exclusivity inside the import itself.
	names := map[string][]string{}
	for _, t := range in.sets {
		names[t.name] = append(names[t.name], t.typ)
	}
	for n, ts := range names {
		if len(ts) > 1 && slices.Contains(ts, "CNAME") {
			return nil, provider.Business("%s has a CNAME and other record sets", n)
		}
	}
	return in, nil
}

type importDiff struct {
	create, update []target
	delete         []rrset
	unchanged      int
}

func diffImport(z *zone, in *importReq) importDiff {
	var d importDiff
	want := map[string]bool{}
	for _, t := range in.sets {
		want[t.ref()] = true
		var cur *rrset
		if z != nil {
			cur = find(z, t.name, t.typ)
		}
		switch {
		case cur == nil:
			d.create = append(d.create, t)
		case cur.TTL == t.ttl && slices.Equal(contents(cur), t.records):
			d.unchanged++
		default:
			d.update = append(d.update, t)
		}
	}
	if in.prune && z != nil {
		for _, rs := range z.RRsets {
			if !slices.Contains(managed, rs.Type) || (rs.Type == "NS" && strings.EqualFold(rs.Name, in.zone)) {
				continue
			}
			if !want["dns:"+strings.ToLower(rs.Name)+"/"+rs.Type] {
				d.delete = append(d.delete, rs)
			}
		}
	}
	return d
}

func (p *Provider) planImport(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.Plan, *importReq, *zone, error) {
	cl, c, err := client(cn)
	if err != nil {
		return nil, nil, nil, err
	}
	in, err := parseImport(c, r.Params)
	if err != nil {
		return nil, nil, nil, err
	}
	z, err := getZone(ctx, cl, c, in.zone)
	if err != nil {
		return nil, nil, nil, err
	}
	ref := "dns:" + in.zone
	pl := &provider.Plan{Exact: true, TargetRef: ref, Facts: map[string]any{}}
	if z == nil {
		if len(in.nameservers) == 0 {
			return nil, nil, nil, provider.Business("zone %s does not exist: nameservers are needed to create it", in.zone)
		}
		pl.Changes = append(pl.Changes, provider.PlannedChange{Action: "create", Type: "dns.zone", ProviderRef: ref, Detail: "native zone, name servers " + strings.Join(in.nameservers, ", ")})
	} else {
		for _, rs := range z.RRsets {
			if rs.Type == "CNAME" {
				for _, t := range in.sets {
					if strings.EqualFold(rs.Name, t.name) && t.typ != "CNAME" {
						return nil, nil, nil, provider.WithCode(provider.Business("%s already has a CNAME; it cannot also have %s", t.name, t.typ), provider.CodeConflict)
					}
				}
			}
		}
	}
	d := diffImport(z, in)
	for _, t := range d.create {
		pl.Changes = append(pl.Changes, provider.PlannedChange{Action: "create", Type: "dns.record_set", ProviderRef: t.ref(), Detail: strings.Join(t.records, ", ") + fmt.Sprintf(" (ttl %d)", t.ttl)})
	}
	maxTTL := 0
	for _, t := range d.update {
		cur := find(z, t.name, t.typ)
		maxTTL = max(maxTTL, cur.TTL)
		pl.Changes = append(pl.Changes, provider.PlannedChange{Action: "update", Type: "dns.record_set", ProviderRef: t.ref(),
			Detail: fmt.Sprintf("%s (ttl %d) -> %s (ttl %d)", strings.Join(contents(cur), ", "), cur.TTL, strings.Join(t.records, ", "), t.ttl)})
	}
	for _, rs := range d.delete {
		pl.Changes = append(pl.Changes, provider.PlannedChange{Action: "delete", Type: "dns.record_set", ProviderRef: "dns:" + strings.ToLower(rs.Name) + "/" + rs.Type, Detail: strings.Join(contents(&rs), ", ")})
	}
	pl.Facts["create"], pl.Facts["update"], pl.Facts["delete"], pl.Facts["unchanged"] = len(d.create), len(d.update), len(d.delete), d.unchanged
	if maxTTL > 0 {
		pl.Warnings = append(pl.Warnings, fmt.Sprintf("resolvers may serve the old records for up to %d seconds (the longest current TTL)", maxTTL))
	}
	if len(pl.Changes) == 0 {
		pl.Noop = true
		pl.Changes = []provider.PlannedChange{{Action: "noop", Type: "dns.zone", ProviderRef: ref, Detail: fmt.Sprintf("%d record sets already match", d.unchanged)}}
	}
	return pl, in, z, nil
}

func (p *Provider) applyImport(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.ApplyResult, error) {
	pl, in, z, err := p.planImport(ctx, cn, r)
	if err != nil {
		return nil, err
	}
	if pl.Noop {
		return &provider.ApplyResult{Applied: false, Output: []string{"already in the desired state"}}, nil
	}
	cl, c, _ := client(cn)
	if z == nil {
		if _, err := cl.Do(ctx, "POST", c.base()+"/zones", map[string]any{"name": in.zone, "kind": "Native", "nameservers": in.nameservers}, nil); err != nil {
			return nil, err
		}
	}
	d := diffImport(z, in)
	var sets []rrset
	for _, t := range append(d.create, d.update...) {
		recs := make([]record, len(t.records))
		for i, x := range t.records {
			recs[i] = record{Content: x}
		}
		sets = append(sets, rrset{Name: t.name, Type: t.typ, TTL: t.ttl, ChangeType: "REPLACE", Records: recs})
	}
	for _, rs := range d.delete {
		sets = append(sets, rrset{Name: rs.Name, Type: rs.Type, ChangeType: "DELETE", Records: []record{}})
	}
	if len(sets) > 0 {
		if _, err := cl.Do(ctx, "PATCH", c.base()+"/zones/"+url.PathEscape(in.zone), map[string]any{"rrsets": sets}, nil); err != nil {
			return nil, err
		}
	}
	return &provider.ApplyResult{Applied: true, Output: []string{fmt.Sprintf("created %d, updated %d, deleted %d record sets in %s", len(d.create), len(d.update), len(d.delete), in.zone)}}, nil
}

func (p *Provider) verifyImport(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.VerifyResult, error) {
	cl, c, err := client(cn)
	if err != nil {
		return nil, err
	}
	in, err := parseImport(c, r.Params)
	if err != nil {
		return nil, err
	}
	z, err := getZone(ctx, cl, c, in.zone)
	if err != nil {
		return nil, err
	}
	if z == nil {
		return &provider.VerifyResult{Outcome: provider.VerifyFailed, Checks: []provider.Check{{Name: "zone exists", Passed: false}}}, nil
	}
	var apiBad, dnsBad []string
	dnsChecked := 0
	for _, t := range in.sets {
		cur := find(z, t.name, t.typ)
		if cur == nil || cur.TTL != t.ttl || !slices.Equal(contents(cur), t.records) {
			apiBad = append(apiBad, t.ref())
			continue
		}
		if qt, ok := queryable[t.typ]; ok && c.dnsAddr != "" {
			dnsChecked++
			ans, _, err := query(ctx, c.dnsAddr, t.name, qt)
			sort.Strings(ans)
			if err != nil || !slices.Equal(ans, normalize(t.typ, t.records)) {
				dnsBad = append(dnsBad, t.ref())
			}
		}
	}
	gone := 0
	if in.prune {
		gone = len(diffImport(z, in).delete)
	}
	checks := []provider.Check{{Name: "every record set matches (API)", Passed: len(apiBad) == 0, Detail: detailList(len(in.sets), apiBad)}}
	if in.prune {
		checks = append(checks, provider.Check{Name: "no unlisted record sets remain (prune)", Passed: gone == 0, Detail: fmt.Sprintf("%d remaining", gone)})
	}
	if c.dnsAddr != "" {
		checks = append(checks, provider.Check{Name: "server answers with the records over DNS", Passed: len(dnsBad) == 0, Detail: detailList(dnsChecked, dnsBad)})
	}
	out := provider.Verified
	for _, ch := range checks {
		if !ch.Passed {
			out = provider.VerifyFailed
		}
	}
	return &provider.VerifyResult{Outcome: out, Checks: checks}, nil
}

func detailList(total int, bad []string) string {
	if len(bad) == 0 {
		return fmt.Sprintf("%d of %d match", total, total)
	}
	if len(bad) > 10 {
		bad = append(bad[:10:10], "...")
	}
	return fmt.Sprintf("%d of %d differ: %s", len(bad), total, strings.Join(bad, ", "))
}

// ExportZone reads a zone through the API (CAP-MIG-033). Any zone on the server can be read,
// not only the connection's managed zones: reading changes nothing.
func (p *Provider) ExportZone(ctx context.Context, cn provider.Connection, name string) (*provider.ZoneExport, error) {
	cl, c, err := client(cn)
	if err != nil {
		return nil, err
	}
	name = fqdn(name)
	if !labelRe.MatchString(name) {
		return nil, provider.Business("zone %q is not a domain name", name)
	}
	z, err := getZone(ctx, cl, c, name)
	if err != nil {
		return nil, err
	}
	if z == nil {
		return nil, provider.WithCode(provider.Business("zone %s does not exist", name), provider.CodeNotFound)
	}
	ex := &provider.ZoneExport{Zone: name, Source: "powerdns api", Serial: uint32(z.Serial), Skipped: map[string]int{}}
	for _, rs := range z.RRsets {
		if !slices.Contains(managed, rs.Type) && rs.Type != "SOA" {
			ex.Skipped[rs.Type] += len(rs.Records)
			continue
		}
		if rs.Type == "SOA" {
			ex.Skipped["SOA"]++
			continue
		}
		recs := contents(&rs)
		if len(recs) == 0 {
			continue
		}
		ex.RRSets = append(ex.RRSets, provider.ZoneRRSet{Name: strings.ToLower(rs.Name), Type: rs.Type, TTL: rs.TTL, Records: recs})
	}
	sort.Slice(ex.RRSets, func(i, j int) bool {
		if ex.RRSets[i].Name != ex.RRSets[j].Name {
			return ex.RRSets[i].Name < ex.RRSets[j].Name
		}
		return ex.RRSets[i].Type < ex.RRSets[j].Type
	})
	return ex, nil
}
