package dnsxfr

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

func TestConfig(t *testing.T) {
	p := New()
	if err := p.ValidateConfig(map[string]any{"address": "ns1", "zones": []any{"a.test"}}); err == nil {
		t.Fatal("address without port accepted")
	}
	if err := p.ValidateConfig(map[string]any{"address": "127.0.0.1:53"}); err == nil {
		t.Fatal("no zones accepted")
	}
	if _, err := p.Plan(context.Background(), provider.Connection{}, provider.ChangeRequest{}); err == nil {
		t.Fatal("read-only provider planned a change")
	}
}

// SeedZone creates a zone with every exported type on a PowerDNS server (test helper).
func seedZone(t *testing.T, api, key, zone string) {
	t.Helper()
	do := func(method, path string, body any) {
		b, _ := json.Marshal(body)
		req, _ := http.NewRequest(method, api+"/api/v1/servers/localhost"+path, bytes.NewReader(b))
		req.Header.Set("X-API-Key", key)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode >= 300 && !(method == "DELETE" && res.StatusCode == 404) {
			t.Fatalf("%s %s: %d", method, path, res.StatusCode)
		}
	}
	do("DELETE", "/zones/"+zone, nil)
	do("POST", "/zones", map[string]any{"name": zone, "kind": "Native", "nameservers": []string{"ns1." + zone}})
	rr := func(name, typ string, ttl int, recs ...string) map[string]any {
		var rs []map[string]any
		for _, r := range recs {
			rs = append(rs, map[string]any{"content": r, "disabled": false})
		}
		return map[string]any{"name": name, "type": typ, "ttl": ttl, "changetype": "REPLACE", "records": rs}
	}
	do("PATCH", "/zones/"+zone, map[string]any{"rrsets": []any{
		rr(zone, "A", 300, "10.0.0.10"),
		rr(zone, "MX", 3600, "10 mail."+zone),
		rr(zone, "TXT", 300, `"v=spf1 -all"`),
		rr(zone, "CAA", 3600, `0 issue "ca.example.test"`),
		rr("ns1."+zone, "A", 300, "10.0.0.2"),
		rr("www."+zone, "CNAME", 300, zone),
		rr("api."+zone, "A", 60, "10.0.0.10", "10.0.0.11"),
		rr("api."+zone, "AAAA", 60, "fd00::10"),
		rr("mail."+zone, "A", 300, "10.0.0.25"),
		rr("_sip._tcp."+zone, "SRV", 300, "10 5 5060 api."+zone),
		rr("dev."+zone, "NS", 300, "ns.dev."+zone),
		rr("ns.dev."+zone, "A", 300, "10.0.9.1"),
		rr("10."+zone, "PTR", 300, "api."+zone),
	}})
}

func TestLiveAXFR(t *testing.T) {
	addr := providertest.Env(t, "AETHER_TEST_PDNS_SRC_DNS", "scripts/test-targets.sh dns-source")
	api := providertest.Env(t, "AETHER_TEST_PDNS_SRC", "scripts/test-targets.sh dns-source")
	key := providertest.Env(t, "AETHER_TEST_PDNS_SRC_KEY", "scripts/test-targets.sh dns-source")
	zone := fmt.Sprintf("x%d.example.test.", time.Now().UnixNano()%1e6)
	seedZone(t, api, key, zone)
	p := New()
	cn := provider.Connection{ID: "src", Config: map[string]any{"address": addr, "zones": []any{zone}}}
	if err := p.Health(context.Background(), cn); err != nil {
		t.Fatal(err)
	}
	ex, err := p.ExportZone(context.Background(), cn, zone)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, rs := range ex.RRSets {
		got[strings.TrimSuffix(rs.Name, zone)+" "+rs.Type] = fmt.Sprintf("%d %s", rs.TTL, strings.Join(rs.Records, ","))
	}
	want := map[string]string{
		" A": "300 10.0.0.10", " MX": "3600 10 mail." + zone, " TXT": `300 "v=spf1 -all"`, " CAA": `3600 0 issue "ca.example.test"`,
		" NS": "3600 ns1." + zone, "www. CNAME": "300 " + zone, "api. A": "60 10.0.0.10,10.0.0.11", "api. AAAA": "60 fd00::10",
		"_sip._tcp. SRV": "300 10 5 5060 api." + zone, "dev. NS": "300 ns.dev." + zone, "10. PTR": "300 api." + zone,
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%q: got %q, want %q", k, got[k], v)
		}
	}
	if ex.Serial == 0 || ex.Skipped["SOA"] != 1 || !strings.HasPrefix(ex.Source, "axfr ") {
		t.Fatalf("export: serial %d skipped %v source %s", ex.Serial, ex.Skipped, ex.Source)
	}
	// A zone the connection does not name is refused before anything is sent.
	if _, err := p.ExportZone(context.Background(), cn, "other.test"); err == nil {
		t.Fatal("unlisted zone transferred")
	}
	obs, err := p.Discover(context.Background(), cn)
	if err != nil || !slices.ContainsFunc(obs.Entities, func(e provider.EntityObservation) bool { return e.Type == "dns.zone" && e.Name == zone }) {
		t.Fatalf("discover: %v %v", obs, err)
	}
}
