package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestDNSMigration moves a zone from one DNS server (read by zone transfer) to PowerDNS,
// rewriting endpoint addresses, and issues certificates for the migrated names (CAP-MIG-033).
func TestDNSMigration(t *testing.T) {
	srcDNS, srcAPI, srcKey := os.Getenv("AETHER_TEST_PDNS_SRC_DNS"), os.Getenv("AETHER_TEST_PDNS_SRC"), os.Getenv("AETHER_TEST_PDNS_SRC_KEY")
	dstAPI, dstKey, dstDNS := os.Getenv("AETHER_TEST_PDNS"), os.Getenv("AETHER_TEST_PDNS_KEY"), os.Getenv("AETHER_TEST_PDNS_DNS")
	vault := os.Getenv("AETHER_TEST_TRANSIT")
	if srcDNS == "" || dstAPI == "" || vault == "" {
		t.Skip("needs scripts/test-targets.sh dns (with dns-source) and kms")
	}
	zone := fmt.Sprintf("mig%d.example.test.", time.Now().UnixNano()%1e6)
	pdns := func(api, key, method, path string, body any) {
		t.Helper()
		b, _ := json.Marshal(body)
		req, _ := http.NewRequest(method, api+"/api/v1/servers/localhost"+path, bytes.NewReader(b))
		req.Header.Set("X-API-Key", key)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode >= 300 && method != "DELETE" {
			t.Fatalf("%s %s: %d", method, path, res.StatusCode)
		}
	}
	rr := func(name, typ string, ttl int, recs ...string) map[string]any {
		var rs []map[string]any
		for _, r := range recs {
			rs = append(rs, map[string]any{"content": r, "disabled": false})
		}
		return map[string]any{"name": name, "type": typ, "ttl": ttl, "changetype": "REPLACE", "records": rs}
	}
	pdns(srcAPI, srcKey, "POST", "/zones", map[string]any{"name": zone, "kind": "Native", "nameservers": []string{"ns1.olddns.example.test."}})
	pdns(srcAPI, srcKey, "PATCH", "/zones/"+zone, map[string]any{"rrsets": []any{
		rr(zone, "A", 300, "10.0.0.10"),
		rr(zone, "MX", 3600, "10 mail.legacy.example.test."),
		rr(zone, "TXT", 300, `"v=spf1 -all"`),
		rr("www."+zone, "CNAME", 300, zone),
		rr("api."+zone, "A", 600, "10.0.0.10", "10.0.0.11"),
		rr("api."+zone, "AAAA", 600, "fd00::10"),
		rr("_https._tcp."+zone, "SRV", 300, "10 5 443 api."+zone),
	}})
	t.Cleanup(func() {
		pdns(srcAPI, srcKey, "DELETE", "/zones/"+zone, nil)
		pdns(dstAPI, dstKey, "DELETE", "/zones/"+zone, nil)
	})

	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	org := "acme"
	o := "/api/v1/orgs/" + org
	m := func(v any) map[string]any { return v.(map[string]any) }
	connect := func(name, prov, secret string, cfg map[string]any) string {
		body := map[string]any{"name": name, "provider": prov, "config": cfg, "discover": true}
		if secret != "" {
			body["secret_ref"] = e.do("POST", o+"/secrets", tok, map[string]any{"name": name + "-secret", "value": secret}, 201)["ref"].(string)
		}
		id := m(e.do("POST", o+"/connections", tok, body, 201)["connection"])["id"].(string)
		e.drive(func() bool {
			c := m(e.do("GET", o+"/connections/"+id, tok, nil, 200)["connection"])
			if c["status"] == "error" {
				t.Fatalf("%s connection: %v", name, c)
			}
			return c["status"] == "connected"
		})
		return id
	}
	xfr := connect("old-dns", "dnsxfr", "", map[string]any{"address": srcDNS, "zones": []any{zone}})
	oldAPI := connect("old-dns-api", "powerdns", srcKey, map[string]any{"url": srcAPI, "allow_http": true, "zones": []any{zone}})
	target := connect("new-dns", "powerdns", dstKey, map[string]any{"url": dstAPI, "allow_http": true, "zones": []any{zone}, "dns_address": dstDNS})
	pki := connect("pki", "vaultpki", os.Getenv("AETHER_TEST_TRANSIT_TOKEN"), map[string]any{"url": vault, "allow_http": true})
	e.do("POST", o+"/members", tok, map[string]any{"email": "appr-dns@example.test", "display_name": "Approver", "role": "admin", "password": "long-enough-password"}, 201)
	appr := e.login("appr-dns@example.test", "long-enough-password")

	rewrites := map[string]any{"10.0.0.10": "10.1.0.10", "10.0.0.11": "10.1.0.11", "fd00::10": "fd01::10",
		"mail.legacy.example.test": "mail.new.example.test", "10.9.9.9": "10.8.8.8"}
	base := map[string]any{"source_connection_id": xfr, "target_connection_id": target, "zone": zone, "rewrites": rewrites}
	with := func(kv ...any) map[string]any {
		out := map[string]any{}
		for k, v := range base {
			out[k] = v
		}
		for i := 0; i < len(kv); i += 2 {
			out[kv[i].(string)] = kv[i+1]
		}
		return out
	}
	e.do("POST", o+"/dns-migrations", tok, with("name", "bad", "target_connection_id", xfr), 400)                                       // a transfer source cannot import
	e.do("POST", o+"/dns-migrations", tok, with("name", "bad", "rewrites", map[string]any{"10.0.0.10": "fd00::1"}), 400)                // family mismatch
	e.do("POST", o+"/dns-migrations", tok, with("name", "bad", "certificates", map[string]any{"connection_id": pki, "role": "services", // name outside the zone
		"store_prefix": "migrated", "names": []any{"shop.example.test"}}), 400)

	wait := func(id string, want ...string) map[string]any {
		t.Helper()
		var got map[string]any
		e.drive(func() bool {
			got = e.do("GET", o+"/dns-migrations/"+id, tok, nil, 200)
			return slices.Contains(want, got["status"].(string)) || got["status"] == "failed"
		})
		if !slices.Contains(want, got["status"].(string)) {
			t.Fatalf("migration %s: %v (want %v)", id, got["status"], want)
		}
		return got
	}
	// ---- dry run, reading the old server through its API ----
	dry := wait(e.do("POST", o+"/dns-migrations", tok, with("name", "dns-dry", "source_connection_id", oldAPI, "dry_run", true), 202)["id"].(string), "planned")
	rep := m(dry["report"])
	if rep["rrsets"].(float64) != 7 || rep["source"] != "powerdns api" || fmt.Sprint(rep["unused_rewrites"]) != "[10.9.9.9]" ||
		m(rep["skipped"])["NS (apex)"].(float64) != 1 || dry["import_change_id"] != nil {
		t.Fatalf("dry run report: %v", rep)
	}
	if rw := fmt.Sprint(rep["rewritten"]); !strings.Contains(rw, "10.1.0.11") || !strings.Contains(rw, "10 mail.new.example.test.") || !strings.Contains(rw, "fd01::10") {
		t.Fatalf("rewrites: %s", rw)
	}

	// ---- the migration: zone transfer, one import change, then certificates ----
	certs := map[string]any{"connection_id": pki, "role": "services", "store_prefix": fmt.Sprintf("migrated/%d", time.Now().UnixNano()%1e9), "ttl": "72h",
		"names": []any{"api." + zone, "www." + zone}}
	mig := e.do("POST", o+"/dns-migrations", tok, with("name", "dns-move", "ttl", 120, "nameservers", []any{"ns1.newdns.example.test"}, "certificates", certs), 202)
	id := mig["id"].(string)
	e.do("POST", o+"/dns-migrations", tok, with("name", "dns-move-2"), 409) // the zone is already being migrated to this target
	got := wait(id, "importing")
	rep = m(got["report"])
	if !strings.HasPrefix(rep["source"].(string), "axfr ") || rep["rrsets"].(float64) != 7 {
		t.Fatalf("transfer report: %v", rep)
	}
	imp := got["import_change_id"].(string)
	c := e.waitTerminal(tok, org, imp)
	if c["status"] != "awaiting_approval" || c["origin"] != "migration" {
		t.Fatalf("import change in production must wait for approval: %v %v", c["status"], c["origin"])
	}
	if pl := fmt.Sprint(c["plan"]); !strings.Contains(pl, "dns.zone") || !strings.Contains(pl, "api."+zone+"/A") {
		t.Fatalf("plan: %s", pl)
	}
	e.do("POST", o+"/changes/"+imp+"/approve", appr, map[string]any{"comment": "cutover window"}, 200)
	if c = e.waitTerminal(tok, org, imp); c["status"] != "succeeded" {
		t.Fatalf("import: %v %v", c["status"], c["verification"])
	}
	if v := fmt.Sprint(c["verification"]); !strings.Contains(v, "over DNS") {
		t.Fatalf("verification did not ask the server over DNS: %s", v)
	}
	got = wait(id, "certifying", "completed")
	ids := got["certificate_change_ids"].([]any)
	if len(ids) != 2 {
		t.Fatalf("certificate changes: %v", got)
	}
	for _, cid := range ids {
		cc := e.waitTerminal(tok, org, cid.(string))
		if cc["status"] == "awaiting_approval" {
			e.do("POST", o+"/changes/"+cid.(string)+"/approve", appr, map[string]any{"comment": "ok"}, 200)
			cc = e.waitTerminal(tok, org, cid.(string))
		}
		if cc["status"] != "succeeded" {
			t.Fatalf("certificate: %v %v", cc["status"], cc["verification"])
		}
	}
	done := wait(id, "completed")
	if done["evidence_id"] == nil {
		t.Fatal("no evidence")
	}

	// The new server answers with the rewritten endpoints.
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "udp", dstDNS)
	}}
	addrs, err := r.LookupHost(context.Background(), "api."+zone)
	slices.Sort(addrs)
	if err != nil || fmt.Sprint(addrs) != "[10.1.0.10 10.1.0.11 fd01::10]" {
		t.Fatalf("api answers %v %v", addrs, err)
	}
	mx, err := r.LookupMX(context.Background(), zone)
	if err != nil || len(mx) != 1 || mx[0].Host != "mail.new.example.test." {
		t.Fatalf("mx %v %v", mx, err)
	}
	_, srv, err := r.LookupSRV(context.Background(), "https", "tcp", zone)
	if err != nil || len(srv) != 1 || srv[0].Port != 443 || srv[0].Target != "api."+zone {
		t.Fatalf("srv %v %v", srv, err)
	}
	// The old server still serves the old addresses: nothing was changed there.
	old := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "udp", srcDNS)
	}}
	if a, _ := old.LookupHost(context.Background(), "api."+zone); !slices.Contains(a, "10.0.0.10") {
		t.Fatalf("source changed: %v", a)
	}

	// A second run finds nothing to change: the import is idempotent.
	again := wait(e.do("POST", o+"/dns-migrations", tok, with("name", "dns-move-again", "ttl", 120), 202)["id"].(string), "importing", "completed")
	c2 := e.waitTerminal(tok, org, again["import_change_id"].(string))
	if c2["status"] == "awaiting_approval" {
		e.do("POST", o+"/changes/"+c2["id"].(string)+"/approve", appr, map[string]any{"comment": "ok"}, 200)
		c2 = e.waitTerminal(tok, org, c2["id"].(string))
	}
	if c2["status"] != "succeeded" || !strings.Contains(fmt.Sprint(c2["plan"]), "noop") {
		t.Fatalf("second import: %v %v", c2["status"], c2["plan"])
	}
	if n := len(e.do("GET", o+"/dns-migrations", tok, nil, 200)["items"].([]any)); n != 3 {
		t.Fatalf("listed %d migrations", n)
	}
}
