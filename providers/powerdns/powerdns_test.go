package powerdns

import (
	"context"
	"testing"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

func TestConfig(t *testing.T) {
	p := New()
	providertest.Describe(t, p)
	for _, c := range []map[string]any{{"url": "https://x"}, {"url": "https://x", "zones": []any{"bad zone"}}, {"url": "https://x", "zones": []any{"a.test"}, "dns_address": "nope"},
		{"url": "http://x", "zones": []any{"a.test"}}} {
		if p.ValidateConfig(c) == nil {
			t.Errorf("%v accepted", c)
		}
	}
	_, c, _ := parseConfig(map[string]any{"url": "https://x", "zones": []any{"a.test"}})
	for _, params := range []map[string]any{
		{"zone": "b.test", "name": "x.b.test", "type": "A", "ttl": 60, "records": []any{"192.0.2.1"}},
		{"zone": "a.test", "name": "x.b.test", "type": "A", "ttl": 60, "records": []any{"192.0.2.1"}},
		{"zone": "a.test", "name": "x.a.test", "type": "SOA", "ttl": 60, "records": []any{"x"}},
		{"zone": "a.test", "name": "a.test", "type": "NS", "ttl": 60, "records": []any{"ns.a.test."}},
		{"zone": "a.test", "name": "x.a.test", "type": "A", "ttl": 5, "records": []any{"192.0.2.1"}},
		{"zone": "a.test", "name": "x.a.test", "type": "A", "ttl": 60, "records": []any{"2001:db8::1"}},
		{"zone": "a.test", "name": "x.a.test", "type": "CNAME", "ttl": 60, "records": []any{"a.test.", "b.test."}},
		{"zone": "a.test", "name": "x.a.test", "type": "MX", "ttl": 60, "records": []any{"mail.a.test."}},
		{"zone": "a.test", "name": "x.a.test", "type": "TXT", "ttl": 60, "records": []any{"unquoted"}},
	} {
		if _, err := parse(c, "dns.upsert_rrset", params); err == nil {
			t.Errorf("%v accepted", params)
		}
	}
}

func TestLivePowerDNS(t *testing.T) {
	u := providertest.Env(t, "AETHER_TEST_PDNS", "scripts/test-targets.sh dns")
	conn := provider.Connection{ID: "pdns", Secret: providertest.Env(t, "AETHER_TEST_PDNS_KEY", "scripts/test-targets.sh dns"),
		Config: map[string]any{"url": u, "allow_http": true, "zones": []any{"aeth-test.example"}, "dns_address": providertest.Env(t, "AETHER_TEST_PDNS_DNS", "scripts/test-targets.sh dns")}}
	p := New()
	ctx := context.Background()
	if err := p.Health(ctx, conn); err != nil {
		t.Fatal(err)
	}
	bad := conn
	bad.Secret = "wrong"
	if err := p.Health(ctx, bad); err == nil || provider.Normalize(err).Code != provider.CodeAuth {
		t.Fatalf("wrong key: %v", err)
	}
	zone := map[string]any{"zone": "aeth-test.example", "nameservers": []any{"ns1.aeth-test.example."}}
	providertest.Cycle(t, p, conn, "dns.create_zone", zone, provider.Verified)
	if pl := providertest.Plan(t, p, conn, "dns.create_zone", zone); !pl.Noop {
		t.Fatal("zone plan not noop")
	}
	www := map[string]any{"zone": "aeth-test.example", "name": "www.aeth-test.example", "type": "A", "ttl": 300, "records": []any{"192.0.2.10", "192.0.2.11"}}
	pl, _ := providertest.Cycle(t, p, conn, "dns.upsert_rrset", www, provider.Verified)
	if pl.Changes[0].Action != "create" {
		t.Fatalf("plan %+v", pl.Changes)
	}
	if pl := providertest.Plan(t, p, conn, "dns.upsert_rrset", www); !pl.Noop {
		t.Fatal("same records not noop")
	}
	www["records"] = []any{"192.0.2.12"}
	pl, _ = providertest.Cycle(t, p, conn, "dns.upsert_rrset", www, provider.Verified)
	if pl.Changes[0].Action != "update" || pl.Facts["current_ttl"] != 300 || len(pl.Warnings) == 0 {
		t.Fatalf("update plan %+v %v", pl.Changes, pl.Warnings)
	}
	for _, rr := range []map[string]any{
		{"zone": "aeth-test.example", "name": "aeth-test.example", "type": "MX", "ttl": 3600, "records": []any{"10 mail.aeth-test.example."}},
		{"zone": "aeth-test.example", "name": "_x.aeth-test.example", "type": "TXT", "ttl": 60, "records": []any{`"v=aeth1 hello"`}},
		{"zone": "aeth-test.example", "name": "app.aeth-test.example", "type": "CNAME", "ttl": 60, "records": []any{"www.aeth-test.example."}},
		{"zone": "aeth-test.example", "name": "v6.aeth-test.example", "type": "AAAA", "ttl": 60, "records": []any{"2001:db8::1"}},
	} {
		providertest.Cycle(t, p, conn, "dns.upsert_rrset", rr, provider.Verified)
	}
	// CNAME exclusivity is enforced before the API sees it.
	providertest.Refused(t, p, conn, "dns.upsert_rrset", map[string]any{"zone": "aeth-test.example", "name": "app.aeth-test.example", "type": "A", "ttl": 60, "records": []any{"192.0.2.1"}})
	// Out-of-scope zone.
	providertest.Refused(t, p, conn, "dns.upsert_rrset", map[string]any{"zone": "other.example", "name": "x.other.example", "type": "A", "ttl": 60, "records": []any{"192.0.2.1"}})

	if _, n := providertest.Discover(t, p, conn); n["dns.zone"] != 1 || n["dns.record_set"] < 6 {
		t.Fatalf("discovered %v", n)
	}
	del := map[string]any{"zone": "aeth-test.example", "name": "www.aeth-test.example", "type": "A"}
	pl, _ = providertest.Cycle(t, p, conn, "dns.delete_rrset", del, provider.Verified)
	if pl.Changes[0].Detail != "192.0.2.12" {
		t.Fatalf("delete plan %+v", pl.Changes)
	}
	// The CNAME now points at nothing, but that is the operator's call; verify an upsert against drift.
	www["records"] = []any{"192.0.2.99"}
	if vr, err := p.Verify(ctx, conn, provider.ChangeRequest{Operation: "dns.upsert_rrset", Params: www}); err != nil || vr.Outcome != provider.VerifyFailed {
		t.Fatalf("missing record verified: %+v %v", vr, err)
	}
}
