package api_test

// End-to-end test for environment quotas: admin-only configuration, per-type and org-wide limits
// on live environments, environments per owner, resources and TTL, enforced on create, extend and
// upgrade, with usage reporting and release on teardown.

import (
	"fmt"
	"io/fs"
	"strings"
	"testing"

	"github.com/aetherion/aetherion/blueprints/examples"
)

func TestEnvironmentQuotas(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	sim := e.do("POST", o+"/connections", tok, map[string]any{"name": "sim", "provider": "simulated"}, 201)["connection"].(map[string]any)["id"].(string)
	src, _ := fs.ReadFile(examples.FS, "checkout-load-test.yaml")
	bp := e.do("POST", o+"/blueprints", tok, map[string]any{"source": string(src)}, 201)["id"].(string)
	e.do("POST", o+"/blueprints/"+bp+"/publish", tok, nil, 200)

	e.do("POST", o+"/members", tok, map[string]any{"email": "dev3@example.test", "display_name": "Dev", "role": "developer", "password": "dev-long-password"}, 201)
	dtok := e.login("dev3@example.test", "dev-long-password")
	e.do("POST", o+"/environment-quotas", dtok, map[string]any{"max_environments": 1}, 403)
	e.do("POST", o+"/environment-quotas", tok, map[string]any{"description": "no limits"}, 400)
	e.do("POST", o+"/environment-quotas", tok, map[string]any{"env_type": "galactic", "max_environments": 1}, 400)
	e.do("POST", o+"/environment-quotas", tok, map[string]any{"max_environments": 2, "description": "org"}, 201)
	perf := e.do("POST", o+"/environment-quotas", tok, map[string]any{"env_type": "performance", "max_per_owner": 1, "max_ttl_hours": 4, "max_resources": 2}, 201)
	e.do("POST", o+"/environment-quotas", tok, map[string]any{"max_resources": 10}, 409)

	create := func(name, typ string, ttl int, want int) map[string]any {
		body := map[string]any{"name": name, "type": typ, "blueprint_id": bp, "bindings": map[string]any{"platform": sim}}
		if ttl > 0 {
			body["ttl_hours"] = ttl
		}
		return e.do("POST", o+"/environments", tok, body, want)
	}
	expect := func(r map[string]any, s string) {
		t.Helper()
		if !strings.Contains(fmt.Sprint(r), s) {
			t.Fatalf("expected %q in %v", s, r)
		}
	}
	expect(create("perf-a", "performance", 6, 400), "exceeds the quota for performance")
	expect(create("perf-a", "performance", 0, 400), "exceeds the quota") // blueprint default is 8h
	pa := create("perf-a", "performance", 2, 201)["id"].(string)
	expect(create("perf-b", "performance", 2, 409), "per owner")
	ta := create("test-a", "test", 2, 201)["id"].(string)
	expect(create("stg-a", "staging", 2, 409), "allows 2 live environments")

	getEnv := func(id string) map[string]any { return e.do("GET", o+"/environments/"+id, tok, nil, 200) }
	e.drive(func() bool { return getEnv(pa)["status"] == "ready" && getEnv(ta)["status"] == "ready" })
	expect(e.do("POST", o+"/environments/"+pa+"/extend", tok, map[string]any{"ttl_hours": 6}, 400), "quota")
	e.do("POST", o+"/environments/"+pa+"/extend", tok, map[string]any{"ttl_hours": 3}, 200)

	// Upgrades count the target revision's resources: a 3-resource version does not fit max_resources 2.
	v2 := strings.Replace(string(src), "version: 1.0.0", "version: 1.1.0", 1) + `  - id: search
    binding: platform
    operation: simulated.scale_deployment
    params: {deployment: search, replicas: "${inputs.replicas}"}
`
	bp2 := e.do("POST", o+"/blueprints", tok, map[string]any{"source": v2}, 201)["id"].(string)
	e.do("POST", o+"/blueprints/"+bp2+"/publish", tok, nil, 200)
	expect(e.do("POST", o+"/environments/"+pa+"/upgrade", tok, map[string]any{"version": "1.1.0", "dry_run": true}, 409), "allows 2 resources")

	qs := e.do("GET", o+"/environment-quotas", tok, nil, 200)["items"].([]any)
	if len(qs) != 2 {
		t.Fatalf("quotas: %v", qs)
	}
	org, pq := qs[0].(map[string]any), qs[1].(map[string]any)
	if org["usage"].(map[string]any)["environments"].(float64) != 2 || pq["usage"].(map[string]any)["environments"].(float64) != 1 ||
		pq["usage"].(map[string]any)["resources"].(float64) != 2 || pq["env_type"] != "performance" {
		t.Fatalf("usage: %v", qs)
	}

	// Torn-down environments release their quota.
	e.do("POST", o+"/environments/"+ta+"/teardown", tok, nil, 200)
	e.drive(func() bool { return getEnv(ta)["status"] == "torn_down" })
	create("stg-a", "staging", 2, 201)

	// Removing a quota lifts its limits, and is audited.
	e.do("DELETE", o+"/environment-quotas/"+perf["id"].(string), tok, nil, 204)
	e.do("POST", o+"/environments/"+pa+"/upgrade", tok, map[string]any{"version": "1.1.0", "dry_run": true}, 200)
	if a := e.do("GET", o+"/audit?action=environment_quota.delete", tok, nil, 200); !strings.Contains(fmt.Sprint(a), "environment_quota.delete") {
		t.Fatalf("quota delete must be audited: %v", a)
	}
}
