package api_test

// End-to-end test for the resource factory foundations: onboarding with explicit ownership and
// rights, availability, allocation to projects under separated authorization, enforcement on
// environments, owner usage reporting, reclaim and retire.

import (
	"fmt"
	"io/fs"
	"strings"
	"testing"

	"github.com/aetherion/aetherion/blueprints/examples"
)

func TestResourceFactory(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	sim := e.do("POST", o+"/connections", tok, map[string]any{"name": "sim", "provider": "simulated", "discover": true}, 201)["connection"].(map[string]any)["id"].(string)
	e.drive(func() bool {
		return e.do("GET", o+"/connections/"+sim, tok, nil, 200)["connection"].(map[string]any)["status"] == "connected"
	})
	src, _ := fs.ReadFile(examples.FS, "checkout-load-test.yaml")
	bp := e.do("POST", o+"/blueprints", tok, map[string]any{"source": string(src)}, 201)["id"].(string)
	e.do("POST", o+"/blueprints/"+bp+"/publish", tok, nil, 200)
	p1 := e.do("POST", o+"/projects", tok, map[string]any{"slug": "checkout", "name": "Checkout"}, 201)["id"].(string)
	p2 := e.do("POST", o+"/projects", tok, map[string]any{"slug": "search", "name": "Search"}, 201)["id"].(string)
	member := func(email, role string) string {
		e.do("POST", o+"/members", tok, map[string]any{"email": email, "display_name": role, "role": role, "password": "long-enough-password"}, 201)
		return e.login(email, "long-enough-password")
	}
	dev := member("dev4@example.test", "developer")
	appr := member("appr4@example.test", "approver")

	rights := map[string]any{"ip": "Acme Retail", "data": "Acme Retail", "infrastructure": "Northwind Hosting"}
	onboard := map[string]any{"connection_id": sim, "name": "Shared demo platform", "kind": "platform", "owner_party": "Northwind Hosting",
		"owner_contact": "ops@northwind.example", "rights": rights, "max_allocations": 1}
	e.do("POST", o+"/resources", dev, onboard, 403)
	e.do("POST", o+"/resources", tok, map[string]any{"connection_id": sim, "name": "x", "owner_party": "N", "rights": map[string]any{"ip": "A"}}, 400)
	res := e.do("POST", o+"/resources", tok, onboard, 201)
	rid := res["id"].(string)
	if res["availability"] != "available" || res["rights"].(map[string]any)["infrastructure"] != "Northwind Hosting" {
		t.Fatalf("onboarded resource: %v", res)
	}
	e.do("POST", o+"/resources", tok, onboard, 409)

	env := func(name, project string, want int) map[string]any {
		body := map[string]any{"name": name, "type": "test", "blueprint_id": bp, "bindings": map[string]any{"platform": sim}, "ttl_hours": 2}
		if project != "" {
			body["project_id"] = project
		}
		return e.do("POST", o+"/environments", tok, body, want)
	}
	expect := func(r map[string]any, s string) {
		t.Helper()
		if !strings.Contains(fmt.Sprint(r), s) {
			t.Fatalf("expected %q in %v", s, r)
		}
	}
	expect(env("no-project", "", 403), "managed resource")
	expect(env("no-alloc", p1, 403), "no active allocation")

	// Allocation needs a request and a decision by someone else.
	a1 := e.do("POST", o+"/resources/"+rid+"/allocations", dev, map[string]any{"project_id": p1, "purpose": "checkout load tests"}, 201)
	if a1["status"] != "requested" {
		t.Fatalf("allocation: %v", a1)
	}
	e.do("POST", o+"/resource-allocations/"+a1["id"].(string)+"/approve", dev, nil, 403)
	a2 := e.do("POST", o+"/resources/"+rid+"/allocations", tok, map[string]any{"project_id": p2, "purpose": "search experiments"}, 201)
	expect(e.do("POST", o+"/resource-allocations/"+a2["id"].(string)+"/approve", tok, nil, 403), "another person")
	e.do("POST", o+"/resource-allocations/"+a1["id"].(string)+"/approve", tok, map[string]any{"note": "ok for Q4"}, 200)
	expect(e.do("POST", o+"/resource-allocations/"+a2["id"].(string)+"/approve", appr, nil, 409), "fully allocated")
	e.do("POST", o+"/resource-allocations/"+a2["id"].(string)+"/reject", appr, map[string]any{"note": "capacity"}, 200)
	if g := e.do("GET", o+"/resources/"+rid, tok, nil, 200); g["availability"] != "fully_allocated" || g["active_allocations"].(float64) != 1 {
		t.Fatalf("availability: %v", g["availability"])
	}

	id := env("lt-1", p1, 201)["id"].(string)
	e.drive(func() bool { return e.do("GET", o+"/environments/"+id, tok, nil, 200)["status"] == "ready" })
	g := e.do("GET", o+"/resources/"+rid, tok, nil, 200)
	u := g["usage"].(map[string]any)
	bp1 := u["by_project"].([]any)
	if g["live_environments"].(float64) != 1 || u["changes"].(float64) < 2 || u["success_rate"].(float64) != 1 || len(bp1) != 2 {
		t.Fatalf("usage: %v", u)
	}

	// Reclaim: new environments are refused at once; it completes when the project's environments are gone.
	rc := e.do("POST", o+"/resource-allocations/"+a1["id"].(string)+"/reclaim", tok, map[string]any{"reason": "quarter ended"}, 200)
	if rc["status"] != "reclaiming" || rc["live_environments"].(float64) != 1 {
		t.Fatalf("reclaim: %v", rc)
	}
	env("lt-2", p1, 403)
	expect(e.do("POST", o+"/resources/"+rid+"/retire", tok, nil, 409), "open allocation")
	e.do("POST", o+"/environments/"+id+"/teardown", tok, nil, 200)
	e.drive(func() bool { return e.do("GET", o+"/environments/"+id, tok, nil, 200)["status"] == "torn_down" })
	al := e.do("GET", o+"/resource-allocations?status=reclaimed", tok, nil, 200)["items"].([]any)
	if len(al) != 1 {
		t.Fatalf("expected the allocation reclaimed: %v", al)
	}
	r := e.do("POST", o+"/resources/"+rid+"/retire", tok, map[string]any{"reason": "contract ended"}, 200)
	if r["status"] != "retired" || r["availability"] != "retired" {
		t.Fatalf("retire: %v", r)
	}
	// A retired resource no longer restricts its connection; its records remain.
	env("after-retire", "", 201)
	if all := e.do("GET", o+"/resources?include_retired=true", tok, nil, 200)["items"].([]any); len(all) != 1 {
		t.Fatalf("retired resources stay listed on request: %v", all)
	}
	if a := e.do("GET", o+"/audit?action=resource.allocation_approved", tok, nil, 200); !strings.Contains(fmt.Sprint(a), "resource.allocation_approved") {
		t.Fatal("allocation decisions must be audited")
	}
}
