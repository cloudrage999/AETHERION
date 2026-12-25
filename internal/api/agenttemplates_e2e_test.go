package api_test

import (
	"fmt"
	"testing"
)

// TestLifecycleAgentTemplates creates agents for the delivery lifecycle from templates
// (CAP-AIF-013) and checks with their own tokens that each can do its stage's work and nothing
// more: the review agent only reads, the planning agent simulates policy but cannot create
// changes, and the deployment agent proposes a change that it can neither approve nor cancel.
func TestLifecycleAgentTemplates(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	a := o + "/ai"
	m := func(v any) map[string]any { return v.(map[string]any) }
	sim := e.do("POST", o+"/connections", tok, map[string]any{"name": "sim", "provider": "simulated", "discover": true}, 201)["connection"].(map[string]any)["id"].(string)
	e.drive(func() bool {
		return e.do("GET", o+"/connections/"+sim, tok, nil, 200)["connection"].(map[string]any)["status"] == "connected"
	})
	tpls := e.do("GET", a+"/agent-templates", tok, nil, 200)["items"].([]any)
	if len(tpls) != 10 {
		t.Fatalf("templates: %d", len(tpls))
	}
	// Every template makes an agent with its defaults.
	agents := map[string]map[string]any{}
	for _, x := range tpls {
		name := m(x)["name"].(string)
		ag := e.do("POST", a+"/agents", tok, map[string]any{"name": "ag-" + name, "template": name, "ttl_days": 1}, 201)
		if ag["template"] != name || ag["mode"] != m(x)["max_mode"] || fmt.Sprint(ag["scopes"]) != fmt.Sprint(m(x)["scopes"]) || ag["role"] != m(x)["role"] {
			t.Fatalf("agent from %s: %v", name, ag)
		}
		agents[name] = ag
	}
	// Widening is refused; narrowing is allowed.
	e.do("POST", a+"/agents", tok, map[string]any{"name": "wide1", "template": "review", "scopes": []string{"read", "change:create"}}, 400)
	e.do("POST", a+"/agents", tok, map[string]any{"name": "wide2", "template": "deployment", "mode": "autonomous"}, 400)
	e.do("POST", a+"/agents", tok, map[string]any{"name": "wide3", "template": "operations", "role": "operator"}, 400)
	if n := e.do("POST", a+"/agents", tok, map[string]any{"name": "narrow", "template": "deployment", "mode": "assisted", "role": "viewer", "scopes": []string{"read"}}, 201); n["mode"] != "assisted" {
		t.Fatalf("narrow: %v", n)
	}
	token := func(name string) string {
		return e.do("POST", a+"/agents/"+agents[name]["id"].(string)+"/tokens", tok, map[string]any{"ttl_minutes": 30}, 201)["token"].(string)
	}
	change := map[string]any{"connection_id": sim, "operation": "simulated.scale_deployment", "environment": "production",
		"params": map[string]any{"deployment": "search", "replicas": 4}}

	review := token("review")
	e.do("GET", o+"/changes", review, nil, 200)
	e.do("POST", o+"/changes", review, change, 403)

	plan := token("infra-planning")
	e.do("POST", o+"/policy/simulate", plan, map[string]any{"operation": "simulated.scale_deployment", "operation_supported": true, "plan_exact": true, "risk_level": "medium"}, 200)
	e.do("POST", o+"/changes", plan, change, 403)

	deploy := token("deployment")
	cid := e.do("POST", o+"/changes", deploy, change, 201)["id"].(string)
	ch := e.waitTerminal(tok, "acme", cid)
	if ch["status"] != "awaiting_approval" {
		t.Fatalf("a production change from an agent should wait for a person: %v", ch["status"])
	}
	e.do("POST", o+"/changes/"+cid+"/approve", deploy, map[string]any{"comment": "self"}, 403)
	e.do("POST", o+"/changes/"+cid+"/cancel", deploy, map[string]any{"reason": "x"}, 403)
	if got := e.do("GET", o+"/changes/"+cid, tok, nil, 200); got["status"] != "awaiting_approval" {
		t.Fatalf("change after the agent's approval attempt: %v", got["status"])
	}
	ops := token("operations")
	e.do("POST", o+"/changes", ops, change, 201)
	e.do("POST", a+"/agents", ops, map[string]any{"name": "spawn", "template": "review"}, 403) // agents do not create agents
}
