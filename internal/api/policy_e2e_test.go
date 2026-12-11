package api_test

// End-to-end test of organization change policies in Rego (CAP-SEC-003): saved through the
// API after their own tests pass, applied by the worker's planning step to real changes, and
// unable to loosen the built-in rules.

import (
	"strings"
	"testing"
)

const regoGuard = `package aetherion.change

deny contains "replicas above 10 need a capacity review" if {
	input.change.operation == "simulated.scale_deployment"
	input.change.risk_level == "critical"
}

require_approval contains {"msg": "scaling is reviewed by an admin", "roles": ["admin"], "min_approvals": 1} if {
	input.change.operation == "simulated.scale_deployment"
}
`

func TestRegoChangePolicies(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	base := "/api/v1/orgs/acme"

	sc := e.do("POST", base+"/connections", tok, map[string]any{"name": "sim", "provider": "simulated", "discover": true}, 201)
	simID := sc["connection"].(map[string]any)["id"].(string)
	e.drive(func() bool {
		return e.do("GET", base+"/connections/"+simID, tok, nil, 200)["connection"].(map[string]any)["status"] == "connected"
	})
	scale := func() map[string]any {
		c := e.do("POST", base+"/changes", tok, map[string]any{"connection_id": simID, "operation": "simulated.scale_deployment",
			"params": map[string]any{"deployment": "checkout", "replicas": 3}}, 201)
		return e.waitTerminal(tok, "acme", c["id"].(string))
	}

	// Without custom policies a low-risk simulated scale is auto-approved and runs.
	if got := scale()["status"]; got != "succeeded" {
		t.Fatalf("baseline change: %v", got)
	}

	tests := []map[string]any{
		{"name": "scale needs review", "input": map[string]any{"operation": "simulated.scale_deployment", "risk_level": "low"}, "expect": "require_approval"},
		{"name": "other ops untouched", "input": map[string]any{"operation": "postgres.create_schema"}, "expect": "allow"},
	}
	// Checks and saves are gated on the policy's own tests.
	bad := e.do("POST", base+"/change-policies/check", tok, map[string]any{"name": "scale-guard", "module": regoGuard,
		"tests": []map[string]any{{"name": "wrong", "input": map[string]any{"operation": "simulated.scale_deployment"}, "expect": "allow"}}}, 200)
	if bad["valid"] != false {
		t.Fatalf("failing test reported valid: %v", bad)
	}
	e.do("POST", base+"/change-policies", tok, map[string]any{"name": "scale-guard", "module": regoGuard, "reason": "r",
		"tests": []map[string]any{{"name": "wrong", "input": map[string]any{"operation": "simulated.scale_deployment"}, "expect": "allow"}}}, 422)
	e.do("POST", base+"/change-policies", tok, map[string]any{"name": "net", "reason": "r", "tests": tests,
		"module": "package aetherion.change\ndeny contains x if { x := http.send({\"method\":\"get\",\"url\":\"http://x\"}).body }"}, 400)
	e.do("POST", base+"/change-policies", tok, map[string]any{"name": "scale-guard", "module": regoGuard, "tests": tests}, 400) // reason required

	// Viewers cannot manage policies.
	e.do("POST", base+"/members", tok, map[string]any{"email": "viewer-pol@example.test", "display_name": "V", "role": "viewer", "password": "viewer-long-password"}, 201)
	vtok := e.login("viewer-pol@example.test", "viewer-long-password")
	e.do("POST", base+"/change-policies", vtok, map[string]any{"name": "scale-guard", "module": regoGuard, "tests": tests, "reason": "r"}, 403)

	// Audit mode records what the policy would do without changing the outcome.
	p := e.do("POST", base+"/change-policies", tok, map[string]any{"name": "scale-guard", "module": regoGuard, "tests": tests, "mode": "audit", "reason": "trial"}, 201)
	pid := p["id"].(string)
	done := scale()
	if done["status"] != "succeeded" || !strings.Contains(toJSON(done["policy"]), "audit mode, would require approval") {
		t.Fatalf("audit mode: %v %s", done["status"], toJSON(done["policy"]))
	}

	// Enforced, the same policy holds the change for an admin.
	p = e.do("PUT", base+"/change-policies/"+pid, tok, map[string]any{"name": "scale-guard", "module": regoGuard, "tests": tests, "mode": "enforce", "reason": "go live"}, 200)
	if p["version"].(float64) != 2 {
		t.Fatalf("version not bumped: %v", p["version"])
	}
	held := scale()
	pol := held["policy"].(map[string]any)
	if held["status"] != "awaiting_approval" || pol["engine"] != "builtin+rego" || !strings.Contains(toJSON(pol), "rego:scale-guard@v2") {
		t.Fatalf("enforced policy: %v %s", held["status"], toJSON(pol))
	}
	if roles := toJSON(pol["required_roles"]); roles != `["admin"]` {
		t.Fatalf("required roles: %s", roles)
	}

	// Simulation includes the organization's policies; a policy cannot loosen a built-in deny.
	sim := e.do("POST", base+"/policy/simulate", tok, map[string]any{"operation": "simulated.scale_deployment", "operation_supported": false, "plan_exact": true}, 200)
	if d := sim["decision"].(map[string]any); d["effect"] != "deny" {
		t.Fatalf("custom policy loosened a built-in deny: %v", d)
	}
	sim = e.do("POST", base+"/policy/simulate", tok, map[string]any{"operation": "simulated.scale_deployment", "operation_supported": true, "plan_exact": true, "risk_level": "critical"}, 200)
	if d := sim["decision"].(map[string]any); d["effect"] != "deny" || !strings.Contains(toJSON(d), "capacity review") {
		t.Fatalf("rego deny: %v", d)
	}

	// Deleting needs a reason and is audited with the policy's hash.
	e.do("DELETE", base+"/change-policies/"+pid, tok, nil, 400)
	e.do("DELETE", base+"/change-policies/"+pid, tok, map[string]any{"reason": "replaced"}, 200)
	if lastAuditSeqAction(e, tok, "policy.deleted") == 0 || lastAuditSeqAction(e, tok, "policy.updated") == 0 {
		t.Fatal("policy changes must be audited")
	}
	if got := scale()["status"]; got != "succeeded" {
		t.Fatalf("after delete: %v", got)
	}
}
