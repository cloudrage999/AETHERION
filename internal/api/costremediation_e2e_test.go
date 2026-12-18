package api_test

import (
	"io/fs"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/blueprints/examples"
)

// TestCostAutoRemediation covers automatic remediation of cost waste only for low-risk,
// pre-approved cases (CAP-FIN-014): eligible kinds, two-person approval of a policy, dry runs,
// impact and per-run limits, the production guard, verified completion, and switching off.
func TestCostAutoRemediation(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	m := func(v any) map[string]any { return v.(map[string]any) }
	sim := e.do("POST", o+"/connections", tok, map[string]any{"name": "sim", "provider": "simulated", "discover": true}, 201)["connection"].(map[string]any)["id"].(string)
	e.drive(func() bool {
		return e.do("GET", o+"/connections/"+sim, tok, nil, 200)["connection"].(map[string]any)["status"] == "connected"
	})
	src, _ := fs.ReadFile(examples.FS, "checkout-load-test.yaml")
	bp := e.do("POST", o+"/blueprints", tok, map[string]any{"source": string(src)}, 201)["id"].(string)
	e.do("POST", o+"/blueprints/"+bp+"/publish", tok, nil, 200)

	envs := map[string]string{}
	for _, n := range []string{"cheap", "pricey", "small", "prod"} {
		envs[n] = e.do("POST", o+"/environments", tok, map[string]any{"name": n, "type": "test", "blueprint_id": bp, "bindings": map[string]any{"platform": sim}, "ttl_hours": 2}, 201)["id"].(string)
	}
	status := func(n string) string {
		return e.do("GET", o+"/environments/"+envs[n], tok, nil, 200)["status"].(string)
	}
	e.drive(func() bool {
		for n := range envs {
			if status(n) != "ready" {
				return false
			}
		}
		return true
	})
	orgID := mustOrgID(e, tok, "acme")
	if err := e.srv.DB.InTenant(e.ctx, orgID, func(tx pgx.Tx) error {
		for n, cost := range map[string]int{"cheap": 50, "pricey": 500, "small": 20, "prod": 10} {
			if _, err := tx.Exec(e.ctx, `UPDATE environments SET expires_at=now()-interval '1 hour', estimated_monthly=$2, estimate_currency='EUR' WHERE id=$1`, envs[n], cost); err != nil {
				return err
			}
		}
		// A production environment must never be touched, even if one is found expired.
		_, err := tx.Exec(e.ctx, `UPDATE environments SET type='production' WHERE id=$1`, envs["prod"])
		return err
	}); err != nil {
		t.Fatal(err)
	}

	// Only low-risk kinds with a verified action, never production, always with a reason.
	pol := map[string]any{"kind": "expired_environment", "env_types": []string{"test", "preview"}, "max_impact": 100, "max_per_run": 1, "reason": "ephemeral test environments past TTL"}
	bad := func(k string, v any) {
		t.Helper()
		b := map[string]any{}
		for kk, vv := range pol {
			b[kk] = vv
		}
		b[k] = v
		e.do("POST", o+"/cost-remediation-policies", tok, b, 400)
	}
	bad("kind", "idle_resource")
	bad("kind", "orphan_cost")
	bad("env_types", []string{"test", "production"})
	bad("reason", "")
	bad("max_per_run", 99)
	p := e.do("POST", o+"/cost-remediation-policies", tok, pol, 201)
	pid := p["id"].(string)
	if p["status"] != "proposed" {
		t.Fatalf("policy: %v", p)
	}
	e.do("POST", o+"/cost-remediation-policies", tok, pol, 409)

	// A proposed policy does nothing.
	run := func(q string) []any {
		return e.do("POST", o+"/cost-recommendations/auto-remediate"+q, tok, nil, 200)["actions"].([]any)
	}
	if acts := run(""); len(acts) != 0 {
		t.Fatalf("unapproved policy acted: %v", acts)
	}
	// Two people: the proposer cannot approve; an approver-role member cannot either.
	e.do("POST", o+"/cost-remediation-policies/"+pid+"/decide", tok, map[string]any{"decision": "approve"}, 403)
	e.do("POST", o+"/members", tok, map[string]any{"email": "fin-appr@example.test", "display_name": "Approver", "role": "approver", "password": "long-enough-password"}, 201)
	e.do("POST", o+"/members", tok, map[string]any{"email": "fin-admin@example.test", "display_name": "Second admin", "role": "admin", "password": "long-enough-password"}, 201)
	appr, admin2 := e.login("fin-appr@example.test", "long-enough-password"), e.login("fin-admin@example.test", "long-enough-password")
	e.do("POST", o+"/cost-remediation-policies/"+pid+"/decide", appr, map[string]any{"decision": "approve"}, 403)
	if p := e.do("POST", o+"/cost-remediation-policies/"+pid+"/decide", admin2, map[string]any{"decision": "approve", "note": "ok for test envs"}, 200); p["status"] != "active" {
		t.Fatalf("approve: %v", p)
	}

	outcomes := func(acts []any) map[string]string {
		out := map[string]string{}
		for _, a := range acts {
			for n, id := range envs {
				if m(a)["subject"] == "environment:"+id {
					out[n] = m(a)["outcome"].(string)
				}
			}
		}
		return out
	}
	// Dry run: the cheapest-first limit and every guard, nothing changes.
	got := outcomes(run("?dry_run=true"))
	if got["cheap"] != "would_start" || got["pricey"] != "skipped" || got["small"] != "skipped" || got["prod"] != "skipped" {
		t.Fatalf("dry run: %v", got)
	}
	if status("cheap") != "ready" {
		t.Fatal("dry run changed something")
	}
	// Run 1 starts one teardown (per-run limit), skipping the expensive and production ones.
	got = outcomes(run(""))
	if got["cheap"] != "started" || got["pricey"] != "skipped" || got["small"] != "skipped" || got["prod"] != "skipped" {
		t.Fatalf("run 1: %v", got)
	}
	e.drive(func() bool { return status("cheap") == "torn_down" })
	// Run 2 is the background loop: it settles the verified teardown and starts the next.
	if n, err := e.srv.FinOps.AutoRemediateAll(e.ctx, 14); err != nil || n != 1 {
		t.Fatalf("background run: %d %v", n, err)
	}
	e.drive(func() bool { return status("small") == "torn_down" })
	got = outcomes(run(""))
	if got["small"] != "completed" {
		t.Fatalf("run 3: %v", got)
	}
	if status("pricey") != "ready" || status("prod") != "ready" {
		t.Fatal("out-of-policy environments must not be touched")
	}
	resolved := e.do("GET", o+"/cost-recommendations?status=resolved", tok, nil, 200)["items"].([]any)
	done := 0
	for _, r := range resolved {
		if rem, ok := m(r)["remediation"].(map[string]any); ok && rem["policy_id"] == pid && rem["environment_status"] == "torn_down" && m(r)["decision_note"] == "remediated automatically; teardown verified" {
			done++
		}
	}
	if done != 2 {
		t.Fatalf("resolved with remediation record: %d (%v)", done, resolved)
	}
	// Teardowns are attributed to the policy.
	aud := e.do("GET", o+"/audit?action=environment.teardown", tok, nil, 200)["items"].([]any)
	if len(aud) != 2 || m(aud[0])["actor"] != "system:cost-autoremediation" {
		t.Fatalf("teardown audit: %v", aud)
	}
	// Switching the policy off stops automation; raising nothing.
	e.do("POST", o+"/cost-remediation-policies/"+pid+"/decide", tok, map[string]any{"decision": "disable", "note": "quarter end freeze"}, 200)
	if err := e.srv.DB.InTenant(e.ctx, orgID, func(tx pgx.Tx) error {
		_, err := tx.Exec(e.ctx, `UPDATE environments SET estimated_monthly=5 WHERE id=$1`, envs["pricey"])
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if acts := run(""); len(acts) != 0 {
		t.Fatalf("disabled policy acted: %v", acts)
	}
	// Viewers cannot propose.
	e.do("POST", o+"/members", tok, map[string]any{"email": "fin-v@example.test", "display_name": "V", "role": "viewer", "password": "long-enough-password"}, 201)
	e.do("POST", o+"/cost-remediation-policies", e.login("fin-v@example.test", "long-enough-password"), pol, 403)
	if l := e.do("GET", o+"/cost-remediation-policies", tok, nil, 200); len(l["items"].([]any)) != 1 {
		t.Fatalf("policies: %v", l)
	}
}
