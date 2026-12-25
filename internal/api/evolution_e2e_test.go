package api_test

import (
	"testing"
)

// TestEvolutionPaths covers staged evolution paths (CAP-NEX-038, CAP-XPR-004): validation of
// the plan's shape, stages that pass only on real records (a succeeded change, no open major
// incidents) or a second person's attestation, a coexistence stage rolled back to the pilot
// and redone, and a decommission decision that resolves the finding the path answered.
func TestEvolutionPaths(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	m := func(v any) map[string]any { return v.(map[string]any) }
	e.do("POST", o+"/members", tok, map[string]any{"email": "arch@example.test", "display_name": "Arch", "role": "operator", "password": "long-enough-password"}, 201)
	e.do("POST", o+"/members", tok, map[string]any{"email": "appr@example.test", "display_name": "Appr", "role": "approver", "password": "long-enough-password"}, 201)
	arch, appr := e.login("arch@example.test", "long-enough-password"), e.login("appr@example.test", "long-enough-password")

	sim := m(e.do("POST", o+"/connections", tok, map[string]any{"name": "sim", "provider": "simulated", "discover": true}, 201)["connection"])["id"].(string)
	e.drive(func() bool {
		return m(e.do("GET", o+"/connections/"+sim, tok, nil, 200)["connection"])["status"] == "connected"
	})
	svc := m(e.do("POST", o+"/ops/services", tok, map[string]any{"name": "search", "title": "Search", "tier": 1}, 201)["service"])["id"].(string)
	var orgID, finding string
	if err := e.srv.DB.Pool.QueryRow(e.ctx, `SELECT id::text FROM organizations WHERE slug='acme'`).Scan(&orgID); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.DB.Pool.QueryRow(e.ctx, `INSERT INTO mem_findings (id,tenant_id,cell_id,fingerprint,detector,subject_kind,title,severity)
		VALUES (gen_random_uuid(),$1,'cell-test','legacy:search','legacy','service','Search runs on an end-of-life engine','high') RETURNING id::text`, orgID).Scan(&finding); err != nil {
		t.Fatal(err)
	}
	pilot := e.do("POST", o+"/changes", tok, map[string]any{"connection_id": sim, "operation": "simulated.scale_deployment", "environment": "development",
		"params": map[string]any{"deployment": "search", "replicas": 3}}, 201)["id"].(string)
	if c := e.waitTerminal(tok, "acme", pilot); c["status"] != "succeeded" {
		t.Fatalf("pilot change: %v", c["status"])
	}

	stages := []any{
		map[string]any{"name": "Prepare the new engine", "kind": "prepare", "criteria": []any{map[string]any{"type": "manual", "label": "capacity reviewed"}}},
		map[string]any{"name": "Pilot on 1 replica", "kind": "pilot", "rollback": "scale search-v2 to 0",
			"criteria": []any{map[string]any{"type": "change_succeeded", "change_id": pilot}, map[string]any{"type": "no_open_incidents"}}},
		map[string]any{"name": "Run both, mirror traffic", "kind": "coexist", "rollback": "route all reads to v1",
			"criteria": []any{map[string]any{"type": "no_open_incidents"}, map[string]any{"type": "manual", "label": "result parity checked"}}},
		map[string]any{"name": "Cut over reads", "kind": "cutover", "rollback": "flip the router back to v1", "criteria": []any{map[string]any{"type": "no_open_incidents"}}},
		map[string]any{"name": "Retire v1", "kind": "decommission", "criteria": []any{map[string]any{"type": "no_open_incidents"}}},
	}
	path := map[string]any{"name": "Search engine upgrade", "from": "search v1 (EOL engine)", "to": "search v2", "finding_id": finding, "service_id": svc, "stages": stages}
	// The plan's shape is checked: rollback plans, a safe stage before cutover, decommission last.
	e.do("POST", o+"/evolution/paths", arch, merge(path, map[string]any{"stages": []any{stages[0], stages[3], stages[4]}}), 400)
	noRb := merge(m(stages[1]), map[string]any{"rollback": ""})
	e.do("POST", o+"/evolution/paths", arch, merge(path, map[string]any{"stages": []any{stages[0], noRb, stages[4]}}), 400)
	e.do("POST", o+"/evolution/paths", arch, merge(path, map[string]any{"stages": []any{stages[4], stages[1]}}), 400)
	p := e.do("POST", o+"/evolution/paths", arch, path, 201)
	id := p["id"].(string)
	step := func(tk, s string, body map[string]any, want int) map[string]any {
		return e.do("POST", o+"/evolution/paths/"+id+"/"+s, tk, body, want)
	}
	step(arch, "advance", map[string]any{}, 409) // draft
	p = step(arch, "start", map[string]any{}, 200)
	if p["status"] != "active" || p["current_stage"] != float64(1) {
		t.Fatalf("start: %v", p)
	}
	// Stage 1: the owner cannot attest; until someone else does, the stage does not pass.
	step(arch, "attest", map[string]any{"criterion": 0, "note": "fine"}, 403)
	if p = step(arch, "advance", map[string]any{}, 200); p["current_stage"] != float64(1) {
		t.Fatalf("advanced without attestation: %v", p)
	}
	step(appr, "attest", map[string]any{"criterion": 0, "note": "capacity plan Q1 reviewed"}, 200)
	if p = step(arch, "advance", map[string]any{}, 200); p["current_stage"] != float64(2) {
		t.Fatalf("stage 1: %v", p)
	}
	// Stage 2 (pilot): an open sev2 incident blocks it; resolved, the pilot passes.
	inc := m(e.do("POST", o+"/incidents", tok, map[string]any{"title": "Search slow", "severity": "sev2", "impact": "degraded", "service_id": svc}, 201)["incident"])["id"].(string)
	p = step(arch, "advance", map[string]any{}, 200)
	st := m(p["stages"].([]any)[1])
	if p["current_stage"] != float64(2) || m(st["criteria"].([]any)[1])["met"] != false || m(st["criteria"].([]any)[0])["met"] != true {
		t.Fatalf("pilot with an open incident: %v", st)
	}
	e.do("POST", o+"/incidents/"+inc+"/status", tok, map[string]any{"status": "resolved", "note": "index rebuilt"}, 200)
	if p = step(arch, "advance", map[string]any{}, 200); p["current_stage"] != float64(3) || p["coexisting_since"] == nil {
		t.Fatalf("pilot: %v", p)
	}
	// Stage 3 (coexistence) is rolled back to the pilot, which must be validated again.
	step(arch, "rollback", map[string]any{}, 400)
	p = step(arch, "rollback", map[string]any{"reason": "result mismatch on 2% of queries"}, 200)
	if p["current_stage"] != float64(2) || p["rollbacks"] != float64(1) || m(p["stages"].([]any)[2])["status"] != "rolled_back" || m(p["stages"].([]any)[1])["status"] != "active" {
		t.Fatalf("rollback: %v", p)
	}
	step(arch, "advance", map[string]any{}, 200)
	step(appr, "attest", map[string]any{"criterion": 1, "note": "parity 100% on replayed traffic"}, 200)
	step(arch, "advance", map[string]any{}, 200) // coexistence passes
	if p = step(arch, "advance", map[string]any{}, 200); p["current_stage"] != float64(5) {
		t.Fatalf("cutover: %v", p)
	}
	// Decommissioning is a decision, by an approver who is not the owner.
	step(arch, "advance", map[string]any{}, 409)
	step(arch, "decision", map[string]any{"decommission": true, "rationale": "v2 stable"}, 403)
	step(appr, "decision", map[string]any{"decommission": true}, 400)
	p = step(appr, "decision", map[string]any{"decommission": true, "rationale": "v2 stable for two weeks, no incidents"}, 200)
	if p["status"] != "completed" || p["outcome"] != "decommissioned" || p["decided_by"] != "user:appr@example.test" {
		t.Fatalf("decision: %v", p)
	}
	var fs string
	if err := e.srv.DB.Pool.QueryRow(e.ctx, `SELECT status FROM mem_findings WHERE id=$1`, finding).Scan(&fs); err != nil || fs != "resolved" {
		t.Fatalf("finding: %s %v", fs, err)
	}
	h := p["history"].([]any)
	if len(h) < 10 || m(h[len(h)-1])["action"] != "decommission_decided" {
		t.Fatalf("history: %v", h)
	}
	step(arch, "abandon", map[string]any{"reason": "x"}, 409)
	if n := len(e.do("GET", o+"/evolution/paths", tok, nil, 200)["items"].([]any)); n != 1 {
		t.Fatalf("list: %d", n)
	}
	if lastAuditSeqAction(e, tok, "evolution.stage_rolled_back") == 0 {
		t.Fatal("rollback not audited")
	}
}
