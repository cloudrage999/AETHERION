package api_test

import (
	"slices"
	"testing"
)

// TestCellPlacement covers the tenant placement registry and moves between cells
// (CAP-TEN-016): cells with residency, capacity and status; organization residency; move
// plans with blockers; a move that re-labels every tenant row in one transaction while the
// append-only ledgers keep their history; placement history and audit.
func TestCellPlacement(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	p := "/api/v1/platform"
	m := func(v any) map[string]any { return v.(map[string]any) }
	e.do("POST", o+"/members", tok, map[string]any{"email": "cdev@example.test", "display_name": "D", "role": "admin", "password": "long-enough-password"}, 201)
	dev := e.login("cdev@example.test", "long-enough-password")
	e.do("GET", p+"/cells", dev, nil, 403)

	cells := e.do("GET", p+"/cells", tok, nil, 200)
	if cells["this_cell"] != "cell-test" || len(cells["items"].([]any)) != 1 {
		t.Fatalf("cells: %v", cells)
	}
	e.do("PUT", p+"/cells/eu-2", tok, map[string]any{"region": "eu-west", "status": "open"}, 400)
	e.do("PUT", p+"/cells/eu-2", tok, map[string]any{"region": "eu-west", "residency": []string{"EU"}}, 400)
	e.do("PUT", p+"/cells/eu-2", tok, map[string]any{"name": "EU 2", "region": "eu-west", "residency": []string{"eu", "country:de"}, "capacity": 1}, 200)
	e.do("PUT", p+"/cells/us-1", tok, map[string]any{"region": "us-east", "residency": []string{"us"}}, 200)
	if c := e.do("PUT", p+"/cells/far-1", tok, map[string]any{"region": "eu-west", "residency": []string{"eu"}, "database": "cell-db-2"}, 200); c["local"] != false {
		t.Fatalf("remote cell: %v", c)
	}
	e.do("PUT", p+"/cells/cell-test", tok, map[string]any{"region": "test", "residency": []string{"eu"}}, 200)

	pl := e.do("GET", p+"/orgs/acme/placement", tok, nil, 200)
	if pl["cell_id"] != "cell-test" || len(pl["history"].([]any)) != 1 {
		t.Fatalf("placement: %v", pl)
	}
	e.do("PUT", p+"/orgs/acme/residency", tok, map[string]any{"residency": []string{"us"}}, 409) // current cell lacks it
	e.do("PUT", p+"/orgs/acme/residency", tok, map[string]any{"residency": []string{"eu"}}, 200)

	// Data, and a discovery job still in flight.
	e.do("POST", o+"/connections", tok, map[string]any{"name": "sim", "provider": "simulated", "discover": true}, 201)
	e.do("POST", o+"/secrets", tok, map[string]any{"name": "s1", "value": "v1"}, 201)
	blockers := func(to string) []string {
		var out []string
		for _, b := range e.do("POST", p+"/orgs/acme/placement/plan", tok, map[string]any{"to": to}, 200)["blockers"].([]any) {
			out = append(out, b.(string))
		}
		return out
	}
	if b := blockers("eu-2"); len(b) != 1 || !contains(b[0], "jobs are queued or running") {
		t.Fatalf("in-flight blocker: %v", b)
	}
	e.drive(func() bool { return len(blockers("eu-2")) == 0 })
	if b := blockers("us-1"); len(b) != 1 || !contains(b[0], "residency requirement eu") {
		t.Fatalf("residency blocker: %v", b)
	}
	if b := blockers("far-1"); len(b) != 1 || !contains(b[0], "between databases is not supported") {
		t.Fatalf("database blocker: %v", b)
	}
	if b := blockers("cell-test"); !contains(b[0], "already in") {
		t.Fatalf("same cell: %v", b)
	}
	plan := e.do("POST", p+"/orgs/acme/placement/plan", tok, map[string]any{"to": "eu-2"}, 200)
	tables := m(plan["tables"])
	if plan["executable"] != true || tables["connections"] == nil || tables["memberships"] == nil || tables["audit_log"] != nil || len(plan["warnings"].([]any)) != 2 {
		t.Fatalf("plan: %v", plan)
	}

	e.do("POST", p+"/orgs/acme/placement/move", tok, map[string]any{"to": "eu-2"}, 400) // reason
	e.do("POST", p+"/orgs/acme/placement/move", dev, map[string]any{"to": "eu-2", "reason": "residency"}, 403)
	mv := e.do("POST", p+"/orgs/acme/placement/move", tok, map[string]any{"to": "eu-2", "reason": "move to the EU cell"}, 200)
	if mv["total_rows"].(float64) < plan["total_rows"].(float64) || mv["to_cell"] != "eu-2" {
		t.Fatalf("move: %v", mv)
	}
	pl = e.do("GET", p+"/orgs/acme/placement", tok, nil, 200)
	h := pl["history"].([]any)
	if pl["cell_id"] != "eu-2" || len(h) != 2 || m(h[1])["from_cell"] != "cell-test" || m(h[1])["reason"] != "move to the EU cell" {
		t.Fatalf("placement after move: %v", pl)
	}
	// Every tenant row moved; the ledgers kept the cell each entry was written in.
	var left, ledger int
	if err := e.srv.DB.Pool.QueryRow(e.ctx, `SELECT (SELECT count(*) FROM connections WHERE cell_id='cell-test') + (SELECT count(*) FROM secrets WHERE cell_id='cell-test')
		+ (SELECT count(*) FROM memberships WHERE cell_id='cell-test'), (SELECT count(*) FROM audit_log WHERE cell_id='cell-test')`).Scan(&left, &ledger); err != nil {
		t.Fatal(err)
	}
	if left != 0 || ledger == 0 {
		t.Fatalf("rows left in the old cell: %d, ledger entries kept: %d", left, ledger)
	}
	// The organization keeps working, now in its new cell.
	e.do("POST", o+"/secrets", tok, map[string]any{"name": "s2", "value": "v2"}, 201)
	var cell string
	if err := e.srv.DB.Pool.QueryRow(e.ctx, `SELECT cell_id FROM secrets WHERE name='s2'`).Scan(&cell); err != nil || cell != "eu-2" {
		t.Fatalf("new rows: %q %v", cell, err)
	}
	if n := len(e.do("GET", o+"/connections", tok, nil, 200)["items"].([]any)); n != 1 {
		t.Fatalf("connections after move: %d", n)
	}
	if lastAuditSeqAction(e, tok, "org.cell_moved") == 0 {
		t.Fatal("move not audited")
	}

	// Capacity and status: eu-2 is full, a draining cell takes no new organizations.
	e.do("POST", "/api/v1/orgs", tok, map[string]any{"slug": "beta", "name": "Beta"}, 201)
	if b := blockers2(e, tok, "beta", "eu-2"); !slices.ContainsFunc(b, func(s string) bool { return contains(s, "not accepting") }) {
		t.Fatalf("capacity: %v", b)
	}
	var full map[string]any
	for _, c := range e.do("GET", p+"/cells", tok, nil, 200)["items"].([]any) {
		if m(c)["id"] == "eu-2" {
			full = m(c)
		}
	}
	if full["accepting"] != false || full["free_slots"] != float64(0) || full["tenants"] != float64(1) {
		t.Fatalf("eu-2: %v", full)
	}
	e.do("PUT", p+"/cells/cell-test", tok, map[string]any{"region": "test", "status": "draining"}, 200)
	e.do("POST", "/api/v1/orgs", tok, map[string]any{"slug": "gamma", "name": "Gamma"}, 409)
}

func blockers2(e *env, tok, org, to string) []string {
	var out []string
	for _, b := range e.do("POST", "/api/v1/platform/orgs/"+org+"/placement/plan", tok, map[string]any{"to": to}, 200)["blockers"].([]any) {
		out = append(out, b.(string))
	}
	return out
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
