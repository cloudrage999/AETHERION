package api_test

import "testing"

// TestWhatIf runs the four scenario kinds against the simulated platform's graph (CAP-NEX-014).
func TestWhatIf(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	sim := e.do("POST", o+"/connections", tok, map[string]any{"name": "sim", "provider": "simulated", "discover": true}, 201)["connection"].(map[string]any)["id"].(string)
	e.drive(func() bool {
		return e.do("GET", o+"/connections/"+sim, tok, nil, 200)["connection"].(map[string]any)["status"] == "connected"
	})
	byName := map[string]string{}
	for _, x := range e.do("GET", o+"/entities?limit=200", tok, nil, 200)["items"].([]any) {
		m := x.(map[string]any)
		byName[m["name"].(string)] = m["id"].(string)
	}
	effects := func(res map[string]any) map[string]string {
		out := map[string]string{}
		for _, a := range res["affected"].([]any) {
			m := a.(map[string]any)
			out[m["name"].(string)] = m["effect"].(string)
		}
		return out
	}
	wi := func(body map[string]any, want int) map[string]any {
		return e.do("POST", o+"/graph/what-if", tok, body, want)
	}

	// The orders database fails: everything that depends on it, directly or not, goes down.
	db := wi(map[string]any{"scenario": "entity_failure", "entity_ids": []any{byName["orders-primary"]}}, 200)
	ef := effects(db)
	for _, n := range []string{"checkout", "payments", "catalog", "storefront", "search"} {
		if ef[n] != "down" {
			t.Fatalf("db failure: %s is %q (%v)", n, ef[n], ef)
		}
	}
	if db["level"] != "graph_derived" || len(db["assumptions"].([]any)) == 0 {
		t.Fatalf("db failure result: %v", db)
	}

	// A host with no placement edges: nothing is claimed, the gap is an unknown.
	host := wi(map[string]any{"scenario": "entity_failure", "entity_ids": []any{byName["node-1"]}}, 200)
	if len(host["affected"].([]any)) != 0 || len(host["unknowns"].([]any)) == 0 {
		t.Fatalf("host failure: %v", host)
	}

	// Migration: dependents are at risk, with a compatibility unknown.
	mig := wi(map[string]any{"scenario": "database_migration", "entity_ids": []any{byName["orders-primary"]}}, 200)
	if effects(mig)["payments"] != "at_risk" || mig["failed"].([]any)[0].(map[string]any)["effect"] != "migrating" {
		t.Fatalf("migration: %v", mig)
	}

	// Traffic x5 on the storefront: replicas scale linearly along its dependency chain.
	tr := wi(map[string]any{"scenario": "traffic_multiplier", "entity_ids": []any{byName["storefront"]}, "factor": 5}, 200)
	found := false
	for _, a := range tr["affected"].([]any) {
		m := a.(map[string]any)
		if m["name"] == "checkout" {
			found = m["effect"] == "needs_capacity" && m["detail"] == "replicas 2 -> 10"
		}
		if m["name"] == "orders-primary" && m["effect"] != "at_risk" {
			t.Fatalf("database has no replica count, headroom must be unknown: %v", m)
		}
	}
	if !found || tr["level"] != "estimate" {
		t.Fatalf("traffic: %v", tr)
	}

	// Removing the whole connection (the platform): everything in it fails.
	rm := wi(map[string]any{"scenario": "connection_removal", "connection_id": sim}, 200)
	if rm["counts"].(map[string]any)["failed"].(float64) < 10 {
		t.Fatalf("removal: %v", rm["counts"])
	}

	wi(map[string]any{"scenario": "meteor"}, 400)
	wi(map[string]any{"scenario": "traffic_multiplier", "entity_ids": []any{byName["storefront"]}, "factor": 0.5}, 400)
	wi(map[string]any{"scenario": "entity_failure", "entity_ids": []any{"01a26583-9c0e-7ba7-a72d-5ca9ef33beb2"}}, 400)
}
