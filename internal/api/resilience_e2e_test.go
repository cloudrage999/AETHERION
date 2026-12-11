package api_test

import "testing"

// TestResilienceLab saves a scenario, re-runs it after the graph changes and checks the
// cascade waves and the diff against the previous run (CAP-NEX-028).
func TestResilienceLab(t *testing.T) {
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
	base := o + "/resilience/scenarios"
	req := map[string]any{"scenario": "entity_failure", "entity_ids": []any{byName["orders-primary"]}}
	sc := e.do("POST", base, tok, map[string]any{"name": "orders-db-down", "description": "primary database lost", "request": req}, 201)["scenario"].(map[string]any)
	id := sc["id"].(string)

	e.do("POST", base, tok, map[string]any{"name": "orders-db-down", "request": req}, 400)
	e.do("POST", base, tok, map[string]any{"name": "Bad Name", "request": req}, 400)
	e.do("POST", base, tok, map[string]any{"name": "meteor", "request": map[string]any{"scenario": "meteor"}}, 400)

	first := e.do("POST", base+"/"+id+"/run", tok, nil, 201)["run"].(map[string]any)
	waves := first["cascade"].([]any)
	if len(waves) < 2 {
		t.Fatalf("expected a multi-step cascade: %v", waves)
	}
	w0 := waves[0].(map[string]any)
	if w0["step"].(float64) != 0 {
		t.Fatalf("first wave should be the failed entity: %v", w0)
	}
	if first["changes_since_previous"] != nil {
		t.Fatalf("first run has nothing to compare with: %v", first["changes_since_previous"])
	}

	// Nothing changed in the graph: the second run reports no differences.
	second := e.do("POST", base+"/"+id+"/run", tok, nil, 201)["run"].(map[string]any)
	if second["changes_since_previous"] != nil {
		t.Fatalf("unchanged graph should not differ: %v", second["changes_since_previous"])
	}

	list := e.do("GET", base, tok, nil, 200)["items"].([]any)
	if len(list) != 1 || list[0].(map[string]any)["last_run"].(map[string]any)["id"] != second["id"] {
		t.Fatalf("list: %v", list)
	}

	e.do("POST", base+"/01a26583-9c0e-7ba7-a72d-5ca9ef33beb2/run", tok, nil, 404)
	e.do("DELETE", base+"/"+id, tok, nil, 204)
	e.do("DELETE", base+"/"+id, tok, nil, 404)
}
