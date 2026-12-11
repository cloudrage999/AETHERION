package api_test

import (
	"testing"
	"time"
)

// TestChangeIntelligence checks the report attached to planned changes (CAP-NEX-005..009).
func TestChangeIntelligence(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	sim := e.do("POST", o+"/connections", tok, map[string]any{"name": "sim", "provider": "simulated", "discover": true}, 201)["connection"].(map[string]any)["id"].(string)
	e.drive(func() bool {
		return e.do("GET", o+"/connections/"+sim, tok, nil, 200)["connection"].(map[string]any)["status"] == "connected"
	})
	var search string
	for _, x := range e.do("GET", o+"/entities?type=k8s.deployment&limit=100", tok, nil, 200)["items"].([]any) {
		if m := x.(map[string]any); m["name"] == "search" {
			search = m["id"].(string)
		}
	}
	if search == "" {
		t.Fatal("simulated deployment search not discovered")
	}
	day := time.Now().UTC().AddDate(0, 0, -1).Format("2006-01-02")
	e.do("POST", o+"/costs/import", tok, map[string]any{"source": "cloud-bill", "kind": "actual", "currency": "EUR", "granularity": "day",
		"records": []any{map[string]any{"key": "s1", "period_start": day + "T00:00:00Z", "period_end": day + "T23:59:59Z", "amount": 300, "entity_id": search}}}, 201)

	change := func(replicas int) map[string]any {
		id := e.do("POST", o+"/changes", tok, map[string]any{"connection_id": sim, "operation": "simulated.scale_deployment", "environment": "development",
			"params": map[string]any{"deployment": "search", "replicas": replicas}}, 201)["id"].(string)
		if replicas > 0 {
			return e.waitTerminal(tok, "acme", id)
		}
		var c map[string]any
		e.drive(func() bool { // planning is enough: the report is computed with the plan
			c = e.do("GET", o+"/changes/"+id, tok, nil, 200)
			return c["intelligence"] != nil
		})
		return c
	}
	section := func(c map[string]any, name string) map[string]any {
		in, ok := c["intelligence"].(map[string]any)
		if !ok {
			t.Fatalf("no intelligence on change: %v", c["status"])
		}
		return in[name].(map[string]any)
	}
	hasCode := func(s map[string]any, code string) bool {
		for _, f := range s["findings"].([]any) {
			if f.(map[string]any)["code"] == code {
				return true
			}
		}
		return false
	}

	c1 := change(4) // from the simulated starting point (1 replica) to 4
	if c1["status"] != "succeeded" {
		t.Fatalf("change 1: %v", c1["status"])
	}
	cost := section(c1, "cost")
	if cost["monthly_current"] != 300.0 || cost["monthly_delta"] != 900.0 || cost["currency"] != "EUR" || cost["level"] != "estimate" {
		t.Fatalf("cost: %v", cost)
	}
	if d := section(c1, "downtime"); d["expected"] != "none" || d["historical_samples"] != 0.0 {
		t.Fatalf("downtime: %v", d)
	}
	if r := section(c1, "recovery"); r["feasibility"] != "reversible" {
		t.Fatalf("recovery: %v", r)
	}
	if c := section(c1, "compatibility"); !hasCode(c, "no_version_change") {
		t.Fatalf("compatibility: %v", c)
	}
	if s := section(c1, "security"); !hasCode(s, "none") {
		t.Fatalf("security: %v", s)
	}

	// Predicted vs actual (CAP-NEX-013): the verified change records its comparison.
	cmp, ok := c1["comparison"].(map[string]any)
	if !ok || cmp["matched"].(float64) < 1 || cmp["mismatched"].(float64) != 0 {
		t.Fatalf("comparison: %v", c1["comparison"])
	}
	aspects := map[string]bool{}
	for _, it := range cmp["items"].([]any) {
		aspects[it.(map[string]any)["aspect"].(string)] = true
	}
	if !aspects["plan"] || !aspects["duration"] || !aspects["recovery"] {
		t.Fatalf("comparison aspects: %v", aspects)
	}

	// Scaling to zero: full outage, high capacity finding, cost delta -100%. History now has one run.
	c2 := change(0)
	d := section(c2, "downtime")
	if d["expected"] != "full" || d["historical_samples"] != 1.0 || d["apply_p50_seconds"] == nil {
		t.Fatalf("downtime for scale to zero: %v", d)
	}
	cost = section(c2, "cost")
	if !hasCode(cost, "capacity") || cost["monthly_delta"] != -300.0 {
		t.Fatalf("cost for scale to zero: %v", cost)
	}
	if section(c2, "cost")["capacity_change"] != "replicas 4 -> 0 (-4)" {
		t.Fatalf("capacity: %v", cost["capacity_change"])
	}
}
