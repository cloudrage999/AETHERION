package api_test

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// TestProviderWorkspace covers the investor and resource-provider workspace (CAP-UXW-003):
// resources grouped by owning party with capacity, allocations and utilization, capacity and
// spend commitments measured against allocations and cost records, and the ownership record.
func TestProviderWorkspace(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	m := func(v any) map[string]any { return v.(map[string]any) }
	list := func(v any) []any { return v.([]any) }
	e.do("POST", o+"/members", tok, map[string]any{"email": "appr-pw@example.test", "display_name": "A", "role": "approver", "password": "long-enough-password"}, 201)
	appr := e.login("appr-pw@example.test", "long-enough-password")
	e.do("POST", o+"/members", tok, map[string]any{"email": "viewer-pw@example.test", "display_name": "V", "role": "viewer", "password": "long-enough-password"}, 201)
	viewer := e.login("viewer-pw@example.test", "long-enough-password")
	sim := m(e.do("POST", o+"/connections", tok, map[string]any{"name": "sim", "provider": "simulated"}, 201)["connection"])["id"].(string)
	sim2 := m(e.do("POST", o+"/connections", tok, map[string]any{"name": "sim2", "provider": "simulated"}, 201)["connection"])["id"].(string)
	p1 := e.do("POST", o+"/projects", tok, map[string]any{"slug": "checkout", "name": "Checkout"}, 201)["id"].(string)
	rights := map[string]any{"ip": "Acme Retail", "data": "Acme Retail", "infrastructure": "Northwind Hosting"}
	rid := e.do("POST", o+"/resources", tok, map[string]any{"connection_id": sim, "name": "GPU pool", "kind": "infrastructure", "owner_party": "Northwind Hosting",
		"owner_contact": "ops@northwind.example", "rights": rights, "max_allocations": 2}, 201)["id"].(string)
	e.do("POST", o+"/resources", tok, map[string]any{"connection_id": sim2, "name": "Data lake", "kind": "data", "owner_party": "Fjord Data",
		"owner_contact": "x@fjord.example", "rights": map[string]any{"ip": "Fjord", "data": "Fjord", "infrastructure": "Fjord"}}, 201)
	a := e.do("POST", o+"/resources/"+rid+"/allocations", tok, map[string]any{"project_id": p1, "purpose": "training"}, 201)
	e.do("POST", o+"/resource-allocations/"+a["id"].(string)+"/approve", appr, map[string]any{"note": "ok"}, 200)

	now := time.Now().UTC()
	from, to := now.AddDate(0, 0, -10).Format("2006-01-02"), now.AddDate(0, 0, 20).Format("2006-01-02")
	c := func(body map[string]any, want int) map[string]any {
		t.Helper()
		return e.do("POST", o+"/resource-commitments", tok, merge(map[string]any{"resource_id": rid, "party": "Northwind Hosting", "starts_on": from, "ends_on": to}, body), want)
	}
	c(map[string]any{"kind": "capacity", "quantity": 3}, 400) // beyond the resource's maximum
	c(map[string]any{"kind": "capacity", "quantity": 2, "amount": 5}, 400)
	c(map[string]any{"kind": "spend", "amount": 500}, 400) // currency missing
	c(map[string]any{"kind": "capacity", "quantity": 1, "ends_on": "2020-01-01"}, 400)
	e.do("POST", o+"/resource-commitments", viewer, map[string]any{"resource_id": rid, "party": "x", "kind": "capacity", "quantity": 1, "starts_on": from, "ends_on": to}, 403)
	capC := c(map[string]any{"kind": "capacity", "quantity": 2, "reference": "MSA-2027-04"}, 201)
	if capC["state"] != "active" || capC["actual"].(float64) != 1 || capC["progress"].(float64) != 0.5 {
		t.Fatalf("capacity commitment: %v", capC)
	}
	sp := c(map[string]any{"kind": "spend", "amount": 500, "currency": "eur", "party": "Acme Retail"}, 201)
	if sp["actual"].(float64) != 0 || sp["currency"] != "EUR" {
		t.Fatalf("spend commitment: %v", sp)
	}
	d := now.AddDate(0, 0, -2).Format("2006-01-02")
	e.do("POST", o+"/costs/import", tok, map[string]any{"source": "gpu-bill", "kind": "actual", "currency": "EUR", "granularity": "day", "records": []any{
		map[string]any{"key": "g1", "period_start": d + "T00:00:00Z", "period_end": d + "T23:59:59Z", "amount": 120, "connection_id": sim},
		map[string]any{"key": "g2", "period_start": d + "T00:00:00Z", "period_end": d + "T23:59:59Z", "amount": 30, "connection_id": sim2},
	}}, 201)

	ws := e.do("GET", o+"/provider-workspace", viewer, nil, 200)
	parties := map[string]map[string]any{}
	for _, p := range list(ws["parties"]) {
		parties[m(p)["party"].(string)] = m(p)
	}
	nw := parties["Northwind Hosting"]
	if len(parties) != 2 || nw["active_allocations"].(float64) != 1 || nw["capacity"].(float64) != 2 || nw["commitments"].(float64) != 2 || nw["commitments_at_risk"].(float64) != 1 {
		t.Fatalf("northwind: %v", nw)
	}
	if fj := parties["Fjord Data"]; fj["unbounded_resources"].(float64) != 1 {
		t.Fatalf("fjord: %v", fj)
	}
	r := m(list(nw["resources"])[0])
	if r["utilization"].(float64) != 0.5 || m(r["actual_cost_30d"])["EUR"].(float64) != 120 || m(r["rights"])["infrastructure"] != "Northwind Hosting" {
		t.Fatalf("resource: %v", r)
	}
	var spend map[string]any
	for _, x := range list(r["commitments"]) {
		if m(x)["kind"] == "spend" {
			spend = m(x)
		}
	}
	if spend["actual"].(float64) != 120 || spend["progress"].(float64) != 0.24 {
		t.Fatalf("spend progress: %v", spend)
	}
	acts := fmt.Sprint(r["ownership_record"])
	for _, want := range []string{"resource.onboard", "Northwind Hosting", "resource.allocation_approved", "resource.commitment_recorded"} {
		if !strings.Contains(acts, want) {
			t.Fatalf("ownership record lacks %s: %s", want, acts)
		}
	}
	one := e.do("GET", o+"/provider-workspace?party=Fjord%20Data", tok, nil, 200)
	if len(list(one["parties"])) != 1 {
		t.Fatalf("filtered: %v", one)
	}
	e.do("GET", o+"/provider-workspace?party=Nobody", tok, nil, 404)
	if cs := list(e.do("GET", o+"/resource-commitments", viewer, nil, 200)["items"]); len(cs) != 2 {
		t.Fatalf("commitments: %v", cs)
	}
}
