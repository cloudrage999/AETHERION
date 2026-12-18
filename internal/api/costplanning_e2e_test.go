package api_test

import (
	"testing"
	"time"
)

// TestCostPlanning covers cost-aware architecture planning, provider comparison on rate cards
// with sources, honest handling of unpriced units and currencies, a decision fixed with its
// projection, and projected-versus-actual cost from imported bills (CAP-FIN-010, CAP-FIN-011,
// CAP-NEX-035).
func TestCostPlanning(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	m := func(v any) map[string]any { return v.(map[string]any) }
	list := func(v any) []any { return v.([]any) }

	card := func(name, provider, cur string, prices map[string]float64, want int) map[string]any {
		return e.do("PUT", o+"/cost-rate-cards", tok, map[string]any{"name": name, "provider": provider, "currency": cur, "prices": prices, "source": "price list 2026-12, quote Q-17"}, want)
	}
	e.do("PUT", o+"/cost-rate-cards", tok, map[string]any{"name": "x", "provider": "p", "currency": "EUR", "prices": map[string]float64{"vcpu.month": 1}}, 400) // no source
	card("x", "p", "EURO", map[string]float64{"vcpu.month": 1}, 400)
	card("x", "p", "EUR", map[string]float64{"VCPU": 1}, 400)
	card("x", "p", "EUR", map[string]float64{"vcpu.month": -1}, 400)
	cloudA := card("cloud-a", "Cloud A", "EUR", map[string]float64{"vcpu.month": 20, "memory_gb.month": 3, "storage_gb.month": 0.1, "managed_pg.month": 180, "egress_gb": 0.08}, 200)["id"].(string)
	metal := card("metal-b", "Metal B", "eur", map[string]float64{"vcpu.month": 6, "memory_gb.month": 1, "storage_gb.month": 0.05, "egress_gb": 0}, 200)["id"].(string)
	usd := card("cloud-c", "Cloud C", "USD", map[string]float64{"vcpu.month": 18, "memory_gb.month": 2.5, "storage_gb.month": 0.09, "managed_pg.month": 150, "egress_gb": 0.09}, 200)["id"].(string)
	// Replacing a card by name keeps one card.
	card("metal-b", "Metal B", "EUR", map[string]float64{"vcpu.month": 6, "memory_gb.month": 1, "storage_gb.month": 0.05, "egress_gb": 0}, 200)
	if n := len(list(e.do("GET", o+"/cost-rate-cards", tok, nil, 200)["items"])); n != 3 {
		t.Fatalf("cards: %d", n)
	}

	pid := e.do("POST", o+"/projects", tok, map[string]any{"slug": "orders", "name": "Orders"}, 201)["id"].(string)
	alts := []any{
		map[string]any{"name": "managed", "description": "app on VMs, managed PostgreSQL", "components": []any{
			map[string]any{"name": "app", "unit": "vcpu.month", "quantity": 8}, map[string]any{"name": "app", "unit": "memory_gb.month", "quantity": 32},
			map[string]any{"name": "db", "unit": "managed_pg.month", "quantity": 1}, map[string]any{"name": "traffic", "unit": "egress_gb", "quantity": 1000}}},
		map[string]any{"name": "self-hosted", "description": "app and PostgreSQL on VMs", "components": []any{
			map[string]any{"name": "app", "unit": "vcpu.month", "quantity": 8}, map[string]any{"name": "app", "unit": "memory_gb.month", "quantity": 32},
			map[string]any{"name": "db", "unit": "vcpu.month", "quantity": 4}, map[string]any{"name": "db", "unit": "memory_gb.month", "quantity": 16},
			map[string]any{"name": "db", "unit": "storage_gb.month", "quantity": 500}, map[string]any{"name": "traffic", "unit": "egress_gb", "quantity": 1000}}},
	}
	e.do("POST", o+"/cost-plans", tok, map[string]any{"name": "Orders platform", "alternatives": []any{}}, 400)
	e.do("POST", o+"/cost-plans", tok, map[string]any{"name": "Orders platform", "alternatives": []any{alts[0], alts[0]}}, 400)
	e.do("POST", o+"/cost-plans", tok, map[string]any{"name": "Orders platform", "alternatives": alts, "project_id": "00000000-0000-7000-8000-000000000000"}, 400)
	plan := e.do("POST", o+"/cost-plans", tok, map[string]any{"name": "Orders platform", "alternatives": alts, "project_id": pid}, 201)
	id := plan["id"].(string)

	cmp := m(e.do("GET", o+"/cost-plans/"+id, tok, nil, 200)["comparison"])
	cells := map[string]map[string]any{}
	for _, c := range list(cmp["cells"]) {
		cells[m(c)["alternative"].(string)+"@"+m(c)["rate_card"].(string)] = m(c)
	}
	if len(cells) != 6 {
		t.Fatalf("cells: %v", cells)
	}
	// managed@cloud-a = 8*20 + 32*3 + 180 + 1000*0.08 = 160+96+180+80 = 516
	// self-hosted@cloud-a = 12*20 + 48*3 + 500*0.1 + 80 = 240+144+50+80 = 514
	// self-hosted@metal-b = 12*6 + 48*1 + 500*0.05 + 0 = 72+48+25 = 145
	// managed@metal-b: no managed_pg price -> incomplete, not ranked, never zero-filled
	want := map[string]float64{"managed@cloud-a": 516, "self-hosted@cloud-a": 514, "self-hosted@metal-b": 145}
	for k, v := range want {
		if cells[k]["monthly"].(float64) != v || cells[k]["complete"] != true {
			t.Fatalf("%s: %v", k, cells[k])
		}
	}
	mb := cells["managed@metal-b"]
	if mb["complete"] != false || mb["rank"] != nil || list(mb["missing_units"])[0] != "managed_pg.month" {
		t.Fatalf("incomplete cell: %v", mb)
	}
	if cells["self-hosted@metal-b"]["rank"].(float64) != 1 || cells["managed@cloud-a"]["rank"].(float64) != 3 {
		t.Fatalf("ranks: %v", cells)
	}
	if m(cmp["cheapest_by_currency"])["EUR"] != "self-hosted @ metal-b" || m(cmp["cheapest_by_currency"])["USD"] == nil {
		t.Fatalf("cheapest per currency, not converted: %v", cmp["cheapest_by_currency"])
	}
	if b := m(cells["self-hosted@metal-b"]["breakdown"]); b["db"].(float64) != 24+16+25 || b["app"].(float64) != 48+32 {
		t.Fatalf("breakdown: %v", b)
	}
	// A subset of cards.
	if n := len(list(m(e.do("GET", o+"/cost-plans/"+id+"?rate_cards="+usd, tok, nil, 200)["comparison"])["cells"])); n != 2 {
		t.Fatalf("subset: %d", n)
	}

	// Decide: a rationale is required; an incomplete card cannot be chosen.
	e.do("POST", o+"/cost-plans/"+id+"/decide", tok, map[string]any{"alternative": "self-hosted", "rate_card_id": metal}, 400)
	e.do("POST", o+"/cost-plans/"+id+"/decide", tok, map[string]any{"alternative": "managed", "rate_card_id": metal, "rationale": "x"}, 400)
	d := e.do("POST", o+"/cost-plans/"+id+"/decide", tok, map[string]any{"alternative": "self-hosted", "rate_card_id": metal, "rationale": "team runs PostgreSQL already; 72% cheaper than cloud-a"}, 200)
	if d["status"] != "decided" || d["projected_monthly"].(float64) != 145 || d["projected_currency"] != "EUR" {
		t.Fatalf("decision: %v", d)
	}
	e.do("POST", o+"/cost-plans/"+id+"/decide", tok, map[string]any{"alternative": "managed", "rate_card_id": cloudA, "rationale": "x"}, 409)
	if v := m(d["projected_vs_actual"]); v["assessment"] != "no_data" {
		t.Fatalf("before bills: %v", v)
	}

	// Actual bills arrive for the project: 30 days at 5.50 EUR = 165 EUR, 13.8% over.
	recs := []any{}
	for i := 1; i <= 30; i++ {
		day := time.Now().UTC().AddDate(0, 0, -i).Format("2006-01-02")
		recs = append(recs, map[string]any{"key": "d" + day, "period_start": day + "T00:00:00Z", "period_end": day + "T23:59:59Z", "amount": 5.5, "project": "orders"})
	}
	e.do("POST", o+"/costs/import", tok, map[string]any{"source": "metal-b-bill", "kind": "actual", "currency": "EUR", "granularity": "day", "records": recs}, 201)
	v := m(e.do("GET", o+"/cost-plans/"+id, tok, nil, 200)["projected_vs_actual"])
	if v["actual_last_30_days"].(float64) != 165 || v["delta"].(float64) != 20 || v["assessment"] != "over" || v["delta_pct"].(float64) != 13.79 {
		t.Fatalf("variance: %v", v)
	}
	if lastAuditSeqAction(e, tok, "cost.plan_decided") == 0 {
		t.Fatal("decision must be audited")
	}
	// Viewers read, never write.
	e.do("POST", o+"/members", tok, map[string]any{"email": "cp-v@example.test", "display_name": "V", "role": "viewer", "password": "viewer-long-password"}, 201)
	vt := e.login("cp-v@example.test", "viewer-long-password")
	e.do("GET", o+"/cost-plans/"+id, vt, nil, 200)
	card("y", "p", "EUR", map[string]float64{"vcpu.month": 1}, 200)
	e.do("PUT", o+"/cost-rate-cards", vt, map[string]any{"name": "z", "provider": "p", "currency": "EUR", "prices": map[string]float64{"a": 1}, "source": "s"}, 403)
}
