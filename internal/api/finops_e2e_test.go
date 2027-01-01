package api_test

// End-to-end test for cost and budgets: imports with source, currency, granularity and
// confidence (FIN-001), estimates kept apart from actuals (FIN-002), attribution (FIN-003),
// budgets with alerts that block over-budget provisioning (FIN-004), allocation of budget to
// projects (RPF-007), orphan and idle detection (FIN-008), recommendations with evidence,
// impact, risk, change cost and rollback (FIN-013) and resource cost fields (RES-010).

import (
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/blueprints/examples"
)

func TestFinOps(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	sim := e.do("POST", o+"/connections", tok, map[string]any{"name": "sim", "provider": "simulated", "discover": true}, 201)["connection"].(map[string]any)["id"].(string)
	e.drive(func() bool {
		return e.do("GET", o+"/connections/"+sim, tok, nil, 200)["connection"].(map[string]any)["status"] == "connected"
	})
	pid := e.do("POST", o+"/projects", tok, map[string]any{"slug": "payments", "name": "Payments"}, 201)["id"].(string)
	ent := e.do("GET", o+"/entities?type=k8s.deployment&limit=1", tok, nil, 200)["items"].([]any)[0].(map[string]any)["id"].(string)
	src, _ := fs.ReadFile(examples.FS, "checkout-load-test.yaml")
	bp := e.do("POST", o+"/blueprints", tok, map[string]any{"source": string(src)}, 201)["id"].(string)
	e.do("POST", o+"/blueprints/"+bp+"/publish", tok, nil, 200)

	// ---- rate card and estimates ----
	e.do("PUT", o+"/cost-rates", tok, map[string]any{"provider": "nope", "operation": "x", "monthly": 1, "currency": "EUR"}, 400)
	e.do("PUT", o+"/cost-rates", tok, map[string]any{"provider": "simulated", "operation": "simulated.scale_deployment", "monthly": 150, "currency": "eur"}, 400)
	e.do("PUT", o+"/cost-rates", tok, map[string]any{"provider": "simulated", "operation": "simulated.scale_deployment", "monthly": 150, "currency": "EUR"}, 200)
	est := e.do("POST", o+"/costs/estimate", tok, map[string]any{"items": []any{
		map[string]any{"resource": "a", "provider": "simulated", "operation": "simulated.scale_deployment"},
		map[string]any{"resource": "b", "provider": "simulated", "operation": "simulated.scale_deployment"},
		map[string]any{"resource": "c", "provider": "simulated", "operation": "simulated.restart"}}}, 200)["estimate"].(map[string]any)
	if est["monthly"].(float64) != 300 || est["kind"] != "estimate" || len(est["unpriced"].([]any)) != 1 {
		t.Fatalf("estimate: %v", est)
	}

	// ---- imports (FIN-001) ----
	day := func(d int) string { return time.Now().UTC().AddDate(0, 0, -d).Format("2006-01-02") }
	now := time.Now().UTC()
	if now.Day() < 3 { // keep every record inside the current month
		day = func(d int) string {
			return time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC).Format("2006-01-02")
		}
	}
	rec := func(key string, amount float64, extra map[string]any) map[string]any {
		r := map[string]any{"key": key, "period_start": day(1) + "T00:00:00Z", "period_end": day(1) + "T23:59:59Z", "amount": amount}
		for k, v := range extra {
			r[k] = v
		}
		return r
	}
	imp := e.do("POST", o+"/costs/import", tok, map[string]any{"source": "cloud-bill", "kind": "actual", "currency": "EUR", "granularity": "day",
		"records": []any{
			rec("k1", 400, map[string]any{"project": "payments"}),
			rec("k2", 100, map[string]any{"entity_id": ent, "team": "search"}),
			rec("k3", 50, nil),
			rec("k4", 10, map[string]any{"currency": "euro"}),
			map[string]any{"key": "k5", "period_start": day(1) + "T10:00:00Z", "period_end": day(1) + "T09:00:00Z", "amount": 1},
			rec("k6", 5, map[string]any{"project": "ghost"}),
		}}, 201)
	if imp["accepted"].(float64) != 3 || imp["rejected"].(float64) != 3 || len(imp["errors"].([]any)) != 3 {
		t.Fatalf("import: %v", imp)
	}
	again := e.do("POST", o+"/costs/import", tok, map[string]any{"source": "cloud-bill", "kind": "actual", "currency": "EUR",
		"records": []any{rec("k1", 450, map[string]any{"project": "payments"})}}, 201)
	if again["updated"].(float64) != 1 || again["accepted"].(float64) != 0 {
		t.Fatalf("idempotent re-import: %v", again)
	}
	e.do("POST", o+"/costs/import", tok, map[string]any{"source": "Bad Source", "kind": "actual", "currency": "EUR", "records": []any{rec("x", 1, nil)}}, 400)
	e.do("POST", o+"/costs/import", tok, map[string]any{"source": "plan", "kind": "guess", "currency": "EUR", "records": []any{rec("x", 1, nil)}}, 400)
	// Estimates are imported separately (FIN-002).
	e.do("POST", o+"/costs/import", tok, map[string]any{"source": "plan", "kind": "estimate", "currency": "EUR",
		"records": []any{rec("k1", 999, map[string]any{"project": "payments"})}}, 201)
	// CSV with an extra column kept as a label.
	// One full day by timestamps: date-only bounds would be zero-length on the 1st and 2nd,
	// when day() pins every date to the 1st (that failed CI on 1 January).
	csv := "key,period_start,period_end,amount,project,region\nc1," + day(1) + "T00:00:00Z," + day(1) + "T23:59:59Z,50,payments,eu-west\nc2,not-a-date," + day(1) + ",1,,\n"
	req, _ := http.NewRequest("POST", e.ts.URL+o+"/costs/import?source=billing-csv&kind=actual&currency=EUR&granularity=day", bytes.NewBufferString(csv))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "text/csv")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 201 || !strings.Contains(string(body), `"accepted":1`) || !strings.Contains(string(body), `"rejected":1`) {
		t.Fatalf("csv import: %d %s", resp.StatusCode, body)
	}
	if n := len(e.do("GET", o+"/costs/imports", tok, nil, 200)["items"].([]any)); n != 4 {
		t.Fatalf("imports listed: %d", n)
	}

	// ---- attribution report (FIN-003) ----
	rep := e.do("GET", o+"/costs/report?group_by=project", tok, nil, 200)
	byKey := map[string]map[string]any{}
	for _, x := range rep["items"].([]any) {
		m := x.(map[string]any)
		byKey[m["key"].(string)] = m
	}
	if p := byKey["payments"]; p == nil || p["actual"].(float64) != 500 || p["estimate"].(float64) != 999 {
		t.Fatalf("project attribution must keep actual and estimate apart: %v", byKey)
	}
	tot := rep["totals"].(map[string]any)["EUR"].(map[string]any)
	if tot["actual"].(float64) != 650 || tot["estimate"].(float64) != 999 {
		t.Fatalf("totals: %v", tot)
	}
	teams := fmt.Sprint(e.do("GET", o+"/costs/report?group_by=team", tok, nil, 200)["items"])
	if !strings.Contains(teams, "search") {
		t.Fatalf("team attribution: %s", teams)
	}
	e.do("GET", o+"/costs/report?group_by=astrology", tok, nil, 400)
	e.do("GET", o+"/costs/report?from=2026-13-01", tok, nil, 400)

	// ---- budgets, allocations and alerts (FIN-004, RPF-007) ----
	org := e.do("POST", o+"/budgets", tok, map[string]any{"name": "Org monthly", "scope_kind": "org", "amount": 1000, "currency": "EUR"}, 201)
	if org["spent"].(float64) != 650 || org["status"] != "warning" {
		t.Fatalf("org budget: %v", org)
	}
	e.do("POST", o+"/budgets", tok, map[string]any{"name": "bad", "scope_kind": "project", "scope_id": "ghost", "amount": 1, "currency": "EUR"}, 400)
	e.do("POST", o+"/budgets", tok, map[string]any{"name": "usd", "scope_kind": "project", "scope_id": pid, "parent_id": org["id"], "amount": 10, "currency": "USD"}, 400)
	pb := e.do("POST", o+"/budgets", tok, map[string]any{"name": "Payments", "scope_kind": "project", "scope_id": "payments", "parent_id": org["id"],
		"amount": 600, "currency": "EUR", "enforce": true}, 201)
	if pb["spent"].(float64) != 500 || pb["scope_label"] != "payments" {
		t.Fatalf("project budget: %v", pb)
	}
	over := e.do("POST", o+"/budgets", tok, map[string]any{"name": "Search", "scope_kind": "team", "scope_id": "search", "parent_id": org["id"], "amount": 500, "currency": "EUR"}, 409)
	if !strings.Contains(fmt.Sprint(over), "above the parent budget") {
		t.Fatalf("allocation over parent: %v", over)
	}
	alerts := e.do("GET", o+"/budget-alerts", tok, nil, 200)["items"].([]any)
	if len(alerts) != 3 { // org 50%; payments 50% and 80%
		t.Fatalf("alerts: %v", alerts)
	}
	e.drive(func() bool {
		return strings.Contains(fmt.Sprint(e.do("GET", o+"/notifications", tok, nil, 200)["items"]), "budget_threshold")
	})

	// Enforcing budget blocks an install that would exceed it; the estimate is reported.
	envBody := func(name string, project string) map[string]any {
		b := map[string]any{"name": name, "type": "test", "blueprint_id": bp, "bindings": map[string]any{"platform": sim}, "ttl_hours": 2}
		if project != "" {
			b["project_id"] = project
		}
		return b
	}
	blocked := e.do("POST", o+"/environments", tok, envBody("pay-load", pid), 409)
	if blocked["error"].(map[string]any)["code"] != "budget_exceeded" || !strings.Contains(fmt.Sprint(blocked), "300") {
		t.Fatalf("over-budget install must be refused: %v", blocked)
	}
	free := e.do("POST", o+"/environments", tok, envBody("org-load", ""), 201)
	if free["estimated_monthly"].(float64) != 300 || free["estimate_currency"] != "EUR" {
		t.Fatalf("environment keeps its estimate: %v", free)
	}
	e.do("PUT", o+"/budgets/"+pb["id"].(string), tok, map[string]any{"name": "Payments", "scope_kind": "project", "scope_id": pid, "parent_id": org["id"],
		"amount": 900, "currency": "EUR", "enforce": true}, 200)
	e.do("POST", o+"/environments", tok, envBody("pay-load", pid), 201)
	e.do("DELETE", o+"/budgets/"+org["id"].(string), tok, nil, 409) // has allocations
	bd := e.do("GET", o+"/budgets/"+pb["id"].(string), tok, nil, 200)
	if len(bd["alerts"].([]any)) != 2 {
		t.Fatalf("budget detail alerts: %v", bd["alerts"])
	}

	// ---- waste and recommendations (FIN-008, FIN-013) ----
	sim2 := e.do("POST", o+"/connections", tok, map[string]any{"name": "sim2", "provider": "simulated"}, 201)["connection"].(map[string]any)["id"].(string)
	res := e.do("POST", o+"/resources", tok, map[string]any{"connection_id": sim2, "name": "Spare cluster", "kind": "platform", "owner_party": "Acme",
		"rights": map[string]any{"ip": "Acme", "data": "Acme", "infrastructure": "Acme"}}, 201)["id"].(string)
	e.do("PATCH", o+"/resources/"+res+"/cost", tok, map[string]any{"monthly_cost": 120}, 400) // currency needed
	rc := e.do("PATCH", o+"/resources/"+res+"/cost", tok, map[string]any{"cost_center": "CC-42", "chargeback_code": "OPS", "monthly_cost": 120, "currency": "EUR"}, 200)
	if rc["cost_center"] != "CC-42" {
		t.Fatalf("resource cost: %v", rc)
	}
	if c := e.do("GET", o+"/resources/"+res, tok, nil, 200)["cost"].(map[string]any); c["monthly_cost"].(float64) != 120 {
		t.Fatalf("resource exposes cost fields: %v", c)
	}
	e.drive(func() bool {
		return e.do("GET", o+"/environments/"+free["id"].(string), tok, nil, 200)["status"] == "ready"
	})
	orgID := mustOrgID(e, tok, "acme")
	if err := e.srv.DB.InTenant(e.ctx, orgID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(e.ctx, `UPDATE entities SET lifecycle_state='missing' WHERE id=$1`, ent); err != nil {
			return err
		}
		_, err := tx.Exec(e.ctx, `UPDATE environments SET expires_at=now()-interval '1 hour' WHERE id=$1`, free["id"])
		return err
	}); err != nil {
		t.Fatal(err)
	}
	waste := e.do("GET", o+"/costs/waste?idle_days=0", tok, nil, 200)["items"].([]any)
	kinds := map[string]bool{}
	for _, w := range waste {
		kinds[w.(map[string]any)["kind"].(string)] = true
	}
	for _, k := range []string{"orphan_cost", "unattributed_cost", "idle_resource", "expired_environment"} {
		if !kinds[k] {
			t.Fatalf("waste finding %s missing: %v", k, waste)
		}
	}
	ref := e.do("POST", o+"/cost-recommendations/refresh?idle_days=0", tok, nil, 200)
	if ref["opened"].(float64) != 4 {
		t.Fatalf("recommendations opened: %v", ref)
	}
	if e.do("POST", o+"/cost-recommendations/refresh?idle_days=0", tok, nil, 200)["opened"].(float64) != 0 {
		t.Fatal("refresh must be idempotent")
	}
	recs := e.do("GET", o+"/cost-recommendations", tok, nil, 200)["items"].([]any)
	var idleRec, envRec string
	for _, x := range recs {
		r := x.(map[string]any)
		if r["rollback"] == "" || r["risk"] == "" || r["change_cost"] == "" || r["evidence"] == nil {
			t.Fatalf("recommendation lacks evidence/risk/rollback: %v", r)
		}
		switch r["kind"] {
		case "idle_resource":
			idleRec = r["id"].(string)
			if r["impact_monthly"].(float64) != 120 {
				t.Fatalf("idle impact from declared cost: %v", r)
			}
		case "expired_environment":
			envRec = r["id"].(string)
			if !strings.HasSuffix(r["action"].(map[string]any)["path"].(string), "/teardown") {
				t.Fatalf("env action: %v", r["action"])
			}
		}
	}
	e.do("POST", o+"/cost-recommendations/"+idleRec+"/decide", tok, map[string]any{"decision": "dismissed"}, 400)
	e.do("POST", o+"/cost-recommendations/"+idleRec+"/decide", tok, map[string]any{"decision": "dismissed", "note": "kept as DR spare"}, 200)
	e.do("POST", o+"/cost-recommendations/"+envRec+"/decide", tok, map[string]any{"decision": "accepted"}, 200)
	e.do("POST", o+"/cost-recommendations/"+idleRec+"/decide", tok, map[string]any{"decision": "accepted"}, 409)
	// Acting on the recommendation resolves it on the next refresh.
	e.do("POST", o+"/environments/"+free["id"].(string)+"/teardown", tok, map[string]any{"reason": "cost recommendation"}, 200)
	e.drive(func() bool {
		return e.do("GET", o+"/environments/"+free["id"].(string), tok, nil, 200)["status"] == "torn_down"
	})
	if e.do("POST", o+"/cost-recommendations/refresh?idle_days=0", tok, nil, 200)["resolved"].(float64) < 1 {
		t.Fatal("finished recommendation must resolve")
	}
	if len(e.do("GET", o+"/cost-recommendations?status=dismissed", tok, nil, 200)["items"].([]any)) != 1 {
		t.Fatal("dismissed recommendation must be kept with its reason")
	}

	// ---- permissions and isolation ----
	e.do("POST", o+"/members", tok, map[string]any{"email": "v@example.test", "display_name": "V", "role": "viewer", "password": "viewer-long-password"}, 201)
	v := e.login("v@example.test", "viewer-long-password")
	e.do("GET", o+"/costs/report", v, nil, 200)
	e.do("POST", o+"/costs/import", v, map[string]any{"source": "x", "kind": "actual", "currency": "EUR", "records": []any{rec("z", 1, nil)}}, 403)
	e.do("POST", o+"/budgets", v, map[string]any{"name": "x", "scope_kind": "org", "amount": 1, "currency": "EUR"}, 403)
	e.do("POST", "/api/v1/orgs", v, map[string]any{"slug": "vco", "name": "V Co"}, 201)
	e.do("GET", "/api/v1/orgs/vco/budgets", tok, nil, 404)
	if n := len(e.do("GET", "/api/v1/orgs/vco/budgets", v, nil, 200)["items"].([]any)); n != 0 {
		t.Fatalf("budgets leak across tenants: %d", n)
	}
	e.do("GET", "/api/v1/orgs/vco/budgets/"+org["id"].(string), v, nil, 404)
}
