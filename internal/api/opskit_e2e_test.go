package api_test

import (
	"encoding/json"
	"net/http"
	"os"
	"testing"

	"github.com/jackc/pgx/v5"
)

// TestOperationsKit sets up observability and backups for a product in one step (CAP-S2P-016):
// a dry run, then on-call, runbook, alerting, an SLO, a restore-verified PostgreSQL backup
// policy with a DR plan, and a Grafana dashboard through the change engine. A real backup and
// DR drill then make readiness's operations and recovery checks pass, and a second run keeps
// everything as it is.
func TestOperationsKit(t *testing.T) {
	grafana := os.Getenv("AETHER_TEST_GRAFANA")
	if grafana == "" {
		t.Skip("SKIPPED: needs AETHER_TEST_GRAFANA")
	}
	e := setup(t)
	prepareTarget(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	m := func(v any) map[string]any { return v.(map[string]any) }
	list := func(v any) []any { return v.([]any) }
	e.do("POST", o+"/members", tok, map[string]any{"email": "kit-admin@example.test", "display_name": "Second admin", "role": "admin", "password": "long-enough-password"}, 201)
	appr := e.login("kit-admin@example.test", "long-enough-password")
	e.do("POST", o+"/members", tok, map[string]any{"email": "kit-dev@example.test", "display_name": "Dev", "role": "developer", "password": "long-enough-password"}, 201)
	dev := e.login("kit-dev@example.test", "long-enough-password")
	var adminID string
	if err := e.srv.DB.System(e.ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(e.ctx, `SELECT id::text FROM users WHERE email=$1`, adminEmail).Scan(&adminID)
	}); err != nil {
		t.Fatal(err)
	}

	svc := m(e.do("POST", o+"/ops/services", tok, map[string]any{"name": "orders", "title": "Orders", "tier": 1}, 201)["service"])["id"].(string)
	kit := o + "/ops/services/" + svc + "/operations-kit"
	e.do("POST", kit, tok, map[string]any{}, 400) // no owner to page
	e.do("PATCH", o+"/ops/services/"+svc, tok, map[string]any{"owner_id": adminID, "team": "commerce"}, 200)
	e.do("POST", kit, dev, map[string]any{}, 403)

	host, user, pass, dbname := targetDSN()
	ref := e.do("POST", o+"/secrets", tok, map[string]any{"name": "pg", "value": pass}, 201)["ref"].(string)
	db := m(e.do("POST", o+"/connections", tok, map[string]any{"name": "orders-db", "provider": "postgresql", "tier": "production", "secret_ref": ref,
		"config": map[string]any{"host": host, "user": user, "database": dbname, "sslmode": "disable", "discover_all_databases": false}}, 201)["connection"])["id"].(string)
	gref := e.do("POST", o+"/secrets", tok, map[string]any{"name": "grafana", "value": os.Getenv("AETHER_TEST_GRAFANA_PASSWORD")}, 201)["ref"].(string)
	gr := m(e.do("POST", o+"/connections", tok, map[string]any{"name": "grafana", "provider": "grafana", "secret_ref": gref, "discover": true,
		"config": map[string]any{"url": grafana, "user": "admin", "allow_http": true}}, 201)["connection"])["id"].(string)
	e.drive(func() bool {
		return m(e.do("GET", o+"/connections/"+gr, tok, nil, 200)["connection"])["status"] == "connected"
	})

	body := map[string]any{
		"slos":      []any{map[string]any{"name": "availability", "sli": "non-5xx share of order API requests", "objective": 99.9}, map[string]any{"name": "latency", "sli": "requests under 300 ms", "objective": 99}},
		"backup":    map[string]any{"connection_id": db, "schemas": []string{"shop"}, "interval_hours": 12, "retention_days": 7, "rto_minutes": 30},
		"dashboard": map[string]any{"connection_id": gr},
	}
	actions := func(r map[string]any) map[string]string {
		out := map[string]string{}
		for _, it := range list(r["items"]) {
			out[m(it)["kind"].(string)+":"+m(it)["name"].(string)] = m(it)["action"].(string)
		}
		return out
	}

	// Dry run: the plan, nothing created.
	dry := e.do("POST", kit, tok, merge(body, map[string]any{"dry_run": true}), 200)
	if a := actions(dry); len(a) != 8 || a["escalation_policy:orders-oncall"] != "create" || a["slo:latency"] != "create" || a["dashboard:aeth-orders"] != "create" || a["dr_plan:orders"] != "create" {
		t.Fatalf("dry run: %v", a)
	}
	if n := len(list(e.do("GET", o+"/slos?service_id="+svc, tok, nil, 200)["items"])); n != 0 {
		t.Fatalf("dry run created %d SLOs", n)
	}

	// Apply.
	res := e.do("POST", kit, tok, body, 201)
	a := actions(res)
	if a["escalation_policy:orders-oncall"] != "created" || a["runbook:orders-recovery"] != "created" || a["alert_rule:orders-critical"] != "created" ||
		a["slo:availability"] != "created" || a["backup_policy:orders-db"] != "created" || a["dr_plan:orders"] != "created" || a["dashboard:aeth-orders"] != "requested" {
		t.Fatalf("apply: %v", res)
	}
	if m(e.do("GET", o+"/ops/services/"+svc, tok, nil, 200)["service"])["escalation_policy_id"] == nil {
		t.Fatal("the service must page through the new policy")
	}
	// The dashboard is a production change: it waits for a second admin, then is verified.
	var dash string
	for _, it := range list(res["items"]) {
		if m(it)["kind"] == "dashboard" {
			dash = m(it)["id"].(string)
		}
	}
	got := e.waitTerminal(tok, "acme", dash)
	if got["status"] == "awaiting_approval" {
		e.do("POST", o+"/changes/"+dash+"/approve", appr, map[string]any{"comment": "ok"}, 200)
		got = e.waitTerminal(tok, "acme", dash)
	}
	if got["status"] != "succeeded" || got["simulated"] == true {
		t.Fatalf("dashboard change: %v", got)
	}
	req, _ := http.NewRequest("GET", grafana+"/api/dashboards/uid/aeth-orders", nil)
	req.SetBasicAuth("admin", os.Getenv("AETHER_TEST_GRAFANA_PASSWORD"))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var gd struct {
		Dashboard struct {
			Title  string `json:"title"`
			Panels []any  `json:"panels"`
		} `json:"dashboard"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&gd)
	resp.Body.Close()
	if gd.Dashboard.Title != "Orders (orders)" || len(gd.Dashboard.Panels) != 3 {
		t.Fatalf("grafana dashboard: %+v", gd)
	}

	// A real backup and DR drill; readiness's operations and recovery checks then pass.
	bpol, plan := res["backup_policy_id"].(string), res["dr_plan_id"].(string)
	bid := m(e.do("POST", o+"/backup-policies/"+bpol+"/run", tok, nil, 202)["backup"])["id"].(string)
	e.drive(func() bool {
		st := m(e.do("GET", o+"/backups/"+bid, tok, nil, 200)["backup"])["status"]
		return st == "verified" || st == "failed" || st == "verification_failed"
	})
	dr := m(e.do("POST", o+"/dr/plans/"+plan+"/drills", tok, nil, 201)["drill"])["id"].(string)
	e.drive(func() bool { return m(e.do("GET", o+"/dr/drills/"+dr, tok, nil, 200)["drill"])["status"] != "running" })
	ev := e.do("POST", o+"/readiness-evaluations", tok, map[string]any{"service_id": svc, "profile": "prelaunch", "backup_policy_ids": []string{bpol}, "dr_plan_id": plan}, 201)
	for _, c := range list(ev["checks"]) {
		switch m(c)["id"] {
		case "ownership", "oncall", "runbook", "alerting", "slo", "backups", "dr_drill", "open_incidents":
			if m(c)["status"] != "pass" {
				t.Fatalf("readiness %s: %v", m(c)["id"], c)
			}
		}
	}

	// Idempotent: a second run keeps everything.
	again := e.do("POST", kit, tok, merge(body, map[string]any{"dashboard": nil}), 201)
	for k, v := range actions(again) {
		if v != "exists" {
			t.Fatalf("second run %s: %s", k, v)
		}
	}
}
