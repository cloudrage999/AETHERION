package api_test

import (
	"strings"
	"testing"
	"time"
)

// TestDRDrill covers DR plans and drills (CAP-BDR-013) and recovery runbooks with drill
// evidence (CAP-BDR-015) against a real PostgreSQL target.
func TestDRDrill(t *testing.T) {
	e := setup(t)
	prepareTarget(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	m := func(v any) map[string]any { return v.(map[string]any) }
	list := func(v any) []any { return v.([]any) }
	host, user, pass, dbname := targetDSN()
	ref := e.do("POST", o+"/secrets", tok, map[string]any{"name": "pg", "value": pass}, 201)["ref"].(string)
	conn := m(e.do("POST", o+"/connections", tok, map[string]any{"name": "warehouse", "provider": "postgresql", "tier": "production", "secret_ref": ref,
		"config": map[string]any{"host": host, "user": user, "database": dbname, "sslmode": "disable", "discover_all_databases": false}}, 201)["connection"])["id"].(string)
	pid := m(e.do("POST", o+"/backup-policies", tok, map[string]any{"name": "shop-nightly", "connection_id": conn, "schemas": []string{"shop"},
		"interval_hours": 24, "retention_days": 7}, 201)["policy"])["id"].(string)
	empty := m(e.do("POST", o+"/backup-policies", tok, map[string]any{"name": "shop-empty", "connection_id": conn, "schemas": []string{"shop"},
		"interval_hours": 24, "retention_days": 7}, 201)["policy"])["id"].(string)
	rb := m(e.do("POST", o+"/runbooks", tok, map[string]any{"name": "shop-recovery", "title": "Recover the shop database",
		"steps": []any{map[string]any{"title": "Declare the incident"}, map[string]any{"title": "Restore the newest verified backup"}, map[string]any{"title": "Repoint the application"}}}, 201)["runbook"])

	// ---- validation ----
	e.do("POST", o+"/dr/plans", tok, map[string]any{"name": "x", "policy_ids": []string{}, "rpo_minutes": 60, "rto_minutes": 30}, 400)
	e.do("POST", o+"/dr/plans", tok, map[string]any{"name": "x", "policy_ids": []string{pid, pid}, "rpo_minutes": 60, "rto_minutes": 30}, 400)
	e.do("POST", o+"/dr/plans", tok, map[string]any{"name": "x", "policy_ids": []string{"00000000-0000-7000-8000-000000000000"}, "rpo_minutes": 60, "rto_minutes": 30}, 400)
	e.do("POST", o+"/dr/plans", tok, map[string]any{"name": "x", "policy_ids": []string{pid}, "rpo_minutes": 0, "rto_minutes": 30}, 400)
	rtok := e.do("POST", o+"/tokens", tok, map[string]any{"name": "ro", "scopes": []string{"read"}, "ttl_days": 7}, 201)["token"].(string)
	e.do("POST", o+"/dr/plans", rtok, map[string]any{"name": "x", "policy_ids": []string{pid}, "rpo_minutes": 60, "rto_minutes": 30}, 403)

	plan := m(e.do("POST", o+"/dr/plans", tok, map[string]any{"name": "shop", "description": "Shop database recovery",
		"policy_ids": []string{pid}, "rpo_minutes": 60, "rto_minutes": 30, "runbook_id": rb["id"], "drill_interval_days": 30}, 201)["plan"])
	e.do("POST", o+"/dr/plans", tok, map[string]any{"name": "shop", "policy_ids": []string{pid}, "rpo_minutes": 60, "rto_minutes": 30}, 409)
	if plan["drill_overdue"] != false || plan["last_drill"] != nil {
		t.Fatalf("new plan: %v", plan)
	}

	// ---- a drill without any backup fails honestly ----
	bad := m(e.do("POST", o+"/dr/plans", tok, map[string]any{"name": "empty", "policy_ids": []string{empty}, "rpo_minutes": 60, "rto_minutes": 30}, 201)["plan"])
	d0 := m(e.do("POST", o+"/dr/plans/"+bad["id"].(string)+"/drills", tok, nil, 201)["drill"])
	if d0["status"] != "failed" || !strings.Contains(m(list(d0["items"])[0])["detail"].(string), "no restorable backup") || d0["evidence_id"] == nil {
		t.Fatalf("drill without backups: %v", d0)
	}
	alert := false
	for _, a := range list(e.do("GET", o+"/alerts?status=firing", tok, nil, 200)["items"]) {
		if m(a)["fingerprint"] == "dr:"+bad["id"].(string) {
			alert = true
		}
	}
	if !alert {
		t.Fatal("a failed drill must raise an alert")
	}

	// ---- take a backup, then drill: isolated restore, RPO/RTO measured ----
	bid := m(e.do("POST", o+"/backup-policies/"+pid+"/run", tok, nil, 202)["backup"])["id"].(string)
	e.drive(func() bool {
		st := m(e.do("GET", o+"/backups/"+bid, tok, nil, 200)["backup"])["status"]
		return st == "verified" || st == "failed" || st == "verification_failed"
	})
	d := m(e.do("POST", o+"/dr/plans/"+plan["id"].(string)+"/drills", tok, nil, 201)["drill"])
	did := d["id"].(string)
	e.do("POST", o+"/dr/plans/"+plan["id"].(string)+"/drills", tok, nil, 409)
	e.drive(func() bool {
		d = m(e.do("GET", o+"/dr/drills/"+did, rtok, nil, 200)["drill"])
		return d["status"] != "running"
	})
	if d["status"] != "passed" {
		t.Fatalf("drill: %v", d)
	}
	it := m(list(d["items"])[0])
	if it["backup_id"] != bid || it["restore_id"] == nil || it["rpo_met"] != true || it["rto_met"] != true || it["rto_achieved_seconds"] == nil {
		t.Fatalf("drill item: %v", it)
	}
	res := m(d["results"])
	if res["passed"] != true || res["restores_into_live"] != false || res["runbook_version_used"].(float64) != 1 {
		t.Fatalf("results: %v", res)
	}
	snap := m(d["runbook_snapshot"])
	if snap["name"] != "shop-recovery" || len(list(snap["steps"])) != 3 {
		t.Fatalf("runbook snapshot: %v", snap)
	}
	ev := e.do("GET", o+"/evidence/"+d["evidence_id"].(string), tok, nil, 200)
	names := []string{}
	for _, x := range list(m(ev["bundle"])["items"]) {
		names = append(names, m(x)["name"].(string))
	}
	if strings.Join(names, ",") != "plan,drill_items,result,recovery_runbook" || m(ev["bundle"])["kind"] != "dr_drill" {
		t.Fatalf("evidence: %v", names)
	}
	got := m(e.do("GET", o+"/dr/plans/"+plan["id"].(string), tok, nil, 200))
	if m(got["plan"])["last_passed_at"] == nil || len(list(got["drills"])) != 1 {
		t.Fatalf("plan after drill: %v", got)
	}
	if lastAuditSeqAction(e, tok, "dr.drill_passed") == 0 {
		t.Fatal("drill outcome must be audited")
	}

	// ---- tight targets fail on RPO, not silently pass ----
	tight := m(e.do("POST", o+"/dr/plans", tok, map[string]any{"name": "tight", "policy_ids": []string{pid}, "rpo_minutes": 1, "rto_minutes": 30}, 201)["plan"])
	e.srv.DR.Now = func() time.Time { return time.Now().Add(10 * time.Minute) }
	td := m(e.do("POST", o+"/dr/plans/"+tight["id"].(string)+"/drills", tok, nil, 201)["drill"])
	e.drive(func() bool {
		td = m(e.do("GET", o+"/dr/drills/"+td["id"].(string), tok, nil, 200)["drill"])
		return td["status"] != "running"
	})
	if td["status"] != "failed" || m(td["results"])["rpo_met"] != false || m(td["results"])["rto_met"] != true {
		t.Fatalf("tight drill: %v", td)
	}

	// ---- the scheduler flags overdue drills ----
	e.srv.DR.Now = func() time.Time { return time.Now().Add(40 * 24 * time.Hour) }
	if _, err := e.srv.DR.Tick(e.ctx); err != nil {
		t.Fatal(err)
	}
	e.srv.DR.Now = nil
	over := false
	for _, a := range list(e.do("GET", o+"/alerts?status=firing", tok, nil, 200)["items"]) {
		if m(a)["fingerprint"] == "dr-overdue:"+plan["id"].(string) {
			over = true
		}
	}
	if !over {
		t.Fatal("an overdue drill must raise an alert")
	}
}
