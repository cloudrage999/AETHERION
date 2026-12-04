package api_test

// Operations end to end (CAP-OBS-001/003/004/005/006/007/008/009/010/011/012/013/014):
// services with a dependency map and health, on-call rotations with overrides, escalation
// that pages until acknowledged, alert dedup/suppression/routing into incidents and tasks,
// runbooks, change correlation, postmortem review, evidence on close, SLO burn alerts, SLA
// reporting and platform events becoming alerts.

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/events"
)

func TestOperationsIncidents(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	e.do("POST", o+"/members", tok, map[string]any{"email": "dana@example.test", "display_name": "Dana", "role": "developer", "password": "dana-long-password"}, 201)
	e.do("POST", o+"/members", tok, map[string]any{"email": "rita@example.test", "display_name": "Rita", "role": "approver", "password": "rita-long-password"}, 201)
	dtok, rtok := e.login("dana@example.test", "dana-long-password"), e.login("rita@example.test", "rita-long-password")
	uid := func(tk string) string {
		return e.do("GET", "/api/v1/me", tk, nil, 200)["user"].(map[string]any)["id"].(string)
	}
	admin, dana, rita := uid(tok), uid(dtok), uid(rtok)
	m := func(v any) map[string]any { return v.(map[string]any) }
	list := func(v any) []any { return v.([]any) }

	sim := m(e.do("POST", o+"/connections", tok, map[string]any{"name": "sim", "provider": "simulated", "discover": true}, 201)["connection"])["id"].(string)
	e.drive(func() bool {
		return m(e.do("GET", o+"/connections/"+sim, tok, nil, 200)["connection"])["status"] == "connected"
	})
	ents := map[string]string{}
	for _, x := range list(e.do("GET", o+"/entities?limit=500&connection_id="+sim, tok, nil, 200)["items"]) {
		if m(x)["type"] == "k8s.deployment" {
			ents[m(x)["name"].(string)] = m(x)["id"].(string)
		}
	}

	// ---- services and dependency map (OBS-003) ----
	svc := func(name, title string, tier int, extra map[string]any) string {
		body := map[string]any{"name": name, "title": title, "tier": tier, "entity_id": ents[name]}
		for k, v := range extra {
			body[k] = v
		}
		return m(e.do("POST", o+"/ops/services", tok, body, 201)["service"])["id"].(string)
	}
	sf := svc("storefront", "Storefront", 1, map[string]any{"owner_id": dana, "sla_target": 99.9})
	co := svc("checkout", "Checkout", 1, nil)
	svc("payments", "Payments", 1, nil)
	e.do("POST", o+"/ops/services", dtok, map[string]any{"name": "nope", "title": "Nope"}, 403)
	e.do("POST", o+"/ops/services", tok, map[string]any{"name": "storefront", "title": "Dup"}, 409)
	e.do("POST", o+"/ops/services/"+sf+"/dependencies", tok, map[string]any{"depends_on_id": co, "note": "checkout API"}, 200)
	e.do("POST", o+"/ops/services/"+co+"/dependencies", tok, map[string]any{"depends_on_id": sf}, 409)
	mp := e.do("GET", o+"/ops/service-map", tok, nil, 200)
	kinds := map[string]int{}
	for _, x := range list(mp["edges"]) {
		kinds[m(x)["kind"].(string)]++
	}
	if kinds["declared"] != 1 || kinds["graph"] < 2 {
		t.Fatalf("service map edges: %v", mp["edges"])
	}
	health := func(name string) map[string]any {
		for _, x := range list(e.do("GET", o+"/ops/health", tok, nil, 200)["items"]) {
			if m(x)["name"] == name {
				return m(x)
			}
		}
		t.Fatalf("no health row for %s", name)
		return nil
	}
	if h := health("storefront"); h["state"] != "unknown" {
		t.Fatalf("service without telemetry must be unknown: %v", h)
	}

	// ---- on-call rotation, override and escalation policy (OBS-008) ----
	now := time.Now().UTC()
	sched := m(e.do("POST", o+"/oncall/schedules", tok, map[string]any{"name": "primary", "rotation_hours": 24, "participants": []string{dana, rita},
		"handoff_at": now.Add(-time.Hour)}, 201)["schedule"])
	if m(sched["on_call"])["user_id"] != dana {
		t.Fatalf("rotation: %v", sched["on_call"])
	}
	sid := sched["id"].(string)
	shifts := list(e.do("GET", o+"/oncall/schedules/"+sid+"/shifts?from="+now.Format(time.RFC3339)+"&to="+now.Add(72*time.Hour).Format(time.RFC3339), tok, nil, 200)["items"])
	if len(shifts) < 3 || m(shifts[0])["user_id"] == m(shifts[1])["user_id"] {
		t.Fatalf("shifts: %v", shifts)
	}
	sched = m(e.do("POST", o+"/oncall/schedules/"+sid+"/overrides", dtok, map[string]any{"user_id": rita, "starts_at": now.Add(-10 * time.Minute),
		"ends_at": now.Add(2 * time.Hour), "reason": "swap"}, 201)["schedule"])
	if oc := m(sched["on_call"]); oc["user_id"] != rita || oc["source"] != "override" {
		t.Fatalf("override: %v", oc)
	}
	e.do("POST", o+"/escalation-policies", tok, map[string]any{"name": "bad", "levels": []any{}}, 400)
	pol := m(e.do("POST", o+"/escalation-policies", tok, map[string]any{"name": "web", "levels": []any{
		map[string]any{"delay_minutes": 5, "targets": []any{map[string]any{"kind": "schedule", "id": sid}}},
		map[string]any{"delay_minutes": 10, "targets": []any{map[string]any{"kind": "user", "id": admin}}},
	}}, 201)["policy"])["id"].(string)
	e.do("PATCH", o+"/ops/services/"+sf, tok, map[string]any{"escalation_policy_id": pol}, 200)

	// ---- runbooks are versioned by content (OBS-012) ----
	rbBody := map[string]any{"name": "storefront-5xx", "title": "Storefront 5xx", "service_id": sf,
		"steps": []any{map[string]any{"title": "Check dashboards"}, map[string]any{"title": "Roll back the last deploy"}}}
	rb1 := m(e.do("POST", o+"/runbooks", tok, rbBody, 201)["runbook"])
	if again := m(e.do("POST", o+"/runbooks", tok, rbBody, 201)["runbook"]); again["id"] != rb1["id"] {
		t.Fatal("saving identical runbook content must not create a version")
	}
	rbBody["steps"] = append(rbBody["steps"].([]any), map[string]any{"title": "Confirm recovery"})
	rb2 := m(e.do("POST", o+"/runbooks", tok, rbBody, 201)["runbook"])
	if rb2["version"].(float64) != 2 {
		t.Fatalf("runbook version: %v", rb2["version"])
	}

	// ---- routing rules (OBS-006/011) ----
	e.do("POST", o+"/alert-rules", tok, map[string]any{"name": "web-critical", "match": map[string]any{"min_severity": "high", "labels": map[string]string{"team": "web"}},
		"service_id": sf, "create_incident": true, "create_task": true, "runbook_id": rb2["id"]}, 201)
	e.do("POST", o+"/alert-rules", tok, map[string]any{"name": "mute-noisy", "priority": 10, "match": map[string]any{"source": "noisy"}, "suppress": true}, 201)
	e.do("POST", o+"/alert-rules", tok, map[string]any{"name": "bad", "suppress": true, "create_incident": true}, 400)

	// A change to payments (which storefront depends on) shortly before the incident.
	cid := e.do("POST", o+"/changes", tok, map[string]any{"connection_id": sim, "operation": "simulated.scale_deployment", "environment": "development",
		"params": map[string]any{"deployment": "payments", "replicas": 3}}, 201)["id"].(string)
	if c := e.waitTerminal(tok, "acme", cid); c["status"] != "succeeded" {
		t.Fatalf("change: %v", c["status"])
	}

	// ---- ingestion: create, dedup, suppress, Alertmanager (OBS-006) ----
	fire := map[string]any{"title": "Storefront 5xx above 5%", "severity": "critical", "source": "prometheus", "labels": map[string]string{"team": "web", "service": "storefront"}}
	res := e.do("POST", o+"/alerts", tok, map[string]any{"alerts": []any{fire}}, 202)
	r0 := m(list(res["results"])[0])
	if r0["action"] != "created" || r0["incident_id"] == nil || r0["task_id"] == nil || r0["rule"] != "web-critical" {
		t.Fatalf("routing: %v", r0)
	}
	incID := r0["incident_id"].(string)
	alertID := m(r0["alert"])["id"].(string)
	r1 := m(list(e.do("POST", o+"/alerts", tok, map[string]any{"alerts": []any{fire}}, 202)["results"])[0])
	if r1["action"] != "deduplicated" || m(r1["alert"])["occurrences"].(float64) != 2 {
		t.Fatalf("dedup: %v", r1)
	}
	if r := m(list(e.do("POST", o+"/alerts", tok, map[string]any{"alerts": []any{map[string]any{"title": "flappy", "source": "noisy"}}}, 202)["results"])[0]); r["action"] != "suppressed" {
		t.Fatalf("suppress: %v", r)
	}
	am := e.do("POST", o+"/alerts/alertmanager", tok, map[string]any{"version": "4", "status": "firing", "receiver": "aetherion", "groupLabels": map[string]any{},
		"alerts": []any{map[string]any{"status": "firing", "labels": map[string]string{"alertname": "PgReplicationLag", "severity": "warning", "service": "payments"},
			"annotations": map[string]string{"description": "replica 40s behind"}, "startsAt": now.Format(time.RFC3339), "fingerprint": "f00d"}}}, 202)
	if a := m(m(list(am["results"])[0])["alert"]); a["service"] != "payments" || a["fingerprint"] != "alertmanager:f00d" || a["severity"] != "warning" {
		t.Fatalf("alertmanager: %v", a)
	}
	ro := e.do("POST", o+"/tokens", tok, map[string]any{"name": "ro", "scopes": []string{"read"}, "ttl_days": 7}, 201)["token"].(string)
	e.do("GET", o+"/incidents", ro, nil, 200)
	e.do("POST", o+"/alerts", ro, map[string]any{"alerts": []any{fire}}, 403)

	// ---- incident, paging and escalation (OBS-007/008) ----
	inc := e.do("GET", o+"/incidents/"+incID, tok, nil, 200)
	if i := m(inc["incident"]); i["status"] != "triggered" || i["severity"] != "sev2" || i["service"] != "storefront" {
		t.Fatalf("incident: %v", i)
	}
	if len(list(inc["runbooks"])) != 1 || len(list(inc["actions"])) != 1 {
		t.Fatalf("runbook auto-start and alert task: %v %v", inc["runbooks"], inc["actions"])
	}
	paged := func(tk string) int {
		n := 0
		for _, x := range list(e.do("GET", o+"/notifications", tk, nil, 200)["items"]) {
			if m(x)["kind"] == "incident_page" {
				n++
			}
		}
		return n
	}
	if paged(rtok) != 1 || paged(dtok) != 0 {
		t.Fatal("level 1 must page whoever is on call (the override), only")
	}
	if esc, _, _ := e.srv.Ops.Tick(e.ctx); esc != 0 {
		t.Fatal("escalated before the delay elapsed")
	}
	e.srv.Ops.Now = func() time.Time { return time.Now().Add(6 * time.Minute) }
	esc, _, err := e.srv.Ops.Tick(e.ctx)
	e.srv.Ops.Now = nil
	if err != nil || esc != 1 || paged(tok) != 1 {
		t.Fatalf("escalation: %d %v", esc, err)
	}
	i := m(e.do("POST", o+"/incidents/"+incID+"/status", dtok, map[string]any{"status": "acknowledged", "note": "looking"}, 200)["incident"])
	if i["commander_id"] != dana || i["next_escalation_at"] != nil || i["time_to_ack_seconds"] == nil {
		t.Fatalf("ack: %v", i)
	}
	e.do("POST", o+"/incidents/"+incID+"/status", dtok, map[string]any{"status": "closed"}, 400)

	// ---- runbook steps on the timeline (OBS-012) ----
	ex := m(list(inc["runbooks"])[0])["id"].(string)
	step := func(idx int, body map[string]any, want int) map[string]any {
		return e.do("POST", fmt.Sprintf("%s/incidents/%s/runbooks/%s/steps/%d", o, incID, ex, idx), dtok, body, want)
	}
	step(0, map[string]any{"status": "skipped"}, 400)
	step(0, map[string]any{"status": "done", "note": "error rate on payments"}, 200)
	step(0, map[string]any{"status": "done"}, 409)
	step(1, map[string]any{"status": "skipped", "note": "no deploy in window"}, 200)
	if x := m(step(2, map[string]any{"status": "done"}, 200)["execution"]); x["completed_at"] == nil {
		t.Fatal("execution should complete when no step is pending")
	}
	e.do("POST", o+"/incidents/"+incID+"/notes", dtok, map[string]any{"body": "Payments replicas changed 3 minutes before"}, 201)

	// ---- change correlation with evidence (OBS-009/013) ----
	corr := e.do("GET", o+"/incidents/"+incID+"/correlation", tok, nil, 200)
	var chg map[string]any
	for _, h := range list(corr["hypotheses"]) {
		if m(h)["ref"] == "change:"+cid {
			chg = m(h)
		}
	}
	if chg == nil || chg["confidence"].(float64) <= 0 || len(list(chg["evidence"])) == 0 || corr["level"] != "graph_derived" {
		t.Fatalf("correlation: %v", corr)
	}

	// ---- health reflects impact (OBS-001) ----
	if h := health("storefront"); h["state"] != "degraded" || h["open_incidents"].(float64) != 1 {
		t.Fatalf("degraded: %v", h)
	}
	e.do("PATCH", o+"/incidents/"+incID, dtok, map[string]any{"impact": "outage"}, 200)
	if h := health("storefront"); h["state"] != "down" {
		t.Fatalf("down: %v", h)
	}
	e.do("POST", o+"/incidents/"+incID+"/status", dtok, map[string]any{"status": "mitigated"}, 200)
	e.do("POST", o+"/alerts/"+alertID+"/resolve", dtok, nil, 200)
	e.do("POST", o+"/incidents/"+incID+"/status", dtok, map[string]any{"status": "resolved"}, 200)
	e.do("POST", o+"/incidents/"+incID+"/close", dtok, nil, 409) // sev2 needs a published postmortem

	// ---- postmortem review and actions (OBS-010) ----
	pm := m(e.do("POST", o+"/incidents/"+incID+"/postmortem", dtok, nil, 201)["postmortem"])
	if !strings.Contains(pm["impact"].(string), "Outage impact (sev2) on storefront") || len(list(pm["timeline"])) < 4 {
		t.Fatalf("postmortem seed: %v", pm)
	}
	e.do("POST", o+"/incidents/"+incID+"/postmortem/submit", dtok, nil, 400)
	e.do("PUT", o+"/incidents/"+incID+"/postmortem", dtok, map[string]any{"summary": "Checkout errors after payments scale-down",
		"root_cause": "Payments ran out of capacity", "contributing": []string{"No capacity alert"}, "lessons": "Alert on saturation"}, 200)
	e.do("POST", o+"/incidents/"+incID+"/postmortem/actions", dtok, map[string]any{"title": "Add saturation alert", "owner_id": dana,
		"due_at": now.Add(-time.Hour)}, 201)
	overdue := list(e.do("GET", o+"/ops-tasks?overdue=true", tok, nil, 200)["items"])
	if len(overdue) != 1 || m(overdue[0])["source"] != "postmortem" {
		t.Fatalf("overdue: %v", overdue)
	}
	e.do("POST", o+"/incidents/"+incID+"/postmortem/submit", dtok, nil, 200)
	e.do("POST", o+"/incidents/"+incID+"/postmortem/publish", dtok, nil, 403)
	e.do("POST", o+"/incidents/"+incID+"/postmortem/publish", rtok, nil, 200)
	e.do("PUT", o+"/incidents/"+incID+"/postmortem", dtok, map[string]any{"summary": "rewrite"}, 409)
	e.do("PATCH", o+"/ops-tasks/"+m(overdue[0])["id"].(string), dtok, map[string]any{"status": "done"}, 200)

	// ---- close with operational evidence (OBS-014) ----
	i = m(e.do("POST", o+"/incidents/"+incID+"/close", dtok, nil, 200)["incident"])
	if i["status"] != "closed" || i["evidence_id"] == nil {
		t.Fatalf("close: %v", i)
	}
	ev := e.do("GET", o+"/evidence/"+i["evidence_id"].(string), tok, nil, 200)
	if m(ev["record"])["kind"] != "incident_record" || m(ev["integrity"])["valid"] != true || len(list(m(ev["bundle"])["items"])) != 7 {
		t.Fatalf("evidence: %v", ev)
	}
	e.do("POST", o+"/incidents/"+incID+"/notes", dtok, map[string]any{"body": "late"}, 409)

	// ---- SLA (OBS-005) ----
	sla := e.do("GET", o+"/ops/services/"+sf+"/sla?months=2", tok, nil, 200)
	months := list(sla["months"])
	cur := m(months[len(months)-1])
	if len(months) != 2 || cur["partial"] != true || len(list(cur["incidents"])) != 1 || cur["met"] == nil {
		t.Fatalf("sla: %v", sla)
	}

	// ---- SLO error budgets and burn alerts (OBS-004) ----
	slo := m(e.do("POST", o+"/slos", tok, map[string]any{"service_id": co, "name": "availability", "sli": "HTTP non-5xx responses", "objective": 99}, 201)["slo"])
	if m(slo["status"])["state"] != "no_data" {
		t.Fatalf("no data: %v", slo["status"])
	}
	samples := func(good int) []any {
		var s []any
		for k := 1; k <= 60; k++ {
			s = append(s, map[string]any{"at": now.Add(-time.Duration(k) * time.Minute), "good": good, "total": 100})
		}
		return s
	}
	var base []any // a healthy baseline: hourly buckets over the past 27 days
	for k := 2; k < 27*24; k++ {
		base = append(base, map[string]any{"at": now.Add(-time.Duration(k) * time.Hour), "good": 1000000, "total": 1000000})
	}
	e.do("POST", o+"/slos/"+slo["id"].(string)+"/samples", tok, map[string]any{"samples": base}, 202)
	st := m(m(e.do("POST", o+"/slos/"+slo["id"].(string)+"/samples", tok, map[string]any{"samples": samples(80)}, 202)["slo"])["status"])
	if st["state"] != "fast_burn" || m(st["burn_rates"])["1h"].(float64) != 20 {
		t.Fatalf("burn: %v", st)
	}
	firing := list(e.do("GET", o+"/alerts?status=firing&service_id="+co, tok, nil, 200)["items"])
	if len(firing) != 1 || m(firing[0])["source"] != "slo" || m(firing[0])["severity"] != "critical" {
		t.Fatalf("slo alert: %v", firing)
	}
	if h := health("checkout"); h["state"] != "degraded" {
		t.Fatalf("checkout health: %v", h)
	}
	st = m(m(e.do("POST", o+"/slos/"+slo["id"].(string)+"/samples", tok, map[string]any{"samples": samples(100)}, 202)["slo"])["status"])
	if st["state"] != "ok" || len(list(e.do("GET", o+"/alerts?status=firing&service_id="+co, tok, nil, 200)["items"])) != 0 {
		t.Fatalf("recovery: %v", st)
	}

	// ---- platform events become alerts and resolve themselves ----
	orgID := mustOrgID(e, tok, "acme")
	publish := func(typ string, p map[string]any) {
		if err := e.srv.DB.InTenant(context.Background(), orgID, func(tx pgx.Tx) error {
			_, err := events.Publish(context.Background(), tx, orgID, e.srv.Cfg.CellID, typ, "", "", p)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		for {
			n, err := e.srv.Dispatcher.DeliverBatch(e.ctx, 100)
			if err != nil {
				t.Fatal(err)
			}
			if n == 0 {
				break
			}
		}
	}
	publish("backup.failed", map[string]any{"backup_id": "b1", "connection_id": sim, "error": "disk full"})
	open := list(e.do("GET", o+"/alerts?status=firing", tok, nil, 200)["items"])
	found := false
	for _, a := range open {
		if m(a)["source"] == "aetherion" && m(a)["title"] == "Backup failed" {
			found = true
		}
	}
	if !found {
		t.Fatalf("backup failure alert missing: %v", open)
	}
	publish("backup.completed", map[string]any{"backup_id": "b2", "connection_id": sim, "schemas": []string{"x"}, "consistency": "c", "size_bytes": 1, "tables": 1})
	for _, a := range list(e.do("GET", o+"/alerts?status=firing", tok, nil, 200)["items"]) {
		if m(a)["source"] == "aetherion" {
			t.Fatalf("backup alert should resolve: %v", a)
		}
	}
	if n := lastAuditSeqAction(e, tok, "incident.closed"); n == 0 {
		t.Fatal("incident close not audited")
	}
}
