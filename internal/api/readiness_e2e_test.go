package api_test

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

// TestReadiness builds a service up from nothing and checks that product and production
// readiness follow the real records: ownership, runbook, pipeline, passing tests, an approved
// release whose artifacts pass the supply-chain policy, on-call, alerting, SLOs, a deployment to
// the last stage, a verified backup, a passed DR drill (real PostgreSQL backup and isolated
// restore), and open incidents (CAP-RPF-011, CAP-S2P-014).
func TestReadiness(t *testing.T) {
	e := setup(t)
	prepareTarget(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	m := func(v any) map[string]any { return v.(map[string]any) }
	list := func(v any) []any { return v.([]any) }
	e.do("POST", o+"/members", tok, map[string]any{"email": "rd-appr@example.test", "display_name": "Approver", "role": "approver", "password": "approver-long-password"}, 201)
	atok := e.login("rd-appr@example.test", "approver-long-password")
	var adminID string
	if err := e.srv.DB.System(e.ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(e.ctx, `SELECT id::text FROM users WHERE email=$1`, adminEmail).Scan(&adminID)
	}); err != nil {
		t.Fatal(err)
	}

	svc := m(e.do("POST", o+"/ops/services", tok, map[string]any{"name": "shop-api", "title": "Shop API", "tier": 1}, 201)["service"])["id"].(string)
	eval := func(profile string, extra map[string]any) map[string]any {
		t.Helper()
		b := map[string]any{"service_id": svc, "profile": profile}
		for k, v := range extra {
			b[k] = v
		}
		return e.do("POST", o+"/readiness-evaluations", tok, b, 201)
	}
	blocking := func(ev map[string]any) []string {
		out := []string{}
		for _, b := range list(ev["blocking"]) {
			out = append(out, b.(string))
		}
		slices.Sort(out)
		return out
	}
	status := func(ev map[string]any, id string) string {
		for _, c := range list(ev["checks"]) {
			if m(c)["id"] == id {
				return m(c)["status"].(string)
			}
		}
		return ""
	}
	e.do("POST", o+"/readiness-evaluations", tok, map[string]any{"service_id": svc, "profile": "beta"}, 400)
	e.do("POST", o+"/readiness-evaluations", tok, map[string]any{"service_id": "00000000-0000-7000-8000-000000000000"}, 404)

	// ---- nothing yet: nothing passes by default ----
	ev := eval("product", nil)
	if ev["verdict"] != "not_ready" || strings.Join(blocking(ev), ",") != "ownership,pipeline,release,runbook,supply_chain,tests" || status(ev, "slo") != "warn" {
		t.Fatalf("empty product: %v %v", ev["verdict"], blocking(ev))
	}
	if ev["evidence_id"] == nil {
		t.Fatal("evaluation must be evidenced")
	}

	// ---- product readiness ----
	e.do("PATCH", o+"/ops/services/"+svc, tok, map[string]any{"owner_id": adminID, "team": "shop"}, 200)
	rb := m(e.do("POST", o+"/runbooks", tok, map[string]any{"name": "shop-api-recovery", "title": "Recover Shop API", "service_id": svc,
		"steps": []any{map[string]any{"title": "Roll back the deployment"}, map[string]any{"title": "Restore the newest verified backup"}}}, 201)["runbook"])
	e.do("POST", o+"/secrets", tok, map[string]any{"name": "gh-hook", "value": "hook-secret-value"}, 201)
	pid := m(m(e.do("POST", o+"/pipelines", tok, map[string]any{"name": "shop-api-ci", "service_id": svc, "repo": "https://github.com/acme/shop-api",
		"provider": "github_actions", "webhook_secret_ref": "local:gh-hook"}, 201))["pipeline"])["id"].(string)
	run := func(id int, sha string) string {
		body := []byte(fmt.Sprintf(`{"action":"x","workflow_run":{"id":%d,"run_number":%d,"head_sha":"%s","head_branch":"main","status":"completed","conclusion":"success","html_url":"https://github.com/acme/shop-api/actions/runs/%d","run_started_at":"2026-12-0%dT10:00:00Z","updated_at":"2026-12-0%dT10:06:00Z","triggering_actor":{"login":"dev"}}}`, id, id, sha, id, id-100, id-100))
		mac := hmac.New(sha256.New, []byte("hook-secret-value"))
		mac.Write(body)
		e.raw("POST", "/api/v1/hooks/pipelines/"+pid+"/github", "", body, map[string]string{"X-Hub-Signature-256": "sha256=" + hex.EncodeToString(mac.Sum(nil)), "X-GitHub-Event": "workflow_run"}, 202)
		return m(list(e.do("GET", o+"/pipelines/"+pid+"/runs?commit="+sha, tok, nil, 200)["items"])[0])["id"].(string)
	}
	run1 := run(101, strings.Repeat("a1b2", 10))
	e.raw("POST", o+"/pipeline-runs/"+run1+"/test-reports?name=unit", tok, []byte(passingJUnit), nil, 201)
	art := m(e.do("POST", o+"/artifacts", tok, map[string]any{"name": "registry.example/shop-api", "digest": fmt.Sprintf("sha256:%064x", 7)}, 201)["artifact"])["id"].(string)
	e.do("POST", o+"/pipeline-runs/"+run1+"/artifacts", tok, map[string]any{"artifact_id": art}, 200)
	rel := m(e.do("POST", o+"/releases", tok, map[string]any{"service_id": svc, "version": "1.0.0", "run_id": run1}, 201)["release"])["id"].(string)
	e.do("POST", o+"/releases/"+rel+"/approve", atok, nil, 200)
	// An unsigned artifact without an SBOM is refused by the supply-chain policy.
	if ev = eval("product", nil); ev["verdict"] != "not_ready" || strings.Join(blocking(ev), ",") != "supply_chain" {
		t.Fatalf("unsigned release: %v %v", blocking(ev), ev["checks"])
	}
	e.do("POST", o+"/artifacts/"+art+"/sbom", tok, map[string]any{"bomFormat": "CycloneDX", "specVersion": "1.5", "components": []any{
		map[string]any{"name": "zod", "version": "3.22.0", "purl": "pkg:npm/zod@3.22.0", "licenses": []any{map[string]any{"license": map[string]any{"id": "MIT"}}}}}}, 201)
	e.do("POST", o+"/artifacts/"+art+"/signatures", tok, nil, 201)
	if ev = eval("product", nil); ev["verdict"] != "ready" {
		t.Fatalf("product should be ready: %v %v", blocking(ev), ev["checks"])
	}
	ev = eval("production", nil)
	if ev["verdict"] != "not_ready" || strings.Join(blocking(ev), ",") != "alerting,backups,deployed,dr_drill,oncall,slo" {
		t.Fatalf("production gaps: %v", blocking(ev))
	}

	// ---- production readiness: operations ----
	pol := m(e.do("POST", o+"/escalation-policies", tok, map[string]any{"name": "shop", "levels": []any{
		map[string]any{"delay_minutes": 5, "targets": []any{map[string]any{"kind": "user", "id": adminID}}}}}, 201)["policy"])["id"].(string)
	e.do("PATCH", o+"/ops/services/"+svc, tok, map[string]any{"escalation_policy_id": pol}, 200)
	e.do("POST", o+"/alert-rules", tok, map[string]any{"name": "shop-critical", "match": map[string]any{"min_severity": "high"}, "service_id": svc,
		"create_incident": true, "runbook_id": rb["id"]}, 201)
	e.do("POST", o+"/slos", tok, map[string]any{"service_id": svc, "name": "availability", "sli": "HTTP non-5xx responses", "objective": 99.5}, 201)

	// ---- delivery to the last stage of the promotion path ----
	host, user, pass, dbname := targetDSN()
	ref := e.do("POST", o+"/secrets", tok, map[string]any{"name": "pg", "value": pass}, 201)["ref"].(string)
	conn := m(e.do("POST", o+"/connections", tok, map[string]any{"name": "orders-db", "provider": "postgresql", "tier": "production", "secret_ref": ref,
		"config": map[string]any{"host": host, "user": user, "database": dbname, "sslmode": "disable", "discover_all_databases": false}}, 201)["connection"])["id"].(string)
	bpol := m(e.do("POST", o+"/backup-policies", tok, map[string]any{"name": "orders", "connection_id": conn, "schemas": []string{"shop"}, "interval_hours": 24, "retention_days": 7}, 201)["policy"])["id"].(string)
	e.do("PUT", o+"/ops/services/"+svc+"/promotion-path", tok, map[string]any{"stages": []string{"staging", "production"}}, 200)
	advance := func(id string) map[string]any {
		return m(e.do("POST", o+"/deployments/"+id+"/advance", tok, map[string]any{"outcome": "succeeded", "note": "reported by CD"}, 200)["deployment"])
	}
	d := m(e.do("POST", o+"/deployments", tok, map[string]any{"release_id": rel, "stage": "staging", "strategy": "rolling"}, 201)["deployment"])
	for d["status"] == "in_progress" {
		d = advance(d["id"].(string))
	}
	if ev = eval("production", nil); status(ev, "deployed") != "fail" {
		t.Fatal("staging is not the last stage")
	}
	d = m(e.do("POST", o+"/deployments", tok, map[string]any{"release_id": rel, "stage": "production", "strategy": "rolling"}, 201)["deployment"])
	for d["status"] == "in_progress" {
		d = advance(d["id"].(string))
	}
	if d["status"] != "succeeded" {
		t.Fatalf("production deployment: %v", d)
	}

	// ---- recovery: a real verified backup and a passed isolated-restore drill ----
	plan := m(e.do("POST", o+"/dr/plans", tok, map[string]any{"name": "shop", "policy_ids": []string{bpol}, "rpo_minutes": 60, "rto_minutes": 30,
		"runbook_id": rb["id"], "drill_interval_days": 30}, 201)["plan"])["id"].(string)
	links := map[string]any{"backup_policy_ids": []string{bpol}, "dr_plan_id": plan}
	if ev = eval("production", links); strings.Join(blocking(ev), ",") != "backups,dr_drill" {
		t.Fatalf("before backup: %v", blocking(ev))
	}
	bid := m(e.do("POST", o+"/backup-policies/"+bpol+"/run", tok, nil, 202)["backup"])["id"].(string)
	e.drive(func() bool {
		st := m(e.do("GET", o+"/backups/"+bid, tok, nil, 200)["backup"])["status"]
		return st == "verified" || st == "failed" || st == "verification_failed"
	})
	dr := m(e.do("POST", o+"/dr/plans/"+plan+"/drills", tok, nil, 201)["drill"])["id"].(string)
	e.drive(func() bool { return m(e.do("GET", o+"/dr/drills/"+dr, tok, nil, 200)["drill"])["status"] != "running" })
	ev = eval("production", links)
	if ev["verdict"] != "ready" || ev["passed"].(float64) != ev["total"].(float64) {
		t.Fatalf("production should be ready: %v %v", blocking(ev), ev["checks"])
	}
	ready := ev["id"].(string)

	// ---- an open sev2 blocks production; resolving it leaves a postmortem warning ----
	inc := m(e.do("POST", o+"/incidents", tok, map[string]any{"title": "Checkout errors", "severity": "sev2", "impact": "degraded", "service_id": svc}, 201)["incident"])["id"].(string)
	if ev = eval("production", links); strings.Join(blocking(ev), ",") != "open_incidents" {
		t.Fatalf("open incident: %v", blocking(ev))
	}
	e.do("POST", o+"/incidents/"+inc+"/status", tok, map[string]any{"status": "resolved", "note": "rolled back"}, 200)
	if ev = eval("production", links); ev["verdict"] != "ready" || status(ev, "postmortems") != "warn" {
		t.Fatalf("resolved incident: %v %s", blocking(ev), status(ev, "postmortems"))
	}

	// ---- a failing newer run blocks both profiles ----
	run2 := run(102, strings.Repeat("c3d4", 10))
	e.raw("POST", o+"/pipeline-runs/"+run2+"/test-reports", tok, []byte(failingJUnit), nil, 201)
	if ev = eval("product", nil); strings.Join(blocking(ev), ",") != "tests" {
		t.Fatalf("failing tests: %v", blocking(ev))
	}

	// ---- history and evidence ----
	got := e.do("GET", o+"/readiness-evaluations/"+ready, tok, nil, 200)
	if got["verdict"] != "ready" || got["service_name"] != "shop-api" {
		t.Fatalf("get: %v", got)
	}
	if n := len(list(e.do("GET", o+"/readiness-evaluations?service_id="+svc, tok, nil, 200)["items"])); n < 8 {
		t.Fatalf("history: %d", n)
	}
	evd := e.do("GET", o+"/evidence/"+got["evidence_id"].(string), tok, nil, 200)
	if m(evd["bundle"])["kind"] != "readiness_evaluation" {
		t.Fatalf("evidence: %v", evd)
	}
}
