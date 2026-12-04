package api_test

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func (e *env) raw(method, path, token string, body []byte, headers map[string]string, want int) map[string]any {
	e.t.Helper()
	req, _ := http.NewRequest(method, e.ts.URL+path, bytes.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if want != 0 && resp.StatusCode != want {
		e.t.Fatalf("%s %s: status %d, want %d: %s", method, path, resp.StatusCode, want, data)
	}
	out := map[string]any{}
	_ = json.Unmarshal(data, &out)
	return out
}

const passingJUnit = `<testsuite name="pytest" tests="2" failures="0"><testcase classname="t" name="a" time="0.1"/><testcase classname="t" name="b" time="0.2"/></testsuite>`
const failingJUnit = `<testsuite name="pytest" tests="2" failures="1"><testcase classname="t" name="a" time="0.1"/><testcase classname="t" name="checkout_total" time="0.2"><failure message="assert 9 == 10"/></testcase></testsuite>`

// TestDelivery covers pipelines, webhooks, test reports, releases, promotion gates (tests,
// supply chain, database migration), canary/blue-green progression, health-gated canary
// failure with automatic rollback, manual rollback, lineage, service context, build history,
// reproducibility and pipeline templates.
func TestDelivery(t *testing.T) {
	e := setup(t)
	prepareTarget(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	m := func(v any) map[string]any { return v.(map[string]any) }
	list := func(v any) []any { return v.([]any) }
	gate := func(d map[string]any, name string) string {
		for _, g := range list(d["gates"]) {
			if m(g)["name"] == name {
				return m(g)["status"].(string)
			}
		}
		return ""
	}
	e.do("POST", o+"/members", tok, map[string]any{"email": "appr@example.test", "display_name": "Approver", "role": "approver", "password": "approver-long-password"}, 201)
	atok := e.login("appr@example.test", "approver-long-password")

	svc := m(e.do("POST", o+"/ops/services", tok, map[string]any{"name": "shop-api", "title": "Shop API", "tier": 1}, 201)["service"])["id"].(string)
	e.do("POST", o+"/secrets", tok, map[string]any{"name": "gh-hook", "value": "hook-secret-value"}, 201)
	pl := m(e.do("POST", o+"/pipelines", tok, map[string]any{"name": "shop-api-ci", "service_id": svc, "repo": "https://github.com/acme/shop-api", "provider": "github_actions", "webhook_secret_ref": "local:gh-hook"}, 201)["pipeline"])
	pid := pl["id"].(string)

	// ---- GitHub webhook: signature checked, late events never regress a finished run ----
	hook := func(id int, status, conclusion, sha, sig string, want int) {
		body := []byte(fmt.Sprintf(`{"action":"x","workflow_run":{"id":%d,"run_number":%d,"head_sha":"%s","head_branch":"main","status":"%s","conclusion":"%s","html_url":"https://github.com/acme/shop-api/actions/runs/%d","run_started_at":"2026-12-01T10:00:00Z","updated_at":"2026-12-01T10:06:00Z","triggering_actor":{"login":"dev"}}}`, id, id, sha, status, conclusion, id))
		if sig == "" {
			mac := hmac.New(sha256.New, []byte("hook-secret-value"))
			mac.Write(body)
			sig = "sha256=" + hex.EncodeToString(mac.Sum(nil))
		}
		e.raw("POST", "/api/v1/hooks/pipelines/"+pid+"/github", "", body, map[string]string{"X-Hub-Signature-256": sig, "X-GitHub-Event": "workflow_run"}, want)
	}
	sha1 := strings.Repeat("a1b2", 10)
	hook(101, "in_progress", "", sha1, "sha256=deadbeef", 401)
	e.raw("POST", "/api/v1/hooks/pipelines/"+pid+"/gitlab", "", []byte(`{}`), nil, 400)
	hook(101, "in_progress", "", sha1, "", 202)
	hook(101, "completed", "success", sha1, "", 202)
	hook(101, "in_progress", "", sha1, "", 202) // late, out of order
	runs := list(e.do("GET", o+"/pipelines/"+pid+"/runs", tok, nil, 200)["items"])
	if len(runs) != 1 || m(runs[0])["status"] != "succeeded" || m(runs[0])["source"] != "github" || m(runs[0])["duration_s"].(float64) != 360 {
		t.Fatalf("webhook run: %v", runs)
	}
	run1 := m(runs[0])["id"].(string)

	// ---- test reports (JUnit XML) ----
	e.raw("POST", o+"/pipeline-runs/"+run1+"/test-reports", tok, []byte("<html/>"), nil, 400)
	rep := m(e.raw("POST", o+"/pipeline-runs/"+run1+"/test-reports?name=unit", tok, []byte(passingJUnit), nil, 201)["report"])
	if rep["tool"] != "pytest" || rep["tests"].(float64) != 2 || rep["evidence_id"] == nil {
		t.Fatalf("report: %v", rep)
	}

	// ---- an admitted artifact built by the run ----
	newArtifact := func(n int) string {
		d := fmt.Sprintf("sha256:%064x", n)
		a := m(e.do("POST", o+"/artifacts", tok, map[string]any{"name": "registry.example/shop-api", "digest": d}, 201)["artifact"])["id"].(string)
		e.do("POST", o+"/artifacts/"+a+"/sbom", tok, map[string]any{"bomFormat": "CycloneDX", "specVersion": "1.5", "components": []any{
			map[string]any{"name": "zod", "version": "3.22.0", "purl": "pkg:npm/zod@3.22.0", "licenses": []any{map[string]any{"license": map[string]any{"id": "MIT"}}}}}}, 201)
		e.do("POST", o+"/artifacts/"+a+"/signatures", tok, nil, 201)
		return a
	}
	art1 := newArtifact(1)
	e.do("POST", o+"/pipeline-runs/"+run1+"/artifacts", tok, map[string]any{"artifact_id": art1}, 200)

	// ---- releases: the creator cannot approve their own ----
	rel1 := m(e.do("POST", o+"/releases", tok, map[string]any{"service_id": svc, "version": "1.0.0", "run_id": run1, "notes": "first"}, 201)["release"])
	if len(list(rel1["artifact_ids"])) != 1 {
		t.Fatalf("release artifacts default to the run's: %v", rel1)
	}
	r1 := rel1["id"].(string)
	e.do("POST", o+"/releases/"+r1+"/approve", tok, nil, 403)
	e.do("POST", o+"/releases/"+r1+"/approve", atok, nil, 200)

	e.do("PUT", o+"/ops/services/"+svc+"/promotion-path", tok, map[string]any{"stages": []string{"staging", "staging"}}, 400)
	e.do("PUT", o+"/ops/services/"+svc+"/promotion-path", tok, map[string]any{"stages": []string{"staging", "production"}}, 200)

	// Production first is blocked by promotion; nothing starts.
	d := m(e.do("POST", o+"/deployments", tok, map[string]any{"release_id": r1, "stage": "production", "strategy": "canary"}, 201)["deployment"])
	if d["status"] != "blocked" || gate(d, "promotion") != "fail" || gate(d, "supply_chain") != "pass" || gate(d, "tests") != "pass" || gate(d, "db_migration") != "skipped" {
		t.Fatalf("blocked deployment: %v", d)
	}
	e.do("POST", o+"/deployments", atok, map[string]any{"release_id": r1, "stage": "staging"}, 403)

	advance := func(id, outcome string) map[string]any {
		return m(e.do("POST", o+"/deployments/"+id+"/advance", tok, map[string]any{"outcome": outcome, "note": "reported by CD"}, 200)["deployment"])
	}
	d = m(e.do("POST", o+"/deployments", tok, map[string]any{"release_id": r1, "stage": "staging", "strategy": "blue_green"}, 201)["deployment"])
	if d["status"] != "in_progress" || len(list(d["steps"])) != 3 {
		t.Fatalf("blue-green: %v", d)
	}
	e.do("POST", o+"/deployments", tok, map[string]any{"release_id": r1, "stage": "staging"}, 409)
	advance(d["id"].(string), "succeeded")
	advance(d["id"].(string), "succeeded")
	d = advance(d["id"].(string), "succeeded")
	if d["status"] != "succeeded" || d["evidence_id"] == nil {
		t.Fatalf("blue-green done: %v", d)
	}
	prod1 := m(e.do("POST", o+"/deployments", tok, map[string]any{"release_id": r1, "stage": "production", "strategy": "canary", "canary_steps": []int{25, 100}}, 201)["deployment"])
	advance(prod1["id"].(string), "succeeded")
	if p := advance(prod1["id"].(string), "succeeded"); p["status"] != "succeeded" || m(list(p["steps"])[0])["health_checked"] == nil {
		t.Fatalf("canary: %v", p)
	}

	// ---- failing tests block a release ----
	sha2 := strings.Repeat("c3d4", 10)
	hook(102, "completed", "success", sha2, "", 202)
	run2 := m(list(e.do("GET", o+"/pipelines/"+pid+"/runs?commit="+sha2[:8], tok, nil, 200)["items"])[0])["id"].(string)
	e.raw("POST", o+"/pipeline-runs/"+run2+"/test-reports", tok, []byte(failingJUnit), nil, 201)
	e.do("POST", o+"/pipeline-runs/"+run2+"/artifacts", tok, map[string]any{"artifact_id": newArtifact(2)}, 200)
	r2 := m(e.do("POST", o+"/releases", tok, map[string]any{"service_id": svc, "version": "1.1.0", "run_id": run2}, 201)["release"])["id"].(string)
	e.do("POST", o+"/releases/"+r2+"/approve", atok, nil, 200)
	if d := m(e.do("POST", o+"/deployments", tok, map[string]any{"release_id": r2, "stage": "staging"}, 201)["deployment"]); d["status"] != "blocked" || gate(d, "tests") != "fail" {
		t.Fatalf("failing tests must block: %v", d)
	}

	// ---- database migration gate needs a recent restore-verified backup ----
	sha3 := strings.Repeat("e5f6", 10)
	hook(103, "completed", "success", sha3, "", 202)
	run3 := m(list(e.do("GET", o+"/pipelines/"+pid+"/runs?commit="+sha3, tok, nil, 200)["items"])[0])["id"].(string)
	e.raw("POST", o+"/pipeline-runs/"+run3+"/test-reports", tok, []byte(passingJUnit), nil, 201)
	sha4 := strings.Repeat("f7a8", 10)
	hook(104, "completed", "failure", sha4, "", 202)
	run4 := m(list(e.do("GET", o+"/pipelines/"+pid+"/runs?commit="+sha4, tok, nil, 200)["items"])[0])["id"].(string)
	e.raw("POST", o+"/pipeline-runs/"+run4+"/test-reports", tok, []byte(failingJUnit), nil, 201) // same test fails again: recurring
	art3 := newArtifact(3)
	e.do("POST", o+"/pipeline-runs/"+run3+"/artifacts", tok, map[string]any{"artifact_id": art3}, 200)
	r3 := m(e.do("POST", o+"/releases", tok, map[string]any{"service_id": svc, "version": "2.0.0", "artifact_ids": []string{art3}, "run_id": run3,
		"db_migration": map[string]any{"description": "add orders.currency", "reversible": true}}, 201)["release"])["id"].(string)
	e.do("POST", o+"/releases/"+r3+"/approve", atok, nil, 200)
	g := list(e.do("GET", o+"/deployments/gates?release_id="+r3+"&stage=staging", tok, nil, 200)["gates"])
	for _, x := range g {
		if m(x)["name"] == "db_migration" && m(x)["status"] != "fail" {
			t.Fatalf("migration without a backup policy must fail: %v", g)
		}
	}
	host, user, pass, dbname := targetDSN()
	ref := e.do("POST", o+"/secrets", tok, map[string]any{"name": "pg", "value": pass}, 201)["ref"].(string)
	conn := m(e.do("POST", o+"/connections", tok, map[string]any{"name": "orders-db", "provider": "postgresql", "tier": "production", "secret_ref": ref,
		"config": map[string]any{"host": host, "user": user, "database": dbname, "sslmode": "disable", "discover_all_databases": false}}, 201)["connection"])["id"].(string)
	bpol := m(e.do("POST", o+"/backup-policies", tok, map[string]any{"name": "orders", "connection_id": conn, "schemas": []string{"shop"}, "interval_hours": 24, "retention_days": 7}, 201)["policy"])["id"].(string)
	e.do("PUT", o+"/ops/services/"+svc+"/promotion-path", tok, map[string]any{"stages": []string{"staging", "production"}, "backup_policy_id": bpol, "backup_max_age_hours": 6}, 200)
	if d := m(e.do("POST", o+"/deployments", tok, map[string]any{"release_id": r3, "stage": "staging"}, 201)["deployment"]); gate(d, "db_migration") != "fail" {
		t.Fatalf("migration without a verified backup must fail: %v", d)
	}
	bid := m(e.do("POST", o+"/backup-policies/"+bpol+"/run", tok, nil, 202)["backup"])["id"].(string)
	e.drive(func() bool {
		st := m(e.do("GET", o+"/backups/"+bid, tok, nil, 200)["backup"])["status"]
		return st == "verified" || st == "failed" || st == "verification_failed"
	})
	d3 := m(e.do("POST", o+"/deployments", tok, map[string]any{"release_id": r3, "stage": "staging"}, 201)["deployment"])
	if d3["status"] != "in_progress" || gate(d3, "db_migration") != "pass" {
		t.Fatalf("migration gate with a verified backup: %v", d3)
	}
	advance(d3["id"].(string), "succeeded")

	// ---- canary fails when the service degrades, and rolls back automatically ----
	p3 := m(e.do("POST", o+"/deployments", tok, map[string]any{"release_id": r3, "stage": "production", "strategy": "canary"}, 201)["deployment"])
	e.do("POST", o+"/incidents", tok, map[string]any{"title": "Checkout errors", "severity": "sev2", "impact": "degraded", "service_id": svc}, 201)
	p3 = advance(p3["id"].(string), "succeeded")
	if p3["status"] != "failed" || !strings.Contains(p3["reason"].(string), "degraded") {
		t.Fatalf("health-gated canary: %v", p3)
	}
	deps := list(e.do("GET", o+"/deployments?service_id="+svc+"&stage=production", tok, nil, 200)["items"])
	rb := m(deps[0])
	if rb["rollback_of"] != p3["id"] || rb["version"] != "1.0.0" || rb["status"] != "in_progress" {
		t.Fatalf("automatic rollback: %v", rb)
	}
	advance(rb["id"].(string), "succeeded")
	if x := m(e.do("GET", o+"/deployments/"+p3["id"].(string), tok, nil, 200)["deployment"]); x["status"] != "rolled_back" {
		t.Fatalf("failed deployment must show rolled_back: %v", x)
	}

	// ---- manual rollback needs a reason and a predecessor ----
	e.do("POST", o+"/deployments/"+d3["id"].(string)+"/rollback", tok, map[string]any{"reason": ""}, 400)
	mr := m(e.do("POST", o+"/deployments/"+d3["id"].(string)+"/rollback", tok, map[string]any{"reason": "currency column breaks reports"}, 201)["deployment"])
	if mr["version"] != "1.0.0" || mr["stage"] != "staging" {
		t.Fatalf("manual rollback: %v", mr)
	}

	// ---- lineage, context, history, reproducibility, templates ----
	lin := e.do("GET", o+"/lineage?commit="+sha1[:10], tok, nil, 200)
	if len(list(lin["runs"])) != 1 || len(list(lin["artifacts"])) != 1 || len(list(lin["releases"])) != 1 || len(list(lin["deployments"])) < 3 {
		t.Fatalf("lineage: %v", lin)
	}
	if !strings.Contains(fmt.Sprint(lin["gaps"]), "no discovered inventory") {
		t.Fatalf("lineage gaps: %v", lin["gaps"])
	}
	if la := e.do("GET", o+"/lineage?artifact="+art3, tok, nil, 200); list(la["commits"])[0] != sha3 {
		t.Fatalf("artifact lineage: %v", la)
	}
	ctx := e.do("GET", o+"/ops/services/"+svc+"/context", tok, nil, 200)
	stages := list(ctx["stages"])
	if len(stages) != 2 || m(m(stages[1])["current"])["version"] != "1.0.0" || len(list(ctx["pipelines"])) != 1 || len(list(ctx["open_incidents"])) != 1 {
		t.Fatalf("service context: %v", ctx)
	}
	h := e.do("GET", o+"/pipelines/"+pid+"/history", tok, nil, 200)
	rf := list(h["recurring_failures"])
	if h["runs"].(float64) != 4 || len(rf) != 1 || m(rf[0])["name"] != "checkout_total" {
		t.Fatalf("history: %v", h)
	}
	rp := e.do("GET", o+"/artifacts/"+art1+"/reproducibility", tok, nil, 200)
	if rp["score"].(float64) != 50 || len(list(rp["guidance"])) != 2 {
		t.Fatalf("reproducibility: %v", rp)
	}
	for _, prov := range []string{"github_actions", "gitlab_ci"} {
		tpl := e.do("POST", o+"/pipeline-templates", tok, map[string]any{"provider": prov, "language": "go", "image": "registry.example/shop-api", "pipeline_id": pid, "security": true}, 200)
		var parsed map[string]any
		if err := yaml.Unmarshal([]byte(tpl["content"].(string)), &parsed); err != nil || !strings.Contains(tpl["content"].(string), "aeth artifact sign") || !strings.Contains(tpl["content"].(string), "syft") {
			t.Fatalf("%s template: %v\n%s", prov, err, tpl["content"])
		}
	}
	e.do("POST", o+"/pipeline-templates", tok, map[string]any{"provider": "github_actions", "language": "cobol"}, 400)
	if lastAuditSeqAction(e, tok, "deployment.rollback_started") == 0 || lastAuditSeqAction(e, tok, "release.approved") == 0 {
		t.Fatal("delivery actions must be audited")
	}
}
