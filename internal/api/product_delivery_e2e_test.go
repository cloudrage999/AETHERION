package api_test

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

const shopWebBlueprint = `apiVersion: aetherion.io/v1
kind: Blueprint
metadata:
  name: shop-web
  version: 1.0.0
  title: Shop web tier
  description: One container per release on a Docker engine.
  owner: shop
inputs:
  - name: tag
    type: string
    default: 0.0.0
    pattern: "^[0-9]+\\.[0-9]+\\.[0-9]+$"
    description: Release version of the shop-web image
constraints:
  environment_types: [staging, production]
bindings:
  - name: engine
    provider: docker
resources:
  - id: web
    title: Web container
    binding: engine
    operation: docker.run_container
    params:
      container: shopweb-${env.short_id}-${inputs.tag}
      image: aetherion/shop-web:${inputs.tag}
      cmd: [sleep, "3600"]
      memory_mb: 32
      cpus: 0.1
      restart: "no"
    teardown:
      operation: docker.remove_container
      params:
        container: shopweb-${env.short_id}-${inputs.tag}
        force: true
`

// TestProductDelivery covers the product delivery workflow (CAP-RPF-010) from staging
// (CAP-S2P-013) to production (CAP-S2P-015): stages bound to real environments on a Docker
// engine, deployments that upgrade the environment and finish when it settles, a pre-launch
// readiness gate before production, a failed release that rolls the environment back to the
// previous container, and the delivery view that names the next step.
func TestProductDelivery(t *testing.T) {
	dock := os.Getenv("AETHER_TEST_DOCKER_HOST")
	if dock == "" {
		t.Skip("SKIPPED: needs AETHER_TEST_DOCKER_HOST (a local Docker engine)")
	}
	for _, v := range []string{"1.0.0", "1.1.0"} {
		if out, err := exec.Command("docker", "tag", "alpine:3.20", "aetherion/shop-web:"+v).CombinedOutput(); err != nil {
			t.Fatalf("tag image: %v %s", err, out)
		}
	}
	t.Cleanup(func() {
		out, _ := exec.Command("docker", "ps", "-aq", "--filter", "name=shopweb-").Output()
		if ids := strings.Fields(string(out)); len(ids) > 0 {
			_ = exec.Command("docker", append([]string{"rm", "-f"}, ids...)...).Run()
		}
	})
	running := func(prefix string) []string {
		out, err := exec.Command("docker", "ps", "--format", "{{.Names}}|{{.Image}}", "--filter", "name="+prefix).Output()
		if err != nil {
			t.Fatal(err)
		}
		return strings.Fields(string(out))
	}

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
	e.do("POST", o+"/members", tok, map[string]any{"email": "pd-appr@example.test", "display_name": "Approver", "role": "approver", "password": "approver-long-password"}, 201)
	atok := e.login("pd-appr@example.test", "approver-long-password")
	// High-risk changes (removing a container) ask a second admin.
	e.do("POST", o+"/members", tok, map[string]any{"email": "pd-ops@example.test", "display_name": "Ops", "role": "admin", "password": "ops-long-password-1"}, 201)
	otok := e.login("pd-ops@example.test", "ops-long-password-1")
	var adminID string
	if err := e.srv.DB.System(e.ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(e.ctx, `SELECT id::text FROM users WHERE email=$1`, adminEmail).Scan(&adminID)
	}); err != nil {
		t.Fatal(err)
	}

	// ---- the product: a service with a pipeline, passing tests and signed releases ----
	svc := m(e.do("POST", o+"/ops/services", tok, map[string]any{"name": "shop-web", "title": "Shop web", "tier": 1}, 201)["service"])["id"].(string)
	e.do("PATCH", o+"/ops/services/"+svc, tok, map[string]any{"owner_id": adminID, "team": "shop"}, 200)
	rb := m(e.do("POST", o+"/runbooks", tok, map[string]any{"name": "shop-web-recovery", "title": "Recover shop web", "service_id": svc,
		"steps": []any{map[string]any{"title": "Roll back the deployment"}}}, 201)["runbook"])
	e.do("POST", o+"/secrets", tok, map[string]any{"name": "gh-hook", "value": "hook-secret-value"}, 201)
	pid := m(e.do("POST", o+"/pipelines", tok, map[string]any{"name": "shop-web-ci", "service_id": svc, "repo": "https://github.com/acme/shop-web",
		"provider": "github_actions", "webhook_secret_ref": "local:gh-hook"}, 201)["pipeline"])["id"].(string)
	release := func(n int, version string) string {
		sha := strings.Repeat(fmt.Sprintf("%04x", n), 10)
		body := []byte(fmt.Sprintf(`{"action":"x","workflow_run":{"id":%d,"run_number":%d,"head_sha":"%s","head_branch":"main","status":"completed","conclusion":"success","html_url":"https://github.com/acme/shop-web/actions/runs/%d","run_started_at":"2026-12-01T10:00:00Z","updated_at":"2026-12-01T10:06:00Z","triggering_actor":{"login":"dev"}}}`, n, n, sha, n))
		mac := hmac.New(sha256.New, []byte("hook-secret-value"))
		mac.Write(body)
		e.raw("POST", "/api/v1/hooks/pipelines/"+pid+"/github", "", body, map[string]string{"X-Hub-Signature-256": "sha256=" + hex.EncodeToString(mac.Sum(nil)), "X-GitHub-Event": "workflow_run"}, 202)
		run := m(list(e.do("GET", o+"/pipelines/"+pid+"/runs?commit="+sha, tok, nil, 200)["items"])[0])["id"].(string)
		e.raw("POST", o+"/pipeline-runs/"+run+"/test-reports?name=unit", tok, []byte(passingJUnit), nil, 201)
		art := m(e.do("POST", o+"/artifacts", tok, map[string]any{"name": "aetherion/shop-web", "digest": fmt.Sprintf("sha256:%064x", n)}, 201)["artifact"])["id"].(string)
		e.do("POST", o+"/artifacts/"+art+"/sbom", tok, map[string]any{"bomFormat": "CycloneDX", "specVersion": "1.5", "components": []any{
			map[string]any{"name": "zod", "version": "3.22.0", "purl": "pkg:npm/zod@3.22.0", "licenses": []any{map[string]any{"license": map[string]any{"id": "MIT"}}}}}}, 201)
		e.do("POST", o+"/artifacts/"+art+"/signatures", tok, nil, 201)
		e.do("POST", o+"/pipeline-runs/"+run+"/artifacts", tok, map[string]any{"artifact_id": art}, 200)
		rel := m(e.do("POST", o+"/releases", tok, map[string]any{"service_id": svc, "version": version, "run_id": run}, 201)["release"])["id"].(string)
		e.do("POST", o+"/releases/"+rel+"/approve", atok, nil, 200)
		return rel
	}

	// ---- two environments on a Docker engine, from one signed blueprint ----
	engine := m(e.do("POST", o+"/connections", tok, map[string]any{"name": "shop-engine", "provider": "docker", "tier": "non_production",
		"config": map[string]any{"host": dock, "allow_local_socket": true}}, 201)["connection"])["id"].(string)
	bp := e.do("POST", o+"/blueprints", tok, map[string]any{"source": shopWebBlueprint}, 201)["id"].(string)
	e.do("POST", o+"/blueprints/"+bp+"/publish", tok, nil, 200)
	getEnv := func(id string) map[string]any { return e.do("GET", o+"/environments/"+id, tok, nil, 200) }
	// approve approves the environment's changes that wait for a second person (production).
	approved := 0
	approve := func(id string) {
		for _, r := range getEnv(id)["resources"].([]any) {
			for _, k := range []string{"change_id", "teardown_change_id"} {
				if cid, _ := m(r)[k].(string); cid != "" && e.changeStatus(tok, "acme", cid) == "awaiting_approval" {
					e.do("POST", o+"/changes/"+cid+"/approve", otok, map[string]any{"comment": "release window"}, 200)
					approved++
				}
			}
		}
	}
	newEnv := func(name, typ string) string {
		id := e.do("POST", o+"/environments", tok, map[string]any{"name": name, "type": typ, "blueprint": "shop-web", "blueprint_version": "1.0.0",
			"inputs": map[string]any{"tag": "1.0.0"}, "bindings": map[string]any{"engine": engine}}, 201)["id"].(string)
		e.drive(func() bool { approve(id); s := getEnv(id)["status"]; return s == "ready" || s == "failed" })
		if s := getEnv(id)["status"]; s != "ready" {
			t.Fatalf("%s: %v", name, getEnv(id))
		}
		return id
	}
	stg := newEnv("shop-staging", "staging")
	prd := newEnv("shop-prod", "production")
	short := func(id string) string { s := strings.ReplaceAll(id, "-", ""); return s[len(s)-8:] }

	// ---- the delivery view before anything exists ----
	e.do("PUT", o+"/ops/services/"+svc+"/stage-targets/staging", tok, map[string]any{"environment_id": stg, "input": "tag"}, 400) // no path yet
	e.do("PUT", o+"/ops/services/"+svc+"/promotion-path", tok, map[string]any{"stages": []string{"staging", "production"}, "require_readiness": true}, 200)
	if dv := e.do("GET", o+"/ops/services/"+svc+"/delivery", tok, nil, 200); !strings.HasPrefix(dv["next"].(string), "create a release") {
		t.Fatalf("empty delivery: %v", dv)
	}

	// ---- binding stages: guarded ----
	put := func(stage string, body map[string]any, want int) map[string]any {
		return e.do("PUT", o+"/ops/services/"+svc+"/stage-targets/"+stage, tok, body, want)
	}
	put("qa", map[string]any{"environment_id": stg, "input": "tag"}, 400)                                  // not on the path
	put("staging", map[string]any{"environment_id": stg, "input": "image"}, 400)                           // undeclared input
	put("production", map[string]any{"environment_id": stg, "input": "tag"}, 400)                          // production needs a production environment
	put("staging", map[string]any{"environment_id": prd, "input": "tag"}, 400)                             // production environment runs only the last stage
	put("staging", map[string]any{"environment_id": stg, "input": "tag", "value_template": "latest"}, 400) // no {version}
	put("staging", map[string]any{"environment_id": stg, "input": "tag"}, 200)
	put("production", map[string]any{"environment_id": stg, "input": "tag"}, 400) // one stage per environment
	e.do("PUT", o+"/ops/services/"+svc+"/stage-targets/production", atok, map[string]any{"environment_id": prd, "input": "tag"}, 200)
	if n := len(list(e.do("GET", o+"/ops/services/"+svc+"/stage-targets", tok, nil, 200)["items"])); n != 2 {
		t.Fatalf("targets: %d", n)
	}

	// ---- staging deployment of 1.1.0 upgrades the staging environment ----
	r1 := release(201, "1.1.0")
	e.do("POST", o+"/deployments", tok, map[string]any{"release_id": r1, "stage": "staging", "strategy": "canary"}, 400) // one rollout through the environment
	d := m(e.do("POST", o+"/deployments", tok, map[string]any{"release_id": r1, "stage": "staging"}, 201)["deployment"])
	if d["status"] != "in_progress" || d["environment_id"] != stg || d["environment_revision"].(float64) != 2 {
		t.Fatalf("staging deployment: %v", d)
	}
	e.do("POST", o+"/deployments/"+d["id"].(string)+"/advance", tok, map[string]any{"outcome": "succeeded"}, 409) // the environment reports, not a person
	if dv := e.do("GET", o+"/ops/services/"+svc+"/delivery", tok, nil, 200); m(list(dv["stages"])[0])["state"] != "in_progress" {
		t.Fatalf("delivery during staging: %v", dv)
	}
	getDep := func(id string) map[string]any {
		return m(e.do("GET", o+"/deployments/"+id, tok, nil, 200)["deployment"])
	}
	e.drive(func() bool { approve(stg); return getDep(d["id"].(string))["status"] != "in_progress" })
	if d = getDep(d["id"].(string)); d["status"] != "succeeded" || d["evidence_id"] == nil {
		t.Fatalf("staging result: %v", d)
	}
	if got := running("shopweb-" + short(stg)); len(got) != 1 || got[0] != "shopweb-"+short(stg)+"-1.1.0|aetherion/shop-web:1.1.0" {
		t.Fatalf("staging containers: %v", got)
	}
	if g := getEnv(stg); g["revision"].(float64) != 2 || m(g["inputs"])["tag"] != "1.1.0" {
		t.Fatalf("staging environment: %v", g)
	}

	// ---- production waits for a pre-launch readiness verdict ----
	dv := e.do("GET", o+"/ops/services/"+svc+"/delivery", tok, nil, 200)
	prod := m(list(dv["stages"])[1])
	if m(list(dv["stages"])[0])["state"] != "current" || prod["state"] != "blocked" || gate(prod, "readiness") != "fail" || !strings.Contains(dv["next"].(string), "readiness") {
		t.Fatalf("delivery before readiness: %v", dv)
	}
	blocked := m(e.do("POST", o+"/deployments", tok, map[string]any{"release_id": r1, "stage": "production"}, 201)["deployment"])
	if blocked["status"] != "blocked" || gate(blocked, "readiness") != "fail" || blocked["environment_id"] != nil {
		t.Fatalf("production without readiness: %v", blocked)
	}
	if getEnv(prd)["revision"].(float64) != 1 {
		t.Fatal("a blocked deployment must not touch the environment")
	}

	// Operations and recovery for a pre-launch verdict.
	pol := m(e.do("POST", o+"/escalation-policies", tok, map[string]any{"name": "shop", "levels": []any{
		map[string]any{"delay_minutes": 5, "targets": []any{map[string]any{"kind": "user", "id": adminID}}}}}, 201)["policy"])["id"].(string)
	e.do("PATCH", o+"/ops/services/"+svc, tok, map[string]any{"escalation_policy_id": pol}, 200)
	e.do("POST", o+"/alert-rules", tok, map[string]any{"name": "shop-critical", "match": map[string]any{"min_severity": "high"}, "service_id": svc,
		"create_incident": true, "runbook_id": rb["id"]}, 201)
	e.do("POST", o+"/slos", tok, map[string]any{"service_id": svc, "name": "availability", "sli": "HTTP non-5xx responses", "objective": 99.5}, 201)
	host, user, pass, dbname := targetDSN()
	ref := e.do("POST", o+"/secrets", tok, map[string]any{"name": "pg", "value": pass}, 201)["ref"].(string)
	conn := m(e.do("POST", o+"/connections", tok, map[string]any{"name": "shop-db", "provider": "postgresql", "tier": "production", "secret_ref": ref,
		"config": map[string]any{"host": host, "user": user, "database": dbname, "sslmode": "disable", "discover_all_databases": false}}, 201)["connection"])["id"].(string)
	bpol := m(e.do("POST", o+"/backup-policies", tok, map[string]any{"name": "shop", "connection_id": conn, "schemas": []string{"shop"}, "interval_hours": 24, "retention_days": 7}, 201)["policy"])["id"].(string)
	plan := m(e.do("POST", o+"/dr/plans", tok, map[string]any{"name": "shop", "policy_ids": []string{bpol}, "rpo_minutes": 60, "rto_minutes": 30,
		"runbook_id": rb["id"], "drill_interval_days": 30}, 201)["plan"])["id"].(string)
	bid := m(e.do("POST", o+"/backup-policies/"+bpol+"/run", tok, nil, 202)["backup"])["id"].(string)
	e.drive(func() bool {
		st := m(e.do("GET", o+"/backups/"+bid, tok, nil, 200)["backup"])["status"]
		return st == "verified" || st == "failed" || st == "verification_failed"
	})
	dr := m(e.do("POST", o+"/dr/plans/"+plan+"/drills", tok, nil, 201)["drill"])["id"].(string)
	e.drive(func() bool { return m(e.do("GET", o+"/dr/drills/"+dr, tok, nil, 200)["drill"])["status"] != "running" })
	ev := e.do("POST", o+"/readiness-evaluations", tok, map[string]any{"service_id": svc, "profile": "prelaunch", "backup_policy_ids": []string{bpol}, "dr_plan_id": plan}, 201)
	if ev["verdict"] != "ready" {
		t.Fatalf("prelaunch: %v %v", ev["blocking"], ev["checks"])
	}

	// ---- production deployment ----
	// Removing the old production container is destructive: policy refuses it while its impact
	// is unknown, so the engine is discovered first.
	before := lastAuditSeqAction(e, tok, "discovery.completed")
	e.do("POST", o+"/connections/"+engine+"/discover", tok, nil, 202)
	e.drive(func() bool { return lastAuditSeqAction(e, tok, "discovery.completed") > before })
	if dv = e.do("GET", o+"/ops/services/"+svc+"/delivery", tok, nil, 200); m(list(dv["stages"])[1])["state"] != "ready" || dv["next"] != "deploy 1.1.0 to production" {
		t.Fatalf("delivery after readiness: %v", dv)
	}
	d = m(e.do("POST", o+"/deployments", tok, map[string]any{"release_id": r1, "stage": "production"}, 201)["deployment"])
	if d["status"] != "in_progress" || gate(d, "readiness") != "pass" || d["environment_id"] != prd {
		t.Fatalf("production deployment: %v", d)
	}
	e.drive(func() bool { approve(prd); return getDep(d["id"].(string))["status"] != "in_progress" })
	if d = getDep(d["id"].(string)); d["status"] != "succeeded" {
		r := resources(getEnv(prd))["web~r1"]
		t.Fatalf("production result: %v\n%v\n%v", d, r, e.do("GET", o+"/changes/"+r["teardown_change_id"].(string), tok, nil, 200))
	}
	if approved < 2 {
		t.Fatalf("production changes must wait for a second person's approval (approved %d)", approved)
	}
	if got := running("shopweb-" + short(prd)); len(got) != 1 || got[0] != "shopweb-"+short(prd)+"-1.1.0|aetherion/shop-web:1.1.0" {
		t.Fatalf("production containers: %v", got)
	}
	if dv = e.do("GET", o+"/ops/services/"+svc+"/delivery", tok, nil, 200); dv["next"] != "1.1.0 runs in every stage" {
		t.Fatalf("delivered: %v", dv)
	}

	// ---- a broken release fails in staging and the environment is rolled back ----
	r2 := release(202, "1.2.0") // its image does not exist
	bad := m(e.do("POST", o+"/deployments", tok, map[string]any{"release_id": r2, "stage": "staging"}, 201)["deployment"])
	e.drive(func() bool { approve(stg); return getDep(bad["id"].(string))["status"] != "in_progress" })
	if bad = getDep(bad["id"].(string)); bad["status"] != "failed" || !strings.Contains(bad["reason"].(string), "environment revision 3 failed") {
		t.Fatalf("broken release: %v", bad)
	}
	rbs := list(e.do("GET", o+"/deployments?service_id="+svc+"&stage=staging", tok, nil, 200)["items"])
	rb0 := m(rbs[0])
	if rb0["rollback_of"] != bad["id"] || rb0["version"] != "1.1.0" || rb0["environment_id"] != stg {
		t.Fatalf("automatic rollback: %v", rb0)
	}
	e.drive(func() bool { approve(stg); return getDep(rb0["id"].(string))["status"] != "in_progress" })
	if s := getDep(rb0["id"].(string))["status"]; s != "succeeded" {
		t.Fatalf("rollback result: %s %v", s, getEnv(stg))
	}
	if g := getEnv(stg); g["status"] != "ready" || m(g["inputs"])["tag"] != "1.1.0" {
		t.Fatalf("staging after rollback: %v", g)
	}
	if got := running("shopweb-" + short(stg)); len(got) != 1 || !strings.HasSuffix(got[0], "-1.1.0|aetherion/shop-web:1.1.0") {
		t.Fatalf("staging containers after rollback: %v", got)
	}
	// Production never saw 1.2.0.
	if dv = e.do("GET", o+"/ops/services/"+svc+"/delivery", tok, nil, 200); m(list(dv["stages"])[1])["running_version"] != "1.1.0" {
		t.Fatalf("production after failed staging: %v", dv)
	}

	// ---- unbinding returns the stage to CD-reported deployments ----
	e.do("DELETE", o+"/ops/services/"+svc+"/stage-targets/staging", tok, nil, 200)
	e.do("DELETE", o+"/ops/services/"+svc+"/stage-targets/staging", tok, nil, 404)
}
