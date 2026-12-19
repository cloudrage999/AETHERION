package api_test

import (
	"fmt"
	"io/fs"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/blueprints/examples"
)

// TestIdeaToArchitecture takes a product from idea to an accepted architecture
// (CAP-S2P-001..004): intake, rule-based discovery with follow-up questions, derived and manual
// requirements, a specification approved by a second person, architecture proposals with
// reasons and matching blueprints, and acceptance that creates the operations service with its
// SLO and a repository-init spec.
func TestIdeaToArchitecture(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	m := func(v any) map[string]any { return v.(map[string]any) }
	list := func(v any) []any { return v.([]any) }
	e.do("POST", o+"/members", tok, map[string]any{"email": "pm@example.test", "display_name": "PM", "role": "admin", "password": "long-enough-password"}, 201)
	pm := e.login("pm@example.test", "long-enough-password")
	e.do("POST", o+"/members", tok, map[string]any{"email": "viewer@example.test", "display_name": "Viewer", "role": "viewer", "password": "long-enough-password"}, 201)
	viewer := e.login("viewer@example.test", "long-enough-password")
	// A published blueprint on PostgreSQL, which proposals can point to.
	src, _ := fs.ReadFile(examples.FS, "analytics-sandbox.yaml")
	bp := e.do("POST", o+"/blueprints", tok, map[string]any{"source": string(src)}, 201)["id"].(string)
	e.do("POST", o+"/blueprints/"+bp+"/publish", tok, nil, 200)

	// ---- intake (S2P-001) ----
	in := map[string]any{"name": "tutor-match", "title": "Tutor Match", "problem": "Parents cannot find vetted tutors near them.",
		"audience": "Parents of school children in Lisbon", "value": "Book a vetted tutor in two minutes",
		"constraints": map[string]any{"budget_monthly": 800, "currency": "EUR", "deadline": "2027-03-01", "compliance": []string{"GDPR"}}}
	e.do("POST", o+"/product-ideas", tok, merge(in, map[string]any{"name": "Bad Name"}), 400)
	e.do("POST", o+"/product-ideas", tok, merge(in, map[string]any{"problem": ""}), 400)
	e.do("POST", o+"/product-ideas", viewer, in, 403)
	idea := e.do("POST", o+"/product-ideas", tok, in, 201)
	id := idea["id"].(string)
	if idea["status"] != "intake" || m(idea["constraints"])["currency"] != "EUR" {
		t.Fatalf("idea: %v", idea)
	}
	e.do("POST", o+"/product-ideas", tok, in, 409)
	p := o + "/product-ideas/" + id

	// ---- discovery (S2P-002) ----
	open := func() []string {
		out := []string{}
		for _, q := range list(e.do("GET", p+"/questions", tok, nil, 200)["open"]) {
			out = append(out, m(q)["key"].(string))
		}
		return out
	}
	if q := open(); len(q) != 11 || q[0] != "workload" || strings.Contains(strings.Join(q, ","), "data_residency") {
		t.Fatalf("initial questions: %v", q)
	}
	e.do("POST", p+"/answers", tok, map[string]any{"workload": "desktop"}, 400)
	e.do("POST", p+"/answers", tok, map[string]any{"colour": "blue"}, 400)
	e.do("POST", p+"/specs", tok, nil, 409) // required questions open
	d := e.do("POST", p+"/answers", tok, map[string]any{"workload": "web", "features": []any{"search tutors by subject and distance", "book and pay for a lesson", "rate a tutor"},
		"users_expected": "10k_1m", "availability": "99.9", "team_languages": []any{"node", "python"}, "auth": "password", "personal_data": true, "payments": true,
		"realtime": true, "integrations": []any{"Stripe", "Google Calendar"}}, 200)
	if d["complete"] != false {
		t.Fatalf("personal data asks follow-ups: %v", d)
	}
	if q := open(); !strings.Contains(strings.Join(q, ","), "data_residency") || !strings.Contains(strings.Join(q, ","), "retention_days") {
		t.Fatalf("follow-up questions: %v", q)
	}
	e.do("POST", p+"/answers", tok, map[string]any{"retention_days": -3}, 400)
	if d = e.do("POST", p+"/answers", tok, map[string]any{"data_residency": "European Union", "retention_days": 730, "latency": "normal"}, 200); d["complete"] != true {
		t.Fatalf("discovery should be complete: %v", d)
	}
	reqs := func() map[string]map[string]any {
		out := map[string]map[string]any{}
		for _, r := range list(e.do("GET", p+"/requirements", tok, nil, 200)["items"]) {
			out[m(r)["key"].(string)] = m(r)
		}
		return out
	}
	rs := reqs()
	for _, k := range []string{"feature-search-tutors-by-subject-and-distance", "integration-stripe", "availability", "redundancy", "scale", "realtime", "auth",
		"personal-data", "residency", "retention", "payments", "backups"} {
		if rs[k] == nil {
			t.Fatalf("missing requirement %s: %v", k, rs)
		}
	}
	if rs["residency"]["text"] != "Personal data stays in European Union" || rs["retention"]["kind"] != "constraint" || rs["availability"]["priority"] != "must" {
		t.Fatalf("derived requirements: %v %v", rs["residency"], rs["retention"])
	}
	e.do("POST", p+"/requirements", tok, map[string]any{"key": "accessibility", "kind": "non_functional", "priority": "should", "text": "Meets WCAG 2.2 AA"}, 201)
	e.do("POST", p+"/requirements", tok, map[string]any{"key": "accessibility", "kind": "non_functional", "text": "again"}, 409)
	// Answers that stop applying drop their follow-ups and derived requirements; manual ones stay.
	e.do("POST", p+"/answers", tok, map[string]any{"personal_data": false}, 200)
	if rs = reqs(); rs["residency"] != nil || rs["retention"] != nil || rs["accessibility"] == nil {
		t.Fatalf("after personal_data=false: %v", rs)
	}
	if a := m(e.do("GET", p, tok, nil, 200)["answers"]); a["data_residency"] != nil {
		t.Fatalf("stale follow-up answer kept: %v", a)
	}
	e.do("POST", p+"/answers", tok, map[string]any{"personal_data": true, "data_residency": "European Union", "retention_days": 730}, 200)

	// ---- specification (S2P-003) ----
	spec := e.do("POST", p+"/specs", tok, nil, 201)
	if spec["version"].(float64) != 1 || spec["status"] != "draft" || !strings.HasPrefix(spec["digest"].(string), "sha256:") ||
		!strings.Contains(spec["markdown"].(string), "## Functional requirements") || !strings.Contains(spec["markdown"].(string), "Budget: 800 EUR per month") {
		t.Fatalf("spec: %v", spec)
	}
	e.do("GET", p+"/architecture-proposals", tok, nil, 409) // nothing approved yet
	e.do("POST", p+"/specs/"+spec["id"].(string)+"/approve", tok, nil, 403)
	spec2 := e.do("POST", p+"/specs", tok, nil, 201) // a newer draft supersedes v1
	e.do("POST", p+"/specs/"+spec["id"].(string)+"/approve", pm, nil, 409)
	if ap := e.do("POST", p+"/specs/"+spec2["id"].(string)+"/approve", pm, nil, 200); ap["status"] != "approved" || ap["approved_by"] != "user:pm@example.test" {
		t.Fatalf("approve: %v", ap)
	}

	// ---- architecture proposals (S2P-004) ----
	ps := e.do("GET", p+"/architecture-proposals", tok, nil, 200)
	props := list(ps["proposals"])
	byKey := map[string]map[string]any{}
	for _, x := range props {
		byKey[m(x)["key"].(string)] = m(x)
	}
	mono, svc := byKey["modular-monolith"], byKey["services-broker"]
	if len(props) != 2 || mono == nil || svc == nil || ps["spec_version"].(float64) != 2 {
		t.Fatalf("proposals: %v", ps)
	}
	if mono["recommended"] != true || mono["availability_slo"].(float64) != 99.9 || m(mono["stack"])["id"] != "node-service" {
		t.Fatalf("recommended proposal: %v", mono)
	}
	kinds := func(p map[string]any) string {
		var out []string
		for _, c := range list(p["components"]) {
			out = append(out, m(c)["kind"].(string))
		}
		return strings.Join(out, ",")
	}
	if kinds(mono) != "application,database,load_balancer" || kinds(svc) != "application,database,load_balancer,broker" {
		t.Fatalf("components: %s / %s", kinds(mono), kinds(svc))
	}
	if bps := list(mono["blueprints"]); len(bps) != 1 || m(bps[0])["name"] != "analytics-sandbox" {
		t.Fatalf("matching blueprints: %v", mono["blueprints"])
	}
	why := ""
	for _, r := range list(svc["reasons"]) {
		why += m(r)["why"].(string) + ";"
	}
	if !strings.Contains(why, "800 EUR") || !strings.Contains(why, "live updates") {
		t.Fatalf("broker reasons: %s", why)
	}

	// ---- acceptance ----
	e.do("POST", p+"/architecture-proposals/nope/accept", tok, nil, 404)
	acc := e.do("POST", p+"/architecture-proposals/modular-monolith/accept", tok, nil, 201)
	sid := acc["service_id"].(string)
	if acc["slo_id"] == nil || m(acc["repository_init"])["language"] != "node" || acc["evidence_id"] == nil || m(acc["idea"])["status"] != "accepted" {
		t.Fatalf("accept: %v", acc)
	}
	sv := m(e.do("GET", o+"/ops/services/"+sid, tok, nil, 200)["service"])
	if sv["name"] != "tutor-match" || sv["tier"].(float64) != 1 || sv["owner_id"] == nil {
		t.Fatalf("service: %v", sv)
	}
	if slos := list(e.do("GET", o+"/slos?service_id="+sid, tok, nil, 200)["items"]); len(slos) != 1 || m(slos[0])["objective"].(float64) != 99.9 {
		t.Fatalf("slo: %v", slos)
	}
	ev := e.do("GET", o+"/evidence/"+acc["evidence_id"].(string), tok, nil, 200)
	if m(ev["bundle"])["kind"] != "architecture_decision" {
		t.Fatalf("evidence: %v", ev)
	}
	e.do("POST", p+"/architecture-proposals/services-broker/accept", tok, nil, 409)
	e.do("POST", p+"/answers", tok, map[string]any{"latency": "low"}, 409)
	if n := len(list(e.do("GET", o+"/product-ideas", viewer, nil, 200)["items"])); n != 1 {
		t.Fatalf("list: %d", n)
	}

	// ---- infrastructure for the product (RPF-005, RPF-006, S2P-009) ----
	project := acc["project_id"].(string)
	if pr := e.do("GET", o+"/projects/"+project, tok, nil, 200); m(pr["project"])["slug"] != "tutor-match" {
		t.Fatalf("project: %v", pr)
	}
	prepareTarget(t)
	host, user, pass, dbname := targetDSN()
	ref := e.do("POST", o+"/secrets", tok, map[string]any{"name": "pg", "value": pass}, 201)["ref"].(string)
	pg := m(e.do("POST", o+"/connections", tok, map[string]any{"name": "shared-pg", "provider": "postgresql", "tier": "non_production", "secret_ref": ref,
		"config": map[string]any{"host": host, "user": user, "database": dbname, "sslmode": "disable", "discover_all_databases": false}}, 201)["connection"])["id"].(string)
	publishBP := func(src string) {
		id := e.do("POST", o+"/blueprints", tok, map[string]any{"source": src}, 201)["id"].(string)
		e.do("POST", o+"/blueprints/"+id+"/publish", tok, nil, 200)
	}
	publishBP(`apiVersion: aetherion.io/v1
kind: Blueprint
metadata:
  name: tutor-db
  version: 1.0.0
  title: Tutor database
inputs:
  - name: database
    type: string
    required: true
  - name: release
    type: string
    default: initial
    pattern: "^[a-z0-9_]+$"
constraints:
  environment_types: [staging, production]
bindings:
  - name: db
    provider: postgresql
resources:
  - id: app
    binding: db
    operation: postgres.create_schema
    params:
      database: ${inputs.database}
      schema: tutor_${env.short_id}_${inputs.release}
    teardown:
      operation: postgres.drop_schema
      params:
        database: ${inputs.database}
        schema: tutor_${env.short_id}_${inputs.release}
        cascade: true
`)
	publishBP(`apiVersion: aetherion.io/v1
kind: Blueprint
metadata:
  name: tutor-broker
  version: 1.0.0
bindings:
  - name: bus
    provider: kafka
resources:
  - id: topic
    binding: bus
    operation: kafka.create_topic
    params:
      topic: tutor-${env.short_id}
      partitions: 1
`)
	prov := p + "/environments"
	body := map[string]any{"stage": "staging", "blueprint": "tutor-db", "inputs": map[string]any{"database": dbname}, "bindings": map[string]any{"db": pg}, "release_input": "release"}
	e.do("POST", prov, tok, merge(body, map[string]any{"blueprint": "tutor-broker", "bindings": map[string]any{"bus": pg}}), 400) // kafka is not in the architecture
	e.do("POST", prov, tok, merge(body, map[string]any{"type": "production"}), 400)
	// The shared PostgreSQL is a managed resource: the product's project needs an allocation.
	rid := e.do("POST", o+"/resources", tok, map[string]any{"connection_id": pg, "name": "Shared PostgreSQL", "kind": "platform", "owner_party": "Platform team",
		"rights": map[string]any{"ip": "Acme", "data": "Acme", "infrastructure": "Acme"}}, 201)["id"].(string)
	denied := e.do("POST", prov, tok, body, 403)
	if !strings.Contains(m(denied["error"])["message"].(string), "allocation") {
		t.Fatalf("no allocation: %v", denied)
	}
	al := e.do("POST", o+"/resources/"+rid+"/allocations", tok, map[string]any{"project_id": project, "purpose": "tutor-match staging"}, 201)["id"].(string)
	e.do("POST", o+"/resource-allocations/"+al+"/approve", pm, nil, 200)
	pv := e.do("POST", prov, tok, body, 201)
	env := m(pv["environment"])
	if env["project_id"] != project || env["type"] != "staging" || env["name"] != "tutor-match-staging" || m(pv["stage_target"])["input"] != "release" {
		t.Fatalf("provisioned: %v", pv)
	}
	e.drive(func() bool {
		return e.do("GET", o+"/environments/"+env["id"].(string), tok, nil, 200)["status"] == "ready"
	})
	if ts := list(e.do("GET", o+"/ops/services/"+sid+"/stage-targets", tok, nil, 200)["items"]); len(ts) != 1 || m(ts[0])["environment_id"] != env["id"] {
		t.Fatalf("stage targets: %v", ts)
	}
	if path := m(e.do("GET", o+"/ops/services/"+sid+"/promotion-path", tok, nil, 200)["path"]); path["configured"] != true {
		t.Fatalf("path: %v", path)
	}

	// Scaling guidance from measured traffic, incidents and the idea's expectations.
	sg := m(e.do("GET", o+"/ops/services/"+sid+"/scaling-guidance", tok, nil, 200)["guidance"])
	if keys := recKeys(sg); keys != "no-sli" {
		t.Fatalf("guidance without samples: %s", keys)
	}
	slos := list(e.do("GET", o+"/slos?service_id="+sid, tok, nil, 200)["items"])
	if len(slos) == 0 {
		t.Fatal("the accepted idea should have an SLO")
	}
	var samples []any
	now := time.Now().UTC().Truncate(time.Hour)
	for h := 1; h <= 13*24; h++ {
		total := 100 // previous week
		if h <= 6*24 {
			total = 300 // last week: three times the traffic
		}
		samples = append(samples, map[string]any{"at": now.Add(-time.Duration(h) * time.Hour), "good": total, "total": total})
	}
	samples = append(samples, map[string]any{"at": now.Add(-30 * time.Minute), "good": 3000, "total": 3000}) // a spike
	e.do("POST", o+"/slos/"+m(slos[0])["id"].(string)+"/samples", tok, map[string]any{"samples": samples}, 202)
	e.do("POST", o+"/incidents", tok, map[string]any{"title": "Search timeouts", "severity": "sev2", "impact": "degraded", "service_id": sid}, 201)
	sg = m(e.do("GET", o+"/ops/services/"+sid+"/scaling-guidance", tok, nil, 200)["guidance"])
	tr := m(sg["traffic"])
	if keys := recKeys(sg); keys != "traffic-growth,spiky-traffic,incidents" || tr["growth"].(float64) < 2.5 || tr["peak_per_minute"].(float64) != 3000 ||
		sg["expected_users"] != "10k_1m" || sg["incidents_30d"].(float64) != 1 {
		t.Fatalf("guidance: %s %v", keys, sg)
	}
	if g := m(list(sg["recommendations"])[0]); g["severity"] != "act" || !strings.Contains(fmt.Sprint(g["actions"]), "6000 requests per minute") {
		t.Fatalf("growth recommendation: %v", g)
	}

	// A development workspace in a dev container for the product (needs a Docker host).
	wsp := o + "/product-ideas/" + id + "/workspaces"
	host, fwd := os.Getenv("AETHER_TEST_DOCKER_HOST"), os.Getenv("AETHER_TEST_WS_FORWARDER_IMAGE")
	if host == "" || fwd == "" {
		t.Log("skipping the product workspace: AETHER_TEST_DOCKER_HOST and AETHER_TEST_WS_FORWARDER_IMAGE not set")
		return
	}
	dconn := e.do("POST", o+"/connections", tok, map[string]any{"name": "ws-host", "provider": "docker", "config": map[string]any{"host": host, "allow_local_socket": true}}, 201)["connection"].(map[string]any)["id"].(string)
	e.do("PUT", o+"/workspaces/settings", tok, map[string]any{"connection_id": dconn, "forwarder_image": fwd, "max_per_user": 2, "max_cpus": 2, "max_memory_mb": 2048,
		"default_ttl_hours": 8, "max_ttl_hours": 24, "idle_stop_minutes": 30, "devcontainer_images": []string{"ubuntu:"}}, 200)
	t.Cleanup(func() {
		for _, w := range list(e.do("GET", o+"/workspaces?all=true", tok, nil, 200)["items"]) {
			e.do("DELETE", o+"/workspaces/"+m(w)["id"].(string), tok, nil, 0)
		}
		e.drive(func() bool {
			var n int
			_ = e.srv.DB.System(e.ctx, func(tx pgx.Tx) error {
				return tx.QueryRow(e.ctx, `SELECT count(*) FROM jobs WHERE kind='workspace.op' AND status IN ('queued','leased')`).Scan(&n)
			})
			return n == 0
		})
	})
	// The image proposed for the accepted stack is not on this organization's allowlist.
	if d := e.do("POST", wsp, tok, map[string]any{}, 403); !strings.Contains(m(d["error"])["message"].(string), "mcr.microsoft.com/devcontainers/") {
		t.Fatalf("default image: %v", d)
	}
	ws := m(e.do("POST", wsp, tok, map[string]any{"cpus": 1, "memory_mb": 1024, "devcontainer": map[string]any{"image": "ubuntu:24.04", "remoteUser": "ubuntu",
		"workspaceFolder": "/workspaces/tutor-match", "postCreateCommand": "git --version || true"}}, 202)["workspace"])
	if ws["name"] != "tutor-match-dev" || m(ws["devcontainer"])["workspace_folder"] != "/workspaces/tutor-match" {
		t.Fatalf("workspace: %v", ws)
	}
	e.driveFor(2*time.Minute, func() bool {
		ws = m(e.do("GET", o+"/workspaces/"+ws["id"].(string), tok, nil, 200)["workspace"])
		return ws["pending_action"] == nil
	})
	if ws["status"] != "running" {
		t.Fatalf("workspace: %v", ws)
	}
	if lastAuditSeqAction(e, tok, "product_workspace.provisioned") == 0 {
		t.Fatal("audit")
	}
}

func recKeys(g map[string]any) string {
	var out []string
	for _, r := range g["recommendations"].([]any) {
		out = append(out, r.(map[string]any)["key"].(string))
	}
	return strings.Join(out, ",")
}
