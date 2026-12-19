package api_test

import (
	"io/fs"
	"strings"
	"testing"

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
}
