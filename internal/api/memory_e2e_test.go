package api_test

import (
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/platform/ids"
)

// TestEngineeringMemory covers decisions with time-aware outcomes and supersession, lessons from
// postmortems, the knowledge graph, the time machine (timelines and before/after comparison),
// incident reconstruction, permission-aware global search, evolution findings with the SPOF
// register, known unknowns and integration health.
func TestEngineeringMemory(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	m := func(v any) map[string]any { return v.(map[string]any) }
	list := func(v any) []any { return v.([]any) }
	now := time.Now().UTC()

	sim := m(e.do("POST", o+"/connections", tok, map[string]any{"name": "sim", "provider": "simulated", "discover": true}, 201)["connection"])["id"].(string)
	e.drive(func() bool {
		return m(e.do("GET", o+"/connections/"+sim, tok, nil, 200)["connection"])["status"] == "connected"
	})
	var searchEnt string
	for _, it := range list(e.do("GET", o+"/entities?type=k8s.deployment", tok, nil, 200)["items"]) {
		if m(it)["name"] == "search" {
			searchEnt = m(it)["id"].(string)
		}
	}
	if searchEnt == "" {
		t.Fatal("no search deployment entity")
	}

	svc := func(name string, tier int, team string) string {
		return m(e.do("POST", o+"/ops/services", tok, map[string]any{"name": name, "title": strings.ToUpper(name[:1]) + name[1:], "tier": tier, "team": team}, 201)["service"])["id"].(string)
	}
	store, checkout, payments := svc("storefront", 1, "web"), svc("checkout", 1, "web"), svc("payments", 2, "")
	e.do("PATCH", o+"/ops/services/"+checkout, tok, map[string]any{"entity_id": searchEnt}, 200)
	e.do("POST", o+"/ops/services/"+store+"/dependencies", tok, map[string]any{"depends_on_id": checkout}, 200)
	e.do("POST", o+"/ops/services/"+checkout+"/dependencies", tok, map[string]any{"depends_on_id": payments}, 200)

	var orgID string
	sql := func(q string, args ...any) {
		t.Helper()
		if err := e.srv.DB.System(e.ctx, func(tx pgx.Tx) error {
			if orgID == "" {
				if err := tx.QueryRow(e.ctx, `SELECT id::text FROM organizations WHERE slug='acme'`).Scan(&orgID); err != nil {
					return err
				}
			}
			_, err := tx.Exec(e.ctx, q, append([]any{orgID}, args...)...)
			return err
		}); err != nil {
			t.Fatalf("sql %s: %v", q, err)
		}
	}
	sql(`SELECT $1::uuid`)
	deploy := func(service, status string, at time.Time, rollbackOf *string) string {
		rel, id := ids.New(), ids.New()
		sql(`INSERT INTO dl_releases (id, tenant_id, cell_id, service_id, version, status, created_by) VALUES ($2,$1,'cell-test',$3,$4,'approved','test')`, rel, service, "v-"+rel[len(rel)-8:])
		sql(`INSERT INTO dl_deployments (id, tenant_id, cell_id, service_id, release_id, stage, strategy, status, started_by, created_at, finished_at, rollback_of) VALUES ($2,$1,'cell-test',$3,$4,'production','rolling',$5,'test',$6,$6,$7)`,
			id, service, rel, status, at, rollbackOf)
		return id
	}
	incident := func(service, title string, started time.Time, mitigated *time.Time) string {
		id := ids.New()
		sql(`INSERT INTO incidents (id, tenant_id, cell_id, number, title, severity, status, service_id, created_by, started_at, mitigated_at)
			VALUES ($2,$1,'cell-test',(SELECT coalesce(max(number),0)+1 FROM incidents WHERE tenant_id=$1),$3,'sev2','resolved',$4,'test',$5,$6)`, id, title, service, started, mitigated)
		return id
	}

	// ---- decisions (NEX-019, XPR-002) ----
	e.srv.Memory.Now = func() time.Time { return now.AddDate(0, 0, -30) }
	d1 := m(e.do("POST", o+"/decisions", tok, map[string]any{"title": "Run payments on a single managed queue", "status": "accepted",
		"context": "Payments needs ordered processing", "decision": "Use one queue", "consequences": "One queue is a single point of failure",
		"alternatives": []map[string]any{{"option": "Kafka", "why_not": "operational cost"}}, "constraints": []string{"PCI scope"}, "tags": []string{"Payments", "queues"},
		"review_at": now.AddDate(0, 0, -1).Format(time.RFC3339),
		"links":     []map[string]any{{"relation": "affects", "to_kind": "service", "to_id": payments}}}, 201)["decision"])
	e.srv.Memory.Now = nil
	if d1["number"].(float64) != 1 || list(d1["tags"])[0] != "payments" {
		t.Fatalf("decision: %v", d1)
	}
	deploy(payments, "failed", now.AddDate(0, 0, -40), nil)
	incident(payments, "Payment queue stalled", now.AddDate(0, 0, -10), nil)
	dv := m(e.do("GET", o+"/decisions/"+d1["id"].(string), tok, nil, 200)["decision"])
	outc := list(dv["outcomes"])
	if len(outc) != 1 || m(m(outc[0])["after"])["incidents"].(float64) != 1 || m(m(outc[0])["before"])["failed_deployments"].(float64) != 1 || len(list(dv["limitations"])) != 2 || dv["review_due"] != true {
		t.Fatalf("decision outcomes: %v", dv)
	}
	e.do("PATCH", o+"/decisions/"+d1["id"].(string), tok, map[string]any{"decision": "rewrite history"}, 409)
	e.do("POST", o+"/decisions", tok, map[string]any{"title": "x"}, 400)
	d2 := m(e.do("POST", o+"/decisions/"+d1["id"].(string)+"/supersede", tok, map[string]any{"title": "Run payments on a replicated queue", "decision": "Add a standby"}, 201)["decision"])
	if d2["number"].(float64) != 2 || d2["status"] != "accepted" {
		t.Fatalf("supersede: %v", d2)
	}
	if old := m(e.do("GET", o+"/decisions/"+d1["id"].(string), tok, nil, 200)["decision"]); old["status"] != "superseded" || old["superseded_by"] != d2["id"] {
		t.Fatalf("superseded: %v", old)
	}
	if ds := list(e.do("GET", o+"/decisions?subject_kind=service&subject_id="+payments, tok, nil, 200)["items"]); len(ds) != 2 {
		t.Fatalf("links carried forward: %v", ds)
	}
	e.do("POST", o+"/decisions/"+d1["id"].(string)+"/supersede", tok, map[string]any{"title": "again"}, 409)

	// ---- lessons from postmortems ----
	inc := incident(payments, "Card auth timeouts", now.AddDate(0, 0, -5), nil)
	sql(`INSERT INTO postmortems (id, tenant_id, cell_id, incident_id, status, lessons, author) VALUES ($2,$1,'cell-test',$3,'published','Alert on queue depth before it stalls','test')`, ids.New(), inc)
	if n := e.do("POST", o+"/lessons/import-postmortems", tok, nil, 200)["imported"].(float64); n != 1 {
		t.Fatalf("import: %v", n)
	}
	if n := e.do("POST", o+"/lessons/import-postmortems", tok, nil, 200)["imported"].(float64); n != 0 {
		t.Fatalf("import is idempotent: %v", n)
	}
	ls := list(e.do("GET", o+"/lessons?subject_kind=service&subject_id="+payments, tok, nil, 200)["items"])
	if len(ls) != 1 || m(ls[0])["source_kind"] != "postmortem" {
		t.Fatalf("lessons: %v", ls)
	}

	// ---- knowledge graph (NEX-036) ----
	e.do("POST", o+"/memory/links", tok, map[string]any{"from_kind": "decision", "from_id": d2["id"], "relation": "motivated_by", "to_kind": "incident", "to_id": inc}, 201)
	e.do("POST", o+"/memory/links", tok, map[string]any{"from_kind": "decision", "from_id": d2["id"], "relation": "explodes", "to_kind": "incident", "to_id": inc}, 400)
	e.do("POST", o+"/memory/links", tok, map[string]any{"from_kind": "decision", "from_id": d2["id"], "relation": "affects", "to_kind": "service", "to_id": ids.New()}, 404)
	g := e.do("GET", o+"/memory/graph?kind=service&id="+payments+"&depth=2", tok, nil, 200)
	kinds := map[string]int{}
	for _, n := range list(g["nodes"]) {
		kinds[m(n)["kind"].(string)]++
	}
	if kinds["decision"] != 2 || kinds["lesson"] != 1 || kinds["service"] < 3 || kinds["incident"] < 2 || kinds["entity"] != 1 {
		t.Fatalf("graph nodes: %v %v", kinds, g)
	}

	// ---- time machine (NEX-021) ----
	time.Sleep(20 * time.Millisecond)
	before := time.Now().UTC()
	time.Sleep(20 * time.Millisecond)
	cid := e.do("POST", o+"/changes", tok, map[string]any{"connection_id": sim, "operation": "simulated.scale_deployment", "environment": "development",
		"params": map[string]any{"deployment": "search", "replicas": 5}}, 201)["id"].(string)
	if c := e.waitTerminal(tok, "acme", cid); c["status"] != "succeeded" {
		t.Fatalf("change: %v", c["status"])
	}
	e.do("POST", o+"/connections/"+sim+"/discover", tok, nil, 202)
	e.drive(func() bool {
		ent := m(e.do("GET", o+"/entities/"+searchEnt, tok, nil, 200)["entity"])
		return ent["version"].(float64) >= 2
	})
	tl := list(e.do("GET", o+"/timeline?kind=entity&id="+searchEnt+"&from="+now.Add(-time.Hour).Format(time.RFC3339), tok, nil, 200)["items"])
	var sawChange, sawDiff bool
	for _, ev := range tl {
		switch m(ev)["kind"] {
		case "change":
			sawChange = m(ev)["ref"] == "change:"+cid
		case "entity_version":
			for _, c := range anyOr(m(ev)["changes"]) {
				if strings.Contains(m(c)["path"].(string), "replicas") && m(c)["after"].(float64) == 5 {
					sawDiff = true
				}
			}
		}
	}
	if !sawChange || !sawDiff {
		t.Fatalf("timeline: %v", tl)
	}
	cmp := e.do("GET", o+"/entities/"+searchEnt+"/compare?at1="+before.Format(time.RFC3339Nano), tok, nil, 200)
	if len(list(cmp["changes"])) == 0 || len(list(cmp["events_between"])) == 0 {
		t.Fatalf("compare: %v", cmp)
	}
	e.do("GET", o+"/entities/"+searchEnt+"/compare?at1="+now.AddDate(-1, 0, 0).Format(time.RFC3339), tok, nil, 404)
	if st := list(e.do("GET", o+"/timeline?kind=service&id="+payments+"&from="+now.AddDate(0, 0, -60).Format(time.RFC3339), tok, nil, 200)["items"]); len(st) < 4 {
		t.Fatalf("service timeline: %v", st)
	}

	// ---- incident reconstruction (NEX-022) ----
	bad := deploy(checkout, "rolled_back", now.Add(-90*time.Minute), nil)
	deploy(payments, "succeeded", now.Add(-50*time.Minute), nil)
	deploy(checkout, "succeeded", now.Add(-10*time.Minute), &bad)
	mit := now.Add(-5 * time.Minute)
	ci := incident(checkout, "Checkout 500s", now.Add(-30*time.Minute), &mit)
	rc := e.do("GET", o+"/incidents/"+ci+"/reconstruction", tok, nil, 200)
	cands := list(rc["candidate_causes"])
	if len(cands) < 2 || m(cands[0])["scope"] != "service" || m(cands[0])["ref"] != "deployment:"+bad || m(cands[1])["scope"] != "dependency" {
		t.Fatalf("candidates: %v", rc)
	}
	if cf := list(rc["counterfactuals"]); len(cf) != 1 || !strings.Contains(cf[0].(string), "not proof") {
		t.Fatalf("counterfactuals: %v", rc)
	}

	// ---- global search (CMD-004), filtered by what the caller may read ----
	hits := list(e.do("GET", o+"/search?q=payments", tok, nil, 200)["items"])
	byKind := map[string]bool{}
	for _, h := range hits {
		byKind[m(h)["kind"].(string)] = true
	}
	if !byKind["service"] || !byKind["decision"] || m(hits[0])["kind"] != "service" {
		t.Fatalf("search: %v", hits)
	}
	if h := list(e.do("GET", o+"/search?q=search+shop", tok, nil, 200)["items"]); len(h) == 0 || m(h[0])["kind"] != "entity" {
		t.Fatalf("multi-word search: %v", h)
	}
	opsTok := e.do("POST", o+"/tokens", tok, map[string]any{"name": "ops-only", "scopes": []string{"org:read", "ops:read"}, "ttl_days": 7}, 201)["token"].(string)
	limited := e.do("GET", o+"/search?q=payments", opsTok, nil, 200)
	for _, h := range list(limited["items"]) {
		if m(h)["kind"] == "decision" {
			t.Fatalf("token without memory:read saw a decision: %v", limited)
		}
	}
	e.do("GET", o+"/search?q=p", tok, nil, 400)

	// ---- evolution findings and the SPOF register (NEX-037, REL-002) ----
	sql(`INSERT INTO dl_pipelines (id, tenant_id, cell_id, name, provider, created_by) VALUES ($2,$1,'cell-test','gh','github_actions','t'), ($3,$1,'cell-test','jk','jenkins','t')`, ids.New(), ids.New())
	res := e.do("POST", o+"/evolution/detect", tok, nil, 200)
	if res["new_findings"].(float64) < 4 {
		t.Fatalf("detect: %v", res)
	}
	fs := list(e.do("GET", o+"/evolution/findings", tok, nil, 200)["items"])
	byDet := map[string]map[string]any{}
	for _, f := range fs {
		if m(f)["detector"] != "spof" || m(f)["subject_id"] == payments {
			byDet[m(f)["detector"].(string)] = m(f)
		}
	}
	spof := byDet["spof"]
	if spof == nil || spof["subject_id"] != payments || spof["severity"] != "high" || byDet["legacy"] == nil || byDet["duplicate_tool"] == nil || byDet["unowned_critical"] == nil {
		t.Fatalf("findings: %v", fs)
	}
	if !strings.Contains(byDet["legacy"]["title"].(string), "kubernetes 1.31") {
		t.Fatalf("legacy: %v", byDet["legacy"])
	}
	fid := spof["id"].(string)
	e.do("PATCH", o+"/evolution/findings/"+fid, tok, map[string]any{"failure_mode": "queue host dies", "detection": "queue depth alert", "degraded_behavior": "checkout queues orders", "recovery": "promote standby"}, 200)
	e.do("PATCH", o+"/evolution/findings/"+fid, tok, map[string]any{"status": "accepted"}, 400)
	e.do("PATCH", o+"/evolution/findings/"+fid, tok, map[string]any{"status": "accepted", "note": "standby planned in ADR-2"}, 200)
	e.do("PATCH", o+"/ops/services/"+payments, tok, map[string]any{"team": "payments"}, 200)
	res = e.do("POST", o+"/evolution/detect", tok, nil, 200)
	if res["new_findings"].(float64) != 0 || res["resolved_findings"].(float64) != 1 {
		t.Fatalf("re-detect: %v", res)
	}
	for _, f := range list(e.do("GET", o+"/evolution/findings?detector=spof", tok, nil, 200)["items"]) {
		if m(f)["subject_id"] == payments && (m(f)["status"] != "accepted" || m(f)["recovery"] != "promote standby") {
			t.Fatalf("accepted finding kept: %v", f)
		}
	}

	// ---- known unknowns (RES-012) ----
	us := list(e.do("GET", o+"/unknowns?status=open", tok, nil, 200)["items"])
	var unmapped string
	for _, u := range us {
		if m(u)["kind"] == "unmapped" && m(u)["subject_id"] == payments {
			unmapped = m(u)["id"].(string)
		}
	}
	if unmapped == "" {
		t.Fatalf("unknowns: %v", us)
	}
	e.do("POST", o+"/unknowns/"+unmapped+"/status", tok, map[string]any{"status": "resolved"}, 409)
	e.do("POST", o+"/unknowns/"+unmapped+"/status", tok, map[string]any{"status": "acknowledged"}, 400)
	e.do("POST", o+"/unknowns/"+unmapped+"/status", tok, map[string]any{"status": "acknowledged", "note": "mapping after migration"}, 200)
	man := m(e.do("POST", o+"/unknowns", tok, map[string]any{"description": "The Frankfurt colo racks were never inventoried", "impact": "unknown dependencies"}, 201)["unknown"])
	e.do("POST", o+"/unknowns/"+man["id"].(string)+"/status", tok, map[string]any{"status": "resolved"}, 200)
	e.do("PATCH", o+"/ops/services/"+payments, tok, map[string]any{"entity_id": searchEnt}, 200)
	if r := e.do("POST", o+"/evolution/detect", tok, nil, 200); r["resolved_unknowns"].(float64) < 1 {
		t.Fatalf("unknown resolves itself: %v", r)
	}

	// ---- integration health (XPR-006) ----
	ih := e.do("GET", o+"/integrations/health", tok, nil, 200)
	levels := map[string]string{}
	for _, it := range list(ih["items"]) {
		levels[m(it)["kind"].(string)+":"+m(it)["name"].(string)] = m(it)["level"].(string)
	}
	if levels["connection:sim"] != "good" || levels["pipeline:gh"] != "poor" {
		t.Fatalf("integrations: %v", ih)
	}
	if n := lastAuditSeqAction(e, tok, "memory.decision.supersede"); n == 0 {
		t.Fatal("supersede not audited")
	}

}

func anyOr(v any) []any {
	if v == nil {
		return nil
	}
	return v.([]any)
}
