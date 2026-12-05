package api_test

import (
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/platform/ids"
)

const ordersV1 = `openapi: 3.0.3
info: {title: Orders, version: "1.0.0"}
paths:
  /orders/{id}:
    parameters: [{name: id, in: path, schema: {type: string}}]
    get:
      responses:
        "200":
          description: ok
          content:
            application/json:
              schema:
                type: object
                required: [id, status]
                properties: {id: {type: string}, status: {type: string, enum: [open, paid]}}
  /orders:
    post:
      responses: {"201": {description: created}}
`

// TestDeveloperPortal covers the API catalog (OpenAPI import, versions, breaking-change
// detection and CI gating, contract checks of recorded interactions), task-to-code tracing
// from commits to deployments, the repository explorer, dependency intelligence from SBOMs,
// the personal dashboard, the architecture view and the tenant export.
func TestDeveloperPortal(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	m := func(v any) map[string]any { return v.(map[string]any) }
	list := func(v any) []any { return v.([]any) }
	now := time.Now().UTC()
	var adminID string
	_ = e.srv.DB.System(e.ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(e.ctx, `SELECT id::text FROM users WHERE email=$1`, adminEmail).Scan(&adminID)
	})

	svc := func(name string) string {
		return m(e.do("POST", o+"/ops/services", tok, map[string]any{"name": name, "title": name, "tier": 2, "owner_id": adminID}, 201)["service"])["id"].(string)
	}
	orders, web := svc("orders"), svc("web")
	e.do("POST", o+"/ops/services/"+web+"/dependencies", tok, map[string]any{"depends_on_id": orders}, 200)

	// ---- API catalog (DEV-015, DAT-011) ----
	e.do("POST", o+"/apis", tok, map[string]any{"name": "Orders API"}, 400)
	api := m(e.do("POST", o+"/apis", tok, map[string]any{"name": "orders-api", "title": "Orders", "service_id": orders}, 201)["api"])
	e.do("POST", o+"/apis", tok, map[string]any{"name": "orders-api"}, 409)
	e.raw("POST", o+"/apis/orders-api/versions", tok, []byte(`{"swagger":"2.0"}`), nil, 400)
	v1 := m(e.raw("POST", o+"/apis/orders-api/versions", tok, []byte(ordersV1), map[string]string{"Content-Type": "application/yaml"}, 201)["version"])
	if v1["version"] != "1.0.0" || v1["operations"].(float64) != 2 || v1["breaking_changes"].(float64) != 0 {
		t.Fatalf("v1: %v", v1)
	}
	e.raw("POST", o+"/apis/orders-api/versions", tok, []byte(ordersV1), nil, 409) // identical
	v2doc := strings.Replace(strings.Replace(ordersV1, `"1.0.0"`, `"2.0.0"`, 1), "  /orders:\n    post:\n      responses: {\"201\": {description: created}}\n", "", 1)
	e.raw("POST", o+"/apis/orders-api/versions?fail_on_breaking=true", tok, []byte(v2doc), nil, 409)
	v2 := m(e.raw("POST", o+"/apis/orders-api/versions", tok, []byte(v2doc), nil, 201)["version"])
	if v2["breaking_changes"].(float64) != 1 || m(list(v2["changes"])[0])["kind"] != "operation_removed" {
		t.Fatalf("v2: %v", v2)
	}
	ex := e.do("GET", o+"/apis/"+api["id"].(string)+"?version=1.0.0", tok, nil, 200)
	if ex["version"] != "1.0.0" || len(list(ex["operations"])) != 2 {
		t.Fatalf("explore: %v", ex)
	}
	run := m(e.do("POST", o+"/apis/orders-api/contract-checks", tok, map[string]any{"commit_sha": "abc1234", "interactions": []map[string]any{
		{"name": "get order", "method": "GET", "path": "/orders/9", "status": 200, "response_body": map[string]any{"id": "9", "status": "paid"}},
		{"name": "bad status", "method": "GET", "path": "/orders/9", "status": 200, "response_body": map[string]any{"id": "9", "status": "lost"}},
		{"name": "removed op", "method": "POST", "path": "/orders", "status": 201},
	}}, 200)["run"])
	if run["passed"].(float64) != 1 || run["failed"].(float64) != 2 || run["version"] != "2.0.0" {
		t.Fatalf("contract: %v", run)
	}
	if apis := list(e.do("GET", o+"/apis?service_id="+orders, tok, nil, 200)["items"]); len(apis) != 1 || m(apis[0])["latest_version"] != "2.0.0" || m(apis[0])["last_contract"] != "failed" {
		t.Fatalf("catalog: %v", apis)
	}

	// ---- task-to-code traceability (DEV-014) ----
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
	repo := "https://git.example.test/shop/orders"
	if n := e.do("POST", o+"/commits", tok, map[string]any{"commits": []map[string]any{
		{"repo": repo, "sha": "aaaaaaa1111", "message": "PAY-12: round totals\n\nBody", "author": "dana"},
		{"repo": repo, "sha": "bbbbbbb2222", "message": "unrelated (#7)"},
	}}, 200)["recorded"].(float64); n != 2 {
		t.Fatalf("commits: %v", n)
	}
	e.do("POST", o+"/commits", tok, map[string]any{"commits": []map[string]any{{"repo": repo, "sha": "not-hex", "message": "x"}}}, 400)
	pipe, runID, rel := ids.New(), ids.New(), ids.New()
	sql(`INSERT INTO dl_pipelines (id, tenant_id, cell_id, name, service_id, repo, provider, created_by) VALUES ($2,$1,'cell-test','orders-ci',$3,$4,'github_actions','t')`, pipe, orders, repo)
	sql(`INSERT INTO dl_runs (id, tenant_id, cell_id, pipeline_id, external_id, commit_sha, ref, status, source, url) VALUES ($2,$1,'cell-test',$3,'1','aaaaaaa1111','refs/heads/main','failed','webhook','https://ci/1')`, runID, pipe)
	sql(`INSERT INTO dl_releases (id, tenant_id, cell_id, service_id, version, status, created_by, run_id) VALUES ($2,$1,'cell-test',$3,'1.4.0','approved','t',$4)`, rel, orders, runID)
	sql(`INSERT INTO dl_deployments (id, tenant_id, cell_id, service_id, release_id, stage, strategy, status, started_by, finished_at) VALUES ($2,$1,'cell-test',$3,$4,'staging','rolling','succeeded','t',now()), ($5,$1,'cell-test',$3,$4,'production','rolling','succeeded','t',now())`,
		ids.New(), orders, rel, ids.New())
	tr := e.do("GET", o+"/trace?issue=PAY-12", tok, nil, 200)
	if len(list(tr["commits"])) != 1 || len(list(tr["runs"])) != 1 || len(list(tr["releases"])) != 1 || len(list(tr["deployments"])) != 2 || tr["summary"] != "deployed to staging, production" {
		t.Fatalf("trace: %v", tr)
	}
	if tr := e.do("GET", o+"/trace?issue=%237", tok, nil, 200); len(list(tr["commits"])) != 1 {
		t.Fatalf("github ref trace: %v", tr)
	}
	e.do("GET", o+"/trace?issue=nonsense", tok, nil, 400)

	// ---- repository explorer (DEV-001) ----
	repos := list(e.do("GET", o+"/repos", tok, nil, 200)["items"])
	if len(repos) != 1 || m(repos[0])["pipelines"].(float64) != 1 || m(repos[0])["commits"].(float64) != 2 || m(repos[0])["last_run_status"] != "failed" || list(m(repos[0])["services"])[0] != "orders" {
		t.Fatalf("repos: %v", repos)
	}

	// ---- dependency intelligence (DEV-016) ----
	for i, sv := range []string{orders, web} {
		art, sb, r := ids.New(), ids.New(), ids.New()
		ver := []string{"2.17.0", "2.14.1"}[i]
		sql(`INSERT INTO sc_artifacts (id, tenant_id, cell_id, name, digest, kind, created_by) VALUES ($2,$1,'cell-test',$3,$4,'container_image','t')`, art, "img-"+art[len(art)-6:], "sha256:"+strings.Repeat(string(rune('a'+i)), 64))
		sql(`INSERT INTO sc_sboms (id, tenant_id, cell_id, artifact_id, format, spec_version, document_sha256, components, uploaded_by) VALUES ($2,$1,'cell-test',$3,'cyclonedx','1.6','x',2,'t')`, sb, art)
		sql(`INSERT INTO sc_components (id, tenant_id, cell_id, sbom_id, name, version, ecosystem, licenses) VALUES ($2,$1,'cell-test',$3,'log4j-core',$4,'Maven','{Apache-2.0}'), ($5,$1,'cell-test',$3,'readline','8.2','Debian','{GPL-3.0-only}')`, ids.New(), sb, ver, ids.New())
		if sv == web {
			sql(`INSERT INTO dl_releases (id, tenant_id, cell_id, service_id, version, status, created_by) VALUES ($2,$1,'cell-test',$3,'0.9','approved','t')`, r, web)
		} else {
			r = rel
		}
		sql(`INSERT INTO dl_release_artifacts (tenant_id, cell_id, release_id, artifact_id) VALUES ($1,'cell-test',$2,$3)`, r, art)
		_ = i
	}
	deps := list(e.do("GET", o+"/dependencies?q=log4j", tok, nil, 200)["items"])
	if len(deps) != 1 || m(deps[0])["services"].(float64) != 2 || m(deps[0])["version_drift"] != true || len(list(m(deps[0])["versions"])) != 2 {
		t.Fatalf("deps: %v", deps)
	}
	if drift := list(e.do("GET", o+"/dependencies?drift=true", tok, nil, 200)["items"]); len(drift) != 1 {
		t.Fatalf("drift only: %v", drift)
	}
	for _, d := range list(e.do("GET", o+"/dependencies", tok, nil, 200)["items"]) {
		if m(d)["name"] == "readline" && m(d)["copyleft"] != true {
			t.Fatalf("copyleft: %v", d)
		}
	}

	// ---- dashboard (DEV-019) and architecture (DEV-018) ----
	dash := e.do("GET", o+"/me/dashboard", tok, nil, 200)
	if len(list(dash["my_services"])) != 2 || len(list(dash["failing_pipelines"])) != 1 || len(list(dash["recent_deployments"])) != 2 {
		t.Fatalf("dashboard: %v", dash)
	}
	arch := e.do("GET", o+"/architecture", tok, nil, 200)
	layers := map[string]float64{}
	for _, n := range list(arch["nodes"]) {
		layers[m(n)["label"].(string)] = m(n)["layer"].(float64)
	}
	if layers["web"] != 0 || layers["orders"] != 1 || layers["orders-api"] != 1 || len(list(arch["edges"])) != 2 {
		t.Fatalf("architecture: %v", arch)
	}

	// ---- tenant export (XPR-007) ----
	exp := e.do("GET", o+"/export", tok, nil, 200)
	tables := m(exp["tables"])
	if exp["format"] != "aetherion-export/v1" || m(tables["dp_apis"])["rows"].(float64) != 1 || m(tables["ops_services"])["rows"].(float64) != 2 {
		t.Fatalf("export: %v", exp["rows"])
	}
	if _, leaked := tables["secrets"]; leaked {
		t.Fatal("secrets exported")
	}
	for _, row := range list(m(tables["ops_services"])["data"]) {
		if _, ok := m(row)["tenant_id"]; ok {
			t.Fatal("tenant_id exported")
		}
	}
	vtok := e.do("POST", o+"/tokens", tok, map[string]any{"name": "ro", "scopes": []string{"read"}, "ttl_days": 7}, 201)["token"].(string)
	e.do("GET", o+"/export", vtok, nil, 403)

	// ---- capability maturity and connector scorecards (XPR-005) ----
	mat := e.do("GET", "/api/v1/catalog/maturity", tok, nil, 200)
	if len(list(mat["domains"])) < 30 || m(mat["total"])["score"].(float64) <= 0 || m(mat["total"])["evidence_pct"].(float64) < 90 {
		t.Fatalf("maturity: %v", mat["total"])
	}
	cards := list(e.do("GET", "/api/v1/providers/scorecards", tok, nil, 200)["items"])
	byName := map[string]map[string]any{}
	for _, c := range cards {
		byName[m(c)["provider"].(string)] = m(c)
	}
	if byName["postgresql"] == nil || byName["simulated"]["simulated"] != true || byName["postgresql"]["score"].(float64) < 50 {
		t.Fatalf("scorecards: %v", cards)
	}
	for _, ch := range list(byName["postgresql"]["checks"]) {
		if m(ch)["name"] == "catalog_ids" && m(ch)["passed"] != true {
			t.Fatalf("postgres catalog ids: %v", ch)
		}
	}
	_ = now
}
