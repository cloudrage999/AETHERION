package api_test

// End-to-end test for in-place blueprint upgrade and rollback of a running environment against a
// real PostgreSQL: plan preview, create-before-destroy replacement, additions, removals, revision
// history and rollback to the previous revision.

import (
	"context"
	"fmt"
	"io/fs"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/blueprints/examples"
)

func targetSchemas(t *testing.T, prefix string) map[string]bool {
	t.Helper()
	host, user, pass, dbname := targetDSN()
	ctx := context.Background()
	c, err := pgx.Connect(ctx, fmt.Sprintf("postgres://%s:%s@%s:5432/%s?sslmode=disable", user, pass, host, dbname))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(ctx)
	rows, err := c.Query(ctx, `SELECT nspname FROM pg_namespace WHERE nspname LIKE $1||'%'`, prefix)
	if err != nil {
		t.Fatal(err)
	}
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, n := range names {
		out[n] = true
	}
	return out
}

func planActions(p map[string]any) map[string]string {
	out := map[string]string{}
	for _, s := range p["steps"].([]any) {
		m := s.(map[string]any)
		out[m["resource"].(string)] = m["action"].(string)
	}
	return out
}

func TestEnvironmentUpgradeRollback(t *testing.T) {
	e := setup(t)
	prepareTarget(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	host, user, pass, dbname := targetDSN()
	ref := e.do("POST", o+"/secrets", tok, map[string]any{"name": "pg", "value": pass}, 201)["ref"].(string)
	cr := e.do("POST", o+"/connections", tok, map[string]any{"name": "warehouse", "provider": "postgresql", "tier": "non_production", "discover": true, "secret_ref": ref,
		"config": map[string]any{"host": host, "user": user, "database": dbname, "sslmode": "disable", "discover_all_databases": false}}, 201)
	conn := cr["connection"].(map[string]any)["id"].(string)
	e.drive(func() bool {
		return e.do("GET", o+"/connections/"+conn, tok, nil, 200)["connection"].(map[string]any)["status"] == "connected"
	})

	src, _ := fs.ReadFile(examples.FS, "analytics-sandbox.yaml")
	v1 := strings.Replace(string(src), "name: analytics-sandbox", "name: analytics-upgrade", 1)
	publish := func(source string) string {
		id := e.do("POST", o+"/blueprints", tok, map[string]any{"source": source}, 201)["id"].(string)
		e.do("POST", o+"/blueprints/"+id+"/publish", tok, nil, 200)
		return id
	}
	publish(v1)
	// v1.1.0: the mart schema is renamed (a different object → replace) and a stage schema is added.
	v2 := strings.Replace(v1, "version: 1.0.0", "version: 1.1.0", 1)
	v2 = strings.ReplaceAll(v2, "_mart\n", "_marts\n")
	v2 += `  - id: stage
    title: Staging schema
    binding: warehouse
    operation: postgres.create_schema
    depends_on: [raw]
    params:
      database: ${inputs.database}
      schema: sbx_${inputs.team}_${env.short_id}_stage
    teardown:
      operation: postgres.drop_schema
      params:
        database: ${inputs.database}
        schema: sbx_${inputs.team}_${env.short_id}_stage
        cascade: true
`
	publish(v2)
	other := publish(strings.Replace(v1, "name: analytics-upgrade", "name: analytics-other", 1))

	env := e.do("POST", o+"/environments", tok, map[string]any{"name": "upg", "type": "sandbox", "blueprint": "analytics-upgrade", "blueprint_version": "1.0.0",
		"inputs": map[string]any{"database": dbname}, "bindings": map[string]any{"warehouse": conn}, "ttl_hours": 24}, 201)
	id := env["id"].(string)
	getEnv := func() map[string]any { return e.do("GET", o+"/environments/"+id, tok, nil, 200) }
	e.drive(func() bool { return getEnv()["status"] == "ready" })
	short := strings.ReplaceAll(id, "-", "")
	short = short[len(short)-8:]
	prefix := "sbx_data_" + short + "_"
	if got := targetSchemas(t, prefix); !got[prefix+"raw"] || !got[prefix+"mart"] || len(got) != 2 {
		t.Fatalf("v1 schemas: %v", got)
	}
	if getEnv()["revision"].(float64) != 1 {
		t.Fatal("install must be revision 1")
	}

	up := func(path string, body map[string]any, want int) map[string]any {
		return e.do("POST", o+"/environments/"+id+"/"+path, tok, body, want)
	}
	// Guards: another blueprint, nothing to change, unknown version.
	up("upgrade", map[string]any{"blueprint_id": other}, 400)
	up("upgrade", map[string]any{}, 409)
	up("upgrade", map[string]any{"version": "9.9.9"}, 400)
	up("rollback", map[string]any{}, 409) // no earlier revision yet

	// Dry run: a preview that changes nothing.
	dry := up("upgrade", map[string]any{"version": "1.1.0", "dry_run": true}, 200)
	plan := dry["plan"].(map[string]any)
	if a := planActions(plan); a["raw"] != "unchanged" || a["mart"] != "replace" || a["stage"] != "add" || plan["changes"].(float64) != 2 {
		t.Fatalf("upgrade plan: %v", plan)
	}
	if getEnv()["status"] != "ready" || getEnv()["blueprint_version"] != "1.0.0" {
		t.Fatal("dry run must not change the environment")
	}

	// Upgrade: new objects first, then the replaced one is torn down.
	res := up("upgrade", map[string]any{"version": "1.1.0", "reason": "add staging"}, 202)
	if res["environment"].(map[string]any)["status"] != "upgrading" {
		t.Fatalf("expected upgrading: %v", res["environment"])
	}
	e.drive(func() bool { return getEnv()["status"] == "ready" })
	g := getEnv()
	if g["blueprint_version"] != "1.1.0" || g["revision"].(float64) != 2 {
		t.Fatalf("after upgrade: %v", g)
	}
	rs := resources(g)
	if len(rs) != 3 || rs["stage"]["status"] != "applied" || rs["mart"]["status"] != "applied" {
		t.Fatalf("resources after upgrade: %v", rs)
	}
	if got := targetSchemas(t, prefix); !got[prefix+"raw"] || !got[prefix+"marts"] || !got[prefix+"stage"] || got[prefix+"mart"] {
		t.Fatalf("v1.1 schemas: %v", got)
	}
	revs := e.do("GET", o+"/environments/"+id+"/revisions", tok, nil, 200)["items"].([]any)
	if len(revs) != 2 || revs[0].(map[string]any)["status"] != "succeeded" || revs[0].(map[string]any)["kind"] != "upgrade" ||
		revs[0].(map[string]any)["reason"] != "add staging" || revs[1].(map[string]any)["kind"] != "install" {
		t.Fatalf("revisions: %v", revs)
	}

	// Rollback restores revision 1: stage removed, mart back, marts torn down.
	rb := up("rollback", map[string]any{"dry_run": true}, 200)["plan"].(map[string]any)
	if a := planActions(rb); a["stage"] != "remove" || a["mart"] != "replace" || a["raw"] != "unchanged" {
		t.Fatalf("rollback plan: %v", rb)
	}
	up("rollback", map[string]any{}, 202)
	e.drive(func() bool { return getEnv()["status"] == "ready" })
	g = getEnv()
	if g["blueprint_version"] != "1.0.0" || g["revision"].(float64) != 3 || len(resources(g)) != 2 {
		t.Fatalf("after rollback: %v", g)
	}
	if got := targetSchemas(t, prefix); !got[prefix+"raw"] || !got[prefix+"mart"] || len(got) != 2 {
		t.Fatalf("rolled-back schemas: %v", got)
	}

	// Reconfigure with a new input: every schema name changes, so everything is replaced.
	rc := up("upgrade", map[string]any{"inputs": map[string]any{"team": "ops"}, "dry_run": true}, 200)["plan"].(map[string]any)
	if a := planActions(rc); a["raw"] != "replace" || a["mart"] != "replace" {
		t.Fatalf("reconfigure plan: %v", rc)
	}

	// Every step ran as an ordinary change; teardown still removes everything.
	e.do("POST", o+"/environments/"+id+"/teardown", tok, nil, 200)
	e.drive(func() bool { return getEnv()["status"] == "torn_down" })
	if got := targetSchemas(t, prefix); len(got) != 0 {
		t.Fatalf("schemas left after teardown: %v", got)
	}
	audit := e.do("GET", o+"/audit?action=environment.upgrade", tok, nil, 200)
	if !strings.Contains(fmt.Sprint(audit), "environment.upgrade") {
		t.Fatalf("upgrade must be audited: %v", audit)
	}
}
