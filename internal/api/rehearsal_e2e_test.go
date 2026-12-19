package api_test

import (
	"io/fs"
	"strings"
	"testing"
	"time"

	"github.com/aetherion/aetherion/blueprints/examples"
)

// TestChangeRehearsal rehearses environment upgrades on throwaway copies against a real
// PostgreSQL (CAP-NEX-012): a good upgrade passes and leaves nothing behind, a broken one fails
// on the copy while the source stays untouched, and a blueprint whose copies would act on the
// source's own objects is refused before anything runs.
func TestChangeRehearsal(t *testing.T) {
	e := setup(t)
	prepareTarget(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	m := func(v any) map[string]any { return v.(map[string]any) }
	e.do("POST", o+"/members", tok, map[string]any{"email": "rh-admin@example.test", "display_name": "Second admin", "role": "admin", "password": "long-enough-password"}, 201)
	appr := e.login("rh-admin@example.test", "long-enough-password")
	host, user, pass, dbname := targetDSN()
	ref := e.do("POST", o+"/secrets", tok, map[string]any{"name": "pg", "value": pass}, 201)["ref"].(string)
	conn := m(e.do("POST", o+"/connections", tok, map[string]any{"name": "warehouse", "provider": "postgresql", "tier": "non_production", "discover": true, "secret_ref": ref,
		"config": map[string]any{"host": host, "user": user, "database": dbname, "sslmode": "disable", "discover_all_databases": false}}, 201)["connection"])["id"].(string)
	e.drive(func() bool {
		return m(e.do("GET", o+"/connections/"+conn, tok, nil, 200)["connection"])["status"] == "connected"
	})

	src, _ := fs.ReadFile(examples.FS, "analytics-sandbox.yaml")
	v1 := strings.Replace(string(src), "name: analytics-sandbox", "name: analytics-rh", 1)
	publish := func(source string) {
		id := e.do("POST", o+"/blueprints", tok, map[string]any{"source": source}, 201)["id"].(string)
		e.do("POST", o+"/blueprints/"+id+"/publish", tok, nil, 200)
	}
	publish(v1)
	stage := `  - id: stage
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
	publish(strings.Replace(v1, "version: 1.0.0", "version: 1.1.0", 1) + stage)
	// 1.2.0 indexes a table that does not exist: it cannot apply anywhere.
	publish(strings.Replace(v1, "version: 1.0.0", "version: 1.2.0", 1) + `  - id: idx
    title: Index
    binding: warehouse
    operation: postgres.create_index
    depends_on: [raw]
    params:
      database: ${inputs.database}
      schema: sbx_${inputs.team}_${env.short_id}_raw
      table: no_such_table
      columns: [id]
      name: no_such_idx
`)

	// approve lets a second admin approve whatever the environment's changes wait on.
	approve := func(envID string) {
		g := e.do("GET", o+"/environments/"+envID, tok, nil, 200)
		for _, r := range g["resources"].([]any) {
			for _, k := range []string{"change_id", "teardown_change_id"} {
				if cid, _ := m(r)[k].(string); cid != "" && e.changeStatus(tok, "acme", cid) == "awaiting_approval" {
					e.do("POST", o+"/changes/"+cid+"/approve", appr, map[string]any{"comment": "rehearsal"}, 200)
				}
			}
		}
	}
	env := e.do("POST", o+"/environments", tok, map[string]any{"name": "rh-src", "type": "sandbox", "blueprint": "analytics-rh", "blueprint_version": "1.0.0",
		"inputs": map[string]any{"database": dbname}, "bindings": map[string]any{"warehouse": conn}, "ttl_hours": 24}, 201)
	id := env["id"].(string)
	getEnv := func(id string) map[string]any { return e.do("GET", o+"/environments/"+id, tok, nil, 200) }
	e.drive(func() bool { approve(id); return getEnv(id)["status"] == "ready" })
	short := func(id string) string { s := strings.ReplaceAll(id, "-", ""); return s[len(s)-8:] }
	srcPrefix := "sbx_data_" + short(id) + "_"

	rh := func(body map[string]any) map[string]any {
		x := e.do("POST", o+"/environments/"+id+"/rehearsals", tok, body, 202)
		rid := x["id"].(string)
		// One wait per stage: installing, upgrading, tearing down.
		for i := 0; i < 4; i++ {
			cur := e.do("GET", o+"/rehearsals/"+rid, tok, nil, 200)
			if cur["status"] != "running" {
				break
			}
			at := cur["stage"]
			e.driveFor(120*time.Second, func() bool {
				cur := e.do("GET", o+"/rehearsals/"+rid, tok, nil, 200)
				if c, _ := cur["copy_environment_id"].(string); c != "" {
					approve(c)
				}
				return cur["status"] != "running" || cur["stage"] != at
			})
		}
		return e.do("GET", o+"/rehearsals/"+rid, tok, nil, 200)
	}
	e.do("POST", o+"/environments/"+id+"/rehearsals", tok, map[string]any{"version": "1.0.0"}, 409) // nothing to rehearse
	e.do("POST", o+"/environments/"+id+"/rehearsals", tok, map[string]any{"version": "9.9.9"}, 400)

	// ---- a good upgrade ----
	ok := rh(map[string]any{"version": "1.1.0"})
	if ok["status"] != "passed" || ok["installed"] != true || ok["upgraded"] != true || ok["torn_down"] != true || ok["evidence_id"] == nil {
		t.Fatalf("good rehearsal: %v", ok)
	}
	if p := m(ok["plan"]); p["to_version"] != "1.1.0" || p["changes"].(float64) != 1 {
		t.Fatalf("rehearsed plan: %v", p)
	}
	copyID := ok["copy_environment_id"].(string)
	if g := getEnv(copyID); g["status"] != "torn_down" || g["purpose"] != "rehearsal" {
		t.Fatalf("copy: %v", g)
	}
	if left := targetSchemas(t, "sbx_data_"+short(copyID)+"_"); len(left) != 0 {
		t.Fatalf("copy left schemas behind: %v", left)
	}
	if g := getEnv(id); g["blueprint_version"] != "1.0.0" || g["revision"].(float64) != 1 || len(targetSchemas(t, srcPrefix)) != 2 {
		t.Fatalf("source must be untouched: %v %v", g, targetSchemas(t, srcPrefix))
	}

	// ---- a broken upgrade fails on the copy ----
	bad := rh(map[string]any{"version": "1.2.0"})
	if bad["status"] != "failed" || bad["installed"] != true || bad["upgraded"] != false || bad["torn_down"] != true ||
		!strings.Contains(bad["error"].(string), "upgrade failed on the copy") {
		t.Fatalf("broken rehearsal: %v", bad)
	}
	if left := targetSchemas(t, "sbx_data_"+short(bad["copy_environment_id"].(string))+"_"); len(left) != 0 {
		t.Fatalf("failed copy left schemas behind: %v", left)
	}
	if g := getEnv(id); g["status"] != "ready" || g["revision"].(float64) != 1 {
		t.Fatalf("source after failed rehearsal: %v", g)
	}
	if items := e.do("GET", o+"/environments/"+id+"/rehearsals", tok, nil, 200)["items"].([]any); len(items) != 2 || m(items[0])["status"] != "failed" {
		t.Fatalf("history: %v", items)
	}
	if lastAuditSeqAction(e, tok, "environment.rehearsal_passed") == 0 || lastAuditSeqAction(e, tok, "environment.rehearsal_failed") == 0 {
		t.Fatal("rehearsal outcomes must be audited")
	}

	// ---- a blueprint whose copies would share the source's objects is refused ----
	static := strings.ReplaceAll(strings.Replace(v1, "name: analytics-rh", "name: analytics-static", 1), "${env.short_id}", "fixed")
	publish(static)
	publish(strings.Replace(static, "version: 1.0.0", "version: 1.1.0", 1) + strings.ReplaceAll(stage, "${env.short_id}", "fixed"))
	st := e.do("POST", o+"/environments", tok, map[string]any{"name": "rh-static", "type": "sandbox", "blueprint": "analytics-static", "blueprint_version": "1.0.0",
		"inputs": map[string]any{"database": dbname}, "bindings": map[string]any{"warehouse": conn}, "ttl_hours": 24}, 201)["id"].(string)
	e.drive(func() bool { approve(st); return getEnv(st)["status"] == "ready" })
	refused := e.do("POST", o+"/environments/"+st+"/rehearsals", tok, map[string]any{"version": "1.1.0"}, 400)
	if !strings.Contains(m(refused["error"])["message"].(string), "does not support rehearsal") {
		t.Fatalf("static blueprint: %v", refused)
	}
	if items := e.do("GET", o+"/environments/"+st+"/rehearsals", tok, nil, 200)["items"].([]any); len(items) != 0 {
		t.Fatal("a refused rehearsal must leave nothing")
	}
}

// driveFor is drive with a longer deadline, for flows with several sequential change pipelines.
func (e *env) driveFor(d time.Duration, cond func() bool) {
	e.t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if _, err := e.w.Once(e.ctx); err != nil {
			e.t.Fatalf("worker: %v", err)
		}
		_, _ = e.srv.Dispatcher.DeliverBatch(e.ctx, 100)
		if cond() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	e.t.Fatal("condition not reached before deadline")
}
