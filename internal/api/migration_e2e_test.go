package api_test

// PostgreSQL to PostgreSQL migration end to end (CAP-MIG-001..008/010/012..017/019, CAP-DAT-007):
// assessment and schema comparison, a reviewed versioned mapping with transforms, waves with
// owners, windows and acceptance, a dry run, a paused and resumed copy that survives a crashed
// worker, a dead-lettered record re-driven after the target is fixed, adaptive parallelism and
// rate limiting, validation with drift detection, two-person cutover, decommission approval,
// and an honest rollback.

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/migration"
)

func TestPostgresMigration(t *testing.T) {
	e := setup(t)
	host, user, pass, _ := targetDSN()
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, fmt.Sprintf("postgres://%s:%s@%s:5432/postgres?sslmode=disable", user, pass, host))
	if err != nil {
		t.Skipf("target postgres unavailable: %v", err)
	}
	defer admin.Close(ctx)
	open := func(db, ddl string) *pgx.Conn {
		_, _ = admin.Exec(ctx, "DROP DATABASE IF EXISTS "+db+" WITH (FORCE)")
		if _, err := admin.Exec(ctx, "CREATE DATABASE "+db); err != nil {
			t.Fatal(err)
		}
		c, err := pgx.Connect(ctx, fmt.Sprintf("postgres://%s:%s@%s:5432/%s?sslmode=disable", user, pass, host, db))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Exec(ctx, ddl); err != nil {
			t.Fatal(err)
		}
		return c
	}
	src := open("aeth_e2e_mig_src", `CREATE SCHEMA app;
		CREATE TABLE app.customers(id int PRIMARY KEY, email text NOT NULL, region text, balance numeric(10,2));
		CREATE TABLE app.orders(id bigint PRIMARY KEY, customer_id int NOT NULL REFERENCES app.customers(id), total numeric(10,2));
		CREATE TABLE app.tags(name text, weight int);
		INSERT INTO app.customers SELECT g, 'User'||g||'@Example.IO', CASE WHEN g % 5 = 0 THEN '' ELSE 'eu' END, CASE WHEN g = 77 THEN -5 ELSE g * 2.5 END FROM generate_series(1, 500) g;
		INSERT INTO app.orders SELECT g, (g % 500) + 1, g * 1.1 FROM generate_series(1, 300) g;
		INSERT INTO app.tags VALUES ('b', 2), ('a', 1), (NULL, 3);`)
	defer src.Close(ctx)
	dst := open("aeth_e2e_mig_dst", `CREATE SCHEMA crm;
		CREATE TABLE crm.customers(id bigint PRIMARY KEY, email text NOT NULL, region text, balance numeric(12,2) CONSTRAINT balance_positive CHECK (balance >= 0), source text NOT NULL);
		CREATE TABLE crm.orders(id bigint PRIMARY KEY, customer_id bigint NOT NULL REFERENCES crm.customers(id), total numeric(12,2));
		CREATE TABLE crm.tags(name text, weight bigint);`)
	defer dst.Close(ctx)
	count := func(c *pgx.Conn, q string) int {
		var n int
		if err := c.QueryRow(ctx, q).Scan(&n); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return n
	}

	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	e.do("POST", o+"/members", tok, map[string]any{"email": "rita@example.test", "display_name": "Rita", "role": "approver", "password": "rita-long-password"}, 201)
	rtok := e.login("rita@example.test", "rita-long-password")
	ref := e.do("POST", o+"/secrets", tok, map[string]any{"name": "pg", "value": pass}, 201)["ref"].(string)
	conn := func(name, db string) string {
		return e.do("POST", o+"/connections", tok, map[string]any{"name": name, "provider": "postgresql", "secret_ref": ref,
			"config": map[string]any{"host": host, "user": user, "database": db, "sslmode": "disable", "discover_all_databases": false}}, 201)["connection"].(map[string]any)["id"].(string)
	}
	legacy, crm := conn("legacy", "aeth_e2e_mig_src"), conn("crm", "aeth_e2e_mig_dst")
	sim := e.do("POST", o+"/connections", tok, map[string]any{"name": "sim", "provider": "simulated"}, 201)["connection"].(map[string]any)["id"].(string)

	// ---- explicit consistency modes (MIG-013) ----
	modes := e.do("GET", o+"/migration-modes", tok, nil, 200)["items"].([]any)
	if len(modes) != 5 || modes[0].(map[string]any)["support"] != "supported" || modes[2].(map[string]any)["support"] != "unsupported" {
		t.Fatalf("modes: %v", modes)
	}
	body := map[string]any{"name": "crm-move", "source_connection_id": legacy, "target_connection_id": crm, "source_schema": "app", "target_schema": "crm",
		"chunk_rows": 100, "max_parallel": 3, "rows_per_second": 4000, "target_chunk_ms": 1}
	e.do("POST", o+"/migrations", tok, merge(body, map[string]any{"mode": "full_load_cdc"}), 400)
	e.do("POST", o+"/migrations", tok, merge(body, map[string]any{"source_connection_id": sim}), 400)
	mig := e.do("POST", o+"/migrations", tok, body, 201)["migration"].(map[string]any)
	mid := mig["id"].(string)
	mp := o + "/migrations/" + mid
	if mig["mode"] != "offline" || mig["status"] != "draft" {
		t.Fatalf("migration: %v", mig)
	}

	// ---- assessment and schema comparison (MIG-001, DAT-007) ----
	e.do("POST", mp+"/assess", tok, nil, 202)
	var m map[string]any
	e.drive(func() bool {
		m = e.do("GET", mp, tok, nil, 200)
		return m["migration"].(map[string]any)["status"] == "assessed"
	})
	a := m["migration"].(map[string]any)["assessment"].(map[string]any)
	if a["total_rows"].(float64) != 803 || len(a["tables"].([]any)) != 3 {
		t.Fatalf("assessment: %v", a)
	}
	lv := a["dependency_levels"].([]any)
	if fmt.Sprint(lv) != "[[customers tags] [orders]]" {
		t.Fatalf("dependency levels: %v", lv)
	}
	if !strings.Contains(fmt.Sprint(a["blockers"]), "source is NOT NULL without a default") {
		t.Fatalf("blockers: %v", a["blockers"])
	}
	cmp := a["compare"].(map[string]any)
	if cmp["identical"] != false || !strings.Contains(fmt.Sprint(cmp["tables"]), "balance_positive") && !strings.Contains(fmt.Sprint(cmp["tables"]), "balance >= ") {
		t.Fatalf("schema comparison: %v", cmp)
	}
	if m["mapping"] != nil {
		t.Fatal("no default mapping when the assessment has blockers")
	}

	// ---- versioned mapping with transforms, reviewed by a second person (MIG-002, DAT-007) ----
	cust := map[string]any{"source": "customers", "target": "customers", "key": "id", "columns": []map[string]any{
		{"source": "id", "target": "id"}, {"source": "email", "target": "email", "transform": "lower"}, {"source": "region", "target": "region", "transform": "null_if_empty"},
		{"source": "balance", "target": "balance"}, {"target": "source", "transform": "constant:legacy"}}}
	orders := map[string]any{"source": "orders", "target": "orders", "key": "id", "columns": []map[string]any{{"source": "id", "target": "id"},
		{"source": "customer_id", "target": "customer_id"}, {"source": "total", "target": "total"}}}
	tags := map[string]any{"source": "tags", "target": "tags", "columns": []map[string]any{{"source": "name", "target": "name"}, {"source": "weight", "target": "weight"}}}
	bad := e.do("PUT", mp+"/mapping", tok, map[string]any{"tables": []any{merge(cust, map[string]any{"key": "email"})}}, 400)
	if !strings.Contains(fmt.Sprint(bad), "must be smallint, integer or bigint") {
		t.Fatalf("bad mapping: %v", bad)
	}
	v1 := e.do("PUT", mp+"/mapping", tok, map[string]any{"tables": []any{cust, orders, tags}}, 200)["mapping"].(map[string]any)
	if v1["version"].(float64) != 1 || len(v1["digest"].(string)) != 64 || !strings.Contains(fmt.Sprint(v1["warnings"]), "no key") {
		t.Fatalf("mapping v1: %v", v1)
	}
	if again := e.do("PUT", mp+"/mapping", tok, map[string]any{"tables": []any{cust, orders, tags}}, 200)["mapping"].(map[string]any); again["version"].(float64) != 1 {
		t.Fatal("an unchanged mapping keeps its version")
	}
	e.do("POST", mp+"/mappings/1/approve", tok, nil, 403) // author cannot approve
	if e.do("POST", mp+"/mappings/1/approve", rtok, nil, 200)["mapping"].(map[string]any)["approved_by"] == nil {
		t.Fatal("approval")
	}

	// ---- waves with owners, windows and acceptance (MIG-003) ----
	rita := memberID(e, tok, "rita@example.test")
	w1 := e.do("POST", mp+"/waves", tok, map[string]any{"name": "parents", "tables": []string{"customers", "tags"}, "owner_id": rita,
		"acceptance": map[string]any{"max_rejected": 0, "max_minutes": 30}}, 201)["wave"].(map[string]any)
	e.do("POST", mp+"/waves", tok, map[string]any{"name": "dup", "tables": []string{"customers"}}, 409)
	now := time.Now().UTC()
	w2 := e.do("POST", mp+"/waves", tok, map[string]any{"name": "children", "tables": []string{"orders"}, "window_start": now.Add(-time.Hour), "window_end": now.Add(time.Hour),
		"acceptance": map[string]any{"max_rejected": 0}}, 201)["wave"].(map[string]any)
	w1id, w2id := w1["id"].(string), w2["id"].(string)
	orgID := mustOrgID(e, tok, "acme")
	werr := e.srv.DB.InTenant(ctx, orgID, func(tx pgx.Tx) error {
		_, err := e.srv.Migrations.StartRun(ctx, tx, orgID, "cell-test", "user:x", mid, w2id, migration.RunInput{Kind: "copy", ConfirmSourceQuiesced: true}, now.Add(2*time.Hour))
		return err
	})
	var me *migration.Error
	if werr == nil || !asMig(werr, &me) || me.Code != 409 || !strings.Contains(me.Msg, "window") {
		t.Fatalf("outside window: %v", werr)
	}

	// ---- dry run on a sample (MIG-004) ----
	dry := e.do("POST", mp+"/waves/"+w1id+"/runs", tok, map[string]any{"kind": "dry_run", "sample": 100}, 202)["run"].(map[string]any)
	run := waitRun(e, tok, mp, dry["id"].(string))
	if run["status"] != "succeeded" || count(dst, `SELECT count(*) FROM crm.customers`) != 0 {
		t.Fatalf("dry run: %v", run)
	}
	if !strings.Contains(fmt.Sprint(run["chunks"]), "balance_positive") {
		t.Fatalf("dry run should preview the reject: %v", run["chunks"])
	}

	// ---- copy: offline mode needs an attestation; pause, resume, crash and resume (MIG-005/006/008) ----
	e.do("POST", mp+"/waves/"+w1id+"/runs", tok, map[string]any{"kind": "copy"}, 400)
	cp := e.do("POST", mp+"/waves/"+w1id+"/runs", tok, map[string]any{"kind": "copy", "confirm_source_quiesced": true}, 202)["run"].(map[string]any)
	rid := cp["id"].(string)
	e.do("POST", mp+"/waves/"+w2id+"/runs", tok, map[string]any{"kind": "copy", "confirm_source_quiesced": true}, 409) // one active run at a time
	for i := 0; i < 2; i++ {                                                                                           // ranges, then one chunk
		if _, err := e.w.Once(e.ctx); err != nil {
			t.Fatal(err)
		}
	}
	e.do("POST", mp+"/runs/"+rid+"/pause", tok, nil, 200)
	for { // queued chunks finish, nothing new starts
		did, err := e.w.Once(e.ctx)
		if err != nil {
			t.Fatal(err)
		}
		if !did {
			break
		}
	}
	paused := e.do("GET", mp+"/runs/"+rid, tok, nil, 200)["run"].(map[string]any)
	pending := 0
	for _, c := range paused["chunks"].([]any) {
		if c.(map[string]any)["status"] == "pending" {
			pending++
		}
	}
	if paused["status"] != "paused" || pending == 0 {
		t.Fatalf("pause: status=%v pending=%d", paused["status"], pending)
	}
	e.do("POST", mp+"/runs/"+rid+"/resume", tok, nil, 200)
	// A worker claims a chunk and dies; its lease expires and another worker finishes it.
	if j, err := e.srv.Engine.Claim(ctx, []string{"migrations"}, "crashed-worker", 500*time.Millisecond); err != nil || j == nil || j.Kind != "migration.chunk" {
		t.Fatalf("claim: %v %v", j, err)
	}
	time.Sleep(700 * time.Millisecond)
	run = waitRun(e, tok, mp, rid)
	if run["status"] != "succeeded" || run["accepted"] != false {
		t.Fatalf("copy run: %v", run)
	}
	retried, throttled, chunks := false, 0.0, 0
	for _, c := range run["chunks"].([]any) {
		cm := c.(map[string]any)
		if cm["status"] != "succeeded" {
			t.Fatalf("chunk: %v", cm)
		}
		if cm["table"] == "customers" {
			chunks++
		}
		if cm["attempts"].(float64) > 1 {
			retried = true
		}
		if cm["accepted_sha256"] != cm["target_sha256"] {
			t.Fatalf("reconciliation: %v", cm)
		}
		if v, ok := cm["throttled_ms"].(float64); ok {
			throttled += v
		}
	}
	if chunks != 5 || !retried || throttled <= 0 {
		t.Fatalf("chunks=%d retried=%v throttled=%v", chunks, retried, throttled)
	}
	if len(run["adjustments"].([]any)) == 0 {
		t.Fatal("adaptive parallelism should have lowered parallelism for slow chunks (MIG-009)")
	}
	if !strings.Contains(fmt.Sprint(run["summary"]), "open rejected records exceed") {
		t.Fatalf("acceptance reason: %v", run["summary"])
	}
	if count(dst, `SELECT count(*) FROM crm.customers`) != 499 || count(dst, `SELECT count(*) FROM crm.customers WHERE email <> lower(email) OR region = '' OR source <> 'legacy'`) != 0 {
		t.Fatal("copied data")
	}
	if waveStatus(e, tok, mp, w1id) != "rejected" {
		t.Fatal("wave with too many rejects must be rejected")
	}

	// ---- dead-letter store and re-drive after fixing the target (MIG-010) ----
	rj := e.do("GET", mp+"/rejects?status=open", tok, nil, 200)["items"].([]any)
	if len(rj) != 1 || rj[0].(map[string]any)["key"] != "77" || !strings.Contains(rj[0].(map[string]any)["reason"].(string), "balance_positive") {
		t.Fatalf("rejects: %v", rj)
	}
	if _, err := dst.Exec(ctx, `ALTER TABLE crm.customers DROP CONSTRAINT balance_positive`); err != nil {
		t.Fatal(err)
	}
	rd := e.do("POST", mp+"/waves/"+w1id+"/redrive", tok, nil, 202)["run"].(map[string]any)
	if run = waitRun(e, tok, mp, rd["id"].(string)); run["accepted"] != true || len(run["chunks"].([]any)) != 1 {
		t.Fatalf("redrive: %v", run)
	}
	if len(e.do("GET", mp+"/rejects?status=open", tok, nil, 200)["items"].([]any)) != 0 || count(dst, `SELECT count(*) FROM crm.customers`) != 500 || waveStatus(e, tok, mp, w1id) != "accepted" {
		t.Fatal("re-drive should resolve the reject and accept the wave")
	}

	// ---- second wave: children after parents (validation MIG-007/012) ----
	c2 := e.do("POST", mp+"/waves/"+w2id+"/runs", tok, map[string]any{"kind": "copy", "confirm_source_quiesced": true}, 202)["run"].(map[string]any)
	if run = waitRun(e, tok, mp, c2["id"].(string)); run["accepted"] != true {
		t.Fatalf("orders wave: %v", run)
	}
	val := run["validation"].([]any)[0].(map[string]any)
	if val["source_rows"].(float64) != 300 || val["target_rows"].(float64) != 300 || val["sampled"].(float64) != 100 || len(val["aggregates"].([]any)) != 9 {
		t.Fatalf("validation: %v", val)
	}

	// ---- cutover: final validation catches drift; two-person approval (MIG-014) ----
	if _, err := src.Exec(ctx, `INSERT INTO app.orders VALUES (301, 1, 9.99)`); err != nil {
		t.Fatal(err)
	}
	// A cutover without a recent backup of the source needs a reason.
	if r := e.do("POST", mp+"/cutover", tok, map[string]any{"reason": "go live"}, 409); !strings.Contains(fmt.Sprint(r), "no good backup") {
		t.Fatalf("no backup: %v", r)
	}
	e.do("POST", mp+"/cutover", tok, map[string]any{"reason": "go live", "environment": "mars", "no_backup_reason": "x"}, 400)
	ap := e.do("POST", mp+"/cutover", tok, map[string]any{"reason": "go live", "no_backup_reason": "a fresh copy, the source stays"}, 202)["approval"].(map[string]any)
	fc := waitRun(e, tok, mp, ap["run_id"].(string))
	if fc["accepted"] != false {
		t.Fatalf("final check must catch the new source row: %v", fc)
	}
	e.do("POST", mp+"/approvals/"+ap["id"].(string)+"/decide", rtok, map[string]any{"decision": "approve"}, 409)
	e.do("POST", mp+"/approvals/"+ap["id"].(string)+"/decide", rtok, map[string]any{"decision": "reject", "note": "source moved"}, 200)
	if _, err := src.Exec(ctx, `DELETE FROM app.orders WHERE id=301`); err != nil {
		t.Fatal(err)
	}
	ap = e.do("POST", mp+"/cutover", tok, map[string]any{"reason": "go live, take two", "no_backup_reason": "a fresh copy, the source stays"}, 202)["approval"].(map[string]any)
	if fc = waitRun(e, tok, mp, ap["run_id"].(string)); fc["accepted"] != true {
		t.Fatalf("final check: %v", fc)
	}
	e.do("POST", mp+"/approvals/"+ap["id"].(string)+"/decide", tok, map[string]any{"decision": "approve"}, 403) // requester
	execSQL(e, `UPDATE migration_runs SET finished_at=finished_at-interval '61 minutes' WHERE id=$1`, ap["run_id"])
	e.do("POST", mp+"/approvals/"+ap["id"].(string)+"/decide", rtok, map[string]any{"decision": "approve"}, 409) // a check from an hour ago
	execSQL(e, `UPDATE migration_runs SET finished_at=finished_at+interval '61 minutes' WHERE id=$1`, ap["run_id"])
	// A freeze of production holds the cutover like it holds a change, and the report says so.
	fz := e.do("POST", o+"/change-freezes", tok, map[string]any{"name": "Year end", "reason": "books", "environments": []string{"production"}, "ends_at": now.Add(time.Hour)}, 201)
	if r := e.do("POST", mp+"/approvals/"+ap["id"].(string)+"/decide", rtok, map[string]any{"decision": "approve", "note": "go"}, 403); !strings.Contains(fmt.Sprint(r), "Year end") {
		t.Fatalf("freeze: %v", r)
	}
	rd1 := e.do("GET", mp+"/readiness", rtok, nil, 200)
	states := map[string]any{}
	for _, c := range rd1["checks"].([]any) {
		states[c.(map[string]any)["id"].(string)] = c.(map[string]any)["state"]
	}
	if rd1["ready"] != true || states["final_check"] != "ok" || states["backup"] != "warning" || states["holds"] != "warning" || states["target_backup"] != "warning" || states["source_impact"] == nil {
		t.Fatalf("readiness: %v", rd1)
	}
	e.do("POST", o+"/change-freezes/"+fz["id"].(string)+"/end", tok, map[string]any{"reason": "books closed"}, 200)
	if d := e.do("POST", mp+"/approvals/"+ap["id"].(string)+"/decide", rtok, map[string]any{"decision": "approve"}, 200)["approval"].(map[string]any); d["readiness"] == nil {
		t.Fatalf("the report belongs to the approval: %v", d)
	}
	m = e.do("GET", mp, tok, nil, 200)["migration"].(map[string]any)
	if m["status"] != "cut_over" || m["evidence_id"] == nil {
		t.Fatalf("cutover: %v", m)
	}

	// ---- report (MIG-017) and rollback honesty after cutover (MIG-015) ----
	rep := e.do("GET", mp+"/report", tok, nil, 200)
	if rep["totals"].(map[string]any)["rows_copied"].(float64) < 803 || len(rep["evidence_ids"].([]any)) < 4 || len(rep["waves"].([]any)) != 2 {
		t.Fatalf("report: %v", rep["totals"])
	}
	plan := e.do("GET", mp+"/rollback-plan", tok, nil, 200)["plan"].(map[string]any)
	if plan["feasibility"] != "partial" || plan["requires_acknowledgement"] != true || !strings.Contains(fmt.Sprint(plan["caveats"]), "no reverse replication") {
		t.Fatalf("rollback plan: %v", plan)
	}
	e.do("POST", mp+"/rollback", tok, map[string]any{"reason": "x"}, 409)

	// ---- decommission is a separate approval (MIG-016) ----
	e.do("POST", mp+"/decommission", tok, map[string]any{}, 400)
	da := e.do("POST", mp+"/decommission", tok, map[string]any{"reason": "legacy retired"}, 202)["approval"].(map[string]any)
	e.do("POST", mp+"/approvals/"+da["id"].(string)+"/decide", tok, map[string]any{"decision": "approve"}, 403)
	e.do("POST", mp+"/approvals/"+da["id"].(string)+"/decide", rtok, map[string]any{"decision": "approve"}, 200)
	if e.do("GET", mp, tok, nil, 200)["migration"].(map[string]any)["status"] != "decommissioned" {
		t.Fatal("decommission")
	}
	if e.do("GET", mp+"/rollback-plan", tok, nil, 200)["plan"].(map[string]any)["feasibility"] != "none" {
		t.Fatal("no rollback after decommission")
	}
	if count(src, `SELECT count(*) FROM app.customers`) != 500 {
		t.Fatal("the source is never modified")
	}

	// ---- rollback before cutover clears the target (MIG-015) ----
	m2 := e.do("POST", o+"/migrations", tok, map[string]any{"name": "tags-only", "source_connection_id": legacy, "target_connection_id": crm,
		"source_schema": "app", "target_schema": "crm"}, 201)["migration"].(map[string]any)
	mp2 := o + "/migrations/" + m2["id"].(string)
	e.do("POST", mp2+"/assess", tok, nil, 202)
	e.drive(func() bool {
		return e.do("GET", mp2, tok, nil, 200)["migration"].(map[string]any)["status"] == "assessed"
	})
	e.do("PUT", mp2+"/mapping", tok, map[string]any{"tables": []any{tags}}, 200)
	e.do("POST", mp2+"/mappings/1/approve", rtok, nil, 200)
	tw := e.do("POST", mp2+"/waves", tok, map[string]any{"name": "all", "tables": []string{"tags"}}, 201)["wave"].(map[string]any)
	tr := e.do("POST", mp2+"/waves/"+tw["id"].(string)+"/runs", tok, map[string]any{"kind": "copy", "confirm_source_quiesced": true}, 202)["run"].(map[string]any)
	waitRun(e, tok, mp2, tr["id"].(string))
	plan = e.do("GET", mp2+"/rollback-plan", tok, nil, 200)["plan"].(map[string]any)
	if plan["feasibility"] != "partial" || !strings.Contains(fmt.Sprint(plan["caveats"]), "rows in the target before the migration") {
		t.Fatalf("rollback plan with pre-existing target rows: %v", plan)
	}
	rb := e.do("POST", mp2+"/rollback", tok, map[string]any{"reason": "abandon"}, 202)["run"].(map[string]any)
	if waitRun(e, tok, mp2, rb["id"].(string))["status"] != "succeeded" || count(dst, `SELECT count(*) FROM crm.tags`) != 0 {
		t.Fatal("rollback")
	}
	if e.do("GET", mp2, tok, nil, 200)["migration"].(map[string]any)["status"] != "rolled_back" {
		t.Fatal("rolled back status")
	}
	if lastAuditSeqAction(e, tok, "migration.cutover_approved") == 0 || lastAuditSeqAction(e, tok, "migration.mapping_approved") == 0 {
		t.Fatal("audit")
	}
}

func merge(a, b map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range a {
		out[k] = v
	}
	for k, v := range b {
		out[k] = v
	}
	return out
}

func asMig(err error, target **migration.Error) bool {
	e, ok := err.(*migration.Error)
	if ok {
		*target = e
	}
	return ok
}

func waitRun(e *env, tok, mp, id string) map[string]any {
	e.t.Helper()
	var run map[string]any
	e.drive(func() bool {
		run = e.do("GET", mp+"/runs/"+id, tok, nil, 200)["run"].(map[string]any)
		return run["status"] == "succeeded" || run["status"] == "failed"
	})
	return run
}

func waveStatus(e *env, tok, mp, id string) string {
	for _, w := range e.do("GET", mp, tok, nil, 200)["waves"].([]any) {
		if w.(map[string]any)["id"] == id {
			return w.(map[string]any)["status"].(string)
		}
	}
	return ""
}
