package api_test

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

// TestFailover runs a real failover and failback of a PostgreSQL streaming replication pair
// (scripts/test-targets.sh pgrepl) through failover plans (CAP-BDR-014) and measures the
// recovery time and recovery point achieved (CAP-NEX-030). Every automated step is an ordinary
// change request with policy, approval and independent verification. The test rebuilds the pair
// when it ends.
func TestFailover(t *testing.T) {
	primary, standby, pass := os.Getenv("AETHER_TEST_PGREPL_PRIMARY"), os.Getenv("AETHER_TEST_PGREPL_STANDBY"), os.Getenv("AETHER_TEST_PGREPL_PASSWORD")
	if primary == "" {
		t.Skip("AETHER_TEST_PGREPL_* not set (scripts/test-targets.sh pgrepl)")
	}
	_, file, _, _ := runtime.Caller(0)
	script := filepath.Join(filepath.Dir(file), "..", "..", "scripts", "test-targets.sh")
	ctx := context.Background()
	sql := func(addr string) *pgx.Conn {
		t.Helper()
		c, err := pgx.Connect(ctx, fmt.Sprintf("postgres://postgres:%s@%s/postgres?sslmode=disable", pass, addr))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	inRecovery := func(addr string) bool {
		c := sql(addr)
		defer c.Close(ctx)
		var v bool
		if err := c.QueryRow(ctx, "SELECT pg_is_in_recovery()").Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	if inRecovery(primary) || !inRecovery(standby) {
		t.Skip("the replication pair is not in its initial state; rebuild it with scripts/test-targets.sh pgrepl")
	}
	t.Cleanup(func() {
		if out, err := exec.Command("bash", script, "pgrepl").CombinedOutput(); err != nil {
			t.Logf("rebuilding the replication pair failed: %v %s", err, out)
		}
	})
	w := sql(primary)
	if _, err := w.Exec(ctx, `DROP TABLE IF EXISTS orders; CREATE TABLE orders(id int PRIMARY KEY, note text);
		INSERT INTO orders SELECT g, 'order '||g FROM generate_series(1, 2000) g`); err != nil {
		t.Fatal(err)
	}
	w.Close(ctx)

	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	// Promotion is critical risk: policy asks a second admin or owner to approve it.
	e.do("POST", o+"/members", tok, map[string]any{"email": "ada@example.test", "display_name": "Ada", "role": "admin", "password": "ada-long-password"}, 201)
	utok := e.login("ada@example.test", "ada-long-password")
	ref := e.do("POST", o+"/secrets", tok, map[string]any{"name": "pgrepl", "value": pass}, 201)["ref"].(string)
	conn := func(name, addr string) string {
		h, ps, _ := net.SplitHostPort(addr)
		port, _ := strconv.Atoi(ps)
		return e.do("POST", o+"/connections", tok, map[string]any{"name": name, "provider": "postgresql", "secret_ref": ref,
			"config": map[string]any{"host": h, "port": port, "user": "postgres", "database": "postgres", "sslmode": "disable", "discover_all_databases": false}}, 201)["connection"].(map[string]any)["id"].(string)
	}
	a, b := conn("orders-a", primary), conn("orders-b", standby)
	_, pport, _ := net.SplitHostPort(primary)
	_, sport, _ := net.SplitHostPort(standby)

	// Plans are checked before they are stored.
	e.do("POST", o+"/failover/plans", tok, map[string]any{"name": "bad", "rto_target_s": 60, "failover": []any{
		map[string]any{"name": "promote", "connection_id": b, "operation": "postgres.promote", "params": map[string]any{"expect_lsn": "$fence.wal_lsn"}},
		map[string]any{"name": "fence", "connection_id": a, "operation": "postgres.set_read_only", "params": map[string]any{"read_only": true}}}}, 400)
	e.do("POST", o+"/failover/plans", tok, map[string]any{"name": "bad", "rto_target_s": 60, "failover": []any{
		map[string]any{"name": "x", "connection_id": a, "operation": "postgres.drop_everything"}}}, 400)

	// approve approves any step change that policy holds for approval, as a second person.
	approve := func(runID string) map[string]any {
		t.Helper()
		var run map[string]any
		e.drive(func() bool {
			run = e.do("GET", o+"/failover/runs/"+runID, tok, nil, 200)["run"].(map[string]any)
			if run["status"] != "running" {
				return true
			}
			st := run["steps"].([]any)[int(run["current_step"].(float64))].(map[string]any)
			if id, _ := st["change_id"].(string); id != "" && e.changeStatus(tok, "acme", id) == "awaiting_approval" {
				e.do("POST", o+"/changes/"+id+"/approve", utok, map[string]any{"comment": "failover rehearsal"}, 200)
			}
			return false
		})
		return run
	}

	// A plan that would promote without knowing the primary's final position fails safely:
	// the provider refuses at planning, nothing is applied and the run says so.
	unsafe := e.do("POST", o+"/failover/plans", tok, map[string]any{"name": "unsafe", "environment": "dr", "rto_target_s": 60, "failover": []any{
		map[string]any{"name": "promote", "connection_id": b, "operation": "postgres.promote"}}}, 201)["plan"].(map[string]any)
	run := e.do("POST", o+"/failover/plans/"+unsafe["id"].(string)+"/runs", tok, map[string]any{"rehearsal": true}, 201)["run"].(map[string]any)
	run = approve(run["id"].(string))
	res := run["result"].(map[string]any)
	if run["status"] != "failed" || !strings.Contains(run["error"].(string), "ended failed") || len(res["applied_steps"].([]any)) != 0 || res["targets_met"] != false {
		t.Fatalf("unsafe run: %s", toJSON(run))
	}
	if !inRecovery(standby) {
		t.Fatal("the standby was promoted by a failed run")
	}

	reseed := fmt.Sprintf("Re-seed the former primary as a streaming standby of the new primary: scripts/test-targets.sh pgrepl-reseed aeth-pg-primary %s %s", pport, sport)
	plan := e.do("POST", o+"/failover/plans", tok, map[string]any{"name": "orders-db", "environment": "dr", "rto_target_s": 120, "rpo_target_bytes": 0,
		"description": "Orders database: A (primary) and B (standby)",
		"failover": []any{
			map[string]any{"name": "fence", "connection_id": a, "operation": "postgres.set_read_only", "params": map[string]any{"read_only": true}},
			map[string]any{"name": "promote", "connection_id": b, "operation": "postgres.promote", "params": map[string]any{"expect_lsn": "$fence.wal_lsn", "wait_s": 30}, "restores_service": true},
		},
		"failback": []any{
			map[string]any{"name": "reseed", "manual": reseed},
			map[string]any{"name": "fence", "connection_id": b, "operation": "postgres.set_read_only", "params": map[string]any{"read_only": true}},
			map[string]any{"name": "promote", "connection_id": a, "operation": "postgres.promote", "params": map[string]any{"expect_lsn": "$fence.wal_lsn", "wait_s": 30}, "restores_service": true},
		}}, 201)["plan"].(map[string]any)
	pid := plan["id"].(string)

	// Failover rehearsal on the real pair.
	run = e.do("POST", o+"/failover/plans/"+pid+"/runs", tok, map[string]any{"direction": "failover", "rehearsal": true}, 201)["run"].(map[string]any)
	e.do("POST", o+"/failover/plans/"+pid+"/runs", tok, map[string]any{"direction": "failback"}, 409) // one run at a time
	run = approve(run["id"].(string))
	res = run["result"].(map[string]any)
	if run["status"] != "succeeded" || res["targets_met"] != true || res["rpo_bytes"] != float64(0) || res["rto_met"] != true || run["evidence_id"] == nil {
		t.Fatalf("failover run: %s", toJSON(run))
	}
	steps := run["steps"].([]any)
	fence, promote := steps[0].(map[string]any), steps[1].(map[string]any)
	if promote["resolved_params"].(map[string]any)["expect_lsn"] != fence["facts"].(map[string]any)["wal_lsn"] {
		t.Fatalf("the promote step did not use the fenced primary's position: %s", toJSON(steps))
	}
	if c := e.do("GET", o+"/changes/"+promote["change_id"].(string), tok, nil, 200); c["origin"] != "failover" || c["status"] != "succeeded" {
		t.Fatalf("promote change: %s", toJSON(c))
	}
	t.Logf("failover: rto %.2fs, rpo %v bytes", res["rto_s"], res["rpo_bytes"])
	if inRecovery(standby) {
		t.Fatal("B is still a standby")
	}
	nb := sql(standby)
	var n int
	if err := nb.QueryRow(ctx, "SELECT count(*) FROM orders").Scan(&n); err != nil || n != 2000 {
		t.Fatalf("orders on B: %d %v", n, err)
	}
	if _, err := nb.Exec(ctx, "INSERT INTO orders VALUES (2001, 'written after failover')"); err != nil {
		t.Fatal(err)
	}
	nb.Close(ctx)
	oa := sql(primary)
	if _, err := oa.Exec(ctx, "INSERT INTO orders VALUES (9999, 'split brain')"); err == nil || !strings.Contains(err.Error(), "read-only") {
		t.Fatalf("the fenced former primary accepted a write: %v", err)
	}
	oa.Close(ctx)

	// Failback: a person re-seeds A from B and confirms, then B is fenced and A promoted.
	run = e.do("POST", o+"/failover/plans/"+pid+"/runs", tok, map[string]any{"direction": "failback"}, 201)["run"].(map[string]any)
	if run["status"] != "waiting_confirmation" {
		t.Fatalf("failback did not wait for the re-seed: %s", toJSON(run))
	}
	rp := o + "/failover/runs/" + run["id"].(string)
	e.do("POST", rp+"/confirm", tok, map[string]any{"step": "fence"}, 409)
	if out, err := exec.Command("bash", script, "pgrepl-reseed", "aeth-pg-primary", pport, sport).CombinedOutput(); err != nil {
		t.Fatalf("re-seed: %v %s", err, out)
	}
	if !inRecovery(primary) {
		t.Fatal("A is not a standby after the re-seed")
	}
	e.do("POST", rp+"/confirm", tok, map[string]any{"step": "reseed", "note": "pg_basebackup from B, streaming"}, 200)
	run = approve(run["id"].(string))
	res = run["result"].(map[string]any)
	if run["status"] != "succeeded" || res["targets_met"] != true || res["rpo_bytes"] != float64(0) {
		t.Fatalf("failback run: %s", toJSON(run))
	}
	if st := run["steps"].([]any)[0].(map[string]any); st["confirmed_by"] == nil || st["note"] != "pg_basebackup from B, streaming" {
		t.Fatalf("manual step: %s", toJSON(st))
	}
	t.Logf("failback: rto %.2fs, rpo %v bytes", res["rto_s"], res["rpo_bytes"])
	na := sql(primary)
	defer na.Close(ctx)
	var note string
	if err := na.QueryRow(ctx, "SELECT note FROM orders WHERE id=2001").Scan(&note); err != nil || note != "written after failover" {
		t.Fatalf("the write made on B during the failover is missing on A: %q %v", note, err)
	}
	if _, err := na.Exec(ctx, "INSERT INTO orders VALUES (2002, 'after failback')"); err != nil {
		t.Fatal(err)
	}

	// The plan lists its runs; a finished run cannot be aborted; evidence exists.
	got := e.do("GET", o+"/failover/plans/"+pid, tok, nil, 200)
	if len(got["runs"].([]any)) != 2 {
		t.Fatalf("runs: %s", toJSON(got["runs"]))
	}
	e.do("POST", rp+"/abort", tok, map[string]any{"reason": "too late"}, 409)
	e.do("GET", o+"/evidence/"+run["evidence_id"].(string), tok, nil, 200)
}
