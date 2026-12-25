package api_test

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// TestCoexistence runs a PostgreSQL target in parallel with its source through the API, cuts
// over with a second person's decision, and rolls back another pair (CAP-MIG-018).
func TestCoexistence(t *testing.T) {
	srcAddr, dstAddr, pass, internal := os.Getenv("AETHER_TEST_PGL_SRC"), os.Getenv("AETHER_TEST_PGL_DST"), os.Getenv("AETHER_TEST_PGL_PASSWORD"), os.Getenv("AETHER_TEST_PGL_SRC_INTERNAL")
	if srcAddr == "" {
		t.Skip("AETHER_TEST_PGL_SRC not set (scripts/test-targets.sh pglogical)")
	}
	ctx := context.Background()
	dbname := fmt.Sprintf("coexapi%d", time.Now().UnixNano()%1e6)
	exec := func(addr, database, q string) {
		t.Helper()
		c, err := pgx.Connect(ctx, fmt.Sprintf("postgres://postgres:%s@%s/%s?sslmode=disable", pass, addr, database))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close(ctx)
		if _, err := c.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	scalar := func(addr, q string) string {
		t.Helper()
		c, err := pgx.Connect(ctx, fmt.Sprintf("postgres://postgres:%s@%s/%s?sslmode=disable", pass, addr, dbname))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close(ctx)
		var s string
		if err := c.QueryRow(ctx, q).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	for _, a := range []string{srcAddr, dstAddr} {
		exec(a, "postgres", "CREATE DATABASE "+dbname)
		exec(a, dbname, `CREATE TABLE public.accounts (id serial PRIMARY KEY, owner text, balance numeric); CREATE TABLE public.audit (at timestamptz, what text);
			CREATE TABLE public.tags (id int PRIMARY KEY, tag text)`)
	}
	t.Cleanup(func() {
		for _, a := range []string{dstAddr, srcAddr} {
			if c, err := pgx.Connect(context.Background(), fmt.Sprintf("postgres://postgres:%s@%s/postgres?sslmode=disable", pass, a)); err == nil {
				_, _ = c.Exec(context.Background(), "DROP DATABASE IF EXISTS "+dbname+" WITH (FORCE)")
				c.Close(context.Background())
			}
		}
	})
	exec(srcAddr, dbname, `INSERT INTO accounts (owner,balance) SELECT 'o'||g, g*10 FROM generate_series(1,200) g; INSERT INTO tags VALUES (1,'a')`)

	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	org := "acme"
	o := "/api/v1/orgs/" + org
	m := func(v any) map[string]any { return v.(map[string]any) }
	connect := func(name, addr string) string {
		h, ps, _ := strings.Cut(addr, ":")
		port, _ := strconv.Atoi(ps)
		ref := e.do("POST", o+"/secrets", tok, map[string]any{"name": name + "-pw", "value": pass}, 201)["ref"].(string)
		id := m(e.do("POST", o+"/connections", tok, map[string]any{"name": name, "provider": "postgresql", "secret_ref": ref, "discover": true,
			"config": map[string]any{"host": h, "port": port, "user": "postgres", "sslmode": "disable", "discover_all_databases": false}}, 201)["connection"])["id"].(string)
		e.drive(func() bool {
			c := m(e.do("GET", o+"/connections/"+id, tok, nil, 200)["connection"])
			if c["status"] == "error" {
				t.Fatalf("connection %s: %v", name, c)
			}
			return c["status"] == "connected"
		})
		return id
	}
	src, dst := connect("legacy-db", srcAddr), connect("new-db", dstAddr)
	e.do("POST", o+"/members", tok, map[string]any{"email": "appr-coex@example.test", "display_name": "Approver", "role": "admin", "password": "long-enough-password"}, 201)
	appr := e.login("appr-coex@example.test", "long-enough-password")

	wait := func(id string, want ...string) map[string]any {
		t.Helper()
		var got map[string]any
		e.drive(func() bool {
			got = e.do("GET", o+"/coexistence/"+id, tok, nil, 200)
			for _, w := range want {
				if got["status"] == w {
					return true
				}
			}
			return got["status"] == "failed"
		})
		for _, w := range want {
			if got["status"] == w {
				return got
			}
		}
		t.Fatalf("coexistence %s: %v (want %v): %v", id, got["status"], want, got["last_error"])
		return nil
	}
	body := map[string]any{"name": "accounts-move", "source_connection_id": src, "target_connection_id": dst, "source_database": dbname, "target_database": dbname,
		"tables": []any{"public.accounts", "public.audit"}, "source_address": internal, "start": true}
	cx := e.do("POST", o+"/coexistence", tok, body, 202)
	id := cx["id"].(string)
	got := wait(id, "unsafe")
	if b := fmt.Sprint(m(got["assessment"])["blockers"]); !strings.Contains(b, "public.audit has no primary key") {
		t.Fatalf("assessment: %s", b)
	}
	e.do("POST", o+"/coexistence/"+id+"/start", tok, map[string]any{}, 409) // not assessed safe
	exec(srcAddr, dbname, `ALTER TABLE audit REPLICA IDENTITY FULL`)
	e.do("POST", o+"/coexistence/"+id+"/assess", tok, map[string]any{}, 202)
	wait(id, "replicating") // safe now, and start was requested
	refresh := func() map[string]any {
		t.Helper()
		var rep map[string]any
		deadline := time.Now().Add(90 * time.Second)
		for {
			e.do("POST", o+"/coexistence/"+id+"/refresh", tok, map[string]any{}, 202)
			got := wait(id, "replicating")
			rep = m(got["replication"])
			if rep["in_sync"] == true {
				return rep
			}
			if time.Now().After(deadline) {
				t.Fatalf("never in sync: %v", rep)
			}
			time.Sleep(time.Second)
		}
	}
	refresh()
	exec(srcAddr, dbname, `INSERT INTO accounts (owner,balance) VALUES ('new', 1); UPDATE accounts SET balance = 0 WHERE id < 5; INSERT INTO audit VALUES (now(), 'moved')`)
	rep := refresh()
	if fmt.Sprint(rep["tables"]) == "" || scalar(dstAddr, `SELECT count(*)||':'||sum(balance) FROM accounts`) != scalar(srcAddr, `SELECT count(*)||':'||sum(balance) FROM accounts`) {
		t.Fatalf("target not following: %v", rep)
	}

	e.do("POST", o+"/coexistence/"+id+"/cutover", tok, map[string]any{"note": "go"}, 403) // the requester cannot decide
	e.do("POST", o+"/coexistence/"+id+"/cutover", appr, map[string]any{"note": ""}, 400)  // a decision needs a note
	e.do("POST", o+"/coexistence/"+id+"/cutover", appr, map[string]any{"note": "writes stopped at 10:00"}, 202)
	done := wait(id, "cut_over")
	if done["evidence_id"] == nil || done["cutover_by"] != "user:appr-coex@example.test" || !strings.Contains(fmt.Sprint(m(done["replication"])["notes"]), "accounts_id_seq") {
		t.Fatalf("cutover: %v", done)
	}
	exec(dstAddr, dbname, `INSERT INTO accounts (owner) VALUES ('first on the new database')`)
	if v := scalar(dstAddr, `SELECT max(id) FROM accounts`); v != "202" {
		t.Fatalf("sequence after cutover: %s", v)
	}
	if v := scalar(srcAddr, `SELECT (SELECT count(*) FROM pg_publication)+(SELECT count(*) FROM pg_replication_slots)+(SELECT count(*) FROM pg_roles WHERE rolname LIKE 'aeth_repl_%')`); v != "0" {
		t.Fatalf("replication left on the source: %s", v)
	}
	e.do("POST", o+"/coexistence/"+id+"/rollback", tok, map[string]any{}, 409) // already cut over

	// A second pair is rolled back: the replication goes, the source is untouched.
	rb := e.do("POST", o+"/coexistence", tok, map[string]any{"name": "tags-try", "source_connection_id": src, "target_connection_id": dst, "source_database": dbname,
		"target_database": dbname, "tables": []any{"public.tags"}, "source_address": internal, "start": true}, 202)["id"].(string)
	wait(rb, "replicating")
	e.do("POST", o+"/coexistence/"+rb+"/rollback", tok, map[string]any{"note": "not now"}, 202)
	if r := wait(rb, "rolled_back"); r["evidence_id"] == nil {
		t.Fatal("no rollback evidence")
	}
	if scalar(srcAddr, `SELECT count(*) FROM tags`) != "1" || scalar(dstAddr, `SELECT count(*) FROM pg_subscription`) != "0" {
		t.Fatal("rollback changed the source or left a subscription")
	}
	if n := len(e.do("GET", o+"/coexistence", tok, nil, 200)["items"].([]any)); n != 2 {
		t.Fatalf("listed %d", n)
	}
}
