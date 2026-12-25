package postgres

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
)

func TestCoexistNames(t *testing.T) {
	a, r := coexistNames("01a2")
	b, _ := coexistNames("01a3")
	if a == b || !strings.HasPrefix(a, "aeth_coexist_") || !strings.HasPrefix(r, "aeth_repl_") || len(a) > 63 {
		t.Fatalf("names %s %s %s", a, b, r)
	}
	if _, err := parseTables([]string{"Public.Orders"}); err != nil {
		t.Fatal("identifiers are lower-cased")
	}
	for _, bad := range [][]string{nil, {"orders"}, {"a.b", "a.b"}, {"a.b;drop"}} {
		if _, err := parseTables(bad); err == nil {
			t.Fatalf("accepted %v", bad)
		}
	}
}

// TestLiveCoexistence keeps a PostgreSQL 17 target in step with a source by logical
// replication, then cuts over (and, for a second set of tables, rolls back).
func TestLiveCoexistence(t *testing.T) {
	srcAddr, dstAddr, pass, internal := os.Getenv("AETHER_TEST_PGL_SRC"), os.Getenv("AETHER_TEST_PGL_DST"), os.Getenv("AETHER_TEST_PGL_PASSWORD"), os.Getenv("AETHER_TEST_PGL_SRC_INTERNAL")
	if srcAddr == "" {
		t.Skip("AETHER_TEST_PGL_SRC not set (scripts/test-targets.sh pglogical)")
	}
	conn := func(addr string) provider.Connection {
		h, ps, _ := strings.Cut(addr, ":")
		port, _ := strconv.Atoi(ps)
		return provider.Connection{ID: addr, Config: map[string]any{"host": h, "port": port, "user": "postgres", "database": "postgres", "sslmode": "disable"}, Secret: pass}
	}
	src, dst := conn(srcAddr), conn(dstAddr)
	ctx := context.Background()
	p := New()
	db := fmt.Sprintf("coex%d", time.Now().UnixNano()%1e6)
	sql := func(c provider.Connection, database, q string, args ...any) {
		t.Helper()
		cn, _, err := p.connect(ctx, c, database)
		if err != nil {
			t.Fatal(err)
		}
		defer cn.Close(ctx)
		if _, err := cn.Exec(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	val := func(c provider.Connection, q string) string {
		t.Helper()
		cn, _, err := p.connect(ctx, c, db)
		if err != nil {
			t.Fatal(err)
		}
		defer cn.Close(ctx)
		var s string
		if err := cn.QueryRow(ctx, q).Scan(&s); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return s
	}
	for _, c := range []provider.Connection{src, dst} {
		sql(c, "postgres", "CREATE DATABASE "+db)
		sql(c, db, `CREATE SCHEMA shop; CREATE TABLE shop.orders (id bigserial PRIMARY KEY, customer text NOT NULL, total numeric(10,2));
			CREATE TABLE shop.events (at timestamptz, note text); CREATE TABLE shop.items (id int PRIMARY KEY, name text)`)
	}
	t.Cleanup(func() {
		for _, c := range []provider.Connection{dst, src} {
			cn, _, err := p.connect(context.Background(), c, "postgres")
			if err == nil {
				_, _ = cn.Exec(context.Background(), "DROP DATABASE IF EXISTS "+db+" WITH (FORCE)")
				cn.Close(context.Background())
			}
		}
	})
	sql(src, db, `INSERT INTO shop.orders (customer,total) SELECT 'c'||g, g FROM generate_series(1,500) g; INSERT INTO shop.items VALUES (1,'a'),(2,'b')`)
	sql(dst, db, `INSERT INTO shop.items VALUES (9,'stale')`)

	req := provider.CoexistRequest{ID: "test-" + db, SourceDatabase: db, TargetDatabase: db, Tables: []string{"shop.orders", "shop.events", "shop.items"}, SourceAddress: internal}
	a, err := p.CoexistAssess(ctx, src, dst, req)
	if err != nil {
		t.Fatal(err)
	}
	if a.Safe || len(a.Blockers) != 2 || !strings.Contains(strings.Join(a.Blockers, "|"), "shop.events has no primary key") ||
		!strings.Contains(strings.Join(a.Blockers, "|"), "shop.items already has 1 rows") || len(a.Sequences) != 1 {
		t.Fatalf("assessment: %+v", a)
	}
	if _, err := p.CoexistStart(ctx, src, dst, req); err == nil {
		t.Fatal("unsafe coexistence started")
	}
	// The target's own (unconfigured) server can refuse transfers: a wal_level=replica source.
	if a, err := p.CoexistAssess(ctx, dst, src, req); err != nil || a.Safe || !strings.Contains(a.Blockers[0], "wal_level=replica") {
		t.Fatalf("replica source: %+v %v", a, err)
	}

	sql(src, db, `ALTER TABLE shop.events REPLICA IDENTITY FULL`)
	sql(dst, db, `TRUNCATE shop.items`)
	if a, err = p.CoexistAssess(ctx, src, dst, req); err != nil || !a.Safe {
		t.Fatalf("assessment after fixes: %+v %v", a, err)
	}
	st, err := p.CoexistStart(ctx, src, dst, req)
	if err != nil {
		t.Fatal(err)
	}
	if st.State != "replicating" {
		t.Fatalf("start: %+v", st)
	}
	waitSync := func() *provider.CoexistStatus {
		t.Helper()
		deadline := time.Now().Add(90 * time.Second)
		for {
			st, err := p.CoexistStatus(ctx, src, dst, req)
			if err != nil {
				t.Fatal(err)
			}
			if st.InSync {
				return st
			}
			if time.Now().After(deadline) {
				t.Fatalf("never in sync: %+v", st)
			}
			time.Sleep(time.Second)
		}
	}
	waitSync()
	// Both run: writes on the source reach the target.
	sql(src, db, `INSERT INTO shop.orders (customer,total) VALUES ('late', 1); UPDATE shop.orders SET total = 0 WHERE id <= 10; DELETE FROM shop.orders WHERE id = 20;
		INSERT INTO shop.events VALUES (now(), 'x'); UPDATE shop.events SET note = 'y'`)
	waitSync()
	if v := val(dst, `SELECT count(*)||':'||sum(total)||':'||(SELECT note FROM shop.events) FROM shop.orders`); v != val(src, `SELECT count(*)||':'||sum(total)||':'||(SELECT note FROM shop.events) FROM shop.orders`) {
		t.Fatalf("target differs: %s", v)
	}
	// Starting again is idempotent.
	if _, err := p.CoexistStart(ctx, src, dst, req); err != nil {
		t.Fatal(err)
	}

	st, err = p.CoexistStop(ctx, src, dst, req, true)
	if err != nil {
		t.Fatal(err)
	}
	if st.State != "stopped" || !strings.Contains(strings.Join(st.Notes, " "), "shop.orders_id_seq") {
		t.Fatalf("cutover: %+v", st)
	}
	// The target continues the source's sequence, and nothing of the replication remains.
	sql(dst, db, `INSERT INTO shop.orders (customer) VALUES ('after cutover')`)
	if v := val(dst, `SELECT max(id) FROM shop.orders`); v != "502" {
		t.Fatalf("target sequence: %s", v)
	}
	pub, role := coexistNames(req.ID)
	if v := val(src, fmt.Sprintf(`SELECT (SELECT count(*) FROM pg_publication WHERE pubname='%s') + (SELECT count(*) FROM pg_replication_slots WHERE slot_name='%s') + (SELECT count(*) FROM pg_roles WHERE rolname='%s')`, pub, pub, role)); v != "0" {
		t.Fatalf("source leftovers: %s", v)
	}
	if v := val(dst, `SELECT count(*) FROM pg_subscription`); v != "0" {
		t.Fatalf("target subscriptions left: %s", v)
	}
	// Rollback: a second coexistence is started and removed without touching sequences.
	sql(dst, db, `TRUNCATE shop.items`)
	rb := provider.CoexistRequest{ID: "rb-" + db, SourceDatabase: db, TargetDatabase: db, Tables: []string{"shop.items"}, SourceAddress: internal}
	if _, err := p.CoexistStart(ctx, src, dst, rb); err != nil {
		t.Fatal(err)
	}
	if st, err = p.CoexistStop(ctx, src, dst, rb, false); err != nil || st.State != "stopped" || len(st.Notes) != 0 {
		t.Fatalf("rollback: %+v %v", st, err)
	}
}
