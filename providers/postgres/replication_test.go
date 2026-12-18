package postgres

import (
	"context"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/pkg/provider"
)

// TestLiveFailover runs a real fence-and-promote against a streaming replication pair
// (scripts/test-targets.sh pgrepl). It is destructive for the pair: rerun the script to
// rebuild it.
func TestLiveFailover(t *testing.T) {
	primary, standby, pass := os.Getenv("AETHER_TEST_PGREPL_PRIMARY"), os.Getenv("AETHER_TEST_PGREPL_STANDBY"), os.Getenv("AETHER_TEST_PGREPL_PASSWORD")
	if primary == "" || standby == "" {
		t.Skip("AETHER_TEST_PGREPL_* not set (scripts/test-targets.sh pgrepl)")
	}
	ctx := context.Background()
	mk := func(addr string) provider.Connection {
		h, ps, _ := net.SplitHostPort(addr)
		port, _ := strconv.Atoi(ps)
		return provider.Connection{ID: addr, Config: map[string]any{"host": h, "port": port, "user": "postgres", "database": "postgres", "sslmode": "disable"}, Secret: pass}
	}
	sql := func(addr string) *pgx.Conn {
		c, err := pgx.Connect(ctx, fmt.Sprintf("postgres://postgres:%s@%s/postgres?sslmode=disable", pass, addr))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	pc, sc := mk(primary), mk(standby)
	p := New()
	var inRec bool
	s := sql(standby)
	if err := s.QueryRow(ctx, "SELECT pg_is_in_recovery()").Scan(&inRec); err != nil || !inRec {
		s.Close(ctx)
		t.Skipf("the standby is not in recovery (%v); rebuild the pair with scripts/test-targets.sh pgrepl", err)
	}
	s.Close(ctx)

	// Writes on the primary, including one just before the fence.
	w := sql(primary)
	if _, err := w.Exec(ctx, `DROP TABLE IF EXISTS failover_t; CREATE TABLE failover_t(i int); INSERT INTO failover_t SELECT generate_series(1, 5000)`); err != nil {
		t.Fatal(err)
	}

	// Promotion without the primary's final position is refused.
	promote := provider.ChangeRequest{Operation: "postgres.promote", Params: map[string]any{}}
	if _, err := p.Plan(ctx, sc, promote); err == nil || !strings.Contains(err.Error(), "allow_data_loss") {
		t.Fatalf("promote without expect_lsn: %v", err)
	}
	// A position the standby cannot reach is refused after the wait.
	if _, err := p.Plan(ctx, sc, provider.ChangeRequest{Operation: "postgres.promote", Params: map[string]any{"expect_lsn": "FF/0", "wait_s": 1}}); err == nil || !strings.Contains(err.Error(), "lose committed data") {
		t.Fatalf("promote with unreachable lsn: %v", err)
	}

	// Fence the primary. The open session is ended.
	fence := provider.ChangeRequest{Operation: "postgres.set_read_only", Params: map[string]any{"read_only": true}}
	pl, err := p.Plan(ctx, pc, fence)
	if err != nil || pl.Noop || len(pl.Statements) != 3 {
		t.Fatalf("fence plan: %+v %v", pl, err)
	}
	if _, err := p.Apply(ctx, pc, fence); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Exec(ctx, "SELECT 1"); err == nil {
		t.Fatal("the open session survived the fence")
	}
	w.Close(ctx)
	v, err := p.Verify(ctx, pc, fence)
	if err != nil || v.Outcome != provider.Verified {
		t.Fatalf("fence verify: %+v %v", v, err)
	}
	lsn, _ := v.Facts["wal_lsn"].(string)
	if lsn == "" {
		t.Fatalf("no wal_lsn fact: %+v", v.Facts)
	}
	w = sql(primary)
	if _, err := w.Exec(ctx, "INSERT INTO failover_t VALUES (1)"); err == nil || !strings.Contains(err.Error(), "read-only") {
		t.Fatalf("write after fence: %v", err)
	}
	w.Close(ctx)
	if pl, _ := p.Plan(ctx, pc, fence); pl == nil || !pl.Noop {
		t.Fatal("fencing twice is not a no-op")
	}

	// Promote with the fenced primary's position.
	promote.Params = map[string]any{"expect_lsn": lsn, "wait_s": 20}
	start := time.Now()
	pl, err = p.Plan(ctx, sc, promote)
	if err != nil || pl.Facts["rpo_bytes"] != uint64(0) {
		t.Fatalf("promote plan: %+v %v", pl, err)
	}
	if _, err := p.Apply(ctx, sc, promote); err != nil {
		t.Fatal(err)
	}
	v, err = p.Verify(ctx, sc, promote)
	if err != nil || v.Outcome != provider.Verified {
		t.Fatalf("promote verify: %+v %v", v, err)
	}
	t.Logf("promoted in %s, facts %v", time.Since(start).Round(time.Millisecond), v.Facts)
	if tl, _ := v.Facts["timeline"].(int64); tl < 2 {
		t.Fatalf("timeline after promotion: %v", v.Facts["timeline"])
	}
	s = sql(standby)
	defer s.Close(ctx)
	var n int
	if err := s.QueryRow(ctx, "SELECT count(*) FROM failover_t").Scan(&n); err != nil || n != 5000 {
		t.Fatalf("rows on the new primary: %d %v", n, err)
	}
	if _, err := s.Exec(ctx, "INSERT INTO failover_t VALUES (5001)"); err != nil {
		t.Fatalf("write on the new primary: %v", err)
	}
	if pl, _ := p.Plan(ctx, sc, promote); pl == nil || !pl.Noop {
		t.Fatal("promoting twice is not a no-op")
	}
}
