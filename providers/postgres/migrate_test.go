package postgres

import (
	"context"
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/pkg/provider"
)

// TestMigrateChunks copies key ranges between two databases with transforms, re-runs a
// chunk to prove idempotency, isolates rows the target refuses, reconciles checksums, dry
// runs without side effects, validates and rolls back.
func TestMigrateChunks(t *testing.T) {
	host, user, pass := env("AETHER_TEST_TARGET_HOST", "localhost"), env("AETHER_TEST_TARGET_USER", "postgres"), env("AETHER_TEST_TARGET_PASSWORD", "postgres")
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
	sc := open("aeth_mig_src", `CREATE SCHEMA app;
		CREATE TABLE app.customers(id int PRIMARY KEY, email text NOT NULL, region text, balance numeric(10,2));
		INSERT INTO app.customers SELECT g, 'User'||g||'@X.io', CASE WHEN g % 4 = 0 THEN '' ELSE 'eu' END, CASE WHEN g = 77 THEN -5 ELSE g * 1.5 END FROM generate_series(1, 250) g;
		CREATE TABLE app.tags(name text, weight int);
		INSERT INTO app.tags VALUES ('b', 2), ('a', 1), (NULL, 3);`)
	defer sc.Close(ctx)
	tc := open("aeth_mig_dst", `CREATE SCHEMA crm;
		CREATE TABLE crm.clients(id bigint PRIMARY KEY, email text NOT NULL, region text, balance numeric(12,2) CHECK (balance >= 0), source text);
		CREATE TABLE crm.tags(name text, weight bigint);`)
	defer tc.Close(ctx)
	p := New()
	src := provider.Connection{ID: "s", Config: map[string]any{"host": host, "user": user, "database": "aeth_mig_src", "sslmode": "disable"}, Secret: pass}
	dst := provider.Connection{ID: "d", Config: map[string]any{"host": host, "user": user, "database": "aeth_mig_dst", "sslmode": "disable"}, Secret: pass}

	snap, err := p.Snapshot(ctx, src, "app")
	if err != nil {
		t.Fatal(err)
	}
	cust, ok := snap.Table("customers")
	if !ok || cust.Rows != 250 || len(cust.PrimaryKey) != 1 || cust.PrimaryKey[0] != "id" {
		t.Fatalf("snapshot: %+v", snap)
	}
	tsnap, _ := p.Snapshot(ctx, dst, "crm")
	if cl, _ := tsnap.Table("clients"); len(cl.Checks) != 1 {
		t.Fatalf("target snapshot checks: %+v", cl)
	}
	rs, err := p.Ranges(ctx, src, "app", []provider.RangeRequest{{Table: "customers", Key: "id"}, {Table: "tags"}})
	if err != nil || *rs[0].Min != 1 || *rs[0].Max != 250 || rs[0].Rows != 250 || rs[1].Rows != 3 {
		t.Fatalf("ranges: %+v %v", rs, err)
	}
	cols := []provider.ColumnMap{{Source: "id", Target: "id"}, {Source: "email", Target: "email", Transform: "lower"},
		{Source: "region", Target: "region", Transform: "null_if_empty"}, {Source: "balance", Target: "balance"}, {Target: "source", Transform: "constant:legacy"}}
	chunk := func(lo, hi int64, dry bool) *provider.ChunkResult {
		r, err := p.CopyChunk(ctx, src, dst, provider.ChunkRequest{SourceSchema: "app", SourceTable: "customers", TargetSchema: "crm", TargetTable: "clients",
			Key: "id", TargetKey: "id", Lo: &lo, Hi: &hi, Columns: cols, DryRun: dry})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	count := func(q string) int {
		var n int
		if err := tc.QueryRow(ctx, q).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	// Dry run: reports the reject, writes nothing.
	d := chunk(1, 101, true)
	if !d.DryRun || d.Rows != 99 || d.Rejected != 1 || count(`SELECT count(*) FROM crm.clients`) != 0 {
		t.Fatalf("dry run: %+v", d)
	}
	a := chunk(1, 101, false)
	if a.Rows != 99 || a.Rejected != 1 || a.Rejects[0].Key != "77" || a.AcceptedSHA != a.TargetSHA || a.SourceSHA == a.AcceptedSHA {
		t.Fatalf("chunk with reject: %+v", a)
	}
	again := chunk(1, 101, false)
	if again.TargetSHA != a.TargetSHA || count(`SELECT count(*) FROM crm.clients`) != 99 {
		t.Fatal("re-running a chunk must be idempotent")
	}
	b := chunk(101, 251, false)
	if b.Rows != 150 || b.Rejected != 0 || b.SourceSHA != b.TargetSHA {
		t.Fatalf("clean chunk: %+v", b)
	}
	if count(`SELECT count(*) FROM crm.clients WHERE email <> lower(email) OR region = '' OR source <> 'legacy'`) != 0 {
		t.Fatal("transforms not applied")
	}
	// Unkeyed table: one canonical chunk.
	u, err := p.CopyChunk(ctx, src, dst, provider.ChunkRequest{SourceSchema: "app", SourceTable: "tags", TargetSchema: "crm", TargetTable: "tags",
		Columns: []provider.ColumnMap{{Source: "name", Target: "name"}, {Source: "weight", Target: "weight"}}})
	if err != nil || u.Rows != 3 || u.SourceSHA != u.TargetSHA {
		t.Fatalf("unkeyed: %+v %v", u, err)
	}
	// Validation knows about the reject; a sample mismatch is detected after tampering.
	vt := provider.ValidateTable{SourceSchema: "app", SourceTable: "customers", TargetSchema: "crm", TargetTable: "clients", Key: "id", TargetKey: "id",
		Columns: cols, Sample: 300, Rejected: []string{"77"}}
	v, err := p.Validate(ctx, src, dst, []provider.ValidateTable{vt})
	if err != nil || !v[0].OK || v[0].ExpectedRows != 249 || v[0].Sampled != 249 || len(v[0].Aggregates) != 6 {
		t.Fatalf("validate: %+v %v", v, err)
	}
	if _, err := tc.Exec(ctx, `UPDATE crm.clients SET email='tampered' WHERE id=5`); err != nil {
		t.Fatal(err)
	}
	v, _ = p.Validate(ctx, src, dst, []provider.ValidateTable{vt})
	if v[0].OK || len(v[0].SampleMismatches) != 1 || v[0].SampleMismatches[0] != "5" {
		t.Fatalf("tamper not detected: %+v", v)
	}
	// Rollback clears migrated ranges.
	n, err := p.ClearRange(ctx, dst, "crm", "clients", "id", nil, nil)
	if err != nil || n != 249 {
		t.Fatalf("clear: %d %v", n, err)
	}
	if _, err := p.CopyChunk(ctx, src, dst, provider.ChunkRequest{SourceSchema: "app", SourceTable: "customers", TargetSchema: "crm", TargetTable: "clients",
		Key: "id", TargetKey: "id", Columns: []provider.ColumnMap{{Source: "id", Target: "id", Transform: "explode"}}}); err == nil {
		t.Fatal("unknown transform accepted")
	}
}
