package postgres

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/pkg/provider"
)

// TestBackupRestoreRoundTrip backs up a schema with the awkward parts (enums, serial and
// identity columns, generated columns, foreign keys, indexes, views, NULLs, escapes, JSON,
// bytea, time zones) and restores it under a new name with identical canonical checksums.
func TestBackupRestoreRoundTrip(t *testing.T) {
	host, user, pass := env("AETHER_TEST_TARGET_HOST", "localhost"), env("AETHER_TEST_TARGET_USER", "postgres"), env("AETHER_TEST_TARGET_PASSWORD", "postgres")
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, fmt.Sprintf("postgres://%s:%s@%s:5432/postgres?sslmode=disable", user, pass, host))
	if err != nil {
		t.Skipf("target postgres unavailable: %v", err)
	}
	defer admin.Close(ctx)
	_, _ = admin.Exec(ctx, "DROP DATABASE IF EXISTS aeth_backup_test WITH (FORCE)")
	if _, err := admin.Exec(ctx, "CREATE DATABASE aeth_backup_test"); err != nil {
		t.Fatal(err)
	}
	c, err := pgx.Connect(ctx, fmt.Sprintf("postgres://%s:%s@%s:5432/aeth_backup_test?sslmode=disable", user, pass, host))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(ctx)
	if _, err := c.Exec(ctx, `CREATE SCHEMA app;
		CREATE TYPE app.status AS ENUM ('new', 'paid', 'it''s shipped');
		CREATE SEQUENCE app.invoice_no START 1000;
		CREATE TABLE app.customers(id serial PRIMARY KEY, email text NOT NULL UNIQUE, meta jsonb, created timestamptz DEFAULT now());
		CREATE TABLE app.orders(id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, customer_id int NOT NULL REFERENCES app.customers(id),
			status app.status NOT NULL DEFAULT 'new', qty int CHECK (qty > 0), price numeric(10,2), total numeric GENERATED ALWAYS AS (qty * price) STORED,
			invoice bigint DEFAULT nextval('app.invoice_no'), note text, blob bytea, ratio double precision);
		CREATE INDEX orders_status ON app.orders(status) WHERE status <> 'new';
		CREATE VIEW app.revenue AS SELECT customer_id, sum(total) AS total FROM app.orders GROUP BY customer_id;
		INSERT INTO app.customers(email, meta, created) SELECT 'c'||g||'@x', jsonb_build_object('n', g, 'tags', jsonb_build_array('a', 'b')), '2026-01-01T00:00:00Z'::timestamptz + g * interval '1 hour' FROM generate_series(1, 50) g;
		INSERT INTO app.orders(customer_id, status, qty, price, note, blob, ratio)
			SELECT (g % 50) + 1, (ARRAY['new','paid','it''s shipped'])[g % 3 + 1]::app.status, g % 7 + 1, g * 1.25,
				CASE WHEN g % 5 = 0 THEN NULL ELSE E'line\ttab\nnewline \\ backslash ' || g END, decode(md5(g::text), 'hex'), g / 3.0
			FROM generate_series(1, 400) g;`); err != nil {
		t.Fatal(err)
	}
	p := New()
	conn := provider.Connection{ID: "x", Config: map[string]any{"host": host, "user": user, "database": "aeth_backup_test", "sslmode": "disable"}, Secret: pass}
	var buf bytes.Buffer
	m, err := p.Backup(ctx, conn, provider.BackupRequest{Schemas: []string{"app"}}, &buf)
	if err != nil {
		t.Fatal(err)
	}
	if m.Consistency != provider.ConsistencyApplication || len(m.Tables) != 2 || m.Objects["views"] != 1 || m.Objects["enums"] != 1 || m.Objects["sequences"] != 2 {
		t.Fatalf("manifest: %+v", m)
	}
	for _, tb := range m.Tables {
		if (tb.Name == "orders" && tb.Rows != 400) || (tb.Name == "customers" && tb.Rows != 50) {
			t.Fatalf("row counts: %+v", tb)
		}
	}
	res, err := p.Restore(ctx, conn, provider.RestoreRequest{Schemas: map[string]string{"app": "app_restored"}}, bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	for i, tb := range res.Tables {
		if tb.SHA256 != m.Tables[i].SHA256 || tb.Rows != m.Tables[i].Rows {
			t.Fatalf("checksum mismatch for %s: %+v vs %+v", tb.Name, tb, m.Tables[i])
		}
	}
	// The restored schema works: identity continues, the sequence continues, the view resolves.
	var id, inv int64
	if err := c.QueryRow(ctx, `INSERT INTO app_restored.orders(customer_id, qty, price) VALUES (1, 2, 3) RETURNING id, invoice`).Scan(&id, &inv); err != nil {
		t.Fatal(err)
	}
	if id != 401 || inv != 1400 {
		t.Fatalf("identity/sequence positions not restored: id=%d invoice=%d", id, inv)
	}
	var n int
	if err := c.QueryRow(ctx, `SELECT count(*) FROM app_restored.revenue`).Scan(&n); err != nil || n != 50 {
		t.Fatalf("view: %d %v", n, err)
	}
	if _, err := c.Exec(ctx, `INSERT INTO app_restored.orders(customer_id, qty, price) VALUES (999, 1, 1)`); err == nil {
		t.Fatal("foreign key not restored")
	}
	// Never overwrite; scratch drops only scratch schemas.
	if _, err := p.Restore(ctx, conn, provider.RestoreRequest{Schemas: map[string]string{"app": "app_restored"}}, bytes.NewReader(buf.Bytes())); err == nil {
		t.Fatal("restore over an existing schema must fail")
	}
	if err := p.DropScratch(ctx, conn, "app_restored"); err == nil {
		t.Fatal("must refuse to drop a non-scratch schema")
	}
	if _, err := p.Restore(ctx, conn, provider.RestoreRequest{Schemas: map[string]string{"app": provider.ScratchPrefix + "t1"}}, bytes.NewReader(buf.Bytes())); err != nil {
		t.Fatal(err)
	}
	if err := p.DropScratch(ctx, conn, provider.ScratchPrefix+"t1"); err != nil {
		t.Fatal(err)
	}
	// Unsupported objects are refused, not half-copied.
	if _, err := c.Exec(ctx, `CREATE SCHEMA odd; CREATE DOMAIN odd.pos AS int CHECK (VALUE > 0)`); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Backup(ctx, conn, provider.BackupRequest{Schemas: []string{"odd"}}, &bytes.Buffer{}); err == nil {
		t.Fatal("domains must be refused")
	}
}

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}
