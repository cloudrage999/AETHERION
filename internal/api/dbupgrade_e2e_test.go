package api_test

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

// TestDatabaseUpgrade moves a schema from the PostgreSQL 16 test server to a real PostgreSQL 17
// server (scripts/test-targets.sh pg17): version assessment, target schema provisioning,
// chunked copy with validation, and a refused downgrade (CAP-MIG-021).
func TestDatabaseUpgrade(t *testing.T) {
	addr := os.Getenv("AETHER_TEST_PG17")
	if addr == "" {
		t.Skip("AETHER_TEST_PG17 not set (scripts/test-targets.sh pg17)")
	}
	pg17Host, pg17Port, _ := strings.Cut(addr, ":")
	pg17Pass := os.Getenv("AETHER_TEST_PG17_PASSWORD")
	e := setup(t)
	host, user, pass, _ := targetDSN()
	ctx := context.Background()

	open := func(dsn, db, ddl string) *pgx.Conn {
		admin, err := pgx.Connect(ctx, fmt.Sprintf(dsn, "postgres"))
		if err != nil {
			t.Skipf("server unavailable: %v", err)
		}
		defer admin.Close(ctx)
		_, _ = admin.Exec(ctx, "DROP DATABASE IF EXISTS "+db+" WITH (FORCE)")
		if _, err := admin.Exec(ctx, "CREATE DATABASE "+db); err != nil {
			t.Fatal(err)
		}
		c, err := pgx.Connect(ctx, fmt.Sprintf(dsn, db))
		if err != nil {
			t.Fatal(err)
		}
		if ddl != "" {
			if _, err := c.Exec(ctx, ddl); err != nil {
				t.Fatal(err)
			}
		}
		return c
	}
	pg16 := fmt.Sprintf("postgres://%s:%s@%s:5432/", user, pass, host) + "%s?sslmode=disable"
	pg17 := fmt.Sprintf("postgres://postgres:%s@%s:%s/", pg17Pass, pg17Host, pg17Port) + "%s?sslmode=disable"
	src := open(pg16, "aeth_e2e_up_src", `CREATE SCHEMA shop;
		CREATE TABLE shop.customers(id serial PRIMARY KEY, email text NOT NULL CHECK (length(email) > 3), created timestamptz NOT NULL DEFAULT now(),
			tags text[], prefs jsonb, tier varchar(16) DEFAULT 'basic');
		CREATE UNIQUE INDEX customers_email_idx ON shop.customers (lower(email));
		CREATE TABLE shop.orders(id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, customer_id int NOT NULL REFERENCES shop.customers(id),
			total numeric(10,2) NOT NULL CHECK (total >= 0), placed date);
		CREATE INDEX orders_customer_idx ON shop.orders (customer_id);
		INSERT INTO shop.customers(email, tags, prefs) SELECT 'user'||g||'@example.io', ARRAY['t'||(g%3)], jsonb_build_object('n', g) FROM generate_series(1, 400) g;
		INSERT INTO shop.orders(customer_id, total, placed) SELECT (g % 400) + 1, g * 0.75, date '2024-01-01' + (g % 365) FROM generate_series(1, 1200) g;`)
	defer src.Close(ctx)
	dst := open(pg17, "aeth_e2e_up_dst", "")
	defer dst.Close(ctx)

	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	e.do("POST", o+"/members", tok, map[string]any{"email": "uma@example.test", "display_name": "Uma", "role": "approver", "password": "uma-long-password"}, 201)
	utok := e.login("uma@example.test", "uma-long-password")
	ref16 := e.do("POST", o+"/secrets", tok, map[string]any{"name": "pg16", "value": pass}, 201)["ref"].(string)
	ref17 := e.do("POST", o+"/secrets", tok, map[string]any{"name": "pg17", "value": pg17Pass}, 201)["ref"].(string)
	conn := func(name, h string, port int, u, ref, db string) string {
		return e.do("POST", o+"/connections", tok, map[string]any{"name": name, "provider": "postgresql", "secret_ref": ref,
			"config": map[string]any{"host": h, "port": port, "user": u, "database": db, "sslmode": "disable", "discover_all_databases": false}}, 201)["connection"].(map[string]any)["id"].(string)
	}
	var p17 int
	fmt.Sscan(pg17Port, &p17)
	old, nw := conn("pg16-shop", host, 5432, user, ref16, "aeth_e2e_up_src"), conn("pg17-shop", pg17Host, p17, "postgres", ref17, "aeth_e2e_up_dst")

	mig := e.do("POST", o+"/migrations", tok, map[string]any{"name": "shop-pg17", "source_connection_id": old, "target_connection_id": nw,
		"source_schema": "shop", "target_schema": "shop", "chunk_rows": 250}, 201)["migration"].(map[string]any)
	mp := o + "/migrations/" + mig["id"].(string)
	get := func() map[string]any { return e.do("GET", mp, tok, nil, 200) }

	// ---- version assessment before anything exists on the target ----
	e.do("POST", mp+"/assess", tok, nil, 202)
	e.drive(func() bool { return get()["migration"].(map[string]any)["status"] == "assessed" })
	a := get()["migration"].(map[string]any)["assessment"].(map[string]any)
	up := a["upgrade"].(map[string]any)
	if up["direction"] != "upgrade" || up["source_major"].(float64) != 16 || up["target_major"].(float64) != 17 {
		t.Fatalf("upgrade assessment: %v", up)
	}
	if !strings.Contains(fmt.Sprint(a["blockers"]), "does not exist") || !strings.Contains(fmt.Sprint(up["notes"]), "logical upgrade from PostgreSQL 16 to 17") {
		t.Fatalf("assessment: blockers=%v notes=%v", a["blockers"], up["notes"])
	}
	t.Logf("upgrade warnings: %v", up["warnings"])

	// ---- schema upgrade: provision the target from the source, then re-assess ----
	e.do("POST", mp+"/provision-target", tok, map[string]any{"tables": []string{"Bad Name"}}, 400)
	e.do("POST", mp+"/provision-target", tok, nil, 202)
	var m map[string]any
	e.drive(func() bool {
		m = get()
		mm := m["migration"].(map[string]any)
		return mm["status"] == "assessed" && mm["provision"] != nil
	})
	mm := m["migration"].(map[string]any)
	pv := mm["provision"].(map[string]any)
	if pv["schema_created"] != true || fmt.Sprint(pv["created"]) != "[customers orders]" || pv["foreign_keys"].(float64) != 1 || pv["indexes"].(float64) != 2 {
		t.Fatalf("provision: %v", pv)
	}
	if !strings.Contains(fmt.Sprint(pv["notes"]), "identity column") {
		t.Fatalf("provision notes: %v", pv["notes"])
	}
	a = mm["assessment"].(map[string]any)
	if len(a["blockers"].([]any)) != 0 {
		t.Fatalf("blockers after provisioning: %v", a["blockers"])
	}
	for _, ta := range a["tables"].([]any) {
		for _, c := range ta.(map[string]any)["columns"].([]any) {
			if cc := c.(map[string]any); cc["compat"] != "same" {
				t.Fatalf("provisioned column differs: %v", cc)
			}
		}
	}
	if m["mapping"] == nil {
		t.Fatal("a default mapping should follow a clean assessment")
	}
	var v17 string
	if err := dst.QueryRow(ctx, `SELECT current_setting('server_version_num')`).Scan(&v17); err != nil || !strings.HasPrefix(v17, "17") {
		t.Fatalf("target is not PostgreSQL 17: %s %v", v17, err)
	}

	// ---- data upgrade: copy with validation ----
	e.do("POST", mp+"/mappings/1/approve", utok, nil, 200)
	w := e.do("POST", mp+"/waves", tok, map[string]any{"name": "all", "tables": []string{"customers", "orders"}, "acceptance": map[string]any{"max_rejected": 0}}, 201)["wave"].(map[string]any)
	cp := e.do("POST", mp+"/waves/"+w["id"].(string)+"/runs", tok, map[string]any{"kind": "copy", "confirm_source_quiesced": true}, 202)["run"].(map[string]any)
	run := waitRun(e, tok, mp, cp["id"].(string))
	if run["status"] != "succeeded" || run["accepted"] != true {
		t.Fatalf("copy run: %v", run)
	}
	digest := func(c *pgx.Conn, q string) string {
		var s string
		if err := c.QueryRow(ctx, q).Scan(&s); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return s
	}
	for _, q := range []string{
		`SELECT count(*)::text || md5(string_agg(c::text, '|' ORDER BY id)) FROM shop.customers c`,
		`SELECT count(*)::text || md5(string_agg(o::text, '|' ORDER BY id)) FROM shop.orders o`,
	} {
		if a, b := digest(src, q), digest(dst, q); a != b {
			t.Fatalf("data differs after upgrade: %s vs %s", a, b)
		}
	}
	// Constraints and indexes came across with the schema.
	if _, err := dst.Exec(ctx, `INSERT INTO shop.orders(id, customer_id, total) VALUES (99999, 1, -1)`); err == nil || !strings.Contains(err.Error(), "check") {
		t.Fatalf("check constraint on the target: %v", err)
	}
	if _, err := dst.Exec(ctx, `INSERT INTO shop.orders(id, customer_id, total) VALUES (99999, 99999, 1)`); err == nil || !strings.Contains(err.Error(), "foreign key") {
		t.Fatalf("foreign key on the target: %v", err)
	}
	if _, err := dst.Exec(ctx, `INSERT INTO shop.customers(id, email) VALUES (99999, 'USER1@example.io')`); err == nil || !strings.Contains(err.Error(), "customers_email_idx") {
		t.Fatalf("unique expression index on the target: %v", err)
	}
	e.do("POST", mp+"/provision-target", tok, nil, 409) // data already copied

	// ---- a downgrade is refused at assessment ----
	back := open(pg16, "aeth_e2e_up_back", "")
	defer back.Close(ctx)
	down := e.do("POST", o+"/migrations", tok, map[string]any{"name": "shop-back", "source_connection_id": nw, "target_connection_id": conn("pg16-back", host, 5432, user, ref16, "aeth_e2e_up_back"),
		"source_schema": "shop", "target_schema": "shop"}, 201)["migration"].(map[string]any)
	dp := o + "/migrations/" + down["id"].(string)
	e.do("POST", dp+"/assess", tok, nil, 202)
	var dm map[string]any
	e.drive(func() bool {
		dm = e.do("GET", dp, tok, nil, 200)["migration"].(map[string]any)
		return dm["status"] == "assessed"
	})
	da := dm["assessment"].(map[string]any)
	if da["upgrade"].(map[string]any)["direction"] != "downgrade" || !strings.Contains(fmt.Sprint(da["blockers"]), "downgrades are not supported") {
		t.Fatalf("downgrade: %v", da["blockers"])
	}
}
