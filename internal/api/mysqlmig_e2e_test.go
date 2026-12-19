package api_test

// MySQL to PostgreSQL migration end to end (CAP-MIG-020): translated schema assessment,
// target provisioning from the translated schema, a reviewed mapping, a copy whose rows are
// staged and checksummed on the target, a dead-lettered MySQL zero date, and validation
// against a full re-read of the source. Needs a live MySQL (scripts/test-targets.sh data).

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	drv "github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5"
)

func TestMySQLToPostgresMigration(t *testing.T) {
	addr := os.Getenv("AETHER_TEST_MYSQL")
	myPass := os.Getenv("AETHER_TEST_MYSQL_PASSWORD")
	if addr == "" {
		t.Skip("AETHER_TEST_MYSQL not set (scripts/test-targets.sh data)")
	}
	e := setup(t)
	ctx := context.Background()
	mc := drv.NewConfig()
	mc.User, mc.Passwd, mc.Net, mc.Addr, mc.MultiStatements, mc.ParseTime = "root", myPass, "tcp", addr, true, true
	mc.Loc = time.UTC
	conn, err := drv.NewConnector(mc)
	if err != nil {
		t.Fatal(err)
	}
	my := sql.OpenDB(conn)
	defer my.Close()
	my.SetMaxOpenConns(1) // one session, so the session sql_mode holds
	exec := func(q string) {
		t.Helper()
		if _, err := my.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	exec(`DROP DATABASE IF EXISTS shop_my`)
	exec(`CREATE DATABASE shop_my CHARACTER SET utf8mb4`)
	exec(`SET SESSION sql_mode='', SESSION time_zone='+00:00', SESSION cte_max_recursion_depth=10000`)
	exec(`CREATE TABLE shop_my.customers (
		id INT AUTO_INCREMENT PRIMARY KEY, email VARCHAR(120) NOT NULL, active TINYINT(1) NOT NULL DEFAULT 1, balance DECIMAL(10,2),
		tier ENUM('free','pro') DEFAULT 'free', created DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6), seen TIMESTAMP NULL, note TEXT, avatar BLOB,
		UNIQUE KEY email_uq (email)) ENGINE=InnoDB`)
	exec(`CREATE TABLE shop_my.orders (id BIGINT PRIMARY KEY, customer_id INT NOT NULL, total DECIMAL(10,2), placed DATE, KEY idx_placed (placed),
		CONSTRAINT orders_customer_fk FOREIGN KEY (customer_id) REFERENCES shop_my.customers(id)) ENGINE=InnoDB`)
	exec(`CREATE VIEW shop_my.big_orders AS SELECT * FROM shop_my.orders WHERE total > 100`)
	exec(`INSERT INTO shop_my.customers (id, email, active, balance, tier, created, seen, note, avatar)
		WITH RECURSIVE g(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM g WHERE n < 400)
		SELECT n, CONCAT('user', n, '@example.io'), n % 2, n * 1.25, IF(n % 3 = 0, 'pro', 'free'), TIMESTAMP('2024-01-01 10:00:00.123456') + INTERVAL n MINUTE,
		IF(n % 4 = 0, NULL, TIMESTAMP('2024-06-01 00:00:00') + INTERVAL n SECOND), IF(n = 7, 'tab\there\nnew line \\ back', NULL), IF(n % 5 = 0, UNHEX('00FF10'), NULL) FROM g`)
	exec(`INSERT INTO shop_my.orders WITH RECURSIVE g(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM g WHERE n < 250)
		SELECT n, (n % 400) + 1, n * 1.1, DATE('2024-02-01') + INTERVAL n DAY FROM g`)
	exec(`UPDATE shop_my.orders SET placed='0000-00-00' WHERE id=13`) // PostgreSQL has no zero date

	host, user, pass, _ := targetDSN()
	admin, err := pgx.Connect(ctx, fmt.Sprintf("postgres://%s:%s@%s:5432/postgres?sslmode=disable", user, pass, host))
	if err != nil {
		t.Skipf("target postgres unavailable: %v", err)
	}
	defer admin.Close(ctx)
	_, _ = admin.Exec(ctx, "DROP DATABASE IF EXISTS aeth_e2e_my_dst WITH (FORCE)")
	if _, err := admin.Exec(ctx, "CREATE DATABASE aeth_e2e_my_dst"); err != nil {
		t.Fatal(err)
	}
	dst, err := pgx.Connect(ctx, fmt.Sprintf("postgres://%s:%s@%s:5432/aeth_e2e_my_dst?sslmode=disable", user, pass, host))
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close(ctx)

	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	e.do("POST", o+"/members", tok, map[string]any{"email": "uma@example.test", "display_name": "Uma", "role": "approver", "password": "uma-long-password"}, 201)
	utok := e.login("uma@example.test", "uma-long-password")
	myRef := e.do("POST", o+"/secrets", tok, map[string]any{"name": "my", "value": myPass}, 201)["ref"].(string)
	pgRef := e.do("POST", o+"/secrets", tok, map[string]any{"name": "pg", "value": pass}, 201)["ref"].(string)
	h, port, _ := strings.Cut(addr, ":")
	var p int
	fmt.Sscan(port, &p)
	src := e.do("POST", o+"/connections", tok, map[string]any{"name": "legacy-mysql", "provider": "mysql", "secret_ref": myRef,
		"config": map[string]any{"host": h, "port": p, "user": "root", "tls": "false"}}, 201)["connection"].(map[string]any)["id"].(string)
	tgt := e.do("POST", o+"/connections", tok, map[string]any{"name": "shop-pg", "provider": "postgresql", "secret_ref": pgRef,
		"config": map[string]any{"host": host, "user": user, "database": "aeth_e2e_my_dst", "sslmode": "disable", "discover_all_databases": false}}, 201)["connection"].(map[string]any)["id"].(string)
	// MySQL can be a source, not a target.
	e.do("POST", o+"/migrations", tok, map[string]any{"name": "backwards", "source_connection_id": tgt, "target_connection_id": src, "source_schema": "shop", "target_schema": "shop_my"}, 400)
	mig := e.do("POST", o+"/migrations", tok, map[string]any{"name": "shop-to-pg", "source_connection_id": src, "target_connection_id": tgt,
		"source_schema": "shop_my", "target_schema": "shop", "chunk_rows": 100}, 201)["migration"].(map[string]any)
	mp := o + "/migrations/" + mig["id"].(string)
	get := func() map[string]any { return e.do("GET", mp, tok, nil, 200)["migration"].(map[string]any) }

	// ---- assessment of the translated schema ----
	e.do("POST", mp+"/assess", tok, nil, 202)
	e.drive(func() bool { return get()["status"] == "assessed" })
	a := get()["assessment"].(map[string]any)
	up := a["upgrade"].(map[string]any)
	warn := fmt.Sprint(a["warnings"])
	if up["direction"] != "heterogeneous" || !strings.Contains(warn, "tinyint(1) becomes boolean") || !strings.Contains(warn, "enum becomes text") ||
		!strings.Contains(warn, "view big_orders is not migrated") || !strings.Contains(fmt.Sprint(a["blockers"]), "does not exist") {
		t.Fatalf("assessment: direction=%v warnings=%v blockers=%v", up["direction"], a["warnings"], a["blockers"])
	}

	// ---- target schema from the translated source ----
	e.do("POST", mp+"/provision-target", tok, nil, 202)
	var mm map[string]any
	e.drive(func() bool { mm = get(); return mm["status"] == "assessed" && mm["provision"] != nil })
	pv := mm["provision"].(map[string]any)
	if fmt.Sprint(pv["created"]) != "[customers orders]" || pv["foreign_keys"].(float64) != 1 || pv["indexes"].(float64) < 2 {
		t.Fatalf("provision: %v", pv)
	}
	if b := mm["assessment"].(map[string]any)["blockers"].([]any); len(b) != 0 {
		t.Fatalf("blockers after provisioning: %v", b)
	}
	for _, ta := range mm["assessment"].(map[string]any)["tables"].([]any) {
		for _, c := range ta.(map[string]any)["columns"].([]any) {
			if cc := c.(map[string]any); cc["compat"] != "same" {
				t.Errorf("provisioned column differs: %v", cc)
			}
		}
	}
	var types string
	if err := dst.QueryRow(ctx, `SELECT string_agg(column_name||':'||data_type, ',' ORDER BY ordinal_position) FROM information_schema.columns WHERE table_schema='shop' AND table_name='customers'`).Scan(&types); err != nil {
		t.Fatal(err)
	}
	if types != "id:integer,email:character varying,active:boolean,balance:numeric,tier:text,created:timestamp without time zone,seen:timestamp with time zone,note:text,avatar:bytea" {
		t.Fatalf("translated types: %s", types)
	}

	// ---- copy with a dead-lettered row ----
	e.do("POST", mp+"/mappings/1/approve", utok, nil, 200)
	w := e.do("POST", mp+"/waves", tok, map[string]any{"name": "all", "tables": []string{"customers", "orders"}, "acceptance": map[string]any{"max_rejected": 1}}, 201)["wave"].(map[string]any)
	cp := e.do("POST", mp+"/waves/"+w["id"].(string)+"/runs", tok, map[string]any{"kind": "copy", "confirm_source_quiesced": true}, 202)["run"].(map[string]any)
	run := waitRun(e, tok, mp, cp["id"].(string))
	if run["status"] != "succeeded" || run["accepted"] != true {
		t.Fatalf("copy run: %v", run)
	}
	rej := e.do("GET", mp+"/rejects?status=open", tok, nil, 200)["items"].([]any)
	if len(rej) != 1 || rej[0].(map[string]any)["key"] != "13" || !strings.Contains(fmt.Sprint(rej[0]), "translated type") {
		t.Fatalf("rejects: %v", rej)
	}
	if vs, _ := run["validation"].([]any); len(vs) != 2 {
		t.Fatalf("validation of both tables: %v", run["validation"])
	}
	for _, v := range run["validation"].([]any) {
		vv := v.(map[string]any)
		if vv["ok"] != true {
			t.Fatalf("validation: %v", vv)
		}
	}

	// ---- the data, value by value ----
	var n int
	_ = dst.QueryRow(ctx, `SELECT count(*) FROM shop.customers`).Scan(&n)
	if n != 400 {
		t.Fatalf("customers: %d", n)
	}
	_ = dst.QueryRow(ctx, `SELECT count(*) FROM shop.orders`).Scan(&n)
	if n != 249 {
		t.Fatalf("orders: %d (one zero date is dead-lettered)", n)
	}
	type row struct {
		email   string
		active  bool
		balance string
		tier    string
		created time.Time
		seen    *time.Time
		note    *string
		avatar  []byte
	}
	for _, id := range []int{4, 5, 7, 300} {
		var m, g row
		var act int
		if err := my.QueryRowContext(ctx, `SELECT email, active, CAST(balance AS CHAR), tier, created, seen, note, avatar FROM shop_my.customers WHERE id=?`, id).
			Scan(&m.email, &act, &m.balance, &m.tier, &m.created, &m.seen, &m.note, &m.avatar); err != nil {
			t.Fatal(err)
		}
		m.active = act == 1
		if err := dst.QueryRow(ctx, `SELECT email, active, balance::text, tier, created, seen, note, avatar FROM shop.customers WHERE id=$1`, id).
			Scan(&g.email, &g.active, &g.balance, &g.tier, &g.created, &g.seen, &g.note, &g.avatar); err != nil {
			t.Fatal(err)
		}
		same := m.email == g.email && m.active == g.active && m.balance == g.balance && m.tier == g.tier && m.created.Equal(g.created) &&
			(m.seen == nil) == (g.seen == nil) && (m.seen == nil || m.seen.Equal(*g.seen)) && (m.note == nil) == (g.note == nil) &&
			(m.note == nil || *m.note == *g.note) && bytes.Equal(m.avatar, g.avatar)
		if !same {
			t.Fatalf("row %d differs:\nmysql %+v\npg    %+v", id, m, g)
		}
	}
	if lastAuditSeqAction(e, tok, "migration.mapping_approved") == 0 {
		t.Fatal("audit")
	}
}
