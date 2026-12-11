package mysql

import (
	"context"
	"database/sql"
	"strings"
	"testing"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

func TestLiveMySQL(t *testing.T) {
	p := New()
	providertest.Describe(t, p)
	if _, err := parseConfig(map[string]any{"host": "x", "user": "u", "tls": "maybe"}); err == nil {
		t.Fatal("invalid tls mode must be refused")
	}
	addr := providertest.Env(t, "AETHER_TEST_MYSQL", "scripts/test-targets.sh data")
	h, port, _ := strings.Cut(addr, ":")
	conn := provider.Connection{ID: "my", Config: map[string]any{"host": h, "port": atoi(port), "user": "root", "tls": "false"},
		Secret: providertest.Env(t, "AETHER_TEST_MYSQL_PASSWORD", "")}
	ctx := context.Background()
	bad := conn
	bad.Secret = "wrong"
	if err := p.Health(ctx, bad); provider.Normalize(err).Code != provider.CodeAuth {
		t.Fatalf("wrong password is an auth failure: %v", err)
	}
	providertest.Refused(t, p, conn, "mysql.create_database", map[string]any{"database": "mysql"})
	providertest.Refused(t, p, conn, "mysql.create_database", map[string]any{"database": "x; DROP"})

	pl, _ := providertest.Cycle(t, p, conn, "mysql.create_database", map[string]any{"database": "shop"}, provider.Verified)
	if pl.Changes[0].Action != "create" {
		t.Fatalf("create: %+v", pl)
	}
	if pl := providertest.Plan(t, p, conn, "mysql.create_database", map[string]any{"database": "shop"}); !pl.Noop {
		t.Fatal("second create is a noop")
	}
	// A table makes the drop need force.
	d, _, err := open(ctx, conn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	mustExec(t, d, "CREATE TABLE shop.orders (id INT PRIMARY KEY, total DECIMAL(10,2)) ENGINE=InnoDB")
	mustExec(t, d, "CREATE VIEW shop.big_orders AS SELECT * FROM shop.orders WHERE total > 100")
	obs, n := providertest.Discover(t, p, conn)
	if n["mysql.server"] != 1 || n["mysql.database"] < 1 || n["mysql.table"] < 1 || n["mysql.view"] < 1 || n["mysql.account"] < 1 {
		t.Fatalf("discovered: %v", n)
	}
	for _, e := range obs.Entities {
		if e.Type == "mysql.account" && len(e.Attrs) > 1 {
			t.Fatalf("accounts must not carry credentials: %+v", e)
		}
	}
	err = providertest.Refused(t, p, conn, "mysql.drop_database", map[string]any{"database": "shop"})
	if !strings.Contains(err.Error(), "force") {
		t.Fatalf("drop without force: %v", err)
	}
	pl, _ = providertest.Cycle(t, p, conn, "mysql.drop_database", map[string]any{"database": "shop", "force": true}, provider.Verified)
	if len(pl.Warnings) == 0 {
		t.Fatal("dropping tables warns")
	}
	if pl := providertest.Plan(t, p, conn, "mysql.drop_database", map[string]any{"database": "shop"}); !pl.Noop {
		t.Fatal("dropping an absent database is a noop")
	}
}

func mustExec(t *testing.T, d *sql.DB, q string) {
	t.Helper()
	if _, err := d.Exec(q); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

func atoi(s string) int {
	n := 0
	for _, c := range s {
		n = n*10 + int(c-'0')
	}
	return n
}
