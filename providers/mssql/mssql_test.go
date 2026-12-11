package mssql

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

func TestLiveSQLServer(t *testing.T) {
	p := New()
	providertest.Describe(t, p)
	addr := providertest.Env(t, "AETHER_TEST_MSSQL", "scripts/test-targets.sh data")
	host, port, _ := strings.Cut(addr, ":")
	var pn int
	fmt.Sscan(port, &pn)
	conn := provider.Connection{ID: "mssql", Config: map[string]any{"host": host, "port": pn, "user": "sa", "trust_server_certificate": true},
		Secret: providertest.Env(t, "AETHER_TEST_MSSQL_PASSWORD", "")}
	ctx := context.Background()
	for i := 0; ; i++ { // SQL Server takes a while to start
		if err := p.Health(ctx, conn); err == nil {
			break
		} else if i > 120 {
			t.Fatalf("health: %v", err)
		}
		time.Sleep(time.Second)
	}
	bad := conn
	bad.Secret = "wrong-password"
	if err := p.Health(ctx, bad); provider.Normalize(err).Code != provider.CodeAuth {
		t.Fatalf("wrong password must be an auth failure: %v", err)
	}
	db := fmt.Sprintf("aeth_%d", time.Now().UnixNano()%1e6)
	providertest.Refused(t, p, conn, "mssql.create_database", map[string]any{"database": "master"})
	providertest.Refused(t, p, conn, "mssql.create_database", map[string]any{"database": "x];DROP"})
	pl, _ := providertest.Cycle(t, p, conn, "mssql.create_database", map[string]any{"database": db, "recovery_model": "FULL"}, provider.Verified)
	if pl.Changes[0].Action != "create" || len(pl.Statements) != 2 {
		t.Fatalf("plan: %+v", pl)
	}
	if pl := providertest.Plan(t, p, conn, "mssql.create_database", map[string]any{"database": db}); !pl.Noop {
		t.Fatal("existing database is a noop")
	}
	pl, _ = providertest.Cycle(t, p, conn, "mssql.set_recovery_model", map[string]any{"database": db, "recovery_model": "SIMPLE"}, provider.Verified)
	if pl.Facts["previous_recovery_model"] != "FULL" || len(pl.Warnings) == 0 {
		t.Fatalf("leaving FULL must warn: %+v", pl)
	}
	d, _, err := open(ctx, conn)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExecContext(ctx, fmt.Sprintf("CREATE TABLE [%s].dbo.orders (id int PRIMARY KEY); INSERT INTO [%s].dbo.orders VALUES (1),(2)", db, db)); err != nil {
		t.Fatal(err)
	}
	d.Close()
	obs, n := providertest.Discover(t, p, conn)
	if n["mssql.server"] != 1 || n["mssql.database"] < 1 || n["mssql.login"] < 1 {
		t.Fatalf("discovered %v", n)
	}
	var found bool
	for _, e := range obs.Entities {
		if e.Type == "mssql.table" && e.Name == db+".dbo.orders" {
			found = e.ObservedState["rows"] == int64(2)
		}
	}
	if !found {
		t.Fatal("table with 2 rows not discovered")
	}
	providertest.Refused(t, p, conn, "mssql.drop_database", map[string]any{"database": db})
	pl, _ = providertest.Cycle(t, p, conn, "mssql.drop_database", map[string]any{"database": db, "force": true}, provider.Verified)
	if len(pl.Warnings) == 0 || len(pl.Statements) != 2 {
		t.Fatalf("forced drop plan: %+v", pl)
	}
}
