package oracle

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

func TestParse(t *testing.T) {
	for _, s := range []string{"SYS", "system", "C##X", "x y", "1abc", "sysaux_owner", ""} {
		if _, err := parse(provider.ChangeRequest{Params: map[string]any{"schema": s}}); err == nil {
			t.Fatalf("%q accepted", s)
		}
	}
	ps, err := parse(provider.ChangeRequest{Params: map[string]any{"schema": "app_data", "quota_mb": -1}})
	if err != nil || ps.schema != "APP_DATA" || ps.ts != "USERS" {
		t.Fatalf("%+v %v", ps, err)
	}
	if got := statements("oracle.create_schema", ps, false)[0]; got != "CREATE USER APP_DATA NO AUTHENTICATION DEFAULT TABLESPACE USERS QUOTA UNLIMITED ON USERS" {
		t.Fatal(got)
	}
}

// TestLiveOracle runs against Oracle Database 23ai Free.
func TestLiveOracle(t *testing.T) {
	p := New()
	providertest.Describe(t, p)
	addr := providertest.Env(t, "AETHER_TEST_ORACLE", "scripts/test-targets.sh oracle")
	host, port, _ := strings.Cut(addr, ":")
	var pn int
	fmt.Sscan(port, &pn)
	conn := provider.Connection{ID: "oracle", Config: map[string]any{"host": host, "port": pn, "service": "FREEPDB1", "user": "system"},
		Secret: providertest.Env(t, "AETHER_TEST_ORACLE_PASSWORD", "")}
	ctx := context.Background()
	for i := 0; ; i++ { // the database takes a while to open
		if err := p.Health(ctx, conn); err == nil {
			break
		} else if i > 300 {
			t.Fatalf("health: %v", err)
		}
		time.Sleep(time.Second)
	}
	bad := conn
	bad.Secret = "wrong-password"
	providertest.AuthRefused(t, p, bad)
	schema := fmt.Sprintf("AETH_%d", time.Now().UnixNano()%1e6)
	providertest.Refused(t, p, conn, "oracle.create_schema", map[string]any{"schema": "system"})
	providertest.Refused(t, p, conn, "oracle.create_schema", map[string]any{"schema": "x;DROP"})
	providertest.Refused(t, p, conn, "oracle.create_schema", map[string]any{"schema": schema, "tablespace": "NO_SUCH_TS"})
	pl, _ := providertest.Cycle(t, p, conn, "oracle.create_schema", map[string]any{"schema": schema, "quota_mb": 50}, provider.Verified)
	if pl.Changes[0].Action != "create" || len(pl.Statements) != 1 {
		t.Fatalf("plan: %+v", pl)
	}
	if pl := providertest.Plan(t, p, conn, "oracle.create_schema", map[string]any{"schema": schema}); !pl.Noop {
		t.Fatal("existing schema is a noop")
	}
	pl, _ = providertest.Cycle(t, p, conn, "oracle.set_quota", map[string]any{"schema": schema, "quota_mb": -1}, provider.Verified)
	if pl.Facts["previous_quota_mb"] != 50 {
		t.Fatalf("previous quota: %+v", pl.Facts)
	}
	d, _, err := open(ctx, conn)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"CREATE TABLE " + schema + ".orders (id NUMBER PRIMARY KEY)", "INSERT INTO " + schema + ".orders VALUES (1)", "INSERT INTO " + schema + ".orders VALUES (2)", "COMMIT"} {
		if _, err := d.ExecContext(ctx, s); err != nil {
			t.Fatal(s, err)
		}
	}
	if _, err := d.ExecContext(ctx, `BEGIN DBMS_STATS.GATHER_TABLE_STATS(:1, 'ORDERS'); END;`, schema); err != nil {
		t.Fatal(err)
	}
	d.Close()
	obs, n := providertest.Discover(t, p, conn)
	if n["oracle.database"] != 1 || n["oracle.tablespace"] < 1 || n["oracle.schema"] < 1 {
		t.Fatalf("discovered %v", n)
	}
	var found bool
	for _, e := range obs.Entities {
		if e.Type == "oracle.table" && e.Name == schema+".ORDERS" {
			found = fmt.Sprint(e.ObservedState["rows_estimate"]) == "2"
		}
		if e.Type == "oracle.schema" && (e.Name == "SYS" || e.Name == "SYSTEM") {
			t.Fatal("Oracle-maintained schema listed")
		}
	}
	if !found {
		t.Fatal("table with 2 rows not discovered")
	}
	providertest.Refused(t, p, conn, "oracle.drop_schema", map[string]any{"schema": schema})
	pl, _ = providertest.Cycle(t, p, conn, "oracle.drop_schema", map[string]any{"schema": schema, "force": true}, provider.Verified)
	if len(pl.Warnings) == 0 || pl.Statements[0] != "DROP USER "+schema+" CASCADE" {
		t.Fatalf("forced drop plan: %+v", pl)
	}
}
