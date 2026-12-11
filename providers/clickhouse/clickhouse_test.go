package clickhouse

import (
	"context"
	"testing"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

func TestLiveClickHouse(t *testing.T) {
	p := New()
	providertest.Describe(t, p)
	if quoteStr(`a'b\`) != `'a\'b\\'` {
		t.Fatal(quoteStr(`a'b\`))
	}
	u := providertest.Env(t, "AETHER_TEST_CLICKHOUSE", "scripts/test-targets.sh data")
	conn := provider.Connection{ID: "ch", Config: map[string]any{"url": u, "user": "aeth"}, Secret: providertest.Env(t, "AETHER_TEST_CLICKHOUSE_PASSWORD", "")}
	ctx := context.Background()
	bad := conn
	bad.Secret = "wrong"
	if err := p.Health(ctx, bad); provider.Normalize(err).Code != provider.CodeAuth {
		t.Fatalf("wrong password: %v", err)
	}
	providertest.Refused(t, p, conn, "clickhouse.create_database", map[string]any{"database": "system"})
	pl, _ := providertest.Cycle(t, p, conn, "clickhouse.create_database", map[string]any{"database": "analytics"}, provider.Verified)
	if pl.Changes[0].Action != "create" {
		t.Fatalf("create: %+v", pl)
	}
	c, _ := newClient(conn)
	if _, err := c.query(ctx, "CREATE TABLE analytics.events (ts DateTime, kind String) ENGINE = MergeTree ORDER BY ts", false); err != nil {
		t.Fatal(err)
	}
	if _, err := c.query(ctx, "INSERT INTO analytics.events VALUES (now(), 'click'), (now(), 'view')", false); err != nil {
		t.Fatal(err)
	}
	// Discovery is read-only: a write through the readonly path is refused by the server.
	if _, err := c.query(ctx, "CREATE DATABASE nope", true); err == nil {
		t.Fatal("readonly=1 must refuse DDL")
	}
	obs, n := providertest.Discover(t, p, conn)
	if n["clickhouse.server"] != 1 || n["clickhouse.database"] < 1 || n["clickhouse.table"] < 1 || n["clickhouse.disk"] < 1 {
		t.Fatalf("discovered: %v", n)
	}
	for _, e := range obs.Entities {
		if e.Name == "analytics.events" && (e.Attrs["engine"] != "MergeTree" || e.Attrs["sorting_key"] != "ts") {
			t.Fatalf("table: %+v", e)
		}
	}
	providertest.Refused(t, p, conn, "clickhouse.drop_database", map[string]any{"database": "analytics"})
	providertest.Cycle(t, p, conn, "clickhouse.drop_database", map[string]any{"database": "analytics", "force": true}, provider.Verified)
}
