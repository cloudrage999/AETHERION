package mongodb

import (
	"context"
	"strconv"
	"strings"
	"testing"

	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

func TestLiveMongo(t *testing.T) {
	p := New()
	providertest.Describe(t, p)
	addr := providertest.Env(t, "AETHER_TEST_MONGO", "scripts/test-targets.sh data")
	h, port, _ := strings.Cut(addr, ":")
	pn, _ := strconv.Atoi(port)
	conn := provider.Connection{ID: "mg", Config: map[string]any{"host": h, "port": pn, "user": "aeth"}, Secret: providertest.Env(t, "AETHER_TEST_MONGO_PASSWORD", "")}
	ctx := context.Background()
	bad := conn
	bad.Secret = "wrong"
	if err := p.Health(ctx, bad); provider.Normalize(err).Code != provider.CodeAuth {
		t.Fatalf("wrong password: %v", err)
	}
	cl, _, err := open(ctx, conn)
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Disconnect(ctx)
	col := cl.Database("shop").Collection("orders")
	_ = col.Drop(ctx)
	for i := 0; i < 10; i++ {
		if _, err := col.InsertOne(ctx, bson.D{{Key: "customer", Value: i % 3}, {Key: "number", Value: i}}); err != nil {
			t.Fatal(err)
		}
	}
	base := map[string]any{"database": "shop", "collection": "orders"}
	with := func(kv ...any) map[string]any {
		m := map[string]any{}
		for k, v := range base {
			m[k] = v
		}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i].(string)] = kv[i+1]
		}
		return m
	}
	providertest.Refused(t, p, conn, "mongodb.create_index", with("name", "x", "keys", []any{"$where:1"}))
	providertest.Refused(t, p, conn, "mongodb.drop_index", with("name", "_id_"))
	providertest.Refused(t, p, conn, "mongodb.create_index", map[string]any{"database": "admin", "collection": "x", "name": "x", "keys": []any{"a:1"}})
	pl, _ := providertest.Cycle(t, p, conn, "mongodb.create_index", with("name", "by_customer", "keys", []any{"customer:1", "number:-1"}), provider.Verified)
	if pl.Changes[0].Action != "create" || pl.Changes[0].Detail != "customer:1,number:-1" {
		t.Fatalf("plan: %+v", pl.Changes)
	}
	if pl := providertest.Plan(t, p, conn, "mongodb.create_index", with("name", "by_customer", "keys", []any{"customer:1", "number:-1"})); !pl.Noop {
		t.Fatal("same index is a noop")
	}
	providertest.Refused(t, p, conn, "mongodb.create_index", with("name", "by_customer", "keys", []any{"number:1"}))
	// A unique index on duplicate values fails at apply time and is reported, not hidden.
	r := provider.ChangeRequest{Operation: "mongodb.create_index", Params: with("name", "uniq_customer", "keys", []any{"customer:1"}, "unique", true)}
	if _, err := p.Apply(ctx, conn, r); err == nil {
		t.Fatal("a unique index over duplicates must fail")
	}
	_, n := providertest.Discover(t, p, conn)
	if n["mongodb.server"] != 1 || n["mongodb.database"] < 1 || n["mongodb.collection"] < 1 {
		t.Fatalf("discovered: %v", n)
	}
	pl, _ = providertest.Cycle(t, p, conn, "mongodb.drop_index", with("name", "by_customer"), provider.Verified)
	if pl.Facts["previous_keys"] != "customer:1,number:-1" {
		t.Fatalf("rollback facts: %+v", pl.Facts)
	}
}
