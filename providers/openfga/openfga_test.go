package openfga

import (
	"context"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

func modelJSON(withViewer bool) map[string]any {
	rel := map[string]any{"owner": map[string]any{"this": map[string]any{}}}
	meta := map[string]any{"owner": map[string]any{"directly_related_user_types": []any{map[string]any{"type": "user"}}}}
	if withViewer {
		rel["viewer"] = map[string]any{"union": map[string]any{"child": []any{map[string]any{"this": map[string]any{}},
			map[string]any{"computedUserset": map[string]any{"relation": "owner"}}}}}
		meta["viewer"] = map[string]any{"directly_related_user_types": []any{map[string]any{"type": "user"}}}
	}
	return map[string]any{"schema_version": "1.1", "type_definitions": []any{
		map[string]any{"type": "user"},
		map[string]any{"type": "environment", "relations": rel, "metadata": map[string]any{"relations": meta}},
	}}
}

func TestLiveOpenFGA(t *testing.T) {
	p := New()
	providertest.Describe(t, p)
	base := providertest.Env(t, "AETHER_TEST_OPENFGA", "scripts/test-targets.sh infra")
	conn := provider.Connection{ID: "fga", Config: map[string]any{"url": base, "allow_http": true}, Secret: providertest.Env(t, "AETHER_TEST_OPENFGA_KEY", "")}
	ctx := context.Background()
	for i := 0; ; i++ {
		if err := p.Health(ctx, conn); err == nil {
			break
		} else if i > 30 {
			t.Fatalf("health: %v", err)
		}
		time.Sleep(time.Second)
	}
	bad := conn
	bad.Secret = "wrong"
	if err := p.Health(ctx, bad); provider.Normalize(err).Code != provider.CodeAuth {
		t.Fatalf("a wrong key must be an auth failure: %v", err)
	}
	store := "aeth-" + time.Now().UTC().Format("150405.000")
	providertest.Cycle(t, p, conn, "openfga.create_store", map[string]any{"name": store}, provider.Verified)
	if pl := providertest.Plan(t, p, conn, "openfga.create_store", map[string]any{"name": store}); !pl.Noop {
		t.Fatal("an existing store is a noop")
	}

	// Model v1 (owner only), then v2 adds viewer (owners are viewers too).
	providertest.Refused(t, p, conn, "openfga.write_model", map[string]any{"store": store, "model": map[string]any{"schema_version": "1.0"}})
	providertest.Cycle(t, p, conn, "openfga.write_model", map[string]any{"store": store, "model": modelJSON(false)}, provider.Verified)
	pl, _ := providertest.Cycle(t, p, conn, "openfga.write_model", map[string]any{"store": store, "model": modelJSON(true)}, provider.Verified)
	if a := pl.Facts["added"].([]string); len(a) != 1 || a[0] != "environment#viewer" || pl.Facts["previous_model_id"] == nil {
		t.Fatalf("model plan: %+v", pl)
	}
	if pl := providertest.Plan(t, p, conn, "openfga.write_model", map[string]any{"store": store, "model": modelJSON(true)}); !pl.Noop {
		t.Fatalf("an identical model is a noop: %+v", pl)
	}
	// Going back to v1 would remove viewer: the plan warns.
	if pl := providertest.Plan(t, p, conn, "openfga.write_model", map[string]any{"store": store, "model": modelJSON(false)}); len(pl.Warnings) == 0 {
		t.Fatal("removing a relation must warn")
	}

	// Tuples, and what OpenFGA then decides.
	alice := Tuple{User: "user:alice", Relation: "owner", Object: "environment:prod"}
	bob := Tuple{User: "user:bob", Relation: "viewer", Object: "environment:prod"}
	providertest.Refused(t, p, conn, "openfga.write_tuples", map[string]any{"store": store, "writes": []any{map[string]any{"user": "alice", "relation": "owner", "object": "environment:prod"}}})
	providertest.Cycle(t, p, conn, "openfga.write_tuples", map[string]any{"store": store, "writes": []any{alice, bob}}, provider.Verified)
	pl = providertest.Plan(t, p, conn, "openfga.write_tuples", map[string]any{"store": store, "writes": []any{alice}})
	if !pl.Noop || pl.Facts["already_present"] != 1 {
		t.Fatalf("existing tuple: %+v", pl)
	}
	check := func(tu Tuple, want bool) {
		t.Helper()
		got, err := p.Check(ctx, conn, store, tu)
		if err != nil || got != want {
			t.Fatalf("check %s = %v (%v), want %v", tu, got, err, want)
		}
	}
	check(Tuple{User: "user:alice", Relation: "viewer", Object: "environment:prod"}, true) // owner implies viewer
	check(bob, true)
	check(Tuple{User: "user:bob", Relation: "owner", Object: "environment:prod"}, false)

	pl, _ = providertest.Cycle(t, p, conn, "openfga.write_tuples", map[string]any{"store": store, "deletes": []any{bob}}, provider.Verified)
	if len(pl.Warnings) == 0 {
		t.Fatal("deleting a relationship must warn")
	}
	check(bob, false)

	_, n := providertest.Discover(t, p, conn)
	if n["openfga.server"] != 1 || n["openfga.store"] < 1 {
		t.Fatalf("discovered %v", n)
	}
}
