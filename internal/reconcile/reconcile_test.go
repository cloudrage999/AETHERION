package reconcile

import (
	"testing"

	"github.com/aetherion/aetherion/internal/inventory"
)

func TestPgRef(t *testing.T) {
	db, s, rel, ok := pgRef("pg://h:5432/db/app/schema/shop/rel/orders")
	if !ok || db != "app" || s != "shop" || rel != "orders" {
		t.Fatal(db, s, rel, ok)
	}
	if _, _, _, ok := pgRef("pg://h:5432/db/app"); ok {
		t.Fatal("database ref has no schema")
	}
	if _, _, _, ok := pgRef("k8s://x/db/a/schema/b"); ok {
		t.Fatal("non-pg ref")
	}
}

func TestPropose(t *testing.T) {
	lc := func(want, have string) []inventory.DriftField {
		return []inventory.DriftField{{Key: "lifecycle_state", Desired: want, Observed: have}}
	}
	cases := []struct {
		typ, ref, want, have, op string
		destructive              bool
	}{
		{"postgres.schema", "pg://h:1/db/a/schema/s", "active", "missing", "postgres.create_schema", false},
		{"postgres.schema", "pg://h:1/db/a/schema/s", "missing", "active", "postgres.drop_schema", true},
		{"postgres.table", "pg://h:1/db/a/schema/s/rel/t", "missing", "active", "postgres.drop_table", true},
		{"postgres.table", "pg://h:1/db/a/schema/s/rel/t", "active", "missing", "", false},
	}
	for _, c := range cases {
		p := Propose(inventory.DriftItem{EntityID: "e", Type: c.typ, Provider: "postgresql", ProviderRef: c.ref, Fields: lc(c.want, c.have)}, "conn")
		if p.Operation != c.op || p.Destructive != c.destructive || p.Automatable != (c.op != "") {
			t.Fatalf("%+v -> %+v", c, p)
		}
	}
	p := Propose(inventory.DriftItem{Type: "postgres.schema", Provider: "postgresql", ProviderRef: "pg://h:1/db/a/schema/s", Fields: lc("active", "missing")}, "")
	if p.Automatable {
		t.Fatal("no connection, no remediation")
	}
	p = Propose(inventory.DriftItem{Type: "postgres.schema", Provider: "postgresql", Fields: []inventory.DriftField{{Key: "owner", Desired: "a", Observed: "b"}}}, "c")
	if p.Automatable || p.Reason == "" {
		t.Fatal("attribute drift is manual")
	}
}
