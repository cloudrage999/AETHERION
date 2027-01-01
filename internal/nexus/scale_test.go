package nexus_test

import (
	"fmt"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/inventory"
	"github.com/aetherion/aetherion/internal/nexus"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/db/dbtest"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/pkg/provider"
)

// TestScale measures the graph at a chosen size and prints what it took. It is off by default:
//
//	AETHER_TEST_SCALE=100000 go test ./internal/nexus -run TestScale -v
//
// Every entity has about three relationships: hosts contain pods, pods depend on services,
// services on databases, and one shared service has a tenth of all entities depending on it.
func TestScale(t *testing.T) {
	n, _ := strconv.Atoi(os.Getenv("AETHER_TEST_SCALE"))
	if n < 1000 {
		t.Skip("AETHER_TEST_SCALE not set")
	}
	ctx := t.Context()
	d, err := db.Open(ctx, dbtest.Fresh(t, "scale"), 4)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if _, err := d.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	org, conn := ids.New(), ids.New()
	if err := d.System(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO cells(id,name) VALUES ('c','c')`); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO organizations(id,slug,name,cell_id) VALUES ($1,'scale','Scale','c')`, org); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO connections(id,tenant_id,cell_id,name,provider,created_by) VALUES ($1,$2,'c','k','kubernetes','t')`, conn, org)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	observe := func(at time.Time) *provider.Observation {
		o := &provider.Observation{ObservedAt: at}
		ref := func(i int) string { return "k/" + strconv.Itoa(i) }
		for i := range n {
			o.Entities = append(o.Entities, provider.EntityObservation{Type: "k8s.pod", Name: "e-" + strconv.Itoa(i), ProviderRef: ref(i),
				Attrs: map[string]any{"namespace": "n" + strconv.Itoa(i%50), "image": "registry.example/app:" + strconv.Itoa(i%200)}, ObservedState: map[string]any{"phase": "Running"}})
			rel := func(a, b int, typ string) {
				if a != b {
					o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: ref(a), DstRef: ref(b), Type: typ, Method: provider.MethodObservedConfig, Confidence: 1})
				}
			}
			rel(i/30, i, "contains")
			rel(i, (i*7919+13)%n, "depends_on")
			rel(i, (i*104729+7)%n, "connects_to")
			if i%10 == 0 {
				rel(i, 1, "depends_on")
			}
		}
		return o
	}
	step := func(name string, fn func(tx pgx.Tx) (string, error)) {
		start := time.Now()
		var note string
		if err := d.InTenant(ctx, org, func(tx pgx.Tx) error {
			var err error
			note, err = fn(tx)
			return err
		}); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		t.Logf("%-28s %8.0f ms  %s", name, float64(time.Since(start).Microseconds())/1000, note)
	}
	opt := inventory.IngestOptions{TenantID: org, CellID: "c", ConnectionID: conn, Provider: "kubernetes", ManagementMode: "observed", Source: "connection:" + conn}
	at := time.Now().UTC()
	ingest := func(tx pgx.Tx) (string, error) {
		at = at.Add(time.Minute)
		st, err := inventory.Ingest(ctx, tx, opt, observe(at))
		return fmt.Sprintf("%+v", st), err
	}
	step("first discovery", ingest)
	step("unchanged discovery", ingest)
	if _, err := d.Pool.Exec(ctx, "ANALYZE"); err != nil {
		t.Fatal(err)
	}
	var hub, leaf string
	step("list first page", func(tx pgx.Tx) (string, error) {
		es, total, err := inventory.List(ctx, tx, inventory.Filter{Limit: 100})
		if err != nil {
			return "", err
		}
		if err := tx.QueryRow(ctx, `SELECT id FROM entities WHERE provider_ref='k/1'`).Scan(&hub); err != nil {
			return "", err
		}
		err = tx.QueryRow(ctx, `SELECT id FROM entities WHERE provider_ref=$1`, "k/"+strconv.Itoa(n-1)).Scan(&leaf)
		return fmt.Sprintf("%d of %d", len(es), total), err
	})
	step("list search", func(tx pgx.Tx) (string, error) {
		es, total, err := inventory.List(ctx, tx, inventory.Filter{Query: "e-77", Limit: 100})
		return fmt.Sprintf("%d of %d", len(es), total), err
	})
	blast := func(id string) func(tx pgx.Tx) (string, error) {
		return func(tx pgx.Tx) (string, error) {
			imp, err := nexus.BlastRadius(ctx, tx, id, 6)
			if err != nil {
				return "", err
			}
			return fmt.Sprintf("%d impacted", len(imp.Impacted)), nil
		}
	}
	step("blast radius, one entity", blast(leaf))
	step("blast radius, shared hub", blast(hub))
	step("what-if, connection removed", func(tx pgx.Tx) (string, error) {
		r, err := nexus.WhatIf(ctx, tx, nexus.WhatIfRequest{Scenario: nexus.ScenarioRemoval, ConnectionID: conn})
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("%d failed, %d affected", len(r.Failed), len(r.Affected)), nil
	})
}
