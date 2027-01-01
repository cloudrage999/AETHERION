package api_test

// What the inventory and the blast radius say when discovery sees only part of a system, when the
// graph is dense, and when nobody presses Discover.

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/inventory"
	"github.com/aetherion/aetherion/internal/nexus"
	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/providers/postgres"
)

func (e *env) orgID(slug string) (id string) {
	e.t.Helper()
	if err := e.srv.DB.System(e.ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(e.ctx, `SELECT id::text FROM organizations WHERE slug=$1`, slug).Scan(&id)
	}); err != nil {
		e.t.Fatal(err)
	}
	return id
}

func (e *env) ingest(org, conn, prov string, obs *provider.Observation) *inventory.IngestStats {
	e.t.Helper()
	var st *inventory.IngestStats
	if err := e.srv.DB.InTenant(e.ctx, org, func(tx pgx.Tx) error {
		var err error
		st, err = inventory.Ingest(e.ctx, tx, inventory.IngestOptions{TenantID: org, CellID: "cell-test", ConnectionID: conn, Provider: prov, Source: "connection:" + conn, ManagementMode: "observed"}, obs)
		return err
	}); err != nil {
		e.t.Fatal(err)
	}
	return st
}

func TestUnreadPartsAreNotMissing(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	org, conn := e.orgID("acme"), simConnection(e, tok, map[string]any{"discover": false})
	full := func() *provider.Observation {
		o := &provider.Observation{}
		for _, r := range []string{"c", "c/pvc/data", "c/pvc/logs", "c/deploy/web", "c/deploy/old"} {
			typ := "k8s.deployment"
			switch {
			case r == "c":
				typ = "k8s.cluster"
			case strings.Contains(r, "pvc"):
				typ = "k8s.pvc"
			}
			o.Entities = append(o.Entities, provider.EntityObservation{Type: typ, Name: r, ProviderRef: r})
		}
		for _, x := range [][3]string{{"c/deploy/web", "c/pvc/data", "uses"}, {"c/deploy/old", "c/deploy/web", "depends_on"}} {
			o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: x[0], DstRef: x[1], Type: x[2], Method: provider.MethodObservedConfig, Confidence: 1})
		}
		return o
	}
	if st := e.ingest(org, conn, "simulated", full()); st.EntitiesCreated != 5 || st.RelationshipsCreated != 2 {
		t.Fatalf("first: %+v", st)
	}
	// Claims cannot be listed this time, and one deployment is really gone.
	part := full()
	part.Entities = slices.DeleteFunc(part.Entities, func(x provider.EntityObservation) bool { return x.Type == "k8s.pvc" || x.ProviderRef == "c/deploy/old" })
	part.Relationships = nil
	part.NotRead("claims: forbidden", provider.Scope{Type: "k8s.pvc"})
	if st := e.ingest(org, conn, "simulated", part); st.EntitiesNotRead != 2 || st.EntitiesMissing != 1 || st.RelationshipsClosed != 1 {
		t.Fatalf("partial: %+v", st)
	}
	// Readable again and the claims are gone: now they are missing.
	part.Unread = nil
	if st := e.ingest(org, conn, "simulated", part); st.EntitiesMissing != 2 || st.RelationshipsClosed != 1 {
		t.Fatalf("readable again: %+v", st)
	}
}

// TestRelationshipSeenByTwoConnections: an edge ends when nobody sees it, not when one of two
// connections to the same system stops seeing it.
func TestRelationshipSeenByTwoConnections(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	org := e.orgID("acme")
	a, b := simConnection(e, tok, map[string]any{"discover": false}), simConnection2(e, tok, "second")
	obs := func(conf float64) *provider.Observation {
		o := &provider.Observation{Entities: []provider.EntityObservation{{Type: "host", Name: "h", ProviderRef: "h"}, {Type: "host", Name: "db", ProviderRef: "db"}}}
		if conf > 0 {
			o.Relationships = []provider.RelationshipObservation{{SrcRef: "h", DstRef: "db", Type: "depends_on", Method: provider.MethodObservedConfig, Confidence: conf}}
		}
		return o
	}
	edge := func() (source string, conf float64, n int) {
		t.Helper()
		if err := e.srv.DB.InTenant(e.ctx, org, func(tx pgx.Tx) error {
			return tx.QueryRow(e.ctx, `SELECT coalesce(max(source),''), coalesce(max(confidence),0), count(*) FROM relationships WHERE valid_to IS NULL`).Scan(&source, &conf, &n)
		}); err != nil {
			t.Fatal(err)
		}
		return
	}
	e.ingest(org, a, "simulated", obs(1))
	e.ingest(org, b, "simulated", obs(0.5))
	if s, c, n := edge(); n != 1 || c != 1 || s != "connection:"+a {
		t.Fatalf("both see it: %s %v %d", s, c, n)
	}
	if st := e.ingest(org, a, "simulated", obs(0)); st.RelationshipsClosed != 0 {
		t.Fatalf("the second connection still sees it: %+v", st)
	}
	if s, c, n := edge(); n != 1 || c != 0.5 || s != "connection:"+b {
		t.Fatalf("only the second sees it: %s %v %d", s, c, n)
	}
	if st := e.ingest(org, b, "simulated", obs(0)); st.RelationshipsClosed != 1 {
		t.Fatalf("nobody sees it: %+v", st)
	}
	if _, _, n := edge(); n != 0 {
		t.Fatal("the relationship should have ended")
	}
	// Seen again, it starts a new period.
	if st := e.ingest(org, b, "simulated", obs(1)); st.RelationshipsCreated != 1 {
		t.Fatalf("again: %+v", st)
	}
	// A row without sources, as an older version writes it next to this one, still ends.
	if err := e.srv.DB.InTenant(e.ctx, org, func(tx pgx.Tx) error {
		_, err := tx.Exec(e.ctx, `DELETE FROM relationship_sources`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if st := e.ingest(org, b, "simulated", obs(0)); st.RelationshipsClosed != 1 {
		t.Fatalf("older row: %+v", st)
	}
}

func TestBlastRadiusFollowsAllImpactAndStaysBounded(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	org, conn := e.orgID("acme"), simConnection(e, tok, map[string]any{"discover": false})
	o := &provider.Observation{}
	ent := func(ref string) {
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "test.thing", Name: ref, ProviderRef: ref})
	}
	rel := func(a, typ, b string, conf float64) {
		o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: a, DstRef: b, Type: typ, Method: provider.MethodObservedConfig, Confidence: conf})
	}
	for _, r := range []string{"volume", "vm", "host", "service", "ingress", "caller", "monitor", "unrelated", "strong"} {
		ent(r)
	}
	rel("host", "hosts", "vm", 1)
	rel("vm", "uses", "volume", 1)
	rel("service", "routes_to", "vm", 1)
	rel("ingress", "routes_to", "service", 1)
	rel("caller", "calls", "ingress", 0.5)
	rel("monitor", "monitors", "vm", 1)
	// A weak direct edge and a stronger detour to the same entity.
	rel("strong", "depends_on", "volume", 0.3)
	rel("strong", "depends_on", "vm", 0.9)
	// Seven dense layers of 30: 30^6 paths.
	for l := range 7 {
		for i := range 30 {
			ent(fmt.Sprintf("d%d-%d", l, i))
			for j := range 30 {
				if l > 0 {
					rel(fmt.Sprintf("d%d-%d", l, i), "depends_on", fmt.Sprintf("d%d-%d", l-1, j), 1)
				}
			}
		}
	}
	e.ingest(org, conn, "simulated", o)
	radius := func(ref string) map[string]nexus.ImpactedEntity {
		out := map[string]nexus.ImpactedEntity{}
		if err := e.srv.DB.InTenant(e.ctx, org, func(tx pgx.Tx) error {
			x, err := inventory.FindByRef(e.ctx, tx, "simulated", ref)
			if err != nil {
				return err
			}
			start := time.Now()
			imp, err := nexus.BlastRadius(e.ctx, tx, x.ID, 6)
			if err != nil {
				return err
			}
			if d := time.Since(start); d > 5*time.Second {
				t.Errorf("blast radius of %s took %s", ref, d)
			}
			for _, i := range imp.Impacted {
				out[i.Name] = i
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return out
	}
	v := radius("volume")
	for name, depth := range map[string]int{"vm": 1, "service": 2, "ingress": 3, "caller": 4, "strong": 2} {
		if v[name].Depth != depth {
			t.Errorf("%s: %+v, want depth %d", name, v[name], depth)
		}
	}
	if len(v) != 5 || v["strong"].Confidence < 0.89 || v["caller"].Confidence != 0.5 {
		t.Errorf("volume reaches %v", v)
	}
	if h := radius("host"); h["vm"].Via != "hosts" || h["service"].Depth != 2 || h["volume"].ID != "" {
		t.Errorf("host reaches %v", h)
	}
	if d := radius("d0-0"); len(d) != 180 {
		t.Errorf("dense graph reaches %d, want 180", len(d))
	}
}

func TestScheduledDiscoveryAndConnectionEdit(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	id := simConnection(e, tok, nil)
	quiet := simConnection2(e, tok, "never discovered")
	conn := func(id string) map[string]any {
		return e.do("GET", acme+"/connections/"+id, tok, nil, 200)["connection"].(map[string]any)
	}
	e.drive(func() bool { return conn(id)["status"] == "connected" })
	startDue := func(want int) {
		t.Helper()
		if n, err := e.srv.Discovery.StartDue(e.ctx, slog.New(slog.DiscardHandler)); err != nil || n != want {
			t.Fatalf("started %d (%v), want %d", n, err, want)
		}
	}
	startDue(0)
	first := conn(id)["last_discovery_at"]
	time.Sleep(1100 * time.Millisecond) // the timestamp has whole seconds
	execSQL(e, `UPDATE connections SET next_discovery_at=now()-interval '1 second' WHERE id=$1`, id)
	startDue(1)
	startDue(0) // it waits for its next turn
	e.drive(func() bool { c := conn(id); return c["status"] == "connected" && c["last_discovery_at"] != first })
	if conn(quiet)["status"] != "new" {
		t.Fatal("a connection nobody discovered must not start by itself")
	}
	patch := func(body map[string]any, want int) {
		t.Helper()
		e.do("PATCH", acme+"/connections/"+id, tok, body, want)
	}
	patch(map[string]any{"discover_every_minutes": 1}, 400)
	patch(map[string]any{"config": map[string]any{"scenario": "no-such-scenario", "password": "x"}}, 400)
	patch(map[string]any{"secret_ref": "env:PATH"}, 400)
	e.do("POST", acme+"/secrets", tok, map[string]any{"name": "rotated", "value": "v2"}, 201)
	patch(map[string]any{"secret_ref": "local:rotated", "discover_every_minutes": 0}, 200)
	if c := conn(id); c["has_secret"] != true || c["discover_every_minutes"] != float64(0) || c["next_discovery_at"] != nil {
		t.Fatalf("edited: %v", c)
	}
	execSQL(e, `UPDATE connections SET next_discovery_at=now()-interval '1 second' WHERE id=$1`, id)
	startDue(0) // switched off
	if strings.Contains(toJSON(e.do("GET", acme+"/audit", tok, nil, 200)), "local:rotated") {
		t.Fatal("the audit log must not show the reference")
	}
}

func simConnection2(e *env, tok, name string) string {
	return e.do("POST", acme+"/connections", tok, map[string]any{"name": name, "provider": "simulated"}, 201)["connection"].(map[string]any)["id"].(string)
}

// The configured database is always read, and databases left out are reported as not read.
func TestPostgresDiscoveryNamesWhatItLeftOut(t *testing.T) {
	e := setup(t)
	prepareTarget(t)
	_ = e
	host, user, pass, dbname := targetDSN()
	p := postgres.New()
	p.MaxDatabases = 1
	obs, err := p.Discover(context.Background(), provider.Connection{ID: "x", Secret: pass,
		Config: map[string]any{"host": host, "user": user, "database": dbname, "sslmode": "disable", "discover_all_databases": true}})
	if err != nil {
		t.Fatal(err)
	}
	ref := func(typ, name string) string {
		for _, x := range obs.Entities {
			if x.Type == typ && x.Name == name {
				return x.ProviderRef
			}
		}
		t.Fatalf("%s %s not found", typ, name)
		return ""
	}
	mine, other := ref("postgres.table", "shop.orders"), ref("postgres.database", "postgres")
	unread := func(r string) bool {
		return slices.ContainsFunc(obs.Unread, func(s provider.Scope) bool { return s.Covers("postgres.table", r) })
	}
	if unread(mine) || !unread(other+"/schema/public/rel/t") || unread(other) {
		t.Fatalf("unread: %v", obs.Unread)
	}
}
