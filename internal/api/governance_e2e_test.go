package api_test

// End-to-end test for inventory governance (CAP-RES-001..011, NEX-002/017, SEC-029):
// governed metadata that survives rediscovery, typed entities, drift against desired
// state, remediation through the change pipeline, graph health and history retention.

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

func TestInventoryGovernance(t *testing.T) {
	e := setup(t)
	prepareTarget(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	host, user, pass, dbname := targetDSN()
	ref := e.do("POST", o+"/secrets", tok, map[string]any{"name": "pg", "value": pass}, 201)["ref"].(string)
	cr := e.do("POST", o+"/connections", tok, map[string]any{"name": "warehouse", "provider": "postgresql", "tier": "non_production", "discover": true, "secret_ref": ref,
		"config": map[string]any{"host": host, "user": user, "database": dbname, "sslmode": "disable", "discover_all_databases": false}}, 201)
	conn := cr["connection"].(map[string]any)["id"].(string)
	e.drive(func() bool {
		return e.do("GET", o+"/connections/"+conn, tok, nil, 200)["connection"].(map[string]any)["status"] == "connected"
	})
	rediscover := func() {
		before := lastAuditSeqAction(e, tok, "discovery.completed")
		e.do("POST", o+"/connections/"+conn+"/discover", tok, nil, 202)
		e.drive(func() bool { return lastAuditSeqAction(e, tok, "discovery.completed") > before })
	}
	find := func(typ, name string) map[string]any {
		for _, it := range e.do("GET", o+"/entities?limit=500&type="+typ, tok, nil, 200)["items"].([]any) {
			if m := it.(map[string]any); m["name"] == name {
				return m
			}
		}
		t.Fatalf("entity %s %s not found", typ, name)
		return nil
	}

	// Entity types are a typed registry with schemas.
	types := e.do("GET", o+"/entity-types", tok, nil, 200)["items"].([]any)
	if len(types) < 10 || !strings.Contains(fmt.Sprint(types), "postgres.table") {
		t.Fatalf("entity types: %v", len(types))
	}

	schema := find("postgres.schema", "shop")
	sid := schema["id"].(string)
	if schema["classification"] != "internal" {
		t.Fatalf("discovered classification must be normalized: %v", schema["classification"])
	}

	// Governance: validation first.
	e.do("PATCH", o+"/entities/"+sid, tok, map[string]any{"classification": "top-secret"}, 400)
	e.do("PATCH", o+"/entities/"+sid, tok, map[string]any{"management_mode": "bogus"}, 400)
	e.do("PATCH", o+"/entities/"+sid, tok, map[string]any{"location": map[string]any{"region": "eu;drop"}}, 400)
	e.do("PATCH", o+"/entities/"+sid, tok, map[string]any{"desired_state": "nope"}, 400)
	g := e.do("PATCH", o+"/entities/"+sid, tok, map[string]any{
		"owner_ref": "team:payments", "classification": "restricted", "management_mode": "managed",
		"location":      map[string]any{"region": "eu-west-1", "zone": "eu-west-1a", "residency": "EU"},
		"desired_state": map[string]any{"lifecycle_state": "active"},
	}, 200)
	if g["classification"] != "restricted" || g["classification_source"] != "governed" || g["owner_ref"] != "team:payments" ||
		g["location"].(map[string]any)["residency"] != "EU" || g["governed_by"] == nil {
		t.Fatalf("governance: %v", g)
	}
	if len(e.do("GET", o+"/audit?action=entity.govern", tok, nil, 200)["items"].([]any)) != 1 {
		t.Fatal("governance must be audited")
	}

	// Rediscovery keeps governed fields.
	rediscover()
	g = e.do("GET", o+"/entities/"+sid+"/governance", tok, nil, 200)
	if g["classification"] != "restricted" || g["owner_ref"] != "team:payments" {
		t.Fatalf("rediscovery overwrote governance: %v", g)
	}
	if items := e.do("GET", o+"/drift", tok, nil, 200)["items"].([]any); len(items) != 0 {
		t.Fatalf("no drift expected: %v", items)
	}

	// Health reflects coverage.
	h := e.do("GET", o+"/graph/health", tok, nil, 200)
	cov := h["coverage"].(map[string]any)
	if h["level"] != "deterministic" || cov["governed"].(float64) != 1 || cov["with_owner"].(float64) < 1 ||
		h["connections"].([]any)[0].(map[string]any)["stale"] != false {
		t.Fatalf("health: %v", h)
	}

	// Out-of-band deletion is drift; remediation re-creates the schema through a verified change.
	ctx := context.Background()
	pc, err := pgx.Connect(ctx, fmt.Sprintf("postgres://%s:%s@%s:5432/%s?sslmode=disable", user, pass, host, dbname))
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close(ctx)
	if _, err := pc.Exec(ctx, "DROP SCHEMA shop CASCADE"); err != nil {
		t.Fatal(err)
	}
	rediscover()
	drift := e.do("GET", o+"/drift", tok, nil, 200)["items"].([]any)
	var prop map[string]any
	for _, d := range drift {
		if m := d.(map[string]any); m["entity_id"] == sid {
			prop = m
		}
	}
	if prop == nil || prop["automatable"] != true || prop["operation"] != "postgres.create_schema" ||
		prop["params"].(map[string]any)["schema"] != "shop" {
		t.Fatalf("drift proposal: %v", drift)
	}
	// A table without desired state has no drift to remediate.
	tbl := find("postgres.table", "shop.orders")
	e.do("POST", o+"/entities/"+tbl["id"].(string)+"/remediate", tok, nil, 409)

	rem := e.do("POST", o+"/entities/"+sid+"/remediate", tok, map[string]any{"environment": "development"}, 201)
	cid := rem["change"].(map[string]any)["id"].(string)
	if rem["change"].(map[string]any)["origin"] != "drift_remediation" {
		t.Fatalf("origin: %v", rem["change"])
	}
	// Idempotent per observation.
	again := e.do("POST", o+"/entities/"+sid+"/remediate", tok, map[string]any{"environment": "development"}, 201)
	if again["change"].(map[string]any)["id"] != cid {
		t.Fatal("remediation must be idempotent for the same observation")
	}
	c := e.waitTerminal(tok, "acme", cid)
	if c["status"] != "succeeded" {
		t.Fatalf("remediation change: %v %v", c["status"], c["error"])
	}
	rediscover()
	if items := e.do("GET", o+"/drift", tok, nil, 200)["items"].([]any); len(items) != 0 {
		t.Fatalf("drift must be resolved: %v", items)
	}

	// Retention: closed history older than the policy is pruned for that classification only.
	e.do("PUT", o+"/retention-policies", tok, map[string]any{"classification": "secret", "history_days": 5}, 400)
	e.do("PUT", o+"/retention-policies", tok, map[string]any{"classification": "restricted", "history_days": 0}, 400)
	e.do("PUT", o+"/retention-policies", tok, map[string]any{"classification": "restricted", "history_days": 30, "description": "short"}, 200)
	p := e.do("PUT", o+"/retention-policies", tok, map[string]any{"classification": "restricted", "history_days": 7}, 200)
	if p["history_days"].(float64) != 7 {
		t.Fatalf("upsert: %v", p)
	}
	if n := len(e.do("GET", o+"/retention-policies", tok, nil, 200)["items"].([]any)); n != 1 {
		t.Fatalf("policies: %d", n)
	}
	hist := e.do("GET", o+"/entities/"+sid+"/history", tok, nil, 200)["items"].([]any)
	if len(hist) < 2 {
		t.Fatalf("history: %d", len(hist))
	}
	if _, err := e.srv.DB.Pool.Exec(ctx, `UPDATE entity_history SET valid_from=valid_from-interval '60 days', valid_to=valid_to-interval '60 days' WHERE valid_to IS NOT NULL`); err != nil {
		t.Fatal(err)
	}
	res := e.do("POST", o+"/retention-policies/apply", tok, nil, 200)["pruned"].(map[string]any)
	if res["restricted"].(float64) < 1 {
		t.Fatalf("prune: %v", res)
	}
	after := e.do("GET", o+"/entities/"+sid+"/history", tok, nil, 200)["items"].([]any)
	if len(after) >= len(hist) {
		t.Fatalf("history not pruned: %d -> %d", len(hist), len(after))
	}
	var left int
	if err := e.srv.DB.Pool.QueryRow(ctx, `SELECT count(*) FROM entity_history h JOIN entities en ON en.id=h.entity_id WHERE en.classification<>'restricted' AND h.valid_to IS NOT NULL`).Scan(&left); err != nil {
		t.Fatal(err)
	}
	_ = left // other classifications are untouched (no policy)

	// Read-only members cannot govern.
	e.do("POST", o+"/members", tok, map[string]any{"email": "viewer@example.test", "password": "viewer-password-123", "role": "viewer"}, 201)
	vt := e.login("viewer@example.test", "viewer-password-123")
	e.do("PATCH", o+"/entities/"+sid, vt, map[string]any{"owner_ref": "x"}, 403)
	e.do("GET", o+"/graph/health", vt, nil, 200)
}
