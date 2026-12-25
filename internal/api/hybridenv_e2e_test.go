package api_test

import (
	"context"
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5"
)

// TestCustomAndHybridEnvironments covers custom architecture (CAP-ENV-008) and hybrid
// membership (CAP-ENV-009). A composition is validated, signed as a blueprint version and
// installed on a real PostgreSQL; teardown drops what it created. Hybrid members record
// observed, imported, customer-managed and external parts; changes to a customer-managed
// resource are refused by policy.
func TestCustomAndHybridEnvironments(t *testing.T) {
	e := setup(t)
	prepareTarget(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	m := func(v any) map[string]any { return v.(map[string]any) }
	host, user, pass, dbname := targetDSN()
	ref := e.do("POST", o+"/secrets", tok, map[string]any{"name": "pg-ca", "value": pass}, 201)["ref"].(string)
	conn := m(e.do("POST", o+"/connections", tok, map[string]any{"name": "ca-db", "provider": "postgresql", "secret_ref": ref,
		"config": map[string]any{"host": host, "user": user, "database": dbname, "sslmode": "disable"}}, 201)["connection"])["id"].(string)
	e.do("POST", o+"/members", tok, map[string]any{"email": "dev@example.test", "display_name": "dev", "role": "developer", "password": "long-enough-password"}, 201)
	dev := e.login("dev@example.test", "long-enough-password")

	arch := map[string]any{
		"inputs":   []map[string]any{{"name": "team", "type": "string", "default": "ca"}},
		"bindings": []map[string]any{{"name": "db", "provider": "postgresql"}},
		"resources": []map[string]any{
			{"id": "landing", "binding": "db", "operation": "postgres.create_schema",
				"params":   map[string]any{"database": dbname, "schema": "cust_${inputs.team}_${env.short_id}"},
				"teardown": map[string]any{"operation": "postgres.drop_schema", "params": map[string]any{"database": dbname, "schema": "cust_${inputs.team}_${env.short_id}", "cascade": true}}},
		},
	}
	req := map[string]any{"name": "custom-one", "type": "development", "ttl_hours": 4, "architecture": arch, "bindings": map[string]any{"db": conn}}
	// Validated like any blueprint; composing one needs blueprint rights.
	e.do("POST", o+"/environments/custom", dev, req, 403)
	e.do("POST", o+"/environments/custom", tok, merge(req, map[string]any{"architecture": map[string]any{"bindings": arch["bindings"], "resources": []any{}}}), 400)
	bad := []map[string]any{{"id": "x", "binding": "db", "operation": "postgres.no_such_op", "params": map[string]any{}}}
	e.do("POST", o+"/environments/custom", tok, merge(req, map[string]any{"architecture": merge(arch, map[string]any{"resources": bad})}), 400)
	e.do("POST", o+"/environments/custom", tok, merge(req, map[string]any{"type": "nope"}), 400)

	out := e.do("POST", o+"/environments/custom", tok, req, 201)
	bp, env := m(out["blueprint"]), m(out["environment"])
	if bp["name"] != "custom-custom-one" || bp["status"] != "published" || bp["version"] != "1.0.0" {
		t.Fatalf("blueprint: %v", bp)
	}
	id := env["id"].(string)
	get := func() map[string]any { return e.do("GET", o+"/environments/"+id, tok, nil, 200) }
	e.drive(func() bool { s := get()["status"]; return s == "ready" || s == "failed" })
	if g := get(); g["status"] != "ready" {
		t.Fatalf("custom environment: %v", g)
	}
	pg, err := pgx.Connect(context.Background(), fmt.Sprintf("postgres://%s:%s@%s:5432/%s?sslmode=disable", user, pass, host, dbname))
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close(context.Background())
	count := func() int {
		var n int
		if err := pg.QueryRow(context.Background(), `SELECT count(*) FROM pg_namespace WHERE nspname LIKE 'cust_ca_%'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := count(); n != 1 {
		t.Fatalf("schema created: %d", n)
	}

	// Hybrid members on the same environment.
	sim := m(e.do("POST", o+"/connections", tok, map[string]any{"name": "ca-sim", "provider": "simulated", "discover": true}, 201)["connection"])["id"].(string)
	var payments, catalog string
	e.drive(func() bool {
		for _, it := range e.do("GET", o+"/entities?type=k8s.deployment", tok, nil, 200)["items"].([]any) {
			en := m(it)
			switch en["name"] {
			case "payments":
				payments = en["id"].(string)
			case "catalog":
				catalog = en["id"].(string)
			}
		}
		return payments != "" && catalog != ""
	})
	mo := e.do("POST", o+"/environments/"+id+"/members", tok, map[string]any{"mode": "observed", "entity_id": payments}, 201)
	if mo["name"] != "payments" || mo["stale"] != false || mo["management_mode"] != "observed" {
		t.Fatalf("observed: %v", mo)
	}
	e.do("POST", o+"/environments/"+id+"/members", tok, map[string]any{"mode": "observed", "entity_id": payments}, 409)
	e.do("POST", o+"/environments/"+id+"/members", tok, map[string]any{"mode": "customer_managed", "entity_id": catalog}, 400) // owner required
	e.do("POST", o+"/environments/"+id+"/members", dev, map[string]any{"mode": "customer_managed", "entity_id": catalog, "owner": "acme-retail-ops"}, 403)
	cm := e.do("POST", o+"/environments/"+id+"/members", tok, map[string]any{"mode": "customer_managed", "entity_id": catalog, "owner": "acme-retail-ops"}, 201)
	if cm["management_mode"] != "external" {
		t.Fatalf("customer managed: %v", cm)
	}
	e.do("POST", o+"/environments/"+id+"/members", tok, map[string]any{"mode": "external", "endpoint": "ftp://x"}, 400)
	e.do("POST", o+"/environments/"+id+"/members", tok, map[string]any{"mode": "external", "endpoint": "https://user:pw@pay.example.test", "name": "x"}, 400)
	ext := e.do("POST", o+"/environments/"+id+"/members", tok, map[string]any{"mode": "external", "endpoint": "https://pay.example.test/v1", "name": "Payment gateway"}, 201)
	if ext["endpoint"] != "https://pay.example.test/v1" {
		t.Fatalf("external: %v", ext)
	}
	if items := e.do("GET", o+"/environments/"+id+"/members", dev, nil, 200)["items"].([]any); len(items) != 3 {
		t.Fatalf("members: %v", items)
	}

	// A change to the customer-managed resource is refused; the observed one still changes.
	ch := e.do("POST", o+"/changes", tok, map[string]any{"connection_id": sim, "operation": "simulated.scale_deployment", "environment": "development",
		"title": "scale catalog", "params": map[string]any{"deployment": "catalog", "replicas": 3}}, 201)
	done := e.waitTerminal(tok, "acme", ch["id"].(string))
	if done["status"] != "policy_denied" {
		t.Fatalf("customer-managed change: %v", done["status"])
	}
	ch2 := e.do("POST", o+"/changes", tok, map[string]any{"connection_id": sim, "operation": "simulated.scale_deployment", "environment": "development",
		"title": "scale payments", "params": map[string]any{"deployment": "payments", "replicas": 3}}, 201)
	if d := e.waitTerminal(tok, "acme", ch2["id"].(string)); d["status"] != "succeeded" {
		t.Fatalf("observed change: %v", d["status"])
	}

	e.do("DELETE", o+"/environments/"+id+"/members/"+ext["id"].(string), tok, nil, 204)
	e.do("DELETE", o+"/environments/"+id+"/members/"+ext["id"].(string), tok, nil, 404)

	// Teardown removes what the composition created and leaves members alone.
	e.do("POST", o+"/environments/"+id+"/teardown", tok, map[string]any{"reason": "done"}, 200)
	e.drive(func() bool { s := get()["status"]; return s == "torn_down" || s == "teardown_failed" })
	if g := get(); g["status"] != "torn_down" || count() != 0 {
		t.Fatalf("teardown: %v %d", g["status"], count())
	}
	e.do("POST", o+"/environments/"+id+"/members", tok, map[string]any{"mode": "observed", "entity_id": catalog}, 409)
	// A second composition with the same name gets the next version.
	again := e.do("POST", o+"/environments/custom", tok, merge(req, map[string]any{"name": "custom-one"}), 201)
	if m(again["blueprint"])["version"] != "1.0.1" {
		t.Fatalf("second version: %v", m(again["blueprint"])["version"])
	}
}
