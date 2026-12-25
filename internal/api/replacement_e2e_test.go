package api_test

import (
	"context"
	"testing"
)

// TestProviderReplacement covers CAP-MIG-034: everything that will act on an old connection
// moves to its replacement after a second person's approval; a replacement whose provider
// does not declare the operations in use is blocked; rollback restores the old references;
// after the final cutover an environment's teardown runs on the new connection against a real
// PostgreSQL.
func TestProviderReplacement(t *testing.T) {
	e := setup(t)
	prepareTarget(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	m := func(v any) map[string]any { return v.(map[string]any) }
	host, user, pass, dbname := targetDSN()
	ref := e.do("POST", o+"/secrets", tok, map[string]any{"name": "pg-rp", "value": pass}, 201)["ref"].(string)
	pgconn := func(name string) string {
		return m(e.do("POST", o+"/connections", tok, map[string]any{"name": name, "provider": "postgresql", "secret_ref": ref,
			"config": map[string]any{"host": host, "user": user, "database": dbname, "sslmode": "disable"}}, 201)["connection"])["id"].(string)
	}
	oldc, newc := pgconn("pg-old"), pgconn("pg-new")
	sim := m(e.do("POST", o+"/connections", tok, map[string]any{"name": "rp-sim", "provider": "simulated"}, 201)["connection"])["id"].(string)
	e.do("POST", o+"/members", tok, map[string]any{"email": "ann@example.test", "display_name": "ann", "role": "approver", "password": "long-enough-password"}, 201)
	ann := e.login("ann@example.test", "long-enough-password")

	// Dependents on the old connection: an environment, a self-service action, a backup policy.
	arch := map[string]any{
		"bindings": []map[string]any{{"name": "db", "provider": "postgresql"}},
		"resources": []map[string]any{{"id": "landing", "binding": "db", "operation": "postgres.create_schema",
			"params":   map[string]any{"database": dbname, "schema": "rp_${env.short_id}"},
			"teardown": map[string]any{"operation": "postgres.drop_schema", "params": map[string]any{"database": dbname, "schema": "rp_${env.short_id}", "cascade": true}}}},
	}
	envID := m(e.do("POST", o+"/environments/custom", tok, map[string]any{"name": "rp-env", "type": "development", "ttl_hours": 4, "architecture": arch,
		"bindings": map[string]any{"db": oldc}}, 201)["environment"])["id"].(string)
	getEnv := func() map[string]any { return e.do("GET", o+"/environments/"+envID, tok, nil, 200) }
	e.drive(func() bool { s := getEnv()["status"]; return s == "ready" || s == "failed" })
	e.do("PUT", o+"/self-service/actions/rp-schema", tok, map[string]any{"title": "Schema", "kind": "change", "allowed_roles": []string{"developer"},
		"fields":   []map[string]any{{"name": "schema", "type": "string", "required": true, "pattern": "[a-z][a-z0-9_]{2,30}"}},
		"template": map[string]any{"connection_id": oldc, "operation": "postgres.create_schema", "environment": "development", "params": map[string]any{"database": dbname, "schema": "${inputs.schema}"}}}, 200)
	e.do("POST", o+"/backup-policies", tok, map[string]any{"name": "rp-nightly", "connection_id": oldc, "schemas": []string{"public"}}, 201)

	// Across providers: blocked, and approval is refused.
	bad := e.do("POST", o+"/provider-replacements", tok, map[string]any{"name": "to-sim", "from_connection_id": oldc, "to_connection_id": sim, "reason": "try simulated"}, 201)
	plan := m(bad["plan"])
	if plan["compatible"] != false || len(plan["blockers"].([]any)) != 3 || len(plan["dependents"].([]any)) != 4 {
		t.Fatalf("cross-provider plan: %v", plan)
	}
	e.do("POST", o+"/provider-replacements/"+bad["id"].(string)+"/approve", ann, nil, 409)
	e.do("POST", o+"/provider-replacements", tok, map[string]any{"name": "self", "from_connection_id": oldc, "to_connection_id": oldc, "reason": "same one"}, 400)

	rp := e.do("POST", o+"/provider-replacements", tok, map[string]any{"name": "pg-move", "from_connection_id": oldc, "to_connection_id": newc, "reason": "server refresh"}, 201)
	if m(rp["plan"])["compatible"] != true {
		t.Fatalf("plan: %v", rp["plan"])
	}
	id := rp["id"].(string)
	e.do("POST", o+"/provider-replacements/"+id+"/apply", tok, nil, 409)   // not approved
	e.do("POST", o+"/provider-replacements/"+id+"/approve", tok, nil, 403) // the planner cannot approve
	e.do("POST", o+"/provider-replacements/"+id+"/approve", ann, nil, 200)
	ap := e.do("POST", o+"/provider-replacements/"+id+"/apply", tok, nil, 200)
	if ap["status"] != "applied" || ap["rewritten"] != float64(4) {
		t.Fatalf("applied: %v", ap)
	}
	count := func(conn string) int {
		var n int
		if err := e.srv.DB.Pool.QueryRow(context.Background(), `SELECT
			(SELECT count(*) FROM environment_resources WHERE connection_id=$1) +
			(SELECT count(*) FROM environments WHERE bindings->>'db'=$1::text) +
			(SELECT count(*) FROM selfservice_actions WHERE template->>'connection_id'=$1::text) +
			(SELECT count(*) FROM backup_policies WHERE connection_id=$1)`, conn).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if count(newc) != 4 || count(oldc) != 0 {
		t.Fatalf("after apply: new %d old %d", count(newc), count(oldc))
	}
	rb := e.do("POST", o+"/provider-replacements/"+id+"/rollback", tok, nil, 200)
	if rb["skipped"] != float64(0) || count(oldc) != 4 || count(newc) != 0 {
		t.Fatalf("rollback: %v new %d old %d", rb, count(newc), count(oldc))
	}
	e.do("POST", o+"/provider-replacements/"+id+"/rollback", tok, nil, 409)

	// Final cutover; teardown then runs on the new connection.
	id2 := e.do("POST", o+"/provider-replacements", tok, map[string]any{"name": "pg-move-2", "from_connection_id": oldc, "to_connection_id": newc, "reason": "server refresh, again"}, 201)["id"].(string)
	e.do("POST", o+"/provider-replacements/"+id2+"/approve", ann, nil, 200)
	e.do("POST", o+"/provider-replacements/"+id2+"/apply", tok, nil, 200)
	e.do("POST", o+"/environments/"+envID+"/teardown", tok, map[string]any{"reason": "done"}, 200)
	e.drive(func() bool { s := getEnv()["status"]; return s == "torn_down" || s == "teardown_failed" })
	if s := getEnv()["status"]; s != "torn_down" {
		t.Fatalf("teardown: %v", s)
	}
	var tdConn string
	if err := e.srv.DB.Pool.QueryRow(context.Background(), `SELECT connection_id::text FROM change_requests WHERE origin='environment_teardown' ORDER BY created_at DESC LIMIT 1`).Scan(&tdConn); err != nil || tdConn != newc {
		t.Fatalf("teardown connection %s, want %s (%v)", tdConn, newc, err)
	}
	if n := len(e.do("GET", o+"/provider-replacements", tok, nil, 200)["items"].([]any)); n != 3 {
		t.Fatalf("list: %d", n)
	}
}
