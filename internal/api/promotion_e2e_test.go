package api_test

// End-to-end tests for environment promotion (deny-by-default rules, pinned blueprint digest),
// production-data isolation, and orphan detection against a real PostgreSQL.

import (
	"context"
	"fmt"
	"io/fs"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/blueprints/examples"
)

func execTarget(t *testing.T, sql string) {
	t.Helper()
	host, user, pass, dbname := targetDSN()
	ctx := context.Background()
	c, err := pgx.Connect(ctx, fmt.Sprintf("postgres://%s:%s@%s:5432/%s?sslmode=disable", user, pass, host, dbname))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(ctx)
	if _, err := c.Exec(ctx, sql); err != nil {
		t.Fatal(err)
	}
}

func TestEnvironmentPromotionIsolationOrphans(t *testing.T) {
	e := setup(t)
	prepareTarget(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	host, user, pass, dbname := targetDSN()
	ref := e.do("POST", o+"/secrets", tok, map[string]any{"name": "pg", "value": pass}, 201)["ref"].(string)
	conn := func(name, tier string) string {
		cr := e.do("POST", o+"/connections", tok, map[string]any{"name": name, "provider": "postgresql", "tier": tier, "discover": true, "secret_ref": ref,
			"config": map[string]any{"host": host, "user": user, "database": dbname, "sslmode": "disable", "discover_all_databases": false}}, 201)
		id := cr["connection"].(map[string]any)["id"].(string)
		if cr["connection"].(map[string]any)["tier"] != tier {
			t.Fatalf("tier not stored: %v", cr["connection"])
		}
		e.drive(func() bool {
			return e.do("GET", o+"/connections/"+id, tok, nil, 200)["connection"].(map[string]any)["status"] == "connected"
		})
		return id
	}
	e.do("POST", o+"/connections", tok, map[string]any{"name": "x", "provider": "postgresql", "tier": "galactic"}, 400)
	devConn := conn("warehouse-dev", "non_production")
	prodConn := conn("warehouse-prod", "production")

	src, _ := fs.ReadFile(examples.FS, "analytics-sandbox.yaml")
	spec := strings.Replace(string(src), "environment_types: [development, test, sandbox, preview]", "environment_types: [test, staging, production]", 1)
	spec = strings.Replace(spec, "name: analytics-sandbox", "name: analytics-pipeline", 1)
	bp := e.do("POST", o+"/blueprints", tok, map[string]any{"source": spec}, 201)["id"].(string)
	e.do("POST", o+"/blueprints/"+bp+"/publish", tok, nil, 200)
	install := func(name, typ, connID string, want int) map[string]any {
		return e.do("POST", o+"/environments", tok, map[string]any{"name": name, "type": typ, "blueprint_id": bp,
			"inputs": map[string]any{"database": dbname}, "bindings": map[string]any{"warehouse": connID}, "ttl_hours": 24}, want)
	}

	// Isolation: lower environments cannot bind production-tier connections; production can.
	r := install("leak", "test", prodConn, 400)
	if !strings.Contains(fmt.Sprint(r), "production-tier") {
		t.Fatalf("expected production-tier refusal: %v", r)
	}

	src1 := install("svc-test", "test", devConn, 201)["id"].(string)
	getEnv := func(id string) map[string]any { return e.do("GET", o+"/environments/"+id, tok, nil, 200) }
	e.drive(func() bool { return getEnv(src1)["status"] == "ready" })
	if getEnv(src1)["ready_at"] == nil {
		t.Fatal("ready_at must be recorded")
	}

	// Promotion is deny-by-default and rules are admin-only.
	promote := func(body map[string]any, want int) map[string]any {
		return e.do("POST", o+"/environments/"+src1+"/promote", tok, body, want)
	}
	promote(map[string]any{"name": "svc-staging", "type": "staging"}, 403)
	e.do("POST", o+"/members", tok, map[string]any{"email": "dev2@example.test", "display_name": "Dev", "role": "developer", "password": "dev-long-password"}, 201)
	dtok := e.login("dev2@example.test", "dev-long-password")
	e.do("POST", o+"/promotion-rules", dtok, map[string]any{"from_type": "test", "to_type": "staging"}, 403)
	e.do("POST", o+"/promotion-rules", tok, map[string]any{"from_type": "test", "to_type": "test"}, 400)
	rule := e.do("POST", o+"/promotion-rules", tok, map[string]any{"from_type": "test", "to_type": "staging", "require_same_inputs": true, "description": "QA sign-off"}, 201)
	e.do("POST", o+"/promotion-rules", tok, map[string]any{"from_type": "test", "to_type": "staging"}, 409)
	e.do("POST", o+"/promotion-rules", tok, map[string]any{"from_type": "staging", "to_type": "production", "min_ready_minutes": 60}, 201)

	promote(map[string]any{"name": "svc-staging", "type": "staging", "inputs": map[string]any{"team": "other"}}, 400)
	r = promote(map[string]any{"name": "svc-staging", "type": "staging", "bindings": map[string]any{"warehouse": prodConn}}, 400)
	if !strings.Contains(fmt.Sprint(r), "production-tier") {
		t.Fatalf("promotion must keep isolation: %v", r)
	}
	stg := promote(map[string]any{"name": "svc-staging", "type": "staging", "ttl_hours": 12}, 201)
	stgID := stg["id"].(string)
	if stg["promoted_from"] != src1 || stg["blueprint_digest"] != getEnv(src1)["blueprint_digest"] || stg["type"] != "staging" {
		t.Fatalf("promotion must pin the same signed blueprint and record lineage: %v", stg)
	}
	e.drive(func() bool { return getEnv(stgID)["status"] == "ready" })
	// staging → production requires 60 minutes of readiness first.
	r = e.do("POST", o+"/environments/"+stgID+"/promote", tok, map[string]any{"name": "svc-prod", "type": "production", "bindings": map[string]any{"warehouse": prodConn}, "ttl_hours": 24}, 409)
	if !strings.Contains(fmt.Sprint(r), "60 minutes") {
		t.Fatalf("expected readiness window: %v", r)
	}
	rules := e.do("GET", o+"/promotion-rules", tok, nil, 200)["items"].([]any)
	if len(rules) != 2 {
		t.Fatalf("expected 2 rules: %v", rules)
	}
	e.do("DELETE", o+"/promotion-rules/"+rule["id"].(string), tok, nil, 204)
	promote(map[string]any{"name": "svc-staging-2", "type": "staging"}, 403)

	// Orphans: a resource without a teardown step is retained on teardown.
	noTd := strings.Replace(spec, "version: 1.0.0", "version: 1.1.0", 1)
	i := strings.LastIndex(noTd, "    teardown:")
	noTd = noTd[:i]
	bp2 := e.do("POST", o+"/blueprints", tok, map[string]any{"source": noTd}, 201)["id"].(string)
	e.do("POST", o+"/blueprints/"+bp2+"/publish", tok, nil, 200)
	keep := e.do("POST", o+"/environments", tok, map[string]any{"name": "svc-keep", "type": "test", "blueprint_id": bp2,
		"inputs": map[string]any{"database": dbname}, "bindings": map[string]any{"warehouse": devConn}, "ttl_hours": 24}, 201)["id"].(string)
	e.drive(func() bool { return getEnv(keep)["status"] == "ready" })
	e.do("POST", o+"/environments/"+keep+"/teardown", tok, nil, 200)
	e.drive(func() bool { return getEnv(keep)["status"] == "torn_down" })
	rs := resources(getEnv(keep))
	if rs["mart"]["status"] != "retained" || rs["raw"]["status"] != "torn_down" {
		t.Fatalf("mart has no teardown and must be retained, raw removed: %v", rs)
	}
	rawSchema := rs["raw"]["params"].(map[string]any)["schema"].(string)

	// Someone re-creates the removed schema by hand; discovery sees it again.
	execTarget(t, "CREATE SCHEMA "+rawSchema)
	before := lastAuditSeqAction(e, tok, "discovery.completed")
	e.do("POST", o+"/connections/"+devConn+"/discover", tok, nil, 202)
	e.drive(func() bool { return lastAuditSeqAction(e, tok, "discovery.completed") > before })

	// An environment whose TTL passed long ago without teardown.
	orgID := mustOrgID(e, tok, "acme")
	if err := e.srv.DB.InTenant(e.ctx, orgID, func(tx pgx.Tx) error {
		_, err := tx.Exec(e.ctx, `UPDATE environments SET expires_at=now() - interval '1 hour' WHERE id=$1`, src1)
		return err
	}); err != nil {
		t.Fatal(err)
	}

	orph := e.do("GET", o+"/environment-orphans", tok, nil, 200)["items"].([]any)
	kinds := map[string]string{}
	for _, it := range orph {
		m := it.(map[string]any)
		kinds[m["kind"].(string)] = fmt.Sprint(m["environment_name"], "/", m["resource_id"])
	}
	if kinds["retained"] != "svc-keep/mart" || kinds["still_observed"] != "svc-keep/raw" || !strings.HasPrefix(kinds["expired"], "svc-test") {
		t.Fatalf("orphan detection: %v", orph)
	}
	execTarget(t, "DROP SCHEMA IF EXISTS "+rawSchema+" CASCADE")
}
