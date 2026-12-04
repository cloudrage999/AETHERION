package api_test

// End-to-end tests of Phase 4 against a real PostgreSQL: blueprint registry → validation →
// Ed25519 signing → provenance-checked install → provisioning through the change pipeline (in
// dependency order) → TTL reconciler → verified teardown in reverse order → evidence.

import (
	"context"
	"fmt"
	"io/fs"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/blueprints/examples"
)

func schemaExists(t *testing.T, name string) bool {
	t.Helper()
	host, user, pass, dbname := targetDSN()
	ctx := context.Background()
	c, err := pgx.Connect(ctx, fmt.Sprintf("postgres://%s:%s@%s:5432/%s?sslmode=disable", user, pass, host, dbname))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(ctx)
	var ok bool
	if err := c.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_namespace WHERE nspname=$1)`, name).Scan(&ok); err != nil {
		t.Fatal(err)
	}
	return ok
}

func resources(env map[string]any) map[string]map[string]any {
	out := map[string]map[string]any{}
	for _, r := range env["resources"].([]any) {
		m := r.(map[string]any)
		out[m["resource_id"].(string)] = m
	}
	return out
}

func TestBlueprintEnvironmentLifecycle(t *testing.T) {
	e := setup(t)
	prepareTarget(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"

	host, user, pass, dbname := targetDSN()
	ref := e.do("POST", o+"/secrets", tok, map[string]any{"name": "pg-target", "value": pass}, 201)["ref"].(string)
	cr := e.do("POST", o+"/connections", tok, map[string]any{"name": "warehouse", "provider": "postgresql", "discover": true,
		"secret_ref": ref, "config": map[string]any{"host": host, "user": user, "database": dbname, "sslmode": "disable", "discover_all_databases": false}}, 201)
	connID := cr["connection"].(map[string]any)["id"].(string)
	e.drive(func() bool {
		return e.do("GET", o+"/connections/"+connID, tok, nil, 200)["connection"].(map[string]any)["status"] == "connected"
	})
	simID := e.do("POST", o+"/connections", tok, map[string]any{"name": "sim", "provider": "simulated"}, 201)["connection"].(map[string]any)["id"].(string)

	src, err := fs.ReadFile(examples.FS, "analytics-sandbox.yaml")
	if err != nil {
		t.Fatal(err)
	}

	// Validation reports every problem with a path, without saving anything.
	bad := strings.Replace(string(src), "operation: postgres.create_schema", "operation: postgres.make_magic", 1)
	v := e.do("POST", o+"/blueprints/validate", tok, map[string]any{"source": bad}, 200)
	if v["valid"] != false || !strings.Contains(fmt.Sprint(v["problems"]), "make_magic") {
		t.Fatalf("validate should reject unknown operations: %v", v)
	}
	v = e.do("POST", o+"/blueprints/validate", tok, map[string]any{"source": string(src)}, 200)
	if v["valid"] != true || fmt.Sprint(v["order"]) != "[raw mart]" || !strings.HasPrefix(v["digest"].(string), "sha256:") {
		t.Fatalf("validate good spec: %v", v)
	}
	e.do("POST", o+"/blueprints", tok, map[string]any{"source": bad}, 400)

	// Draft → publish (signed) → immutable.
	bp := e.do("POST", o+"/blueprints", tok, map[string]any{"source": string(src)}, 201)
	bpID := bp["id"].(string)
	if bp["status"] != "draft" || bp["signature"] != nil {
		t.Fatalf("new blueprint must be an unsigned draft: %v", bp)
	}
	e.do("POST", o+"/blueprints", tok, map[string]any{"source": string(src)}, 409) // same name+version
	if vr := e.do("GET", o+"/blueprints/"+bpID+"/verify", tok, nil, 200); vr["valid"] != false {
		t.Fatalf("drafts are unsigned and must not verify: %v", vr)
	}
	e.do("POST", o+"/environments", tok, map[string]any{"name": "early", "type": "sandbox", "blueprint_id": bpID,
		"inputs": map[string]any{"database": dbname}, "bindings": map[string]any{"warehouse": connID}}, 400) // drafts cannot be installed
	edited := strings.Replace(string(src), "owner: data-platform", "owner: analytics", 1)
	e.do("PUT", o+"/blueprints/"+bpID, tok, map[string]any{"source": edited}, 200)

	// Developers may author blueprints but only owners/admins sign them.
	e.do("POST", o+"/members", tok, map[string]any{"email": "dev@example.test", "display_name": "Dev", "role": "developer", "password": "dev-long-password"}, 201)
	dtok := e.login("dev@example.test", "dev-long-password")
	e.do("POST", o+"/blueprints/"+bpID+"/publish", dtok, nil, 403)

	pub := e.do("POST", o+"/blueprints/"+bpID+"/publish", tok, nil, 200)
	if pub["status"] != "published" || pub["signature"] == nil || !strings.HasPrefix(pub["key_id"].(string), "ed25519:") {
		t.Fatalf("publish must sign: %v", pub)
	}
	e.do("POST", o+"/blueprints/"+bpID+"/publish", tok, nil, 409)
	e.do("PUT", o+"/blueprints/"+bpID, tok, map[string]any{"source": edited}, 409)
	if vr := e.do("GET", o+"/blueprints/"+bpID+"/verify", tok, nil, 200); vr["valid"] != true {
		t.Fatalf("published blueprint must verify: %v", vr)
	}
	keys := e.do("GET", o+"/signing-keys", tok, nil, 200)["items"].([]any)
	if len(keys) != 1 || keys[0].(map[string]any)["public_key"] == "" {
		t.Fatalf("expected one public signing key: %v", keys)
	}

	// Tampering: the database refuses to modify a published version, and even if someone with
	// database superuser rights bypasses that, provenance verification catches it and install refuses.
	v2src := strings.Replace(string(src), "version: 1.0.0", "version: 1.0.1", 1)
	v2 := e.do("POST", o+"/blueprints", tok, map[string]any{"source": v2src}, 201)["id"].(string)
	e.do("POST", o+"/blueprints/"+v2+"/publish", tok, nil, 200)
	orgID := mustOrgID(e, tok, "acme")
	err = e.srv.DB.InTenant(e.ctx, orgID, func(tx pgx.Tx) error {
		_, err := tx.Exec(e.ctx, `UPDATE blueprints SET spec=jsonb_set(spec,'{metadata,owner}','"mallory"') WHERE id=$1`, v2)
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "immutable") {
		t.Fatalf("published blueprints must be immutable in the database, got %v", err)
	}
	tamperErr := e.srv.DB.System(e.ctx, func(tx pgx.Tx) error {
		for _, q := range []string{`ALTER TABLE blueprints DISABLE TRIGGER blueprints_immutable`,
			`UPDATE blueprints SET spec=jsonb_set(spec,'{metadata,owner}','"mallory"') WHERE id='` + v2 + `'`,
			`ALTER TABLE blueprints ENABLE TRIGGER blueprints_immutable`} {
			if _, err := tx.Exec(e.ctx, q); err != nil {
				return err
			}
		}
		return nil
	})
	if tamperErr != nil {
		t.Logf("skipping privileged tamper simulation (needs table owner): %v", tamperErr)
	} else {
		if vr := e.do("GET", o+"/blueprints/"+v2+"/verify", tok, nil, 200); vr["valid"] != false || !strings.Contains(fmt.Sprint(vr["problems"]), "digest mismatch") {
			t.Fatalf("tampered blueprint must fail verification: %v", vr)
		}
		e.do("POST", o+"/environments", tok, map[string]any{"name": "tampered", "type": "sandbox", "blueprint_id": v2,
			"inputs": map[string]any{"database": dbname}, "bindings": map[string]any{"warehouse": connID}}, 400)
	}
	e.do("POST", o+"/blueprints/"+v2+"/retire", tok, map[string]any{"reason": "tampered in test"}, 200)

	// Install-time checks: constraints, TTL limits, bindings, inputs.
	base := func(extra map[string]any) map[string]any {
		m := map[string]any{"name": "sbx-one", "type": "sandbox", "blueprint": "analytics-sandbox", "blueprint_version": "1.0.0",
			"inputs": map[string]any{"database": dbname}, "bindings": map[string]any{"warehouse": connID}, "ttl_hours": 4}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	e.do("POST", o+"/environments", tok, base(map[string]any{"type": "production"}), 400)
	e.do("POST", o+"/environments", tok, base(map[string]any{"ttl_hours": 1000}), 400)
	e.do("POST", o+"/environments", tok, base(map[string]any{"bindings": map[string]any{"warehouse": simID}}), 400)
	e.do("POST", o+"/environments", tok, base(map[string]any{"bindings": map[string]any{}}), 400)
	e.do("POST", o+"/environments", tok, base(map[string]any{"inputs": map[string]any{}}), 400)
	e.do("POST", o+"/environments", tok, base(map[string]any{"inputs": map[string]any{"database": dbname, "team": "Bad Team"}}), 400)

	// Provision: each resource is a normal change, applied in dependency order and verified.
	env := e.do("POST", o+"/environments", tok, base(nil), 201)
	envID := env["id"].(string)
	rs := resources(env)
	if env["status"] != "provisioning" || rs["raw"]["status"] != "applying" || rs["mart"]["status"] != "pending" {
		t.Fatalf("raw must start first and mart wait for it: %v", rs)
	}
	e.do("POST", o+"/environments", tok, base(nil), 409) // live name is unique
	getEnv := func() map[string]any { return e.do("GET", o+"/environments/"+envID, tok, nil, 200) }
	e.drive(func() bool { s := getEnv()["status"]; return s == "ready" || s == "failed" })
	env = getEnv()
	if env["status"] != "ready" || env["evidence_id"] == nil {
		t.Fatalf("environment should be ready with evidence: %v", env)
	}
	rs = resources(env)
	rawSchema := rs["raw"]["params"].(map[string]any)["schema"].(string)
	martSchema := rs["mart"]["params"].(map[string]any)["schema"].(string)
	for id, r := range rs {
		if r["status"] != "applied" || r["change_status"] != "succeeded" {
			t.Fatalf("resource %s: %v", id, r)
		}
	}
	if !strings.HasPrefix(rawSchema, "sbx_data_") || !schemaExists(t, rawSchema) || !schemaExists(t, martSchema) {
		t.Fatalf("schemas %s/%s must exist on the target", rawSchema, martSchema)
	}
	chg := e.do("GET", o+"/changes/"+rs["mart"]["change_id"].(string), tok, nil, 200)
	if chg["environment"] != "sandbox" || !strings.Contains(chg["title"].(string), "sbx-one") {
		t.Fatalf("resource change must carry the environment type and name: %v", chg["title"])
	}
	ev := e.do("GET", o+"/evidence/"+env["evidence_id"].(string), tok, nil, 200)
	if !strings.Contains(fmt.Sprint(ev), "analytics-sandbox") {
		t.Fatalf("environment evidence must reference the blueprint: %v", ev)
	}

	// TTL reconciler: an expired environment is torn down in reverse order and verified gone.
	e.do("POST", o+"/environments/"+envID+"/extend", tok, map[string]any{"ttl_hours": 500}, 400) // above blueprint max
	e.do("POST", o+"/environments/"+envID+"/extend", tok, map[string]any{"ttl_hours": 8}, 200)
	if err := e.srv.DB.InTenant(e.ctx, orgID, func(tx pgx.Tx) error {
		_, err := tx.Exec(e.ctx, `UPDATE environments SET expires_at=now() - interval '1 minute' WHERE id=$1`, envID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	n, err := e.srv.Environments.ReconcileTTL(e.ctx)
	if err != nil || n != 1 {
		t.Fatalf("reconciler should start 1 teardown, got %d (%v)", n, err)
	}
	env = getEnv()
	rs = resources(env)
	if env["status"] != "tearing_down" || rs["mart"]["status"] != "tearing_down" || rs["raw"]["status"] != "applied" {
		t.Fatalf("teardown must start with dependents (mart) while raw waits: %v", rs)
	}
	if n, _ := e.srv.Environments.ReconcileTTL(e.ctx); n != 0 {
		t.Fatal("reconciler must not start a second teardown")
	}
	e.drive(func() bool { s := getEnv()["status"]; return s == "torn_down" || s == "teardown_failed" })
	env = getEnv()
	if env["status"] != "torn_down" || env["teardown_reason"] != "TTL expired" {
		t.Fatalf("expected verified teardown: %v", env)
	}
	for id, r := range resources(env) {
		if r["status"] != "torn_down" || r["teardown_change_status"] != "succeeded" {
			t.Fatalf("resource %s teardown: %v", id, r)
		}
	}
	if schemaExists(t, rawSchema) || schemaExists(t, martSchema) {
		t.Fatal("schemas must be gone after verified teardown")
	}
	au := e.do("GET", o+"/audit?action=environment.teardown&limit=1", tok, nil, 200)["items"].([]any)
	if len(au) != 1 || au[0].(map[string]any)["actor"] != "system:ttl-reconciler" {
		t.Fatalf("TTL teardown must be audited as the reconciler: %v", au)
	}
	e.do("POST", o+"/environments/"+envID+"/teardown", tok, nil, 409)

	// A failing resource fails the environment, skips dependents, and teardown has nothing to undo.
	fenv := e.do("POST", o+"/environments", tok, base(map[string]any{"name": "sbx-broken", "inputs": map[string]any{"database": "no_such_database"}}), 201)
	fid := fenv["id"].(string)
	getF := func() map[string]any { return e.do("GET", o+"/environments/"+fid, tok, nil, 200) }
	e.drive(func() bool { s := getF()["status"]; return s == "failed" || s == "ready" })
	fenv = getF()
	frs := resources(fenv)
	if fenv["status"] != "failed" || frs["raw"]["status"] != "failed" || frs["mart"]["status"] != "skipped" || fenv["error"] == nil {
		t.Fatalf("expected failed environment with skipped dependents: %v", fenv)
	}
	if td := e.do("POST", o+"/environments/"+fid+"/teardown", tok, map[string]any{"reason": "cleanup"}, 200); td["status"] != "torn_down" {
		t.Fatalf("nothing was applied, teardown completes immediately: %v", td["status"])
	}

	// The name is free again once torn down; manual teardown works the same way.
	again := e.do("POST", o+"/environments", tok, base(nil), 201)["id"].(string)
	getA := func() map[string]any { return e.do("GET", o+"/environments/"+again, tok, nil, 200) }
	e.do("POST", o+"/environments/"+again+"/teardown", tok, nil, 409) // still provisioning
	e.drive(func() bool { return getA()["status"] == "ready" })
	e.do("POST", o+"/environments/"+again+"/teardown", dtok, map[string]any{"reason": "done testing"}, 200)
	e.drive(func() bool { return getA()["status"] == "torn_down" })

	list := e.do("GET", o+"/environments", tok, nil, 200)["items"].([]any)
	if len(list) != 3 {
		t.Fatalf("expected 3 environments, got %d", len(list))
	}
}
