package api_test

import (
	"io/fs"
	"strings"
	"testing"

	"github.com/aetherion/aetherion/blueprints/examples"
)

// TestSelectiveInstall covers selective resource choice at install (CAP-ENV-007) with real
// PostgreSQL schemas: only optional resources can be left out, dependents of an excluded
// resource must be excluded too, excluded resources are never created, the choice is recorded
// on the environment and kept by upgrades, and teardown removes exactly what was installed.
func TestSelectiveInstall(t *testing.T) {
	e := setup(t)
	prepareTarget(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	host, user, pass, dbname := targetDSN()
	ref := e.do("POST", o+"/secrets", tok, map[string]any{"name": "pg", "value": pass}, 201)["ref"].(string)
	conn := e.do("POST", o+"/connections", tok, map[string]any{"name": "warehouse", "provider": "postgresql", "tier": "non_production", "discover": true, "secret_ref": ref,
		"config": map[string]any{"host": host, "user": user, "database": dbname, "sslmode": "disable", "discover_all_databases": false}}, 201)["connection"].(map[string]any)["id"].(string)
	e.drive(func() bool {
		return e.do("GET", o+"/connections/"+conn, tok, nil, 200)["connection"].(map[string]any)["status"] == "connected"
	})
	src, _ := fs.ReadFile(examples.FS, "analytics-sandbox.yaml")
	v1 := strings.Replace(string(src), "name: analytics-sandbox", "name: analytics-pick", 1)
	// mart becomes optional; an optional audit schema depends on mart.
	v1 = strings.Replace(v1, "    title: Mart schema\n", "    title: Mart schema\n    optional: true\n", 1)
	v1 += `  - id: audit
    title: Audit schema
    optional: true
    binding: warehouse
    operation: postgres.create_schema
    depends_on: [mart]
    params:
      database: ${inputs.database}
      schema: sbx_${inputs.team}_${env.short_id}_audit
    teardown:
      operation: postgres.drop_schema
      params:
        database: ${inputs.database}
        schema: sbx_${inputs.team}_${env.short_id}_audit
        cascade: true
`
	publish := func(source string) {
		id := e.do("POST", o+"/blueprints", tok, map[string]any{"source": source}, 201)["id"].(string)
		e.do("POST", o+"/blueprints/"+id+"/publish", tok, nil, 200)
	}
	publish(v1)
	create := func(name string, exclude []string, want int) map[string]any {
		t.Helper()
		return e.do("POST", o+"/environments", tok, map[string]any{"name": name, "type": "sandbox", "blueprint": "analytics-pick", "blueprint_version": "1.0.0",
			"inputs": map[string]any{"database": dbname}, "bindings": map[string]any{"warehouse": conn}, "ttl_hours": 24, "exclude": exclude}, want)
	}
	create("pick-a", []string{"raw"}, 400)  // not optional
	create("pick-a", []string{"nope"}, 400) // unknown
	create("pick-a", []string{"mart"}, 400) // audit depends on mart
	env := create("pick-a", []string{"mart", "audit"}, 201)
	id := env["id"].(string)
	get := func() map[string]any { return e.do("GET", o+"/environments/"+id, tok, nil, 200) }
	e.drive(func() bool { return get()["status"] == "ready" })
	g := get()
	short := strings.ReplaceAll(id, "-", "")
	prefix := "sbx_data_" + short[len(short)-8:] + "_"
	if got := targetSchemas(t, prefix); len(got) != 1 || !got[prefix+"raw"] {
		t.Fatalf("only raw may exist: %v", got)
	}
	if rs := resources(g); len(rs) != 1 || rs["raw"] == nil || strings.Join(toStrings(g["excluded"]), ",") != "audit,mart" {
		t.Fatalf("environment: %v", g)
	}

	// Upgrades keep the exclusion.
	v2 := strings.Replace(v1, "version: 1.0.0", "version: 1.1.0", 1)
	v2 = strings.Replace(v2, "    title: Raw landing schema\n", "    title: Raw landing schema (v2)\n", 1)
	publish(v2)
	e.do("POST", o+"/environments/"+id+"/upgrade", tok, map[string]any{"version": "1.1.0"}, 202)
	e.drive(func() bool { g = get(); return g["status"] == "ready" && g["blueprint_version"] == "1.1.0" })
	if got := targetSchemas(t, prefix); len(got) != 1 {
		t.Fatalf("an upgrade must not install excluded resources: %v", got)
	}
	// A version where an excluded resource is no longer optional cannot be applied.
	v3 := strings.Replace(v2, "version: 1.1.0", "version: 1.2.0", 1)
	v3 = strings.Replace(v3, "    title: Mart schema\n    optional: true\n", "    title: Mart schema\n", 1)
	publish(v3)
	e.do("POST", o+"/environments/"+id+"/upgrade", tok, map[string]any{"version": "1.2.0"}, 400)

	// Everything installed: all three schemas; teardown removes them all.
	full := create("pick-b", nil, 201)["id"].(string)
	e.drive(func() bool { return e.do("GET", o+"/environments/"+full, tok, nil, 200)["status"] == "ready" })
	s2 := strings.ReplaceAll(full, "-", "")
	p2 := "sbx_data_" + s2[len(s2)-8:] + "_"
	if got := targetSchemas(t, p2); len(got) != 3 {
		t.Fatalf("full install: %v", got)
	}
	e.do("POST", o+"/environments/"+id+"/teardown", tok, nil, 0)
	e.drive(func() bool { return get()["status"] == "torn_down" })
	if got := targetSchemas(t, prefix); len(got) != 0 {
		t.Fatalf("teardown: %v", got)
	}
}
