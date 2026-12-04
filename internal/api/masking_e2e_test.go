package api_test

// End-to-end test for data masking into lower environments (CAP-ENV-013) against a real
// PostgreSQL: deny-by-default rules, a verified masked copy, and clean teardown.

import (
	"context"
	"fmt"
	"io/fs"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/blueprints/examples"
)

func TestMaskedSandbox(t *testing.T) {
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
	src, _ := fs.ReadFile(examples.FS, "masked-sandbox.yaml")
	bp := e.do("POST", o+"/blueprints", tok, map[string]any{"source": string(src)}, 201)["id"].(string)
	e.do("POST", o+"/blueprints/"+bp+"/publish", tok, nil, 200)

	install := func(name string, rules []string) (string, map[string]any) {
		in := map[string]any{"database": dbname}
		if rules != nil {
			in["rules"] = rules
		}
		id := e.do("POST", o+"/environments", tok, map[string]any{"name": name, "type": "sandbox", "blueprint_id": bp, "inputs": in,
			"bindings": map[string]any{"warehouse": conn}, "ttl_hours": 4}, 201)["id"].(string)
		var env map[string]any
		e.drive(func() bool {
			env = e.do("GET", o+"/environments/"+id, tok, nil, 200)
			return env["status"] == "ready" || env["status"] == "failed"
		})
		return id, env
	}

	// Deny by default: an unmasked column, or personal data kept without the explicit override, fails the plan.
	_, env := install("msk-missing", []string{"id:keep"})
	if env["status"] != "failed" || !strings.Contains(fmt.Sprint(env["error"]), "copy") {
		t.Fatalf("missing rule must fail: %v", env["status"])
	}
	chg := resources(env)["copy"]["change_id"].(string)
	c := e.do("GET", o+"/changes/"+chg, tok, nil, 200)
	if !strings.Contains(fmt.Sprint(c), "email has no masking rule") {
		t.Fatalf("change must explain the refusal: %v", c["error"])
	}
	_, env = install("msk-keep", []string{"id:keep", "email:keep"})
	cid := resources(env)["copy"]["change_id"].(string)
	if !strings.Contains(fmt.Sprint(e.do("GET", o+"/changes/"+cid, tok, nil, 200)), "looks like personal data") {
		t.Fatal("keeping an email column must be refused without keep!")
	}

	// Defaults: id kept, email masked. Verification proves no email survived.
	id, env := install("msk-ok", nil)
	if env["status"] != "ready" {
		t.Fatalf("masked sandbox: %v", env)
	}
	rs := resources(env)
	schema := rs["schema"]["params"].(map[string]any)["schema"].(string)
	ch := e.do("GET", o+"/changes/"+rs["copy"]["change_id"].(string), tok, nil, 200)
	if ch["status"] != "succeeded" || !strings.Contains(fmt.Sprint(ch), "column email masked (email)") {
		t.Fatalf("copy change must be verified per column: %v", ch["status"])
	}
	ctx := context.Background()
	pc, err := pgx.Connect(ctx, fmt.Sprintf("postgres://%s:%s@%s:5432/%s?sslmode=disable", user, pass, host, dbname))
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close(ctx)
	var n, masked, distinct int
	if err := pc.QueryRow(ctx, fmt.Sprintf(`SELECT count(*), count(*) FILTER (WHERE email LIKE 'user\_%%@example.invalid'), count(DISTINCT email) FROM %s.customers`, schema)).Scan(&n, &masked, &distinct); err != nil {
		t.Fatal(err)
	}
	if n != 100 || masked != 100 || distinct != 100 {
		t.Fatalf("masked copy: rows=%d masked=%d distinct=%d", n, masked, distinct)
	}

	// Teardown drops the copy and the schema, both verified; nothing is left behind.
	for _, envID := range []string{id} {
		e.do("POST", o+"/environments/"+envID+"/teardown", tok, nil, 200)
		e.drive(func() bool { return e.do("GET", o+"/environments/"+envID, tok, nil, 200)["status"] != "tearing_down" })
		if g := e.do("GET", o+"/environments/"+envID, tok, nil, 200); g["status"] != "torn_down" {
			for _, r := range resources(g) {
				if r["teardown_change_id"] != nil {
					c := e.do("GET", o+"/changes/"+r["teardown_change_id"].(string), tok, nil, 200)
					t.Logf("%s: %v policy=%v err=%v", r["resource_id"], c["status"], c["policy"], c["error"])
				}
			}
			t.Fatalf("teardown: %v", g["status"])
		}
	}
	var left bool
	_ = pc.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_namespace WHERE nspname=$1)`, schema).Scan(&left)
	if left {
		t.Fatal("schema must be dropped")
	}
	for _, it := range e.do("GET", o+"/environment-orphans", tok, nil, 200)["items"].([]any) {
		if m := it.(map[string]any); m["environment_name"] == "msk-ok" {
			t.Fatalf("no orphans expected: %v", m)
		}
	}
}
