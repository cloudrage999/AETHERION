package api_test

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// TestIntents turns sentences into a structured intent (CAP-AIF-011), compiles it against the
// platform and executes it (CAP-NEX-016): an environment from a published blueprint, a budget
// on it, then a schema on a real PostgreSQL through the change pipeline. A failing step stops
// the plan and skips the rest.
func TestIntents(t *testing.T) {
	addr, pass := os.Getenv("AETHER_TEST_PGL_DST"), os.Getenv("AETHER_TEST_PGL_PASSWORD")
	if addr == "" {
		t.Skip("AETHER_TEST_PGL_DST not set (scripts/test-targets.sh pglogical)")
	}
	ctx := context.Background()
	dbname := fmt.Sprintf("intent%d", time.Now().UnixNano()%1e6)
	admin, err := pgx.Connect(ctx, fmt.Sprintf("postgres://postgres:%s@%s/postgres?sslmode=disable", pass, addr))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+dbname); err != nil {
		t.Fatal(err)
	}
	admin.Close(ctx)
	t.Cleanup(func() {
		if c, err := pgx.Connect(context.Background(), fmt.Sprintf("postgres://postgres:%s@%s/postgres?sslmode=disable", pass, addr)); err == nil {
			_, _ = c.Exec(context.Background(), "DROP DATABASE IF EXISTS "+dbname+" WITH (FORCE)")
			c.Close(context.Background())
		}
	})

	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	org := "acme"
	o := "/api/v1/orgs/" + org
	m := func(v any) map[string]any { return v.(map[string]any) }
	list := func(v any) []any { return v.([]any) }
	e.do("POST", o+"/members", tok, map[string]any{"email": "viewer-int@example.test", "display_name": "V", "role": "viewer", "password": "long-enough-password"}, 201)
	viewer := e.login("viewer-int@example.test", "long-enough-password")
	e.do("POST", o+"/members", tok, map[string]any{"email": "dev-int@example.test", "display_name": "D", "role": "developer", "password": "long-enough-password"}, 201)
	dev := e.login("dev-int@example.test", "long-enough-password")

	sim := m(e.do("POST", o+"/connections", tok, map[string]any{"name": "sim", "provider": "simulated"}, 201)["connection"])["id"].(string)
	h, ps, _ := strings.Cut(addr, ":")
	port, _ := strconv.Atoi(ps)
	ref := e.do("POST", o+"/secrets", tok, map[string]any{"name": "int-pw", "value": pass}, 201)["ref"].(string)
	pg := m(e.do("POST", o+"/connections", tok, map[string]any{"name": "appdb", "provider": "postgresql", "secret_ref": ref, "discover": true,
		"config": map[string]any{"host": h, "port": port, "database": dbname, "user": "postgres", "sslmode": "disable", "discover_all_databases": false}}, 201)["connection"])["id"].(string)
	e.drive(func() bool {
		c := m(e.do("GET", o+"/connections/"+pg, tok, nil, 200)["connection"])
		if c["status"] == "error" {
			t.Fatalf("connection: %v", c)
		}
		return c["status"] == "connected"
	})
	src := `apiVersion: aetherion.io/v1
kind: Blueprint
metadata: {name: intent-app, version: 1.0.0, title: Intent app, owner: platform}
constraints: {environment_types: [test]}
bindings:
  - {name: platform, provider: simulated}
resources:
  - id: web
    binding: platform
    operation: simulated.scale_deployment
    params: {deployment: storefront, replicas: 2}
    teardown: {operation: simulated.scale_deployment, params: {deployment: storefront, replicas: 1}}
`
	bp := e.do("POST", o+"/blueprints", tok, map[string]any{"source": src}, 201)["id"].(string)
	e.do("POST", o+"/blueprints/"+bp+"/publish", tok, nil, 200)

	// ---- natural language (AIF-011) ----
	text := "Create a test environment named shop-test from blueprint intent-app for 2 days, bind platform to sim, with a budget of 300 EUR enforced. " +
		"Then create a schema shop in database " + dbname + " on appdb; sing a song"
	e.do("POST", o+"/intents/parse", tok, map[string]any{"text": ""}, 400)
	pr := e.do("POST", o+"/intents/parse", viewer, map[string]any{"name": "shop-up", "text": text}, 200)
	doc := m(pr["document"])
	steps := list(doc["steps"])
	if pr["method"] != "rules" || len(steps) != 3 || len(list(pr["unrecognised"])) != 1 || len(list(pr["understood"])) != 2 {
		t.Fatalf("parse: %v", pr)
	}
	env := m(steps[0])
	if env["kind"] != "environment" || m(env["with"])["ttl_hours"].(float64) != 48 || m(m(env["with"])["bindings"])["platform"] != sim {
		t.Fatalf("environment step: %v", env)
	}
	if b := m(m(steps[1])["with"]); b["environment"] != "${env.id}" || b["amount"].(float64) != 300 || b["enforce"] != true {
		t.Fatalf("budget step: %v", b)
	}
	if c := m(m(steps[2])["with"]); c["connection_id"] != pg || c["operation"] != "postgres.create_schema" || m(c["params"])["schema"] != "shop" {
		t.Fatalf("change step: %v", c)
	}
	if u := m(list(pr["unrecognised"])[0]); u["text"] != "sing a song" {
		t.Fatalf("unrecognised: %v", u)
	}
	nl := e.do("POST", o+"/intents/parse", tok, map[string]any{"text": "create a schema x in database y on nowhere"}, 200)
	if len(list(m(nl["document"])["steps"])) != 0 || !strings.Contains(fmt.Sprint(nl["unrecognised"]), "no connection is named nowhere") {
		t.Fatalf("unknown connection: %v", nl)
	}

	// ---- compile (NEX-016) ----
	compile := func(d map[string]any, want int) map[string]any {
		t.Helper()
		return e.do("POST", o+"/intents", tok, map[string]any{"document": d}, want)
	}
	cyc := map[string]any{"name": "cyc", "steps": []any{
		map[string]any{"id": "a", "kind": "change", "after": []any{"b"}, "with": map[string]any{"connection_id": pg, "operation": "postgres.create_schema", "params": map[string]any{"database": dbname, "schema": "a"}}},
		map[string]any{"id": "b", "kind": "change", "after": []any{"a"}, "with": map[string]any{"connection_id": pg, "operation": "postgres.create_schema", "params": map[string]any{"database": dbname, "schema": "b"}}}}}
	compile(cyc, 400)
	compile(map[string]any{"name": "x", "steps": []any{map[string]any{"id": "a", "kind": "change", "with": map[string]any{"connection_id": pg, "operation": "postgres.create_schema", "params": map[string]any{"schema": "a"}}}}}, 400) // database missing
	compile(map[string]any{"name": "x", "steps": []any{map[string]any{"id": "a", "kind": "change", "with": map[string]any{"connection_id": pg, "operation": "postgres.nuke", "params": map[string]any{}}}}}, 400)                       // unknown op
	compile(map[string]any{"name": "x", "steps": []any{map[string]any{"id": "a", "kind": "budget", "with": map[string]any{"environment": "${b.id}", "amount": 1, "currency": "EUR"}}}}, 400)                                            // unknown ref
	compile(map[string]any{"name": "x", "steps": []any{map[string]any{"id": "a", "kind": "environment", "with": map[string]any{"name": "q", "type": "test", "blueprint": "missing", "bindings": map[string]any{}}}}}, 400)              // no blueprint
	e.do("POST", o+"/intents", viewer, map[string]any{"document": doc}, 403)
	x := e.do("POST", o+"/intents", tok, map[string]any{"document": doc, "source_text": text}, 201)
	plan := m(x["plan"])
	if x["status"] != "compiled" || plan["levels"].(float64) != 3 || !strings.HasPrefix(x["digest"].(string), "sha256:") ||
		fmt.Sprint(plan["permissions"]) != "[change:create cost:write environment:write]" {
		t.Fatalf("compiled: %v", x)
	}
	if ck := list(m(list(plan["steps"])[0])["checks"]); !strings.Contains(fmt.Sprint(ck), "blueprint intent-app 1.0.0 is published") {
		t.Fatalf("checks: %v", ck)
	}
	id := x["id"].(string)
	// A developer may create changes but not write costs: executing needs every permission.
	if r := e.do("POST", o+"/intents/"+id+"/execute", dev, nil, 403); !strings.Contains(fmt.Sprint(r), "cost:write") {
		t.Fatalf("dev execute: %v", r)
	}

	// ---- execute ----
	e.do("POST", o+"/intents/"+id+"/execute", tok, nil, 202)
	e.do("POST", o+"/intents/"+id+"/execute", tok, nil, 409)
	var got map[string]any
	e.drive(func() bool {
		got = e.do("GET", o+"/intents/"+id, tok, nil, 200)
		return got["status"] != "running"
	})
	if got["status"] != "succeeded" || got["evidence_id"] == nil {
		t.Fatalf("executed: %v", got)
	}
	byStep := map[string]map[string]any{}
	for _, s := range list(got["steps"]) {
		byStep[m(s)["step_id"].(string)] = m(s)
	}
	envID := m(byStep["env"]["outputs"])["id"].(string)
	if byStep["env"]["status"] != "succeeded" || byStep["budget"]["status"] != "succeeded" || byStep["change"]["status"] != "succeeded" {
		t.Fatalf("steps: %v", byStep)
	}
	gr := e.do("GET", o+"/environments/"+envID+"/guardrails", tok, nil, 200)
	if b := m(gr["budget"]); b["amount"].(float64) != 300 || b["enforce"] != true {
		t.Fatalf("budget: %v", gr)
	}
	ch := e.do("GET", o+"/changes/"+byStep["change"]["target_id"].(string), tok, nil, 200)
	if ch["status"] != "succeeded" {
		t.Fatalf("change: %v", ch)
	}
	c, err := pgx.Connect(ctx, fmt.Sprintf("postgres://postgres:%s@%s/%s?sslmode=disable", pass, addr, dbname))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(ctx)
	var n int
	if err := c.QueryRow(ctx, `SELECT count(*) FROM pg_namespace WHERE nspname='shop'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("schema shop: %d %v", n, err)
	}
	ev := e.do("GET", o+"/evidence/"+got["evidence_id"].(string), tok, nil, 200)
	if m(ev["bundle"])["kind"] != "intent_execution" {
		t.Fatalf("evidence: %v", ev)
	}

	// ---- a failing step stops the plan ----
	f := e.do("POST", o+"/intents", tok, map[string]any{"document": map[string]any{"name": "fails", "steps": []any{
		map[string]any{"id": "bad", "kind": "change", "with": map[string]any{"connection_id": pg, "operation": "postgres.create_schema", "params": map[string]any{"database": dbname, "schema": "pg_forbidden"}}},
		map[string]any{"id": "after", "kind": "change", "after": []any{"bad"}, "with": map[string]any{"connection_id": pg, "operation": "postgres.create_schema", "params": map[string]any{"database": dbname, "schema": "never"}}},
	}}}, 201)
	e.do("POST", o+"/intents/"+f["id"].(string)+"/execute", tok, nil, 202)
	e.drive(func() bool {
		got = e.do("GET", o+"/intents/"+f["id"].(string), tok, nil, 200)
		return got["status"] != "running"
	})
	st := map[string]string{}
	for _, s := range list(got["steps"]) {
		st[m(s)["step_id"].(string)] = m(s)["status"].(string)
		if m(s)["step_id"] == "bad" {
			t.Logf("failed step: %v", m(s)["error"])
			if m(s)["error"] == nil {
				t.Fatalf("failed step without error: %v", s)
			}
		}
	}
	if got["status"] != "failed" || st["bad"] != "failed" || st["after"] != "skipped" {
		t.Fatalf("failing intent: %v", got)
	}
	if err := c.QueryRow(ctx, `SELECT count(*) FROM pg_namespace WHERE nspname='never'`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("skipped step ran: %d %v", n, err)
	}
	if ls := list(e.do("GET", o+"/intents", viewer, nil, 200)["items"]); len(ls) != 2 {
		t.Fatalf("list: %d", len(ls))
	}
}
