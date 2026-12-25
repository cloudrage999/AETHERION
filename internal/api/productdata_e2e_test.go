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

// TestProductDataSetup takes an accepted product to tables in PostgreSQL and an API contract
// (CAP-S2P-008): the model is validated, a dry run renders DDL and OpenAPI without touching
// the database, the setup creates the tables through a worker, and the platform compares the
// schema it reads back with the model. A table changed by hand is reported, not overwritten.
func TestProductDataSetup(t *testing.T) {
	addr, pass := os.Getenv("AETHER_TEST_PGL_DST"), os.Getenv("AETHER_TEST_PGL_PASSWORD")
	if addr == "" {
		t.Skip("AETHER_TEST_PGL_DST not set (scripts/test-targets.sh pglogical)")
	}
	ctx := context.Background()
	dbname := fmt.Sprintf("proddata%d", time.Now().UnixNano()%1e6)
	open := func(database string) *pgx.Conn {
		t.Helper()
		c, err := pgx.Connect(ctx, fmt.Sprintf("postgres://postgres:%s@%s/%s?sslmode=disable", pass, addr, database))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	c := open("postgres")
	if _, err := c.Exec(ctx, "CREATE DATABASE "+dbname); err != nil {
		t.Fatal(err)
	}
	c.Close(ctx)
	t.Cleanup(func() {
		if c, err := pgx.Connect(context.Background(), fmt.Sprintf("postgres://postgres:%s@%s/postgres?sslmode=disable", pass, addr)); err == nil {
			_, _ = c.Exec(context.Background(), "DROP DATABASE IF EXISTS "+dbname+" WITH (FORCE)")
			c.Close(context.Background())
		}
	})

	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	m := func(v any) map[string]any { return v.(map[string]any) }
	list := func(v any) []any { return v.([]any) }
	e.do("POST", o+"/members", tok, map[string]any{"email": "pm@example.test", "display_name": "PM", "role": "admin", "password": "long-enough-password"}, 201)
	pm := e.login("pm@example.test", "long-enough-password")
	e.do("POST", o+"/members", tok, map[string]any{"email": "dev@example.test", "display_name": "Dev", "role": "viewer", "password": "long-enough-password"}, 201)
	viewer := e.login("dev@example.test", "long-enough-password")

	h, ps, _ := strings.Cut(addr, ":")
	port, _ := strconv.Atoi(ps)
	ref := e.do("POST", o+"/secrets", tok, map[string]any{"name": "pd-pw", "value": pass}, 201)["ref"].(string)
	cid := m(e.do("POST", o+"/connections", tok, map[string]any{"name": "pd", "provider": "postgresql", "secret_ref": ref, "discover": true,
		"config": map[string]any{"host": h, "port": port, "database": dbname, "user": "postgres", "sslmode": "disable", "discover_all_databases": false}}, 201)["connection"])["id"].(string)
	e.drive(func() bool {
		c := m(e.do("GET", o+"/connections/"+cid, tok, nil, 200)["connection"])
		if c["status"] == "error" {
			t.Fatalf("connection: %v", c)
		}
		return c["status"] == "connected"
	})

	id := e.do("POST", o+"/product-ideas", tok, map[string]any{"name": "tutor-match", "title": "Tutor Match", "problem": "Parents cannot find vetted tutors.",
		"audience": "Parents", "value": "Book a tutor fast"}, 201)["id"].(string)
	p := o + "/product-ideas/" + id
	model := map[string]any{"connection_id": cid, "entities": []any{
		map[string]any{"name": "tutors", "fields": []any{
			map[string]any{"name": "email", "type": "string", "required": true, "unique": true},
			map[string]any{"name": "display_name", "type": "string", "required": true},
			map[string]any{"name": "hourly_rate", "type": "number"},
			map[string]any{"name": "verified_at", "type": "timestamp"}}},
		map[string]any{"name": "lessons", "fields": []any{
			map[string]any{"name": "tutor_id", "references": "tutors", "required": true},
			map[string]any{"name": "starts_at", "type": "timestamp", "required": true},
			map[string]any{"name": "minutes", "type": "integer", "required": true},
			map[string]any{"name": "notes", "type": "json"}}},
	}}
	e.do("POST", p+"/data-models", tok, model, 409) // not accepted yet

	e.do("POST", p+"/answers", tok, map[string]any{"workload": "web", "features": []any{"book a lesson"}, "users_expected": "100_10k", "availability": "99.5",
		"team_languages": []any{"go"}, "auth": "password", "personal_data": false, "payments": false, "latency": "normal"}, 200)
	spec := e.do("POST", p+"/specs", tok, nil, 201)
	e.do("POST", p+"/specs/"+spec["id"].(string)+"/approve", pm, nil, 200)
	var key string
	for _, x := range list(e.do("GET", p+"/architecture-proposals", tok, nil, 200)["proposals"]) {
		if m(x)["recommended"] == true {
			key = m(x)["key"].(string)
		}
	}
	e.do("POST", p+"/architecture-proposals/"+key+"/accept", tok, nil, 201)

	// Validation.
	bad := func(ents []any) {
		t.Helper()
		e.do("POST", p+"/data-models", tok, map[string]any{"connection_id": cid, "entities": ents}, 400)
	}
	bad([]any{})
	bad([]any{map[string]any{"name": "Tutors", "fields": []any{}}})
	bad([]any{map[string]any{"name": "a", "fields": []any{map[string]any{"name": "id", "type": "string"}}}})
	bad([]any{map[string]any{"name": "a", "fields": []any{map[string]any{"name": "x", "type": "varchar"}}}})
	bad([]any{map[string]any{"name": "a", "fields": []any{map[string]any{"name": "b_id", "references": "b"}}}})
	e.do("POST", p+"/data-models", tok, merge(model, map[string]any{"schema": "public"}), 400)
	e.do("POST", p+"/data-models", viewer, model, 403)

	// Dry run: DDL and contract, nothing in the database.
	e.do("POST", p+"/data-models", viewer, merge(model, map[string]any{"dry_run": true}), 403) // viewers cannot write projects
	dry := e.do("POST", p+"/data-models", tok, merge(model, map[string]any{"dry_run": true}), 202)
	if dry["status"] != "planned" || dry["schema"] != "tutor_match" || dry["version"].(float64) != 1 ||
		!strings.Contains(dry["ddl"].(string), `CREATE TABLE "tutor_match"."lessons"`) ||
		!strings.Contains(dry["ddl"].(string), `FOREIGN KEY ("tutor_id") REFERENCES "tutor_match"."tutors" ("id")`) ||
		!strings.Contains(dry["ddl"].(string), `CREATE UNIQUE INDEX "tutors_email_key" ON "tutor_match"."tutors" ("email")`) {
		t.Fatalf("dry run: %v", dry)
	}
	api := e.do("GET", p+"/data-models/"+dry["id"].(string)+"/openapi", viewer, nil, 200)
	paths := m(api["paths"])
	if api["openapi"] != "3.1.0" || len(paths) != 4 || m(paths["/lessons/{id}"])["patch"] == nil || m(m(api["components"])["schemas"])["TutorsInput"] == nil {
		t.Fatalf("openapi: %v", api)
	}
	in := m(m(m(api["components"])["schemas"])["LessonsInput"])
	if fmt.Sprint(in["required"]) != "[tutor_id starts_at minutes]" || m(m(in["properties"])["tutor_id"])["format"] != "uuid" {
		t.Fatalf("lessons input: %v", in)
	}
	var n int
	c = open(dbname)
	defer c.Close(ctx)
	if err := c.QueryRow(ctx, `SELECT count(*) FROM pg_namespace WHERE nspname='tutor_match'`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("dry run touched the database: %d %v", n, err)
	}

	// Setup.
	run := e.do("POST", p+"/data-models", tok, model, 202)
	if run["status"] != "provisioning" || run["version"].(float64) != 2 || run["digest"] != dry["digest"] {
		t.Fatalf("setup: %v", run)
	}
	e.do("POST", p+"/data-models", tok, model, 409) // one at a time
	mp := p + "/data-models/" + run["id"].(string)
	var got map[string]any
	e.drive(func() bool {
		got = e.do("GET", mp, tok, nil, 200)
		return got["status"] != "provisioning"
	})
	if got["status"] != "ready" || len(list(got["mismatches"])) != 0 || got["evidence_id"] == nil {
		t.Fatalf("ready: %v", got)
	}
	if _, err := c.Exec(ctx, `INSERT INTO tutor_match.tutors (email, display_name) VALUES ('a@x.test','A')`); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Exec(ctx, `INSERT INTO tutor_match.tutors (email, display_name) VALUES ('a@x.test','B')`); err == nil {
		t.Fatal("unique email not enforced")
	}
	if _, err := c.Exec(ctx, `INSERT INTO tutor_match.lessons (tutor_id, starts_at, minutes) VALUES (gen_random_uuid(), now(), 60)`); err == nil {
		t.Fatal("foreign key not enforced")
	}
	if _, err := c.Exec(ctx, `INSERT INTO tutor_match.lessons (tutor_id, starts_at, minutes) SELECT id, now(), 60 FROM tutor_match.tutors`); err != nil {
		t.Fatal(err)
	}
	ev := e.do("GET", o+"/evidence/"+got["evidence_id"].(string), tok, nil, 200)
	if m(ev["bundle"])["kind"] != "product_data_model" {
		t.Fatalf("evidence: %v", ev)
	}

	// A hand-changed table is left alone and reported.
	if _, err := c.Exec(ctx, `ALTER TABLE tutor_match.lessons ALTER COLUMN minutes TYPE bigint`); err != nil {
		t.Fatal(err)
	}
	again := e.do("POST", p+"/data-models", tok, model, 202)
	e.drive(func() bool {
		got = e.do("GET", p+"/data-models/"+again["id"].(string), tok, nil, 200)
		return got["status"] != "provisioning"
	})
	if got["status"] != "failed" || !strings.Contains(fmt.Sprint(got["mismatches"]), "lessons.minutes is bigint, expected integer") {
		t.Fatalf("drift: %v", got)
	}
	if err := c.QueryRow(ctx, `SELECT count(*) FROM tutor_match.lessons`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("rows kept: %d %v", n, err)
	}
	if ms := list(e.do("GET", p+"/data-models", viewer, nil, 200)["data_models"]); len(ms) != 3 {
		t.Fatalf("list: %d", len(ms))
	}
}
