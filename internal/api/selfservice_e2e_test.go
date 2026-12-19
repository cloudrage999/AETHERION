package api_test

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/blueprints/examples"
)

// TestSelfService covers developer self-service actions (CAP-DEV-013): the platform team
// publishes typed forms over a fixed change or environment; developers run them within their
// role, inputs and daily limit; a gated action waits for a second person; the change then runs
// through the normal pipeline against a real PostgreSQL and the run shows its live status.
func TestSelfService(t *testing.T) {
	e := setup(t)
	prepareTarget(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	m := func(v any) map[string]any { return v.(map[string]any) }
	host, user, pass, dbname := targetDSN()
	ref := e.do("POST", o+"/secrets", tok, map[string]any{"name": "pg-ss", "value": pass}, 201)["ref"].(string)
	conn := m(e.do("POST", o+"/connections", tok, map[string]any{"name": "ss-db", "provider": "postgresql", "secret_ref": ref,
		"config": map[string]any{"host": host, "user": user, "database": dbname, "sslmode": "disable"}}, 201)["connection"])["id"].(string)
	for _, u := range []struct{ email, role string }{{"dev@example.test", "developer"}, {"viv@example.test", "viewer"}, {"ann@example.test", "approver"}} {
		e.do("POST", o+"/members", tok, map[string]any{"email": u.email, "display_name": u.role, "role": u.role, "password": "long-enough-password"}, 201)
	}
	dev, viv, ann := e.login("dev@example.test", "long-enough-password"), e.login("viv@example.test", "long-enough-password"), e.login("ann@example.test", "long-enough-password")

	schema := map[string]any{
		"title": "Create a database schema", "kind": "change", "allowed_roles": []string{"developer", "operator"}, "max_runs_per_day": 2,
		"fields": []map[string]any{{"name": "schema", "type": "string", "required": true, "pattern": "[a-z][a-z0-9_]{2,30}", "description": "schema name"}},
		"template": map[string]any{"connection_id": conn, "operation": "postgres.create_schema", "environment": "development",
			"title": "Schema ${inputs.schema} for ${requester}", "params": map[string]any{"database": dbname, "schema": "${inputs.schema}"}},
	}
	// Publishing is for admins, and the template must be sound.
	e.do("PUT", o+"/self-service/actions/new-schema", dev, schema, 403)
	e.do("PUT", o+"/self-service/actions/new-schema", tok, merge(schema, map[string]any{"template": merge(m(schema["template"]), map[string]any{"title": "${inputs.nope}"})}), 400)
	e.do("PUT", o+"/self-service/actions/new-schema", tok, merge(schema, map[string]any{"template": merge(m(schema["template"]), map[string]any{"connection_id": "${inputs.schema}"})}), 400)
	e.do("PUT", o+"/self-service/actions/new-schema", tok, merge(schema, map[string]any{"fields": []map[string]any{{"name": "pw", "type": "secret"}}}), 400)
	a := m(e.do("PUT", o+"/self-service/actions/new-schema", tok, schema, 200)["action"])
	if a["version"] != float64(1) || a["enabled"] != true {
		t.Fatalf("action: %v", a)
	}

	// The catalog shows each role what it may run.
	if n := len(e.do("GET", o+"/self-service/actions", dev, nil, 200)["items"].([]any)); n != 1 {
		t.Fatalf("developer catalog: %d", n)
	}
	if n := len(e.do("GET", o+"/self-service/actions", viv, nil, 200)["items"].([]any)); n != 0 {
		t.Fatalf("viewer catalog: %d", n)
	}
	e.do("GET", o+"/self-service/actions/new-schema", viv, nil, 404)
	e.do("POST", o+"/self-service/actions/new-schema/runs", viv, map[string]any{"inputs": map[string]any{"schema": "abc"}}, 403)

	// Inputs are checked against the form.
	e.do("POST", o+"/self-service/actions/new-schema/runs", dev, map[string]any{"inputs": map[string]any{"schema": "Bad-Name"}}, 400)
	e.do("POST", o+"/self-service/actions/new-schema/runs", dev, map[string]any{"inputs": map[string]any{}}, 400)
	e.do("POST", o+"/self-service/actions/new-schema/runs", dev, map[string]any{"inputs": map[string]any{"schema": "abc", "connection_id": conn}}, 400)

	run := m(e.do("POST", o+"/self-service/actions/new-schema/runs", dev, map[string]any{"inputs": map[string]any{"schema": "team_alpha"}}, 201)["run"])
	if run["status"] != "submitted" || run["result_kind"] != "change" || m(run["rendered"])["title"] != "Schema team_alpha for user:dev@example.test" {
		t.Fatalf("run: %v", run)
	}
	ch := e.waitTerminal(tok, "acme", run["result_id"].(string))
	if ch["status"] != "succeeded" || ch["origin"] != "self_service" {
		t.Fatalf("change: %v %v", ch["status"], ch["origin"])
	}
	if r := m(e.do("GET", o+"/self-service/runs/"+run["id"].(string), dev, nil, 200)["run"]); r["result_status"] != "succeeded" {
		t.Fatalf("live status: %v", r)
	}
	pg, err := pgx.Connect(context.Background(), fmt.Sprintf("postgres://%s:%s@%s:5432/%s?sslmode=disable", user, pass, host, dbname))
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close(context.Background())
	var n int
	if err := pg.QueryRow(context.Background(), `SELECT count(*) FROM pg_namespace WHERE nspname='team_alpha'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("schema created: %d %v", n, err)
	}
	// The daily limit: two runs per person.
	e.do("POST", o+"/self-service/actions/new-schema/runs", dev, map[string]any{"inputs": map[string]any{"schema": "team_beta"}}, 201)
	e.do("POST", o+"/self-service/actions/new-schema/runs", dev, map[string]any{"inputs": map[string]any{"schema": "team_gamma"}}, 429)

	// A gated production action waits for someone else's approval; nothing happens before it.
	gated := merge(schema, map[string]any{"title": "Production schema", "requires_approval": true, "max_runs_per_day": 0,
		"template": merge(m(schema["template"]), map[string]any{"environment": "production"})})
	e.do("PUT", o+"/self-service/actions/prod-schema", tok, gated, 200)
	held := m(e.do("POST", o+"/self-service/actions/prod-schema/runs", dev, map[string]any{"inputs": map[string]any{"schema": "prod_one"}, "note": "for launch"}, 201)["run"])
	if held["status"] != "awaiting_approval" || held["result_id"] != nil {
		t.Fatalf("held: %v", held)
	}
	e.do("POST", o+"/self-service/runs/"+held["id"].(string)+"/decision", dev, map[string]any{"approve": true}, 403)
	if q := e.do("GET", o+"/self-service/runs?status=awaiting_approval", ann, nil, 200)["items"].([]any); len(q) != 1 {
		t.Fatalf("approval queue: %v", q)
	}
	ok := m(e.do("POST", o+"/self-service/runs/"+held["id"].(string)+"/decision", ann, map[string]any{"approve": true, "note": "go"}, 200)["run"])
	if ok["status"] != "submitted" || ok["approver"] != "user:ann@example.test" || ok["result_kind"] != "change" {
		t.Fatalf("approved: %v", ok)
	}
	pc := e.do("GET", o+"/changes/"+ok["result_id"].(string), tok, nil, 200)
	if pc["environment"] != "production" || pc["origin"] != "self_service" {
		t.Fatalf("production change: %v", pc)
	}
	e.do("POST", o+"/self-service/runs/"+held["id"].(string)+"/decision", ann, map[string]any{"approve": true}, 409)
	no := m(e.do("POST", o+"/self-service/actions/prod-schema/runs", dev, map[string]any{"inputs": map[string]any{"schema": "prod_two"}}, 201)["run"])
	if r := m(e.do("POST", o+"/self-service/runs/"+no["id"].(string)+"/decision", ann, map[string]any{"approve": false, "note": "not now"}, 200)["run"]); r["status"] != "rejected" || r["result_id"] != nil {
		t.Fatalf("rejected: %v", r)
	}

	// An environment from a blueprint, with the bindings fixed by the action.
	sim := m(e.do("POST", o+"/connections", tok, map[string]any{"name": "ss-sim", "provider": "simulated", "discover": true}, 201)["connection"])["id"].(string)
	src, _ := fs.ReadFile(examples.FS, "checkout-load-test.yaml")
	bp := e.do("POST", o+"/blueprints", tok, map[string]any{"source": string(src)}, 201)["id"].(string)
	e.do("POST", o+"/blueprints/"+bp+"/publish", tok, nil, 200)
	envAction := map[string]any{"title": "Load-test sandbox", "kind": "environment",
		"fields": []map[string]any{{"name": "name", "type": "string", "required": true, "pattern": "[a-z][a-z0-9-]{2,20}"},
			{"name": "hours", "type": "integer", "default": 4, "min": 1, "max": 24}},
		"template": map[string]any{"name": "${inputs.name}", "type": "test", "blueprint_id": bp, "bindings": map[string]any{"platform": sim}, "ttl_hours": "${inputs.hours}"}}
	e.do("PUT", o+"/self-service/actions/sandbox", tok, merge(envAction, map[string]any{"template": merge(m(envAction["template"]), map[string]any{"bindings": map[string]any{"platform": "${inputs.name}"}})}), 400)
	e.do("PUT", o+"/self-service/actions/sandbox", tok, envAction, 200)
	e.do("POST", o+"/self-service/actions/sandbox/runs", dev, map[string]any{"inputs": map[string]any{"name": "lt-dev", "hours": 99}}, 400)
	er := m(e.do("POST", o+"/self-service/actions/sandbox/runs", dev, map[string]any{"inputs": map[string]any{"name": "lt-dev"}}, 201)["run"])
	if er["status"] != "submitted" || er["result_kind"] != "environment" || m(er["rendered"])["ttl_hours"] != float64(4) {
		t.Fatalf("environment run: %v", er)
	}
	e.drive(func() bool {
		r := m(e.do("GET", o+"/self-service/runs/"+er["id"].(string), dev, nil, 200)["run"])
		return r["result_status"] == "ready"
	})
	env := e.do("GET", o+"/environments/"+er["result_id"].(string), tok, nil, 200)
	if env["owner"] != "user:dev@example.test" {
		t.Fatalf("environment owner: %v", env["owner"])
	}
	// A refusal by the environment module fails the run, visibly.
	dup := m(e.do("POST", o+"/self-service/actions/sandbox/runs", dev, map[string]any{"inputs": map[string]any{"name": "lt-dev"}}, 201)["run"])
	if dup["status"] != "failed" || dup["error"] == nil {
		t.Fatalf("duplicate environment: %v", dup)
	}

	// Developers see their own runs; approvers and admins see all.
	if n := len(e.do("GET", o+"/self-service/runs", dev, nil, 200)["items"].([]any)); n != 6 {
		t.Fatalf("developer runs: %d", n)
	}
	e.do("GET", o+"/self-service/runs/"+run["id"].(string), viv, nil, 404)
	if lastAuditSeqAction(e, tok, "selfservice.run_approved") == 0 {
		t.Fatal("approval not audited")
	}

	// The CLI: list, run with inputs typed by the form, list requests.
	dir := t.TempDir()
	bin := filepath.Join(dir, "aeth")
	if out, err := exec.Command("go", "build", "-o", bin, "../../cmd/aeth").CombinedOutput(); err != nil {
		t.Fatalf("build aeth: %v\n%s", err, out)
	}
	e.do("POST", o+"/members", tok, map[string]any{"email": "opa@example.test", "display_name": "Opa", "role": "operator", "password": "long-enough-password"}, 201)
	cli := func(want int, args ...string) string {
		t.Helper()
		c := exec.Command(bin, args...)
		c.Env = append(os.Environ(), "AETH_CONFIG="+filepath.Join(dir, "cli.json"), "AETH_PASSWORD=long-enough-password")
		out, err := c.CombinedOutput()
		code := 0
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		}
		if code != want {
			t.Fatalf("aeth %s: exit %d\n%s", strings.Join(args, " "), code, out)
		}
		return string(out)
	}
	cli(0, "login", "--url", e.ts.URL, "--email", "opa@example.test")
	if out := cli(0, "actions"); !strings.Contains(out, "new-schema") || !strings.Contains(out, "schema*") || !strings.Contains(out, "sandbox") {
		t.Fatalf("aeth actions:\n%s", out)
	}
	if out := cli(0, "run", "new-schema", "schema=cli_one", "--note", "from the CLI"); !strings.Contains(out, "submitted") || !strings.Contains(out, "change ") {
		t.Fatalf("aeth run:\n%s", out)
	}
	if out := cli(0, "run", "sandbox", "name=cli-env", "hours=2"); !strings.Contains(out, "environment ") {
		t.Fatalf("aeth run (environment):\n%s", out)
	}
	cli(1, "run", "sandbox", "name=cli-env2", "hours=two")
	if out := cli(0, "requests"); strings.Count(out, "submitted") != 2 {
		t.Fatalf("aeth requests:\n%s", out)
	}
	cli(1, "requests", "approve", no["id"].(string))
}
