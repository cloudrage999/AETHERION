package api_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

// TestConnectionTest tries connections before they are saved, and an edit of a saved one.
func TestConnectionTest(t *testing.T) {
	e := setup(t)
	prepareTarget(t)
	tok := e.login(adminEmail, adminPass)
	viewer := addMember(e, tok, "viewer@example.test", "viewer")
	host, user, pass, name := targetDSN()
	secret := func(n, v string) string {
		return e.do("POST", acme+"/secrets", tok, map[string]any{"name": n, "value": v}, 201)["ref"].(string)
	}
	good, bad := secret("good", pass), secret("bad", "wrong-"+pass)
	config := func(port int) map[string]any {
		return map[string]any{"host": host, "port": port, "user": user, "database": name, "sslmode": "disable"}
	}
	try := func(body map[string]any) map[string]any {
		t.Helper()
		id := e.do("POST", acme+"/connections/test", tok, body, 202)["run_id"].(string)
		var run map[string]any
		e.drive(func() bool {
			run = e.do("GET", acme+"/workflows/"+id, tok, nil, 200)
			return run["status"] != "running"
		})
		return run
	}
	if r := try(map[string]any{"provider": "postgresql", "config": config(5432), "secret_ref": good}); r["status"] != "succeeded" {
		t.Fatalf("good: %v", r)
	}
	r := try(map[string]any{"provider": "postgresql", "config": config(1), "secret_ref": good})
	if r["status"] != "failed" || r["error"] == "" || strings.Contains(jsonOf(r), pass+"@") {
		t.Fatalf("unreachable: %v", r)
	}
	if n := e.do("GET", acme+"/connections", tok, nil, 200)["items"].([]any); len(n) != 0 {
		t.Fatalf("a test must not save anything: %v", n)
	}
	e.do("POST", acme+"/connections/test", viewer, map[string]any{"provider": "simulated"}, 403)
	e.do("POST", acme+"/connections/test", tok, map[string]any{"provider": "nope"}, 400)
	_ = simConnection2(e, tok, "taken")
	if m := e.do("POST", acme+"/connections", tok, map[string]any{"name": "taken", "provider": "simulated"}, 409); !strings.Contains(jsonOf(m), "with that name") {
		t.Fatalf("taken name: %v", m)
	}
	e.do("POST", acme+"/connections/test", tok, map[string]any{"provider": "postgresql", "config": map[string]any{}}, 400)
	e.do("POST", acme+"/connections/test", tok, map[string]any{"provider": "simulated", "secret_ref": "env:HOME"}, 400)

	// An edit is tried with what it changes; the saved connection stays as it is.
	conn := e.do("POST", acme+"/connections", tok, map[string]any{"name": "db", "provider": "postgresql", "config": config(5432), "secret_ref": good}, 201)["connection"].(map[string]any)["id"].(string)
	if r = try(map[string]any{"connection_id": conn}); r["status"] != "succeeded" {
		t.Fatalf("saved: %v", r)
	}
	if r = try(map[string]any{"connection_id": conn, "config": config(1)}); r["status"] != "failed" {
		t.Fatalf("edit: %v", r)
	}
	// The edit's own credential is the one that is used. A server that trusts local connections
	// accepts any password, so this only says something where a wrong one is refused.
	if r = try(map[string]any{"connection_id": conn, "secret_ref": bad}); r["status"] != "failed" && !trustsAnyPassword(e, host, user, name, "wrong-"+pass) {
		t.Fatalf("wrong credential: %v", r)
	}
	c := e.do("GET", acme+"/connections/"+conn, tok, nil, 200)["connection"].(map[string]any)
	if c["status"] != "new" || c["config"].(map[string]any)["port"] != float64(5432) {
		t.Fatalf("the saved connection changed: %v", c)
	}
	if d := e.do("GET", acme+"/dead-letters", tok, nil, 200); strings.Contains(jsonOf(d), "connection.test") {
		t.Fatalf("a failed test is an answer, not work to repeat: %v", d)
	}
}

func trustsAnyPassword(e *env, host, user, name, pass string) bool {
	c, err := pgx.Connect(e.ctx, fmt.Sprintf("host=%s user=%s dbname=%s password=%s sslmode=disable", host, user, name, pass))
	if err != nil {
		return false
	}
	_ = c.Close(e.ctx)
	return true
}
