package api_test

// Organization boundaries around shared secrets and ownership, sign-in protection, and resources
// left behind by a failed environment.

import (
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

func TestSharedSecretsNeedAGrant(t *testing.T) {
	t.Setenv("AETHER_SECRET_ACME_DB", "acme-password")
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	viewer := addMember(e, tok, "viewer@example.test", "viewer")
	// Anyone may create an organization, and its owner may create connections in it.
	e.do("POST", "/api/v1/orgs", viewer, map[string]any{"slug": "other", "name": "Other"}, 201)
	in := map[string]any{"name": "x", "provider": "simulated", "secret_ref": "env:AETHER_SECRET_ACME_DB"}
	if r := e.do("POST", "/api/v1/orgs/other/connections", viewer, in, 403); !strings.Contains(toJSON(r), "secret_ref_not_granted") {
		t.Fatalf("refusal: %v", r)
	}
	org := func(slug string) (id string) {
		if err := e.srv.DB.System(e.ctx, func(tx pgx.Tx) error {
			return tx.QueryRow(e.ctx, `SELECT id::text FROM organizations WHERE slug=$1`, slug).Scan(&id)
		}); err != nil {
			t.Fatal(err)
		}
		return id
	}
	// The store refuses too, whichever feature asks.
	for _, ref := range []string{"env:AETHER_SECRET_ACME_DB", "vault:secret/acme/db#password", "plugin:files:acme/db"} {
		if v, err := e.srv.Secrets.Resolve(e.ctx, org("other"), ref); err == nil || v != "" || !strings.Contains(err.Error(), "not allowed for this organization") {
			t.Fatalf("%s resolved for another organization: %q %v", ref, v, err)
		}
	}
	// The operator's own organization keeps working without setup.
	if v, err := e.srv.Secrets.Resolve(e.ctx, org("acme"), "env:AETHER_SECRET_ACME_DB"); err != nil || v != "acme-password" {
		t.Fatalf("operator organization: %q %v", v, err)
	}

	const grants = "/api/v1/platform/secret-grants"
	e.do("GET", grants, viewer, nil, 403)
	g := map[string]any{"org": "other", "pattern": "env:AETHER_SECRET_ACME_*", "reason": "shared reporting database"}
	e.do("POST", grants, viewer, g, 403)
	e.do("POST", grants, tok, map[string]any{"org": "other", "pattern": "*", "reason": "x"}, 400)
	e.do("POST", grants, tok, map[string]any{"org": "nope", "pattern": "env:*", "reason": "x"}, 404)
	e.do("POST", grants, tok, g, 201)
	e.do("POST", "/api/v1/orgs/other/connections", viewer, in, 201)
	items := e.do("GET", grants+"?org=other", tok, nil, 200)["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("grants: %v", items)
	}
	e.do("DELETE", grants+"/"+items[0].(map[string]any)["id"].(string), tok, nil, 204)
	if _, err := e.srv.Secrets.Resolve(e.ctx, org("other"), "env:AETHER_SECRET_ACME_DB"); err == nil {
		t.Fatal("a withdrawn grant must stop resolving")
	}
	if log := toJSON(e.do("GET", "/api/v1/orgs/other/audit", viewer, nil, 200)); !strings.Contains(log, "secret_ref.grant") || !strings.Contains(log, "secret_ref.revoke") {
		t.Fatal("grants must be in the organization's audit log")
	}
}

func TestOnlyOwnersChangeOwners(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	addMember(e, tok, "owner2@example.test", "owner")
	admin := addMember(e, tok, "admin2@example.test", "admin")
	e.do("POST", acme+"/members", admin, map[string]any{"email": "owner2@example.test", "role": "viewer"}, 403)
	e.do("POST", acme+"/members", tok, map[string]any{"email": "owner2@example.test", "role": "viewer"}, 201)
}

func TestSignInDelayAndPasswordChange(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	addMember(e, tok, "u@example.test", "viewer")
	mine, other := e.login("u@example.test", "long-password-1"), e.login("u@example.test", "long-password-1")
	change := func(tok, cur, next string, want int) map[string]any {
		return e.do("POST", "/api/v1/auth/password", tok, map[string]any{"current_password": cur, "new_password": next}, want)
	}
	change(mine, "wrong", "another-password-2", 403)
	change(mine, "long-password-1", "short", 400)
	if r := change(mine, "long-password-1", "another-password-2", 200); r["sessions_ended"].(float64) < 1 {
		t.Fatalf("other sessions must end: %v", r)
	}
	e.do("GET", "/api/v1/me", mine, nil, 200)
	e.do("GET", "/api/v1/me", other, nil, 401)

	attempt := func(email, pw string, want int) {
		e.do("POST", "/api/v1/auth/login", "", map[string]any{"email": email, "password": pw}, want)
	}
	attempt("u@example.test", "long-password-1", 401)
	attempt("u@example.test", "another-password-2", 200)
	// Known and unknown accounts are delayed alike, and the right password does not skip the wait.
	for _, email := range []string{"u@example.test", "nobody@example.test"} {
		for range 6 {
			attempt(email, "wrong", 401)
		}
		attempt(email, "another-password-2", 429)
	}
	attempt(adminEmail, adminPass, 200) // others are not affected
	execSQL(e, `UPDATE login_throttle SET blocked_until=now()`)
	attempt("u@example.test", "another-password-2", 200)
	attempt("u@example.test", "wrong", 401) // the count started again
	attempt("u@example.test", "another-password-2", 200)
}

// A resource whose change failed after it was applied still exists: teardown must remove it.
func TestTeardownRemovesFailedResources(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	conn := simConnection(e, tok, nil)
	bp := e.do("POST", acme+"/blueprints", tok, map[string]any{"source": `apiVersion: aetherion.io/v1
kind: Blueprint
metadata: {name: leak, version: 1.0.0, title: Leak, description: leak, owner: sre}
constraints: {environment_types: [test], max_ttl_hours: 8}
bindings:
  - {name: cluster, provider: simulated, description: x}
resources:
  - id: a
    title: Applied, then fails verification
    binding: cluster
    operation: simulated.scale_deployment
    params: {deployment: checkout, replicas: 6, fail_verification: true}
    teardown:
      operation: simulated.scale_deployment
      params: {deployment: checkout, replicas: 2}
  - id: b
    title: Never started
    binding: cluster
    operation: simulated.scale_deployment
    params: {deployment: search, replicas: 6}
    depends_on: [a]
    teardown:
      operation: simulated.scale_deployment
      params: {deployment: search, replicas: 2}
`}, 201)["id"].(string)
	e.do("POST", acme+"/blueprints/"+bp+"/publish", tok, nil, 200)
	id := e.do("POST", acme+"/environments", tok, map[string]any{"name": "leaky", "type": "test", "blueprint_id": bp,
		"bindings": map[string]any{"cluster": conn}, "ttl_hours": 2}, 201)["id"].(string)
	get := func() map[string]any { return e.do("GET", acme+"/environments/"+id, tok, nil, 200) }
	e.drive(func() bool { return get()["status"] == "failed" })
	e.do("POST", acme+"/environments/"+id+"/teardown", tok, map[string]any{"reason": "done"}, 0)
	e.drive(func() bool { s := get()["status"]; return s == "torn_down" || s == "teardown_failed" })
	r := resources(get())
	if get()["status"] != "torn_down" || r["a"]["status"] != "torn_down" || r["a"]["teardown_change_id"] == nil || r["b"]["status"] != "skipped" {
		t.Fatalf("environment %v, a=%v, b=%v", get()["status"], r["a"], r["b"])
	}
}
