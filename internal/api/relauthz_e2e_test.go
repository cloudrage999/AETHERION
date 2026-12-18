package api_test

import (
	"fmt"
	"io/fs"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/blueprints/examples"
)

// TestRelationshipAuthz covers optional relationship-based authorization with a real OpenFGA
// (CAP-SEC-005): AETHERION's model is written to a per-organization store, grants on
// environments, projects and teams extend what a role allows (grant mode) or are also required
// below admin (restrict mode), a project grant reaches its environments, revocation takes
// effect, and an unreachable OpenFGA fails closed without locking out admins.
func TestRelationshipAuthz(t *testing.T) {
	fga := os.Getenv("AETHER_TEST_OPENFGA")
	if fga == "" {
		t.Skip("AETHER_TEST_OPENFGA not set (scripts/test-targets.sh infra)")
	}
	key := os.Getenv("AETHER_TEST_OPENFGA_KEY")
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	orgID := mustOrgID(e, tok, "acme")
	member := func(email, role string) (string, string) {
		e.do("POST", o+"/members", tok, map[string]any{"email": email, "display_name": role, "role": role, "password": "long-enough-password"}, 201)
		var id string
		if err := e.srv.DB.System(e.ctx, func(tx pgx.Tx) error {
			return tx.QueryRow(e.ctx, `SELECT id::text FROM users WHERE email=$1`, email).Scan(&id)
		}); err != nil {
			t.Fatal(err)
		}
		return e.login(email, "long-enough-password"), id
	}
	viewer, viewerID := member("viewer-fga@example.test", "viewer")
	dev, devID := member("dev-fga@example.test", "developer")

	sim := e.do("POST", o+"/connections", tok, map[string]any{"name": "sim", "provider": "simulated", "discover": true}, 201)["connection"].(map[string]any)["id"].(string)
	e.drive(func() bool {
		return e.do("GET", o+"/connections/"+sim, tok, nil, 200)["connection"].(map[string]any)["status"] == "connected"
	})
	src, _ := fs.ReadFile(examples.FS, "checkout-load-test.yaml")
	bp := e.do("POST", o+"/blueprints", tok, map[string]any{"source": string(src)}, 201)["id"].(string)
	e.do("POST", o+"/blueprints/"+bp+"/publish", tok, nil, 200)
	proj := e.do("POST", o+"/projects", tok, map[string]any{"slug": "pay", "name": "Payments"}, 201)["id"].(string)
	inProject := e.do("POST", o+"/environments", tok, map[string]any{"name": "pay-test", "type": "test", "blueprint_id": bp, "project_id": proj, "bindings": map[string]any{"platform": sim}, "ttl_hours": 2}, 201)["id"].(string)
	loose := e.do("POST", o+"/environments", tok, map[string]any{"name": "scratch", "type": "test", "blueprint_id": bp, "bindings": map[string]any{"platform": sim}, "ttl_hours": 2}, 201)["id"].(string)
	e.drive(func() bool {
		for _, id := range []string{inProject, loose} {
			if e.do("GET", o+"/environments/"+id, tok, nil, 200)["status"] != "ready" {
				return false
			}
		}
		return true
	})
	extend := func(who, env string, want int) {
		t.Helper()
		e.do("POST", o+"/environments/"+env+"/extend", who, map[string]any{"ttl_hours": 3}, want)
	}

	// Without relationship authorization, roles alone decide.
	extend(viewer, loose, 403)
	extend(dev, loose, 200)
	e.do("POST", o+"/relationship-grants", tok, map[string]any{"subject": "user:" + viewerID, "relation": "operator", "object": "environment:" + loose}, 409)

	// Configuration: the token is a reference; only admins configure.
	e.do("POST", o+"/secrets", tok, map[string]any{"name": "fga-key", "value": key}, 201)
	cfg := map[string]any{"url": fga, "allow_http": true, "token_ref": "local:fga-key", "mode": "sideways"}
	e.do("PUT", o+"/relationship-authz", tok, cfg, 400)
	cfg["mode"], cfg["token_ref"] = "grant", ""
	e.do("PUT", o+"/relationship-authz", tok, cfg, 400)
	cfg["token_ref"] = "local:fga-key"
	e.do("PUT", o+"/relationship-authz", dev, cfg, 403)
	st := e.do("PUT", o+"/relationship-authz", tok, cfg, 200)
	if st["store_id"] == "" || st["model_id"] == "" || st["mode"] != "grant" {
		t.Fatalf("settings: %v", st)
	}
	if got := fmt.Sprint(e.do("GET", o+"/relationship-authz", tok, nil, 200)); strings.Contains(got, key) {
		t.Fatal("the OpenFGA key must never be returned")
	}

	// Grants are validated against the model and the organization.
	grant := func(subject, relation, object string, want int) map[string]any {
		t.Helper()
		return e.do("POST", o+"/relationship-grants", tok, map[string]any{"subject": subject, "relation": relation, "object": object}, want)
	}
	grant("user:"+viewerID, "admin", "environment:"+loose, 400)
	grant("user:"+viewerID, "operator", "cluster:"+loose, 400)
	grant("user:00000000-0000-4000-8000-000000000000", "operator", "environment:"+loose, 404)
	grant("user:"+viewerID, "operator", "environment:00000000-0000-4000-8000-000000000000", 404)
	grant("team:sre#member", "member", "team:ops", 400)
	e.do("POST", o+"/relationship-grants", dev, map[string]any{"subject": "user:" + devID, "relation": "operator", "object": "environment:" + loose}, 403)

	// Grant mode: a direct environment grant lets a viewer operate that environment only.
	g := grant("user:"+viewerID, "operator", "environment:"+loose, 201)
	if again := grant("user:"+viewerID, "operator", "environment:"+loose, 201); again["id"] != g["id"] {
		t.Fatalf("a repeated grant is the same grant: %v vs %v", again, g)
	}
	extend(viewer, loose, 200)
	extend(viewer, inProject, 403)
	extend(dev, inProject, 200) // the role still decides for everyone else

	// A team that edits the project operates every environment in it (environment -> project).
	team := grant("user:"+viewerID, "member", "team:sre", 201)
	grant("team:sre#member", "editor", "project:"+proj, 201)
	extend(viewer, inProject, 200)
	chk := func(user, rel, obj string) bool {
		return e.do("GET", o+"/relationship-check?user_id="+user+"&relation="+rel+"&object="+obj, tok, nil, 200)["allowed"] == true
	}
	if !chk(viewerID, "operator", "environment:"+inProject) || chk(devID, "operator", "environment:"+inProject) {
		t.Fatal("checks must follow team -> project -> environment")
	}
	if n := len(e.do("GET", o+"/relationship-grants", tok, nil, 200)["grants"].([]any)); n != 3 {
		t.Fatalf("grants listed: %d", n)
	}

	// Revoking the team membership removes access through the project.
	e.do("DELETE", o+"/relationship-grants/"+team["id"].(string), tok, nil, 200)
	extend(viewer, inProject, 403)
	e.do("DELETE", o+"/relationship-grants/"+team["id"].(string), tok, nil, 404)

	// Restrict mode: below admin, the relationship is also required; admins are never restricted.
	cfg["mode"] = "restrict"
	if st2 := e.do("PUT", o+"/relationship-authz", tok, cfg, 200); st2["store_id"] != st["store_id"] {
		t.Fatal("the same OpenFGA keeps the same store and grants")
	}
	extend(dev, inProject, 403)
	extend(tok, inProject, 200)
	grant("user:"+devID, "operator", "environment:"+inProject, 201)
	extend(dev, inProject, 200)
	extend(viewer, loose, 200) // the earlier grant survived the mode change

	// OpenFGA unreachable: restricted operations fail closed, grants stop applying, admins work.
	if err := e.srv.DB.InTenant(e.ctx, orgID, func(tx pgx.Tx) error {
		_, err := tx.Exec(e.ctx, `UPDATE relationship_authz SET url='http://127.0.0.1:9' WHERE tenant_id=$1`, orgID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	extend(dev, inProject, 503)
	extend(viewer, loose, 403)
	extend(tok, inProject, 200)

	if lastAuditSeqAction(e, tok, "relauthz.granted") == 0 || lastAuditSeqAction(e, tok, "relauthz.revoked") == 0 {
		t.Fatal("grants and revocations are audited")
	}
}
