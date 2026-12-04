package api_test

// End-to-end tests for identity and administration: organisation settings with server-side
// enforcement (ADM-001), member administration (ADM-002), notifications and activity
// (ADM-003), connection administration (CMD-003), service accounts (TEN-007), session
// control (TEN-012), token exchange (TEN-017), projects and products with membership
// (PRJ-001/004), access reviews (SEC-012), offboarding (SEC-030) and cross-tenant
// isolation of every new surface (TEN-015).

import (
	"fmt"
	"strings"
	"testing"
)

func TestIdentityAdmin(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	me := e.do("GET", "/api/v1/me", tok, nil, 200)["user"].(map[string]any)["id"].(string)

	// ---- settings are enforced server-side (ADM-001) ----
	st := e.do("GET", o+"/settings", tok, nil, 200)["settings"].(map[string]any)
	if st["max_token_ttl_days"].(float64) != 90 {
		t.Fatalf("default settings: %v", st)
	}
	e.do("PUT", o+"/settings", tok, map[string]any{"allowed_providers": []string{"nope"}, "max_token_ttl_days": 10}, 400)
	e.do("PUT", o+"/settings", tok, map[string]any{"allowed_providers": []string{"postgresql"}, "max_token_ttl_days": 10, "require_project_for_changes": true}, 200)
	e.do("POST", o+"/connections", tok, map[string]any{"name": "sim0", "provider": "simulated"}, 403)
	e.do("POST", o+"/tokens", tok, map[string]any{"name": "long", "scopes": []string{"read"}, "ttl_days": 20}, 400)
	e.do("PUT", o+"/settings", tok, map[string]any{"allowed_providers": []string{}, "max_token_ttl_days": 10, "require_project_for_changes": true}, 200)
	sim := e.do("POST", o+"/connections", tok, map[string]any{"name": "sim", "provider": "simulated", "discover": true}, 201)["connection"].(map[string]any)["id"].(string)
	e.drive(func() bool {
		return e.do("GET", o+"/connections/"+sim, tok, nil, 200)["connection"].(map[string]any)["status"] == "connected"
	})
	chg := map[string]any{"connection_id": sim, "operation": "simulated.scale_deployment", "environment": "development",
		"params": map[string]any{"deployment": "search", "replicas": 2}}
	if e.do("POST", o+"/changes", tok, chg, 400)["error"].(map[string]any)["code"] != "project_required" {
		t.Fatal("require_project_for_changes must be enforced")
	}
	e.do("PUT", o+"/settings", tok, map[string]any{"max_token_ttl_days": 90}, 200)
	e.do("PATCH", o, tok, map[string]any{"name": "Acme Holdings"}, 200)
	if mustOrgName(e, tok, "acme") != "Acme Holdings" {
		t.Fatal("rename")
	}

	// ---- members (ADM-002) ----
	e.do("POST", o+"/members", tok, map[string]any{"email": "bob@example.test", "display_name": "Bob", "role": "viewer", "password": "bob-long-password"}, 201)
	e.do("POST", o+"/members", tok, map[string]any{"email": "carol@example.test", "display_name": "Carol", "role": "operator", "password": "carol-long-password"}, 201)
	bob, carol := memberID(e, tok, "bob@example.test"), memberID(e, tok, "carol@example.test")
	e.do("PATCH", o+"/members/"+bob, tok, map[string]any{"role": "operator"}, 200)
	e.do("PATCH", o+"/members/"+me, tok, map[string]any{"role": "viewer"}, 409) // last owner
	e.do("PATCH", o+"/members/"+bob, tok, map[string]any{"role": "wizard"}, 400)
	btok := e.login("bob@example.test", "bob-long-password")
	e.do("PATCH", o+"/members/"+carol, btok, map[string]any{"role": "admin"}, 403) // operators cannot manage members

	// ---- sessions (TEN-012) ----
	b2 := e.login("bob@example.test", "bob-long-password")
	if n := len(e.do("GET", "/api/v1/me/sessions", b2, nil, 200)["items"].([]any)); n < 2 {
		t.Fatalf("bob sessions: %d", n)
	}
	e.do("POST", "/api/v1/me/sessions/revoke-others", b2, nil, 200)
	e.do("GET", "/api/v1/me", btok, nil, 401)
	e.do("GET", "/api/v1/me", b2, nil, 200)
	got := e.do("POST", o+"/members/"+bob+"/revoke-sessions", tok, map[string]any{"reason": "lost laptop"}, 200)
	if got["revoked"].(float64) != 1 {
		t.Fatalf("admin revoke: %v", got)
	}
	e.do("GET", "/api/v1/me", b2, nil, 401)
	if lastAuditSeqAction(e, tok, "member.sessions_revoke") == 0 {
		t.Fatal("session revocation must be audited")
	}

	// ---- service accounts (TEN-007) ----
	sa := e.do("POST", o+"/service-accounts", tok, map[string]any{"name": "ci-bot", "description": "pipeline", "role": "operator"}, 201)
	saID := sa["id"].(string)
	e.do("POST", o+"/service-accounts", tok, map[string]any{"name": "Bad Name"}, 400)
	e.do("POST", o+"/service-accounts", tok, map[string]any{"name": "root-bot", "role": "owner"}, 400)
	e.do("POST", o+"/service-accounts/"+saID+"/tokens", tok, map[string]any{"name": "t", "scopes": []string{"read"}, "ttl_days": 365}, 400)
	satok := e.do("POST", o+"/service-accounts/"+saID+"/tokens", tok, map[string]any{"name": "deploy", "scopes": []string{"read", "change:create"}, "ttl_days": 7}, 201)["token"].(string)
	e.do("GET", o+"/entities", satok, nil, 200)
	e.do("POST", "/api/v1/auth/login", "", map[string]any{"email": "ci-bot@acme.service.aetherion.invalid", "password": "anything-at-all"}, 401)
	sas := e.do("GET", o+"/service-accounts", tok, nil, 200)["items"].([]any)
	if len(sas) != 1 || sas[0].(map[string]any)["role"] != "operator" || len(sas[0].(map[string]any)["tokens"].([]any)) != 1 {
		t.Fatalf("service accounts: %v", sas)
	}
	e.do("POST", o+"/projects", tok, map[string]any{"slug": "payments", "name": "Payments"}, 201)

	// ---- token exchange (TEN-017) ----
	ci := e.do("POST", o+"/tokens", tok, map[string]any{"name": "ci", "scopes": []string{"read"}, "ttl_days": 5}, 201)
	citok, ciID := ci["token"].(string), ci["meta"].(map[string]any)["id"].(string)
	e.do("POST", o+"/tokens/delegate", citok, map[string]any{"purpose": "escalate", "scopes": []string{"*"}}, 403)
	e.do("POST", o+"/tokens/delegate", citok, map[string]any{"purpose": "too long", "scopes": []string{"inventory:read"}, "ttl_seconds": 7200}, 403)
	dl := e.do("POST", o+"/tokens/delegate", citok, map[string]any{"purpose": "nightly report", "scopes": []string{"inventory:read"}, "ttl_seconds": 600}, 201)
	child := dl["token"].(string)
	if dl["meta"].(map[string]any)["parent_token_id"] != ciID {
		t.Fatalf("delegated token must link its parent: %v", dl["meta"])
	}
	e.do("GET", o+"/entities", child, nil, 200)
	e.do("GET", o+"/changes", child, nil, 403)
	e.do("DELETE", o+"/tokens/"+ciID, tok, nil, 204)
	e.do("GET", o+"/entities", child, nil, 401) // dies with its parent
	sess := e.do("POST", o+"/tokens/delegate", tok, map[string]any{"purpose": "script", "scopes": []string{"change:read"}, "ttl_seconds": 300}, 201)["token"].(string)
	e.do("GET", o+"/changes", sess, nil, 200)

	// ---- projects and products with membership (PRJ-001/004) ----
	pid := projectID(e, tok, "payments")
	p := e.do("PATCH", o+"/projects/"+pid, tok, map[string]any{"kind": "product", "access": "members", "description": "card rails"}, 200)
	if p["kind"] != "product" || p["access"] != "members" {
		t.Fatalf("project patch: %v", p)
	}
	e.do("PATCH", o+"/projects/"+pid, tok, map[string]any{"access": "secret"}, 400)
	ctok := e.login("carol@example.test", "carol-long-password")
	chg["project_id"] = pid
	e.do("POST", o+"/changes", ctok, chg, 403) // members-only, carol not a contributor
	e.do("PUT", o+"/projects/"+pid+"/members/"+carol, tok, map[string]any{"role": "viewer"}, 200)
	e.do("POST", o+"/changes", ctok, chg, 403)
	e.do("PUT", o+"/projects/"+pid+"/members/"+carol, tok, map[string]any{"role": "contributor"}, 200)
	e.do("PUT", o+"/projects/"+pid+"/members/"+carol, ctok, map[string]any{"role": "lead"}, 403) // only leads/admins administer
	cid := e.do("POST", o+"/changes", ctok, chg, 201)["id"].(string)
	e.waitTerminal(ctok, "acme", cid)
	pm := e.do("GET", o+"/projects/"+pid, tok, nil, 200)["members"].([]any)
	if len(pm) != 1 || pm[0].(map[string]any)["role"] != "contributor" {
		t.Fatalf("project members: %v", pm)
	}
	e.do("PATCH", o+"/projects/"+pid, tok, map[string]any{"archived": true}, 200)
	if e.do("POST", o+"/changes", ctok, chg, 409)["error"].(map[string]any)["code"] != "conflict" {
		t.Fatal("archived projects take no new work")
	}
	e.do("PATCH", o+"/projects/"+pid, tok, map[string]any{"archived": false}, 200)

	// ---- notifications and activity (ADM-003) ----
	e.drive(func() bool {
		return e.do("GET", o+"/notifications?unread=1", ctok, nil, 200)["unread"].(float64) >= 1
	})
	inbox := e.do("GET", o+"/notifications", ctok, nil, 200)
	n0 := inbox["items"].([]any)[0].(map[string]any)
	if n0["kind"] != "change_finished" || !strings.HasPrefix(n0["link"].(string), "changes/") {
		t.Fatalf("notification: %v", n0)
	}
	e.do("POST", o+"/notifications/"+n0["id"].(string)+"/read", ctok, nil, 200)
	e.do("POST", o+"/notifications/read-all", ctok, nil, 200)
	if e.do("GET", o+"/notifications", ctok, nil, 200)["unread"].(float64) != 0 {
		t.Fatal("read-all")
	}
	if len(e.do("GET", o+"/notifications", tok, nil, 200)["items"].([]any)) != 0 {
		t.Fatal("notifications are personal")
	}
	feed := e.do("GET", o+"/activity?limit=5", btokFresh(e), nil, 200)["items"].([]any)
	if len(feed) != 5 || strings.Contains(fmt.Sprint(feed), "payload") {
		t.Fatalf("activity feed: %v", feed)
	}

	// ---- connection administration (CMD-003) ----
	c := e.do("PATCH", o+"/connections/"+sim, tok, map[string]any{"name": "sim-primary", "tier": "non_production"}, 200)["connection"].(map[string]any)
	if c["name"] != "sim-primary" || c["tier"] != "non_production" {
		t.Fatalf("connection patch: %v", c)
	}
	e.do("PATCH", o+"/connections/"+sim, tok, map[string]any{"config": map[string]any{"api_token": "x"}}, 400)
	e.do("POST", o+"/connections/"+sim+"/retire", tok, map[string]any{}, 400)
	c = e.do("POST", o+"/connections/"+sim+"/retire", tok, map[string]any{"reason": "replaced"}, 200)["connection"].(map[string]any)
	if c["status"] != "retired" || c["management_mode"] != "retired" {
		t.Fatalf("retire: %v", c)
	}
	e.do("POST", o+"/connections/"+sim+"/discover", tok, nil, 409)
	delete(chg, "project_id")
	e.do("PUT", o+"/settings", tok, map[string]any{"max_token_ttl_days": 90}, 200)
	e.do("POST", o+"/changes", tok, chg, 400)
	e.do("PATCH", o+"/connections/"+sim, tok, map[string]any{"name": "again"}, 409)

	// ---- access review (SEC-012) ----
	rv := e.do("POST", o+"/access-reviews", tok, map[string]any{"name": "Q4 access review", "due_days": 14}, 201)
	rid := rv["id"].(string)
	e.do("POST", o+"/access-reviews/"+rid+"/complete", tok, nil, 409) // undecided items
	items := e.do("GET", o+"/access-reviews/"+rid, tok, nil, 200)["items"].([]any)
	var selfItem, saTokItem string
	for _, x := range items {
		it := x.(map[string]any)
		if it["user_id"] == me {
			if selfItem == "" {
				selfItem = it["id"].(string)
			}
			continue
		}
		if it["subject_kind"] == "api_token" && it["user_id"] == saID {
			saTokItem = it["id"].(string)
		}
	}
	if selfItem == "" || saTokItem == "" {
		t.Fatalf("review snapshot misses subjects: %v", items)
	}
	e.do("POST", o+"/access-reviews/"+rid+"/items/"+selfItem+"/decide", tok, map[string]any{"decision": "keep"}, 403)
	// Admin cannot certify themselves or service accounts they own: bob (an operator promoted to admin) reviews those.
	e.do("PATCH", o+"/members/"+bob, tok, map[string]any{"role": "admin"}, 200)
	bt := e.login("bob@example.test", "bob-long-password")
	e.do("POST", o+"/access-reviews/"+rid+"/items/"+saTokItem+"/decide", tok, map[string]any{"decision": "keep"}, 403)
	for _, x := range items {
		it := x.(map[string]any)
		reviewer := tok
		if it["user_id"] == me || it["user_id"] == saID {
			reviewer = bt
		}
		if it["user_id"] == bob {
			reviewer = tok
		}
		d := "keep"
		if it["id"] == saTokItem {
			d = "revoke"
		}
		e.do("POST", o+"/access-reviews/"+rid+"/items/"+it["id"].(string)+"/decide", reviewer, map[string]any{"decision": d, "note": "quarterly"}, 200)
	}
	done := e.do("POST", o+"/access-reviews/"+rid+"/complete", tok, nil, 200)
	if done["status"] != "completed" || done["evidence_id"] == nil || done["revoke"].(float64) != 1 {
		t.Fatalf("review complete: %v", done)
	}
	e.do("GET", o+"/entities", satok, nil, 401) // revoked by the review
	e.do("GET", o+"/evidence/"+done["evidence_id"].(string), tok, nil, 200)

	// ---- offboarding (SEC-030) ----
	e.do("POST", o+"/service-accounts/"+saID+"/disable", tok, map[string]any{"reason": "pipeline retired"}, 204)
	e.do("POST", o+"/members/"+carol+"/offboard", tok, map[string]any{"transfer_to": carol, "reason": "x"}, 400)
	ob := e.do("POST", o+"/members/"+carol+"/offboard", tok, map[string]any{"transfer_to": me, "reason": "left the company"}, 200)
	if ob["evidence_id"] == nil || ob["sessions_revoked"] != true || ob["previous_role"] != "operator" {
		t.Fatalf("offboard: %v", ob)
	}
	e.do("GET", "/api/v1/me", ctok, nil, 401)
	if memberIDOrEmpty(e, tok, "carol@example.test") != "" {
		t.Fatal("offboarded member still listed")
	}
	e.do("DELETE", o+"/members/"+bob, tok, nil, 204)
	e.do("GET", o+"/entities", bt, nil, 404)
}

// TestAdminTenantIsolation checks that every new per-tenant surface is invisible across
// organisations (TEN-015): settings, service accounts, notifications, activity, reviews,
// projects, connections, dead letters, evidence and the event stream.
func TestAdminTenantIsolation(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	e.do("POST", "/api/v1/orgs/acme/members", tok, map[string]any{"email": "bob@example.test", "display_name": "Bob", "role": "viewer", "password": "bob-long-password"}, 201)
	btok := e.login("bob@example.test", "bob-long-password")
	e.do("POST", "/api/v1/orgs", btok, map[string]any{"slug": "bobco", "name": "Bob Co"}, 201)
	b := "/api/v1/orgs/bobco"
	sa := e.do("POST", b+"/service-accounts", btok, map[string]any{"name": "bot"}, 201)["id"].(string)
	rv := e.do("POST", b+"/access-reviews", btok, map[string]any{"name": "r"}, 201)
	e.do("POST", b+"/projects", btok, map[string]any{"slug": "xproj", "name": "X"}, 201)
	pid := projectIDIn(e, btok, "bobco", "xproj")
	ev := rv["id"].(string)

	for _, path := range []string{"/settings", "/service-accounts", "/notifications", "/activity", "/access-reviews", "/access-reviews/" + ev,
		"/projects/" + pid, "/dead-letters", "/events/stream", "/change-ledger"} {
		e.do("GET", b+path, tok, nil, 404)
	}
	e.do("POST", b+"/service-accounts/"+sa+"/tokens", tok, map[string]any{"name": "x", "scopes": []string{"read"}}, 404)
	// Same ids through acme's path: not found (RLS + tenant checks).
	a := "/api/v1/orgs/acme"
	e.do("POST", a+"/service-accounts/"+sa+"/tokens", tok, map[string]any{"name": "x", "scopes": []string{"read"}}, 404)
	e.do("POST", a+"/service-accounts/"+sa+"/disable", tok, map[string]any{}, 404)
	e.do("GET", a+"/access-reviews/"+ev, tok, nil, 404)
	e.do("GET", a+"/projects/"+pid, tok, nil, 404)
	e.do("PATCH", a+"/projects/"+pid, tok, map[string]any{"name": "pwn"}, 404)
	if e.do("GET", b+"/projects/"+pid, btok, nil, 200)["project"] == nil {
		t.Fatal("bobco data must survive")
	}
	// Bob's token for bobco cannot read acme's notifications or delegate into acme.
	bt := e.do("POST", b+"/tokens", btok, map[string]any{"name": "t", "scopes": []string{"read"}}, 201)["token"].(string)
	e.do("GET", a+"/notifications", bt, nil, 404)
	e.do("POST", a+"/tokens/delegate", bt, map[string]any{"purpose": "x", "scopes": []string{"inventory:read"}}, 404)
}

func btokFresh(e *env) string { return e.login(adminEmail, adminPass) }

func mustOrgName(e *env, tok, slug string) string {
	return e.do("GET", "/api/v1/orgs/"+slug, tok, nil, 200)["org"].(map[string]any)["name"].(string)
}

func memberIDIn(e *env, tok, org, email string) string {
	for _, m := range e.do("GET", "/api/v1/orgs/"+org+"/members", tok, nil, 200)["items"].([]any) {
		mm := m.(map[string]any)
		if mm["email"] == email {
			return mm["user_id"].(string)
		}
	}
	return ""
}

func memberIDOrEmpty(e *env, tok, email string) string { return memberIDIn(e, tok, "acme", email) }

func memberID(e *env, tok, email string) string {
	id := memberIDIn(e, tok, "acme", email)
	if id == "" {
		e.t.Fatalf("member %s not found", email)
	}
	return id
}

func projectIDIn(e *env, tok, org, slug string) string {
	for _, p := range e.do("GET", "/api/v1/orgs/"+org+"/projects", tok, nil, 200)["items"].([]any) {
		pp := p.(map[string]any)
		if pp["slug"] == slug {
			return pp["id"].(string)
		}
	}
	e.t.Fatalf("project %s not found", slug)
	return ""
}

func projectID(e *env, tok, slug string) string { return projectIDIn(e, tok, "acme", slug) }
