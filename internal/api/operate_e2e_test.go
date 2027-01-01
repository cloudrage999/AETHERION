package api_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func inboxGroup(e *env, tok, kind, source string) map[string]any {
	e.t.Helper()
	for _, g := range e.do("GET", acme+"/attention", tok, nil, 200)["groups"].([]any) {
		if g := g.(map[string]any); g["kind"] == kind && g["source"] == source {
			return g
		}
	}
	return nil
}

func TestChangeFreezeHoldsForSeniorApproval(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	approver := addMember(e, tok, "approver@example.test", "approver")
	operator := addMember(e, tok, "operator@example.test", "operator")
	conn := simConnection(e, tok, nil)
	hour := time.Now().Add(time.Hour)
	freezes := acme + "/change-freezes"
	settle := func(id string) map[string]any { return e.waitTerminal(tok, "acme", id) }

	// Only who manages policy declares a freeze, and only a sensible one.
	e.do("POST", freezes, approver, map[string]any{"name": "x", "reason": "y", "ends_at": hour}, 403)
	for _, bad := range []map[string]any{
		{"name": "x", "ends_at": hour},
		{"name": "x", "reason": "y", "ends_at": time.Now().Add(-time.Hour)},
		{"name": "x", "reason": "y", "ends_at": time.Now().Add(91 * 24 * time.Hour)},
		{"name": "x", "reason": "y", "ends_at": hour, "environments": []string{"mars"}},
	} {
		e.do("POST", freezes, tok, bad, 400)
	}

	// A production change waits for approval before the freeze starts.
	before := scaleCheckout(e, operator, conn, "production", 4, nil)
	if s := settle(before)["status"]; s != "awaiting_approval" {
		t.Fatalf("before the freeze: %v", s)
	}
	e.do("POST", freezes, tok, map[string]any{"name": "later", "reason": "planned", "starts_at": hour, "ends_at": hour.Add(time.Hour)}, 201)
	if s := settle(scaleCheckout(e, operator, conn, "development", 5, nil))["status"]; s != "succeeded" {
		t.Fatalf("a scheduled freeze must not hold anything yet: %v", s)
	}
	f := e.do("POST", freezes, tok, map[string]any{"name": "Year end", "reason": "books are closing", "environments": []string{"production", "development"}, "ends_at": hour}, 201)
	if f["state"] != "active" {
		t.Fatalf("freeze: %v", f)
	}

	// What policy would approve by itself now waits; other environments go on.
	if s := settle(scaleCheckout(e, operator, conn, "test", 7, nil))["status"]; s != "succeeded" {
		t.Fatalf("environment outside the freeze: %v", s)
	}
	held := scaleCheckout(e, operator, conn, "development", 6, nil)
	c := settle(held)
	if c["status"] != "awaiting_approval" || !strings.Contains(jsonOf(c["policy"]), "Year end") {
		t.Fatalf("held: %v %v", c["status"], c["policy"])
	}
	// It is not offered to an approver who may not decide it.
	if g := inboxGroup(e, approver, "decide", "changes"); g == nil || strings.Contains(jsonOf(g), held) {
		t.Fatalf("approver's inbox: %v", g)
	}
	// An ordinary approver is refused, also for the change planned before the freeze.
	e.do("POST", acme+"/changes/"+held+"/approve", approver, map[string]any{"comment": "please"}, 403)
	e.do("POST", acme+"/changes/"+before+"/approve", approver, map[string]any{"comment": "please"}, 403)
	// An owner must say why.
	e.do("POST", acme+"/changes/"+held+"/approve", tok, map[string]any{"comment": " "}, 400)
	e.do("POST", acme+"/changes/"+held+"/approve", tok, map[string]any{"comment": "customers cannot pay"}, 200)
	e.drive(func() bool { return e.changeStatus(tok, "acme", held) == "succeeded" })

	// Held during the freeze, approved as usual after it.
	after := scaleCheckout(e, operator, conn, "development", 8, nil)
	if s := settle(after)["status"]; s != "awaiting_approval" {
		t.Fatalf("after: %v", s)
	}
	end := freezes + "/" + f["id"].(string) + "/end"
	e.do("POST", end, approver, map[string]any{"reason": "done"}, 403)
	e.do("POST", end, tok, map[string]any{}, 400)
	e.do("POST", end, tok, map[string]any{"reason": "books are closed"}, 200)
	e.do("POST", end, tok, map[string]any{"reason": "again"}, 409)
	e.do("POST", acme+"/changes/"+after+"/approve", approver, nil, 200)
	e.drive(func() bool { return e.changeStatus(tok, "acme", after) == "succeeded" })
}

func TestAttentionInbox(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	approver := addMember(e, tok, "approver@example.test", "approver")
	operator := addMember(e, tok, "operator@example.test", "operator")
	viewer := addMember(e, tok, "viewer@example.test", "viewer")
	conn := simConnection(e, tok, nil)
	id := scaleCheckout(e, operator, conn, "production", 4, nil)
	e.waitTerminal(tok, "acme", id)

	g := inboxGroup(e, approver, "decide", "changes")
	if g == nil || g["total"] != float64(1) || g["items"].([]any)[0].(map[string]any)["link"] != "changes/"+id {
		t.Fatalf("the approver decides: %v", g)
	}
	if inboxGroup(e, operator, "waiting", "changes") == nil || inboxGroup(e, operator, "decide", "changes") != nil {
		t.Fatal("the requester waits and does not decide")
	}
	if got := e.do("GET", acme+"/attention", viewer, nil, 200); got["decide"] != float64(0) || got["waiting"] != float64(0) {
		t.Fatalf("a viewer neither decides nor waits: %v", got)
	}

	// Outcomes nobody knows, connections that fail or were read in part, and failed backups.
	ctx := context.Background()
	lost := scaleCheckout(e, operator, conn, "development", 5, nil)
	e.waitTerminal(tok, "acme", lost)
	if err := e.srv.DB.System(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE change_requests SET status='inconclusive' WHERE id=$1`, lost); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE connections SET last_warnings='["volumes: forbidden","images: forbidden"]' WHERE id=$1`, conn)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if g := inboxGroup(e, viewer, "fix", "change_outcomes"); g == nil || !strings.Contains(jsonOf(g), lost) {
		t.Fatalf("unknown outcome: %v", g)
	}
	if g := inboxGroup(e, viewer, "fix", "partial_reads"); g == nil || !strings.Contains(jsonOf(g), "volumes: forbidden (and 1 more)") {
		t.Fatalf("partial read: %v", g)
	}
	if err := e.srv.DB.System(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE connections SET last_error='connection refused' WHERE id=$1`, conn)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if inboxGroup(e, viewer, "fix", "connections") == nil || inboxGroup(e, viewer, "fix", "partial_reads") != nil {
		t.Fatal("a failing connection is listed once, as failing")
	}
	// A later success of the same change settles the unknown outcome.
	e.waitTerminal(tok, "acme", scaleCheckout(e, operator, conn, "development", 5, nil))
	if g := inboxGroup(e, viewer, "fix", "change_outcomes"); g != nil {
		t.Fatalf("settled: %v", g)
	}
	// Another organization sees none of it.
	e.do("POST", "/api/v1/orgs", tok, map[string]any{"slug": "other", "name": "Other"}, 201)
	if got := e.do("GET", "/api/v1/orgs/other/attention", tok, nil, 200); len(got["groups"].([]any)) != 0 {
		t.Fatalf("other organization: %v", got)
	}
}

func jsonOf(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
