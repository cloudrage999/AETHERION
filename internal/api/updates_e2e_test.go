package api_test

import (
	"strings"
	"testing"
	"time"

	"github.com/aetherion/aetherion/internal/updates"
)

// TestPlatformUpdate covers updates of the installation itself (CAP-ADM-007): who may act, what must
// hold before the start, that changes wait meanwhile, and that the new version checks itself. A
// second control plane of another version is stood in for by the service with another version name;
// scripts/upgrade-test.sh replaces real programs.
func TestPlatformUpdate(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	path := "/api/v1/platform/updates"
	e.do("POST", acme+"/members", tok, map[string]any{"email": "second@example.test", "display_name": "S", "role": "admin", "password": "long-password-1"}, 201)
	member := e.login("second@example.test", "long-password-1")
	conn := simConnection(e, tok, nil)

	e.do("GET", path, member, nil, 403)
	e.do("POST", path, member, map[string]any{"to_version": "v9.0.0", "note": "x"}, 403)
	e.do("POST", path, tok, map[string]any{"to_version": "v9.0.0"}, 400)
	running := e.do("GET", path, tok, nil, 200)["version"].(string)
	e.do("POST", path, tok, map[string]any{"to_version": running, "note": "again"}, 409)
	u := e.do("POST", path, tok, map[string]any{"to_version": "v9.0.0", "package": "sha256:abc", "note": "security fixes"}, 201)
	e.do("POST", path, tok, map[string]any{"to_version": "v9.1.0", "note": "another"}, 409)
	one := path + "/" + u["id"].(string)
	state := func(list any, id string) string {
		for _, c := range list.([]any) {
			if m := c.(map[string]any); m["id"] == id {
				return m["state"].(string)
			}
		}
		return "absent"
	}

	// The second administrator must approve when there is one.
	e.sys(`UPDATE users SET is_platform_admin=true WHERE email='second@example.test'`, nil)
	e.do("POST", one+"/start", tok, map[string]any{}, 409)
	e.do("POST", one+"/approve", tok, nil, 403)
	if a := e.do("POST", one+"/approve", member, nil, 200); a["status"] != "approved" || a["approved_alone"] != false || state(a["checks"], "backup") != "block" {
		t.Fatalf("approved: %v", a)
	}

	// No backup, an old one, one of another database, and a good one.
	if m := e.do("POST", one+"/start", tok, map[string]any{}, 409); !strings.Contains(jsonOf(m), "no backup") {
		t.Fatalf("without a backup: %v", m)
	}
	var migs string
	e.sys(`SELECT string_agg(version, ',' ORDER BY version) FROM schema_migrations`, &migs)
	manifest := func(age time.Duration, m string) map[string]any {
		return map[string]any{"format": "aetherion.backup/v1", "created_at": time.Now().Add(-age).UTC().Format(time.RFC3339), "migrations": m, "files": map[string]any{"db.dump": "aa", "blobs.tar": "bb"}}
	}
	e.do("PUT", one+"/backup", tok, map[string]any{"format": "something"}, 400)
	e.do("PUT", one+"/backup", tok, manifest(-time.Hour, migs), 400)
	for _, c := range []struct {
		age  time.Duration
		migs string
		want string
	}{{30 * time.Hour, migs, "block"}, {time.Hour, "0001_kernel", "block"}, {time.Hour, migs, "pass"}} {
		if b := e.do("PUT", one+"/backup", tok, manifest(c.age, c.migs), 200); state(b["checks"], "backup") != c.want {
			t.Fatalf("backup %v: %v", c, b["checks"])
		}
	}

	// A freeze blocks unless someone says why it cannot wait.
	fr := e.do("POST", acme+"/change-freezes", tok, map[string]any{"name": "Year end", "reason": "books", "environments": []string{"production"}, "ends_at": time.Now().Add(time.Hour).UTC()}, 201)
	if m := e.do("POST", one+"/start", tok, map[string]any{}, 409); !strings.Contains(jsonOf(m), "Year end") {
		t.Fatalf("freeze: %v", m)
	}
	if s := e.do("POST", one+"/start", tok, map[string]any{"reason": "the hole is being used"}, 200); s["status"] != "installing" || s["waived_reason"] != "the hole is being used" {
		t.Fatalf("started: %v", s)
	}
	e.do("POST", acme+"/change-freezes/"+fr["id"].(string)+"/end", tok, map[string]any{"reason": "over"}, 200)

	// Changes wait while it is installed.
	ch := scaleCheckout(e, tok, conn, "sandbox", 4, nil)
	e.drive(func() bool { return e.changeStatus(tok, "acme", ch) == "approved" })
	if c := e.do("GET", acme+"/changes/"+ch, tok, nil, 200); c["scheduled_for"] == nil || !strings.Contains(jsonOf(c["timeline"]), "new version of AETHERION") {
		t.Fatalf("held: %v %v", c["status"], c["timeline"])
	}

	// The version that runs is still the old one: nothing is confirmed. Then the new one runs.
	tick := func(s *updates.Service) map[string]any {
		if err := s.Tick(e.ctx); err != nil {
			t.Fatal(err)
		}
		return e.do("GET", one, tok, nil, 200)
	}
	if s := tick(e.srv.Updates); s["status"] != "installing" || s["seen_at"] != nil {
		t.Fatalf("old version: %v", s)
	}
	next := &updates.Service{DB: e.srv.DB, CellID: e.srv.Updates.CellID, Version: "9.0.0"}
	if s := tick(next); s["seen_at"] == nil || s["status"] != "installing" {
		t.Fatalf("first seen: %v", s)
	}
	if s := tick(next); s["status"] != "installing" {
		t.Fatalf("before a worker finished anything: %v", s)
	}
	e.sys(`UPDATE platform_updates SET seen_at=now()-interval '11 minutes'`, nil)
	s := tick(next)
	if s["status"] != "verified" || state(s["result"], "records") != "pass" || state(s["result"], "audit") != "pass" {
		t.Fatalf("verified: %v", s)
	}
	// The change goes on by itself.
	e.sys(`UPDATE change_requests SET scheduled_for=now()-interval '1 second' WHERE scheduled_for IS NOT NULL`, nil)
	if err := e.srv.Changes.Tick(e.ctx, nil); err != nil {
		t.Fatal(err)
	}
	if c := e.waitTerminal(tok, "acme", ch); c["status"] != "succeeded" {
		t.Fatalf("after the update: %v", c["status"])
	}
	if lastAuditSeqAction(e, tok, "platform.update_verified") == 0 {
		t.Fatal("the result is in the audit log")
	}
}

// TestPlatformUpdateFails: lost records, a version that never comes, and an administrator alone.
func TestPlatformUpdateFails(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	path := "/api/v1/platform/updates"
	begin := func() string {
		id := e.do("POST", path, tok, map[string]any{"to_version": "v9.0.0", "note": "test"}, 201)["id"].(string)
		if a := e.do("POST", path+"/"+id+"/approve", tok, nil, 200); a["approved_alone"] != true {
			t.Fatalf("alone: %v", a)
		}
		e.do("POST", path+"/"+id+"/start", tok, map[string]any{"reason": "no backup needed in a test"}, 200)
		return path + "/" + id
	}
	one := begin()
	e.sys(`UPDATE platform_updates SET seen_at=now()-interval '11 minutes', before=jsonb_set(before,'{users}','99')`, nil)
	next := &updates.Service{DB: e.srv.DB, CellID: e.srv.Updates.CellID, Version: "v9.0.0"}
	if err := next.Tick(e.ctx); err != nil {
		t.Fatal(err)
	}
	if s := e.do("GET", one, tok, nil, 200); s["status"] != "failed" || !strings.Contains(jsonOf(s["result"]), "fewer records") {
		t.Fatalf("lost records: %v", s)
	}
	one = begin()
	e.sys(`UPDATE platform_updates SET started_at=now()-interval '3 hours' WHERE status='installing'`, nil)
	if err := e.srv.Updates.Tick(e.ctx); err != nil {
		t.Fatal(err)
	}
	if s := e.do("GET", one, tok, nil, 200); s["status"] != "failed" || !strings.Contains(jsonOf(s["result"]), "still runs") {
		t.Fatalf("never installed: %v", s)
	}
	one = begin()
	e.do("POST", one+"/cancel", tok, map[string]any{}, 400)
	if s := e.do("POST", one+"/cancel", tok, map[string]any{"reason": "undone"}, 200); s["status"] != "cancelled" {
		t.Fatalf("cancelled: %v", s)
	}
	e.do("POST", one+"/start", tok, map[string]any{}, 409)
}
