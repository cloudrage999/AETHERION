package api_test

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aetherion/aetherion/internal/compliance"
	"github.com/aetherion/aetherion/pkg/auditexport"
)

func obj(v any) map[string]any { m, _ := v.(map[string]any); return m }

// TestStandInDecidesInPlaceOfAnApprover covers who may name whom, that nobody can approve what the
// absent person asked for, that the two count once, and that it all ends.
func TestStandInDecidesInPlaceOfAnApprover(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	approver := addMember(e, tok, "approver@example.test", "approver")
	operator := addMember(e, tok, "operator@example.test", "operator")
	second := addMember(e, tok, "second@example.test", "developer")
	viewer := addMember(e, tok, "viewer@example.test", "viewer")
	conn := simConnection(e, tok, nil)
	to, until := userID(e, "second@example.test"), time.Now().Add(time.Hour)
	path := acme + "/stand-ins"
	ask := func(by string, n int) string {
		id := scaleCheckout(e, by, conn, "production", n, nil)
		e.waitTerminal(tok, "acme", id)
		return id
	}
	first := ask(operator, 4)
	e.do("POST", acme+"/changes/"+first+"/approve", second, nil, 403)

	// Only somebody who approves can pass it on, for a sensible time, to somebody else, with a reason.
	in := func(extra map[string]any) map[string]any {
		m := map[string]any{"to_user": to, "reason": "on holiday", "ends_at": until}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	e.do("POST", path, viewer, in(nil), 403)
	for _, bad := range []map[string]any{{"reason": ""}, {"ends_at": time.Now().Add(-time.Minute)}, {"ends_at": time.Now().Add(31 * 24 * time.Hour)},
		{"to_user": userID(e, "approver@example.test")}, {"permissions": []string{"members:manage"}}} {
		e.do("POST", path, approver, in(bad), 400)
	}
	// A token cannot hand the person's authority on.
	api := e.do("POST", acme+"/tokens", approver, map[string]any{"name": "ci", "scopes": []string{"read", "change:create", "connection:write"}}, 201)["token"].(string)
	e.do("POST", path, api, in(nil), 403)
	s := e.do("POST", path, approver, in(nil), 201)
	if s["state"] != "active" || s["from_email"] != "approver@example.test" {
		t.Fatalf("stand-in: %v", s)
	}

	// The stand-in sees what to decide and that they may.
	if g := inboxGroup(e, second, "decide", "changes"); g == nil || !strings.Contains(jsonOf(g), first) {
		t.Fatalf("inbox: %v", g)
	}
	me := e.do("GET", "/api/v1/me", second, nil, 200)
	if !strings.Contains(jsonOf(me["permissions"]), "change:approve") || !strings.Contains(jsonOf(me["extra"]), "stand_in") {
		t.Fatalf("me: %v", me["extra"])
	}
	e.do("POST", acme+"/changes/"+first+"/approve", second, map[string]any{"comment": "fine"}, 200)
	c := e.do("GET", acme+"/changes/"+first, tok, nil, 200)
	if !strings.Contains(jsonOf(c["approvals"]), `"on_behalf_of":"approver@example.test"`) {
		t.Fatalf("whose authority: %v", c["approvals"])
	}
	e.drive(func() bool { return e.changeStatus(tok, "acme", first) == "succeeded" })

	// Nobody approves their own request, nor that of the person they stand in for.
	own := ask(second, 5)
	e.do("POST", acme+"/changes/"+own+"/approve", second, nil, 403)
	execSQL(e, `UPDATE change_requests SET requested_by=(SELECT id FROM users WHERE email='approver@example.test') WHERE id=$1`, own)
	e.do("POST", acme+"/changes/"+own+"/approve", second, nil, 403)
	if g := inboxGroup(e, second, "decide", "changes"); g != nil {
		t.Fatalf("offered what may not be decided: %v", g)
	}

	// Less authority for the absent person is less for the stand-in, at once.
	third := ask(operator, 6)
	e.do("PATCH", acme+"/members/"+userID(e, "approver@example.test"), tok, map[string]any{"role": "viewer"}, 200)
	e.do("POST", acme+"/changes/"+third+"/approve", second, nil, 403)
	e.do("PATCH", acme+"/members/"+userID(e, "approver@example.test"), tok, map[string]any{"role": "approver"}, 200)
	approver = e.login("approver@example.test", "long-password-1")
	end := path + "/" + s["id"].(string) + "/end"
	e.do("POST", end, viewer, nil, 403)
	e.do("POST", end, approver, nil, 200)
	e.do("POST", acme+"/changes/"+third+"/approve", second, nil, 403)
	if got := jsonOf(e.do("GET", path, viewer, nil, 200)); !strings.Contains(got, `"state":"ended"`) {
		t.Fatalf("list: %s", got)
	}
}

// TestEmergencyAccess covers taking it at once, asking for it, what it never gives, and the review.
func TestEmergencyAccess(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	oncall := addMember(e, tok, "oncall@example.test", "developer")
	other := addMember(e, tok, "other@example.test", "developer")
	path, id := acme+"/emergency-access", userID(e, "oncall@example.test")
	put := acme + "/emergency-members/" + id
	why := map[string]any{"reason": "checkout is down, restarting it", "role": "admin", "minutes": 30}

	e.do("PUT", put, oncall, map[string]any{"role": "admin", "max_minutes": 60}, 403)
	e.do("PUT", put, tok, map[string]any{"role": "owner", "max_minutes": 60}, 400)
	e.do("PUT", put, tok, map[string]any{"role": "admin", "max_minutes": 60}, 200)
	e.do("PUT", acme+"/emergency-members/"+userID(e, adminEmail), tok, map[string]any{"role": "admin", "max_minutes": 60}, 403) // not oneself

	// On the list: at once, for the time given, and only with a reason.
	e.do("POST", acme+"/change-freezes", oncall, map[string]any{}, 403)
	e.do("POST", path, oncall, map[string]any{"reason": "short"}, 400)
	api := e.do("POST", acme+"/tokens", oncall, map[string]any{"name": "ci", "scopes": []string{"read", "change:create", "connection:write"}}, 201)["token"].(string)
	e.do("POST", path, api, why, 403)
	x := e.do("POST", path, oncall, why, 201)
	if x["state"] != "active" {
		t.Fatalf("at once: %v", x)
	}
	one := path + "/" + x["id"].(string)
	e.do("POST", path, oncall, why, 409)
	conn := simConnection(e, oncall, nil) // a developer cannot
	// Never: members, tokens of others, policy, and its own review. And a token gains nothing.
	e.do("POST", acme+"/members", oncall, map[string]any{"email": "x@example.test", "display_name": "x", "role": "owner", "password": "long-password-1"}, 403)
	e.do("PUT", put, oncall, map[string]any{"role": "admin", "max_minutes": 480}, 403)
	e.do("POST", acme+"/change-freezes", oncall, map[string]any{}, 403)
	e.do("POST", one+"/review", oncall, map[string]any{"justified": true, "note": "all good"}, 403)
	e.do("POST", acme+"/connections", api, map[string]any{"name": "s2", "provider": "simulated"}, 403)
	// It does not let anyone approve their own change.
	ch := scaleCheckout(e, oncall, conn, "production", 4, nil)
	e.waitTerminal(tok, "acme", ch)
	e.do("POST", acme+"/changes/"+ch+"/approve", oncall, nil, 403)

	e.do("POST", one+"/review", tok, map[string]any{"justified": true, "note": "early"}, 409)
	e.do("POST", one+"/end", other, nil, 403)
	e.do("POST", one+"/end", oncall, nil, 200)
	e.do("POST", acme+"/connections", oncall, map[string]any{"name": "s2", "provider": "simulated"}, 403)
	if g := inboxGroup(e, tok, "decide", "emergency_reviews"); g == nil {
		t.Fatal("the use waits for a review")
	}
	if d := e.do("GET", one, tok, nil, 200); !strings.Contains(jsonOf(d["actions"]), "connection.create") {
		t.Fatalf("what was done: %v", d["actions"])
	}
	e.do("POST", one+"/review", tok, map[string]any{"justified": true}, 400)
	r := e.do("POST", one+"/review", tok, map[string]any{"justified": true, "note": "restart was needed"}, 200)
	if r["evidence_id"] == nil || r["needs_review"] != false {
		t.Fatalf("review: %v", r)
	}
	e.do("POST", one+"/review", tok, map[string]any{"justified": false, "note": "again"}, 409)

	// Not on the list: a second person decides first.
	y := e.do("POST", path, other, why, 201)
	if y["state"] != "pending" {
		t.Fatalf("request: %v", y)
	}
	two := path + "/" + y["id"].(string)
	e.do("POST", acme+"/connections", other, map[string]any{"name": "s3", "provider": "simulated"}, 403)
	e.do("POST", two+"/decide", other, map[string]any{"approve": true}, 403)
	e.do("POST", two+"/decide", tok, map[string]any{"approve": true}, 200)
	e.do("POST", acme+"/connections", other, map[string]any{"name": "s3", "provider": "simulated"}, 201)
	execSQL(e, `UPDATE emergency_access SET expires_at=now() WHERE id=$1`, y["id"])
	e.do("POST", acme+"/connections", other, map[string]any{"name": "s4", "provider": "simulated"}, 403)
	// The administrators were told.
	e.drive(func() bool {
		return strings.Contains(jsonOf(e.do("GET", acme+"/notifications", tok, nil, 200)), "is using emergency access")
	})
}

// TestMaintenanceWindow covers waiting, starting when it opens, checking again, and starting early.
func TestMaintenanceWindow(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	approver := addMember(e, tok, "approver@example.test", "approver")
	operator := addMember(e, tok, "operator@example.test", "operator")
	conn := simConnection(e, tok, nil)
	path := acme + "/maintenance-windows"
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	// A weekly window that is closed now and opens in about three days.
	opens := time.Now().UTC().Add(72 * time.Hour)
	weekly := map[string]any{"name": "Night", "environments": []string{"development", "production"}, "kind": "weekly", "days": []int{int(opens.Weekday())}, "start_time": "02:00", "timezone": "UTC", "minutes": 60}
	with := func(k string, v any) map[string]any {
		m := map[string]any{}
		for a, b := range weekly {
			m[a] = b
		}
		m[k] = v
		return m
	}
	e.do("POST", path, approver, weekly, 403)
	for _, bad := range []map[string]any{with("days", []int{7}), with("start_time", "25:00"), with("timezone", "Mars/Olympus"), with("minutes", 5), with("environments", []string{"mars"}), with("kind", "daily")} {
		e.do("POST", path, tok, bad, 400)
	}
	once := map[string]any{"name": "extra", "environments": []string{"development"}, "kind": "once", "starts_at": time.Now().Add(-time.Minute), "minutes": 30}
	e.do("POST", path, tok, once, 400) // nothing to add to
	w := e.do("POST", path, tok, weekly, 201)
	if w["state"] != "waiting" {
		t.Fatalf("window: %v", w)
	}
	waiting := func(id string) map[string]any {
		e.drive(func() bool { return e.do("GET", acme+"/changes/"+id, tok, nil, 200)["scheduled_for"] != nil })
		c := e.do("GET", acme+"/changes/"+id, tok, nil, 200)
		if c["status"] != "approved" {
			t.Fatalf("waiting: %v", c["status"])
		}
		return c
	}
	tick := func() {
		e.srv.Changes.Tick(e.ctx, quiet)
	}

	a := scaleCheckout(e, operator, conn, "development", 4, nil)
	waiting(a)
	tick()
	waiting(a) // not open, nothing starts
	if s := e.waitTerminal(tok, "acme", scaleCheckout(e, operator, conn, "test", 5, nil))["status"]; s != "succeeded" {
		t.Fatalf("an environment without a window: %v", s)
	}
	// An extra window opens it, and the change runs.
	e.do("POST", path, tok, once, 201)
	tick()
	e.drive(func() bool { return e.changeStatus(tok, "acme", a) == "succeeded" })
	for _, x := range e.do("GET", path, tok, nil, 200)["items"].([]any) {
		if x := obj(x); x["kind"] == "once" {
			e.do("POST", path+"/"+x["id"].(string)+"/end", tok, map[string]any{"reason": "done"}, 200)
		}
	}

	// A freeze that began meanwhile sends it back for a senior approval.
	b := scaleCheckout(e, operator, conn, "development", 6, nil)
	waiting(b)
	f := e.do("POST", acme+"/change-freezes", tok, map[string]any{"name": "Year end", "reason": "books", "ends_at": time.Now().Add(time.Hour)}, 201)
	e.do("POST", path, tok, once, 201)
	tick()
	e.drive(func() bool { return e.changeStatus(tok, "acme", b) == "awaiting_approval" })
	e.do("POST", acme+"/change-freezes/"+f["id"].(string)+"/end", tok, map[string]any{"reason": "closed"}, 200)
	for _, x := range e.do("GET", path, tok, nil, 200)["items"].([]any) {
		if x := obj(x); x["kind"] == "once" && x["state"] == "open" {
			e.do("POST", path+"/"+x["id"].(string)+"/end", tok, map[string]any{"reason": "done"}, 200)
		}
	}

	// Starting early: an administrator who did not ask for it, with a reason.
	c := scaleCheckout(e, operator, conn, "development", 7, nil)
	waiting(c)
	now := acme + "/changes/" + c + "/start-now"
	e.do("POST", now, operator, map[string]any{"reason": "please"}, 403)
	e.do("POST", now, approver, map[string]any{"reason": "please"}, 403)
	e.do("POST", now, tok, map[string]any{}, 400)
	e.do("POST", now, tok, map[string]any{"reason": "customers cannot pay"}, 200)
	e.do("POST", now, tok, map[string]any{"reason": "again"}, 409)
	e.drive(func() bool { return e.changeStatus(tok, "acme", c) == "succeeded" })
	mine := scaleCheckout(e, tok, conn, "development", 8, nil)
	waiting(mine)
	e.do("POST", acme+"/changes/"+mine+"/start-now", tok, map[string]any{"reason": "mine"}, 403)
	e.do("POST", acme+"/changes/"+mine+"/cancel", tok, map[string]any{"reason": "not needed"}, 200)
}

// TestAccessEndsWithItsChange covers remote access that names a change.
func TestAccessEndsWithItsChange(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	approver := addMember(e, tok, "approver@example.test", "approver")
	dev := addMember(e, tok, "dev@example.test", "developer")
	conn := simConnection(e, tok, nil)
	o := acme + "/remote"
	target := obj(e.do("POST", o+"/targets", tok, map[string]any{"name": "db-01", "protocol": "ssh", "host": "10.0.0.9", "username": "deploy", "tier": "production", "max_minutes": 60}, 201)["target"])["id"]
	ch := scaleCheckout(e, tok, conn, "production", 4, nil)
	e.waitTerminal(tok, "acme", ch)
	ask := func(change any, want int) map[string]any {
		return obj(e.do("POST", o+"/access-requests", dev, map[string]any{"target_id": target, "reason": "watch the rollout on the host", "minutes": 30, "change_id": change}, want)["request"])
	}
	ask("nonsense", 400)
	ask("018f0000-0000-7000-8000-000000000000", 400)
	g := ask(ch, 201)
	if g["change_id"] != ch {
		t.Fatalf("request: %v", g)
	}
	e.do("POST", o+"/access-requests/"+g["id"].(string)+"/approve", approver, map[string]any{}, 200)
	e.srv.Remote.Tick(e.ctx)
	get := func() map[string]any {
		for _, x := range e.do("GET", o+"/access-requests", tok, nil, 200)["items"].([]any) {
			if obj(x)["id"] == g["id"] {
				return obj(x)
			}
		}
		return nil
	}
	if get()["status"] != "approved" {
		t.Fatalf("the change is open: %v", get())
	}
	e.do("POST", acme+"/changes/"+ch+"/reject", approver, map[string]any{"comment": "not now"}, 200)
	if r := e.do("POST", o+"/sessions", dev, map[string]any{"grant_id": g["id"], "public_key": "ssh-ed25519 AAAA"}, 409); !strings.Contains(jsonOf(r), "finished") {
		t.Fatalf("no new session after the change: %v", r)
	}
	e.srv.Remote.Tick(e.ctx)
	if get()["status"] != "revoked" {
		t.Fatalf("access ends with the change: %v", get())
	}
	ask(ch, 409)
}

// TestPolicyReplay covers what a draft policy would have done to past changes.
func TestPolicyReplay(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	viewer := addMember(e, tok, "viewer@example.test", "viewer")
	conn := simConnection(e, tok, nil)
	dev := scaleCheckout(e, tok, conn, "development", 4, nil)
	e.waitTerminal(tok, "acme", dev)
	prod := scaleCheckout(e, tok, conn, "production", 4, nil)
	e.waitTerminal(tok, "acme", prod)
	path := acme + "/change-policies/replay"
	r := e.do("POST", path, viewer, map[string]any{"module": "package aetherion.change\n\nimport rego.v1\n\ndeny contains \"no scaling in development\" if input.change.environment == \"development\"\n"}, 200)
	if r["evaluated"] != float64(2) || r["denied"] != float64(1) || r["denied_good"] != float64(1) || r["unaffected"] != float64(1) || !strings.Contains(jsonOf(r["changes"]), dev) || strings.Contains(jsonOf(r["changes"]), prod) {
		t.Fatalf("replay: %v", r)
	}
	if s := e.changeStatus(tok, "acme", dev); s != "succeeded" {
		t.Fatalf("a replay changes nothing: %v", s)
	}
	e.do("POST", path, tok, map[string]any{"module": "package wrong"}, 400)
	e.do("POST", path, tok, map[string]any{"module": "package aetherion.change", "days": 9999}, 400)
}

// TestAuditStream covers order, retries without loss, the signature, and that secrets stay inside.
func TestAuditStream(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	viewer := addMember(e, tok, "viewer@example.test", "viewer")
	compliance.AllowPrivateStreams = true
	t.Cleanup(func() { compliance.AllowPrivateStreams = false })
	var mu sync.Mutex
	var got []auditexport.Entry
	fail := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		b, _ := io.ReadAll(r.Body)
		if r.Header.Get("X-Aetherion-Signature") != compliance.SignStream("stream-signing-key", r.Header.Get("X-Aetherion-Timestamp"), b) || r.Header.Get("Authorization") != "Bearer collector" {
			w.WriteHeader(401)
			return
		}
		if fail {
			w.WriteHeader(503)
			return
		}
		sc := bufio.NewScanner(bytes.NewReader(b))
		for sc.Scan() {
			var x auditexport.Entry
			_ = json.Unmarshal(sc.Bytes(), &x)
			got = append(got, x)
		}
	}))
	defer srv.Close()
	e.do("POST", acme+"/secrets", tok, map[string]any{"name": "stream-key", "value": "stream-signing-key"}, 201)
	e.do("POST", acme+"/secrets", tok, map[string]any{"name": "stream-auth", "value": "Bearer collector"}, 201)
	path := acme + "/audit/streams"
	in := map[string]any{"name": "siem", "url": srv.URL + "/in", "signing_secret_ref": "local:stream-key", "authorization_ref": "local:stream-auth", "from_start": true}
	e.do("POST", path, viewer, in, 403)
	e.do("POST", path, tok, map[string]any{"name": "x", "url": "ftp://x"}, 400)
	e.do("POST", path, tok, map[string]any{"name": "x", "url": srv.URL, "signing_secret_ref": "local:none"}, 400)
	s := e.do("POST", path, tok, in, 201)
	if strings.Contains(jsonOf(s), "stream-signing-key") || strings.Contains(jsonOf(s), "collector") {
		t.Fatalf("secrets: %v", s)
	}
	e.do("POST", path, tok, in, 409)
	send := func() int {
		n, err := e.srv.Compliance.SendStreams(e.ctx)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	one := func() map[string]any { return obj(e.do("GET", path, tok, nil, 200)["items"].([]any)[0]) }
	if n := send(); n != 0 {
		t.Fatalf("nothing was confirmed: %d", n)
	}
	if x := one(); x["failures"] != float64(1) || !strings.Contains(x["last_error"].(string), "503") || x["behind"] == float64(0) {
		t.Fatalf("a failing destination shows: %v", x)
	}
	if send() != 0 {
		t.Fatal("it waits before it tries again")
	}
	mu.Lock()
	fail = false
	mu.Unlock()
	execSQL(e, `UPDATE audit_streams SET next_attempt_at=now()`)
	send()
	if x := one(); x["failures"] != float64(0) || x["last_error"] != "" || x["behind"] != float64(0) {
		t.Fatalf("caught up: %v", x)
	}
	e.do("POST", acme+"/projects", tok, map[string]any{"slug": "shop", "name": "Shop"}, 201)
	send()
	mu.Lock()
	defer mu.Unlock()
	if len(got) < 4 || got[len(got)-1].Action != "project.create" {
		t.Fatalf("entries: %d", len(got))
	}
	for i, x := range got[1:] {
		if x.Seq != got[i].Seq+1 || x.PrevHash != got[i].EntryHash {
			t.Fatalf("a gap after %d", got[i].Seq)
		}
	}
	e.do("PATCH", path+"/"+s["id"].(string), tok, map[string]any{"enabled": false}, 200)
	if send() != 0 {
		t.Fatal("a paused stream sends nothing")
	}
	e.do("DELETE", path+"/"+s["id"].(string), tok, nil, 200)
	// Without the operator's permission it does not reach into the network.
	compliance.AllowPrivateStreams = false
	e.do("POST", path, tok, in, 400)
}
