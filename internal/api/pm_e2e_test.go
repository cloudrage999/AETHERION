package api_test

// Project management, collaboration and knowledge end to end (CAP-PMC-001..011, CAP-TRF-005/006,
// CAP-INT-084/103/104): work items with epics, sprints, milestones and dependencies; board,
// roadmap, Gantt and velocity; comments with mentions and decisions; approvals and attachments;
// traceability to commits and links; a versioned knowledge center with access control, MkDocs
// export and Markdown import; and connectors that deliver item, change and incident updates to
// ticketing, chat and on-call tools (local HTTP receivers) and accept signed Jira updates.

import (
	"archive/zip"
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/aetherion/aetherion/internal/pm"
)

type hookRecorder struct {
	mu   sync.Mutex
	got  []map[string]any
	hdrs []http.Header
	fail int
}

func (h *hookRecorder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.fail > 0 {
		h.fail--
		w.WriteHeader(503)
		return
	}
	b, _ := io.ReadAll(r.Body)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	m["_raw"] = string(b)
	h.got = append(h.got, m)
	h.hdrs = append(h.hdrs, r.Header.Clone())
	w.WriteHeader(202)
}

func (h *hookRecorder) count() int { h.mu.Lock(); defer h.mu.Unlock(); return len(h.got) }

func TestProjectManagement(t *testing.T) {
	e := setup(t)
	pm.AllowPrivateURLs = true
	defer func() { pm.AllowPrivateURLs = false }()
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	w := o + "/work"
	e.do("POST", o+"/members", tok, map[string]any{"email": "dev@example.test", "display_name": "Dev", "role": "developer", "password": "developer-long-password"}, 201)
	e.do("POST", o+"/members", tok, map[string]any{"email": "viewer@example.test", "display_name": "Viewer", "role": "viewer", "password": "viewer-long-password"}, 201)
	dtok := e.login("dev@example.test", "developer-long-password")
	vtok := e.login("viewer@example.test", "viewer-long-password")
	uid := map[string]string{}
	for _, it := range e.do("GET", o+"/members", tok, nil, 200)["items"].([]any) {
		m := it.(map[string]any)
		uid[m["email"].(string)] = m["user_id"].(string)
	}
	dev, admin := uid["dev@example.test"], uid[adminEmail]
	item := func(r map[string]any) map[string]any { return r["item"].(map[string]any) }

	// ---- items, epics, keys (PMC-001) ----
	e.do("PUT", w+"/settings", dtok, map[string]any{"key_prefix": "SHOP"}, 403)
	e.do("PUT", w+"/settings", tok, map[string]any{"key_prefix": "9x"}, 400)
	e.do("PUT", w+"/settings", tok, map[string]any{"key_prefix": "SHOP"}, 200)
	epic := item(e.do("POST", w+"/items", dtok, map[string]any{"type": "epic", "title": "Checkout v2", "start_date": "2026-12-01", "due_date": "2026-12-31"}, 201))
	if epic["key"] != "SHOP-1" {
		t.Fatalf("epic key: %v", epic["key"])
	}
	e.do("POST", w+"/items", vtok, map[string]any{"title": "nope"}, 403)
	e.do("POST", w+"/items", dtok, map[string]any{"title": ""}, 400)
	e.do("POST", w+"/items", dtok, map[string]any{"title": "x", "parent_id": epic["id"], "type": "epic"}, 400)
	e.do("POST", w+"/items", dtok, map[string]any{"title": "x", "start_date": "2026-12-10", "due_date": "2026-12-01"}, 400)
	ms := e.do("POST", w+"/milestones", dtok, map[string]any{"name": "GA", "due_date": "2026-12-31"}, 201)["milestone"].(map[string]any)
	sp := e.do("POST", w+"/sprints", dtok, map[string]any{"name": "Sprint 1", "start_date": "2026-12-01", "end_date": "2026-12-14"}, 201)["sprint"].(map[string]any)
	sp2 := e.do("POST", w+"/sprints", dtok, map[string]any{"name": "Sprint 2", "start_date": "2026-12-15", "end_date": "2026-12-28"}, 201)["sprint"].(map[string]any)
	mk := func(title string, est float64, start, due string) map[string]any {
		return item(e.do("POST", w+"/items", dtok, map[string]any{"type": "story", "title": title, "parent_id": epic["id"], "estimate": est, "sprint_id": sp["id"],
			"milestone_id": ms["id"], "start_date": start, "due_date": due, "assignee_id": dev, "labels": []string{"checkout"}}, 201))
	}
	a := mk("Payment API", 5, "2026-12-01", "2026-12-05")
	b := mk("Payment UI", 3, "2026-12-06", "2026-12-10")
	c := mk("Receipts", 2, "2026-12-03", "2026-12-04")
	bug := item(e.do("POST", w+"/items", dtok, map[string]any{"type": "bug", "title": "Rounding error in totals", "priority": "p1", "description": "VAT rounding"}, 201))

	// ---- dependencies, board, Gantt, roadmap (PMC-002) ----
	e.do("PUT", w+"/items/"+b["key"].(string)+"/dependencies/"+a["key"].(string), dtok, nil, 200)
	e.do("PUT", w+"/items/"+a["key"].(string)+"/dependencies/"+b["key"].(string), dtok, nil, 409) // cycle
	e.do("PATCH", w+"/items/"+b["key"].(string), dtok, map[string]any{"status": "done"}, 409)            // blocked
	if bb := item(e.do("GET", w+"/items/"+b["key"].(string), dtok, nil, 200)); fmt.Sprint(bb["blocked_by"]) != "[SHOP-2]" {
		t.Fatalf("blocked_by: %v", bb["blocked_by"])
	}
	e.do("POST", w+"/items/"+a["key"].(string)+"/move", dtok, map[string]any{"status": "in_progress"}, 200)
	board := e.do("GET", w+"/board", dtok, nil, 200)["columns"].([]any)
	cols := map[string]map[string]any{}
	for _, col := range board {
		cols[col.(map[string]any)["status"].(string)] = col.(map[string]any)
	}
	if cols["in_progress"]["count"].(float64) != 1 || cols["backlog"]["count"].(float64) != 3 || cols["backlog"]["points"].(float64) != 5 {
		t.Fatalf("board: in_progress=%v backlog=%v", cols["in_progress"], cols["backlog"]["count"])
	}
	// Ordering inside a column: put Receipts before Payment UI.
	e.do("POST", w+"/items/"+c["key"].(string)+"/move", dtok, map[string]any{"before": b["key"]}, 200)
	order := []string{}
	for _, it := range e.do("GET", w+"/items?status=backlog&type=story", dtok, nil, 200)["items"].([]any) {
		order = append(order, it.(map[string]any)["key"].(string))
	}
	if strings.Join(order, ",") != "SHOP-4,SHOP-3" {
		t.Fatalf("rank order: %v", order)
	}
	gantt := e.do("GET", w+"/gantt", dtok, nil, 200)["tasks"].([]any)
	crit := map[string]bool{}
	for _, g := range gantt {
		gm := g.(map[string]any)
		crit[gm["key"].(string)] = gm["critical"].(bool)
	}
	if !crit["SHOP-2"] || !crit["SHOP-3"] || crit["SHOP-4"] {
		t.Fatalf("critical path: %v", crit)
	}
	rm := e.do("GET", w+"/roadmap", dtok, nil, 200)["epics"].([]any)
	if len(rm) != 1 || rm[0].(map[string]any)["items"].(float64) != 3 {
		t.Fatalf("roadmap: %v", rm)
	}
	if hits := e.do("GET", w+"/items?q=rounding", dtok, nil, 200)["items"].([]any); len(hits) != 1 {
		t.Fatalf("search: %v", hits)
	}

	// ---- sprints and velocity ----
	e.do("POST", w+"/sprints/"+sp["id"].(string)+"/start", dtok, nil, 200)
	e.do("POST", w+"/sprints/"+sp2["id"].(string)+"/start", dtok, nil, 409)
	e.do("PATCH", w+"/items/"+a["key"].(string), dtok, map[string]any{"status": "done"}, 200)
	e.do("PATCH", w+"/items/"+b["key"].(string), dtok, map[string]any{"status": "done"}, 200) // unblocked now
	closed := e.do("POST", w+"/sprints/"+sp["id"].(string)+"/close", dtok, map[string]any{"carry_to": sp2["id"]}, 200)
	if closed["carried_over"].(float64) != 1 || closed["sprint"].(map[string]any)["completed_points"].(float64) != 8 {
		t.Fatalf("close sprint: %v", closed)
	}
	if v := e.do("GET", w+"/velocity", dtok, nil, 200); v["mean_last_3"].(float64) != 8 {
		t.Fatalf("velocity: %v", v)
	}
	if m := e.do("GET", w+"/milestones", dtok, nil, 200)["items"].([]any)[0].(map[string]any); m["done"].(float64) != 2 || m["items"].(float64) != 3 {
		t.Fatalf("milestone progress: %v", m)
	}

	// ---- comments, mentions, decisions, activity (PMC-006) ----
	cm := e.do("POST", w+"/items/"+bug["key"].(string)+"/comments", tok, map[string]any{"body": "Can you look, @dev@example.test? Unknown @nobody@example.test"}, 201)["comment"].(map[string]any)
	if fmt.Sprint(cm["mentions"]) != "["+dev+"]" {
		t.Fatalf("mentions: %v", cm["mentions"])
	}
	inbox := e.do("GET", o+"/notifications", dtok, nil, 200)["items"].([]any)
	found := false
	for _, n := range inbox {
		if strings.Contains(n.(map[string]any)["title"].(string), "you were mentioned") {
			found = true
		}
	}
	if !found {
		t.Fatalf("mention notification missing: %v", inbox)
	}
	e.do("PATCH", w+"/comments/"+cm["id"].(string), dtok, map[string]any{"body": "hijack"}, 403)
	dec := e.do("POST", w+"/items/"+bug["key"].(string)+"/comments", dtok, map[string]any{"kind": "decision", "body": "Round half to even, per finance."}, 201)["comment"].(map[string]any)
	e.do("PATCH", w+"/comments/"+dec["id"].(string), dtok, map[string]any{"body": "changed"}, 409)
	if d := e.do("GET", w+"/decisions", vtok, nil, 200)["items"].([]any); len(d) != 1 || d[0].(map[string]any)["item"] != bug["key"] {
		t.Fatalf("decision log: %v", d)
	}
	if act := e.do("GET", w+"/items/"+b["key"].(string)+"/activity", dtok, nil, 200)["items"].([]any); len(act) < 3 {
		t.Fatalf("activity: %v", act)
	}

	// ---- approvals and attachments (PMC-003) ----
	e.do("POST", w+"/items/"+bug["key"].(string)+"/approvals", dtok, map[string]any{"approver_id": dev}, 400) // self
	ap := e.do("POST", w+"/items/"+bug["key"].(string)+"/approvals", dtok, map[string]any{"approver_id": admin, "note": "ship the fix?"}, 201)["approval"].(map[string]any)
	e.do("POST", w+"/approvals/"+ap["id"].(string)+"/decision", vtok, map[string]any{"decision": "approved"}, 403)
	if mine := e.do("GET", w+"/approvals", tok, nil, 200)["items"].([]any); len(mine) != 1 {
		t.Fatalf("my approvals: %v", mine)
	}
	if got := e.do("POST", w+"/approvals/"+ap["id"].(string)+"/decision", tok, map[string]any{"decision": "approved", "note": "ok"}, 200)["approval"].(map[string]any); got["status"] != "approved" {
		t.Fatalf("approval: %v", got)
	}
	att := e.raw("POST", w+"/items/"+bug["key"].(string)+"/attachments?name=evil.html", dtok, []byte("<script>alert(1)</script>"), map[string]string{"Content-Type": "text/html"}, 201)["attachment"].(map[string]any)
	if att["content_type"] != "application/octet-stream" || att["size_bytes"].(float64) != 25 {
		t.Fatalf("attachment: %v", att)
	}
	if body := e.rawText("GET", w+"/attachments/"+att["id"].(string), vtok); string(body) != "<script>alert(1)</script>" {
		t.Fatalf("download: %q", body)
	}

	// ---- traceability (PMC-005) ----
	e.do("POST", o+"/commits", dtok, map[string]any{"commits": []map[string]any{{"repo": "https://git.example.test/shop", "sha": "abc1234def", "message": "SHOP-5: fix rounding", "author": "dev"}}}, 200)
	e.do("POST", w+"/items/"+bug["key"].(string)+"/links", dtok, map[string]any{"kind": "incident", "ref": "INC-7", "title": "Wrong totals"}, 201)
	e.do("POST", w+"/items/"+bug["key"].(string)+"/links", dtok, map[string]any{"kind": "url", "ref": "javascript:alert(1)"}, 400)
	tr := e.do("GET", w+"/items/"+bug["key"].(string)+"/trace", dtok, nil, 200)
	if len(tr["links"].([]any)) != 1 || len(tr["delivery"].(map[string]any)["commits"].([]any)) != 1 {
		t.Fatalf("trace: %v", tr)
	}

	// ---- knowledge center (PMC-004, TRF-005, TRF-006) ----
	k := o + "/knowledge"
	e.do("POST", k, dtok, map[string]any{"slug": "payments-runbook", "kind": "runbook", "title": "Payments runbook", "body": "# Payments\nRestart the payment worker when queue depth exceeds 1000.", "status": "published"}, 201)
	e.do("POST", k, dtok, map[string]any{"slug": "payments-runbook", "title": "dup", "body": "x"}, 409)
	e.do("POST", k, tok, map[string]any{"slug": "adr-7-vault", "kind": "adr", "title": "ADR 7: secrets in OpenBao", "body": "Decision: use OpenBao for secret storage.",
		"status": "published", "visibility": "restricted", "allowed": []string{"role:operator"}}, 201)
	e.do("GET", k+"/adr-7-vault", dtok, nil, 404) // developers are not on the list
	if l := e.do("GET", k+"?q=openbao", dtok, nil, 200)["items"].([]any); len(l) != 0 {
		t.Fatalf("restricted doc leaked in search: %v", l)
	}
	if l := e.do("GET", k+"?q=openbao", tok, nil, 200)["items"].([]any); len(l) != 1 || !strings.Contains(l[0].(map[string]any)["snippet"].(string), "OpenBao") {
		t.Fatalf("admin search: %v", l)
	}
	d2 := e.do("PATCH", k+"/payments-runbook", dtok, map[string]any{"body": "# Payments\nRestart the payment worker when queue depth exceeds 500.", "change_note": "lower threshold", "base_version": 1}, 200)["doc"].(map[string]any)
	if d2["version"].(float64) != 2 {
		t.Fatalf("doc version: %v", d2)
	}
	e.do("PATCH", k+"/payments-runbook", tok, map[string]any{"body": "stale edit", "base_version": 1}, 409)
	e.do("PATCH", k+"/payments-runbook", vtok, map[string]any{"body": "viewer edit"}, 403)
	if v1 := e.do("GET", k+"/payments-runbook?version=1", vtok, nil, 200)["doc"].(map[string]any); !strings.Contains(v1["body"].(string), "1000") {
		t.Fatalf("old version: %v", v1)
	}
	if vs := e.do("GET", k+"/payments-runbook/versions", dtok, nil, 200)["items"].([]any); len(vs) != 2 {
		t.Fatalf("versions: %v", vs)
	}
	// MkDocs export carries only what the caller can read; import round-trips without changes.
	zipBytes := e.rawText("GET", o+"/knowledge-export/mkdocs?site_name=Shop", dtok)
	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		t.Fatal(err)
	}
	var files []map[string]any
	names := []string{}
	for _, f := range zr.File {
		names = append(names, f.Name)
		rc, _ := f.Open()
		b, _ := io.ReadAll(rc)
		rc.Close()
		if strings.HasSuffix(f.Name, ".md") {
			files = append(files, map[string]any{"path": f.Name, "content": string(b)})
		}
		if f.Name == "mkdocs.yml" && !strings.Contains(string(b), "site_name: Shop") {
			t.Fatalf("mkdocs.yml: %s", b)
		}
	}
	if strings.Join(names, ",") != "docs/runbook/payments-runbook.md,mkdocs.yml" {
		t.Fatalf("export files: %v", names)
	}
	if res := e.do("POST", o+"/knowledge-import", dtok, map[string]any{"files": files}, 200); res["unchanged"].(float64) != 1 {
		t.Fatalf("round trip: %v", res)
	}
	res := e.do("POST", o+"/knowledge-import", dtok, map[string]any{"files": []map[string]any{{"path": "ops/On Call.md", "content": "# On-call handbook\nPage the primary first."}}}, 200)
	if res["created"].(float64) != 1 {
		t.Fatalf("import: %v", res)
	}
	if d := e.do("GET", k+"/on-call", dtok, nil, 200)["doc"].(map[string]any); d["title"] != "On-call handbook" || d["status"] != "draft" {
		t.Fatalf("imported doc: %v", d)
	}

	// ---- connectors: chat, on-call, ticketing (PMC-007/008/010/011) ----
	chat, pd, jira := &hookRecorder{}, &hookRecorder{fail: 1}, &hookRecorder{}
	for _, h := range []*hookRecorder{chat, pd, jira} {
		srv := httptest.NewServer(h)
		defer srv.Close()
		switch h {
		case chat:
			e.do("POST", w+"/connectors", tok, map[string]any{"name": "team-chat", "kind": "slack", "url": srv.URL, "topics": []string{"item", "change", "incident"}}, 201)
		case pd:
			e.do("POST", o+"/secrets", tok, map[string]any{"name": "pd-routing", "value": "R0UT1NGKEY"}, 201)
			e.do("POST", w+"/connectors", tok, map[string]any{"name": "pagerduty", "kind": "pagerduty", "url": srv.URL, "topics": []string{"incident"}}, 400) // needs a key
			e.do("POST", w+"/connectors", tok, map[string]any{"name": "pagerduty", "kind": "pagerduty", "url": srv.URL, "topics": []string{"incident"}, "secret_ref": "local:pd-routing"}, 201)
		case jira:
			e.do("POST", o+"/secrets", tok, map[string]any{"name": "jira-out", "value": "out-secret"}, 201)
			e.do("POST", o+"/secrets", tok, map[string]any{"name": "jira-in", "value": "in-secret"}, 201)
			e.do("POST", w+"/connectors", dtok, map[string]any{"name": "jira", "kind": "jira", "url": srv.URL}, 403)
			e.do("POST", w+"/connectors", tok, map[string]any{"name": "jira", "kind": "jira", "url": "file:///etc/passwd"}, 400)
			e.do("POST", w+"/connectors", tok, map[string]any{"name": "jira", "kind": "jira", "url": srv.URL, "secret_ref": "local:jira-out", "inbound_secret_ref": "local:jira-in"}, 201)
		}
	}
	e.do("PATCH", w+"/items/"+bug["key"].(string), dtok, map[string]any{"status": "in_progress"}, 200)
	e.do("POST", o+"/incidents", tok, map[string]any{"title": "Checkout errors", "severity": "sev2", "impact": "degraded"}, 201)
	e.drive(func() bool {
		_, _ = e.srv.PM.Deliver(e.ctx, 100)
		return chat.count() >= 2 && jira.count() >= 1 && pd.count() >= 0
	})
	// PagerDuty failed once (503) and is retried after backoff: force it due and deliver again.
	if _, err := e.srv.DB.Pool.Exec(e.ctx, `UPDATE pm_outbox SET next_at=now() WHERE status='pending'`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.srv.PM.Deliver(e.ctx, 100); err != nil {
		t.Fatal(err)
	}
	if pd.count() != 1 {
		t.Fatalf("pagerduty deliveries: %d", pd.count())
	}
	pdMsg := pd.got[0]
	if pdMsg["routing_key"] != "R0UT1NGKEY" || pdMsg["event_action"] != "trigger" || pdMsg["payload"].(map[string]any)["severity"] != "error" {
		t.Fatalf("pagerduty payload: %v", pdMsg)
	}
	texts := []string{}
	for _, m := range chat.got {
		texts = append(texts, m["text"].(string))
	}
	if !strings.Contains(strings.Join(texts, "\n"), "[INCIDENT] INC-") || !strings.Contains(strings.Join(texts, "\n"), "[ITEM] SHOP-5") {
		t.Fatalf("chat messages: %v", texts)
	}
	// Outbound ticketing calls are signed: HMAC-SHA256 over "timestamp.body".
	hd := jira.hdrs[0]
	mac := hmac.New(sha256.New, []byte("out-secret"))
	mac.Write([]byte(hd.Get("X-Aetherion-Timestamp") + "." + jira.got[0]["_raw"].(string)))
	if hd.Get("X-Aetherion-Signature") != "sha256="+hex.EncodeToString(mac.Sum(nil)) {
		t.Fatal("outbound signature does not verify")
	}

	// ---- inbound two-way sync from Jira ----
	var jiraID string
	for _, c := range e.do("GET", w+"/connectors", tok, nil, 200)["items"].([]any) {
		if c.(map[string]any)["name"] == "jira" {
			jiraID = c.(map[string]any)["id"].(string)
		}
	}
	hook := func(payload map[string]any, secret string, want int) map[string]any {
		b, _ := json.Marshal(payload)
		m := hmac.New(sha256.New, []byte(secret))
		m.Write(b)
		return e.raw("POST", "/api/v1/hooks/work/"+jiraID, "", b, map[string]string{"X-Hub-Signature-256": "sha256=" + hex.EncodeToString(m.Sum(nil))}, want)
	}
	issue := map[string]any{"webhookEvent": "jira:issue_created", "issue": map[string]any{"key": "OPS-42", "self": "https://acme.atlassian.net/rest/api/2/issue/10042",
		"fields": map[string]any{"summary": "Rotate TLS certs", "status": map[string]any{"name": "To Do", "statusCategory": map[string]any{"key": "new"}},
			"priority": map[string]any{"name": "High"}, "issuetype": map[string]any{"name": "Task"}}}}
	hook(issue, "wrong", 401)
	r := hook(issue, "in-secret", 200)
	if r["result"] != "created" {
		t.Fatalf("inbound create: %v", r)
	}
	synced := item(e.do("GET", w+"/items/"+r["key"].(string), dtok, nil, 200))
	if synced["ext_key"] != "OPS-42" || synced["priority"] != "p1" || synced["status"] != "todo" || synced["ext_url"] != "https://acme.atlassian.net/browse/OPS-42" {
		t.Fatalf("synced item: %v", synced)
	}
	issue["webhookEvent"] = "jira:issue_updated"
	issue["issue"].(map[string]any)["fields"].(map[string]any)["status"] = map[string]any{"name": "Done", "statusCategory": map[string]any{"key": "done"}}
	if r2 := hook(issue, "in-secret", 200); r2["result"] != "updated" || r2["key"] != r["key"] {
		t.Fatalf("inbound update: %v", r2)
	}
	before := jira.count()
	_, _ = e.srv.PM.Deliver(e.ctx, 100)
	if jira.count() != before {
		t.Fatal("inbound update was echoed back to Jira")
	}
	if d := e.do("GET", w+"/connectors/"+jiraID+"/deliveries", tok, nil, 200)["items"].([]any); len(d) == 0 || d[0].(map[string]any)["status"] != "delivered" {
		t.Fatalf("deliveries: %v", d)
	}
	if err := pm.ValidateURL("http://127.0.0.1:8080/hook", false); err == nil {
		t.Fatal("private connector URL accepted")
	}
}
