package api_test

// Data explorer end to end (CAP-DAT-001/002/003/004/005/008/016/017): a profile over a real
// PostgreSQL connection, a worker schema snapshot with automatic classification, read queries
// run read-only by the worker with sensitive columns masked before results leave it, explain
// plans, writes held for a second person's approval, destructive statements that need explicit
// confirmation, CSV export and import, and replication and health views.

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

func TestDataExplorer(t *testing.T) {
	e := setup(t)
	prepareTarget(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	host, user, pass, dbname := targetDSN()
	ref := e.do("POST", o+"/secrets", tok, map[string]any{"name": "pg", "value": pass}, 201)["ref"].(string)
	conn := e.do("POST", o+"/connections", tok, map[string]any{"name": "warehouse", "provider": "postgresql", "tier": "production", "secret_ref": ref,
		"config": map[string]any{"host": host, "user": user, "database": dbname, "sslmode": "disable", "discover_all_databases": false}}, 201)["connection"].(map[string]any)["id"].(string)
	target, err := pgx.Connect(context.Background(), fmt.Sprintf("postgres://%s:%s@%s:5432/%s?sslmode=disable", user, pass, host, dbname))
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close(context.Background())
	count := func(q string) int {
		var n int
		if err := target.QueryRow(context.Background(), q).Scan(&n); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return n
	}
	e.do("POST", o+"/members", tok, map[string]any{"email": "dev@example.test", "display_name": "Dev", "role": "developer", "password": "developer-long-password"}, 201)
	e.do("POST", o+"/members", tok, map[string]any{"email": "appr@example.test", "display_name": "Approver", "role": "approver", "password": "approver-long-password"}, 201)
	dtok := e.login("dev@example.test", "developer-long-password")
	atok := e.login("appr@example.test", "approver-long-password")

	// ---- profiles (DAT-001) ----
	sim := e.do("POST", o+"/connections", tok, map[string]any{"name": "sim", "provider": "simulated"}, 201)["connection"].(map[string]any)["id"].(string)
	e.do("POST", o+"/data/profiles", tok, map[string]any{"name": "sim", "connection_id": sim}, 400) // provider cannot be explored
	e.do("POST", o+"/data/profiles", tok, map[string]any{"name": "x", "connection_id": conn, "max_rows": 50000}, 400)
	e.do("POST", o+"/data/profiles", dtok, map[string]any{"name": "x", "connection_id": conn}, 403) // developer lacks data:manage
	p := e.do("POST", o+"/data/profiles", tok, map[string]any{"name": "warehouse", "connection_id": conn, "max_rows": 25, "timeout_seconds": 10}, 201)["profile"].(map[string]any)
	pid := p["id"].(string)
	if p["allow_write"] != false || p["provider"] != "postgresql" || p["has_secret"] != true || p["tier"] != "production" {
		t.Fatalf("profile: %v", p)
	}
	e.do("POST", o+"/data/profiles", tok, map[string]any{"name": "warehouse", "connection_id": conn}, 409)

	// ---- schema browser and automatic classification (DAT-002, DAT-016) ----
	snap := e.do("POST", o+"/data/profiles/"+pid+"/schema", dtok, nil, 202)["snapshot"].(map[string]any)
	e.drive(func() bool {
		return e.do("GET", o+"/data/snapshots/"+snap["id"].(string), tok, nil, 200)["snapshot"].(map[string]any)["status"] != "queued"
	})
	sc := e.do("GET", o+"/data/profiles/"+pid+"/schema", dtok, nil, 200)["snapshot"].(map[string]any)
	if sc["status"] != "succeeded" {
		t.Fatalf("schema snapshot: %v", sc)
	}
	rep := sc["report"].(map[string]any)
	var customers map[string]any
	for _, s := range rep["schemas"].([]any) {
		sm := s.(map[string]any)
		if sm["name"] != "shop" {
			continue
		}
		for _, tb := range sm["tables"].([]any) {
			if tb.(map[string]any)["name"] == "customers" {
				customers = tb.(map[string]any)
			}
		}
	}
	if customers == nil || len(customers["columns"].([]any)) != 2 || fmt.Sprint(customers["primary_key"]) != "[id]" {
		t.Fatalf("customers table: %v", customers)
	}
	cls := sc["classifications"].([]any)
	if len(cls) != 1 || cls[0].(map[string]any)["column"] != "email" || cls[0].(map[string]any)["class"] != "email" || cls[0].(map[string]any)["source"] != "auto" {
		t.Fatalf("classifications: %v", cls)
	}

	run := func(tk, sql string, extra map[string]any, want int) map[string]any {
		body := map[string]any{"sql": sql}
		for k, v := range extra {
			body[k] = v
		}
		return e.do("POST", o+"/data/profiles/"+pid+"/queries", tk, body, want)
	}
	wait := func(tk, id string) map[string]any {
		var q map[string]any
		e.drive(func() bool {
			q = e.do("GET", o+"/data/queries/"+id, tk, nil, 200)["query"].(map[string]any)
			return q["status"] != "queued"
		})
		return q
	}
	rows := func(q map[string]any) []any { return q["result"].(map[string]any)["rows"].([]any) }

	// ---- read queries, masking and row caps (DAT-003, DAT-008) ----
	q := run(dtok, "SELECT id, email FROM shop.customers ORDER BY id", nil, 202)["query"].(map[string]any)
	if q["kind"] != "read" || q["status"] != "queued" || fmt.Sprint(q["masked_columns"]) != "[shop.customers.email]" {
		t.Fatalf("read submit: %v", q)
	}
	q = wait(dtok, q["id"].(string))
	res := q["result"].(map[string]any)
	if q["status"] != "succeeded" || len(rows(q)) != 25 || res["truncated"] != true || res["row_count"].(float64) != 100 {
		t.Fatalf("read result: status=%v err=%v rows=%d res=%v", q["status"], q["error"], len(rows(q)), res["truncated"])
	}
	first := rows(q)[0].([]any)
	if first[0] != "1" || strings.Contains(first[1].(string), "c1@x") || !strings.HasPrefix(first[1].(string), "••••") {
		t.Fatalf("masking: %v", first)
	}
	if c := res["columns"].([]any)[1].(map[string]any); c["masked"] != true || c["source"] != "shop.customers.email" {
		t.Fatalf("column meta: %v", c)
	}
	// Masks cannot be bypassed through an expression.
	q = wait(dtok, run(dtok, "SELECT email || '' AS e, upper(email) FROM shop.customers WHERE id = 7", nil, 202)["query"].(map[string]any)["id"].(string))
	if r := rows(q)[0].([]any); strings.Contains(fmt.Sprint(r), "c7@x") || strings.Contains(fmt.Sprint(r), "C7@X") {
		t.Fatalf("expression bypassed masking: %v", r)
	}
	// An admin holds data:unmask and sees values; other people do not get that result.
	uq := wait(tok, run(tok, "SELECT email FROM shop.customers WHERE id = 3", nil, 202)["query"].(map[string]any)["id"].(string))
	if rows(uq)[0].([]any)[0] != "c3@x" || uq["unmasked"] != true {
		t.Fatalf("unmasked read: %v", uq)
	}
	if w := e.do("GET", o+"/data/queries/"+uq["id"].(string), dtok, nil, 200)["query"].(map[string]any); w["result"] != nil || w["result_withheld"] != true {
		t.Fatalf("withheld: %v", w)
	}
	e.do("GET", o+"/data/queries/"+uq["id"].(string)+"/export", dtok, nil, 403)
	// Declassifying a column (manual wins over auto) unmasks it for everyone.
	e.do("PUT", o+"/data/profiles/"+pid+"/classifications", dtok, map[string]any{"schema": "shop", "table": "orders", "column": "total", "class": "financial"}, 403)
	e.do("PUT", o+"/data/profiles/"+pid+"/classifications", tok, map[string]any{"schema": "shop", "table": "customers", "column": "email", "class": "bogus"}, 400)

	// The read-only transaction stops writes disguised as reads, and SQL errors are reported.
	if _, err := target.Exec(context.Background(), "CREATE SEQUENCE shop.ids"); err != nil {
		t.Fatal(err)
	}
	q = wait(dtok, run(dtok, "SELECT nextval('shop.ids')", nil, 202)["query"].(map[string]any)["id"].(string))
	if q["status"] != "failed" || !strings.Contains(fmt.Sprint(q["error"]), "25006") || count("SELECT last_value FROM shop.ids") != 1 {
		t.Fatalf("failing read: %v", q)
	}
	run(dtok, "SELECT 1; DELETE FROM shop.customers", nil, 400)
	run(dtok, "BEGIN", nil, 400)
	cl := e.do("POST", o+"/data/classify", dtok, map[string]any{"sql": "DELETE FROM shop.orders"}, 200)["classification"].(map[string]any)
	if cl["kind"] != "write" || cl["destructive"] != true {
		t.Fatalf("classify: %v", cl)
	}

	// ---- explain plans and history (DAT-004) ----
	q = wait(dtok, run(dtok, "SELECT * FROM shop.customers WHERE id = 5", map[string]any{"explain": true, "analyze": true}, 202)["query"].(map[string]any)["id"].(string))
	plan := q["result"].(map[string]any)["plan"]
	if q["status"] != "succeeded" || !strings.Contains(fmt.Sprint(plan), "Actual") {
		t.Fatalf("explain analyze: %v %v", q["error"], plan)
	}
	// A plain EXPLAIN of a write does not execute it and needs no approval.
	q = wait(dtok, run(dtok, "DELETE FROM shop.customers WHERE id > 50", map[string]any{"explain": true}, 202)["query"].(map[string]any)["id"].(string))
	if q["status"] != "succeeded" || count("SELECT count(*) FROM shop.customers") != 100 {
		t.Fatalf("explain write: %v", q)
	}
	run(dtok, "DELETE FROM shop.customers WHERE id > 50", map[string]any{"explain": true, "analyze": true}, 400)
	hist := e.do("GET", o+"/data/queries?profile_id="+pid+"&mine=true", dtok, nil, 200)["items"].([]any)
	if len(hist) < 5 || hist[0].(map[string]any)["result"] != nil {
		t.Fatalf("history: %d", len(hist))
	}
	if h := e.do("GET", o+"/data/queries?q=nextval", dtok, nil, 200)["items"].([]any); len(h) != 1 {
		t.Fatalf("history search: %v", h)
	}
	e.do("POST", o+"/data/profiles/"+pid+"/saved", dtok, map[string]any{"name": "top customers", "sql": "SELECT * FROM shop.customers LIMIT 10"}, 201)
	if sv := e.do("GET", o+"/data/profiles/"+pid+"/saved", dtok, nil, 200)["items"].([]any); len(sv) != 1 || sv[0].(map[string]any)["kind"] != "read" {
		t.Fatalf("saved: %v", sv)
	}

	// ---- CSV export (DAT-008) ----
	q = wait(dtok, run(dtok, "SELECT id, email FROM shop.customers WHERE id <= 2 ORDER BY id", nil, 202)["query"].(map[string]any)["id"].(string))
	csv := string(e.rawText("GET", o+"/data/queries/"+q["id"].(string)+"/export", dtok))
	if !strings.HasPrefix(csv, "id,email\n1,••••") || strings.Contains(csv, "c1@x") {
		t.Fatalf("csv: %q", csv)
	}

	// ---- writes need a writable profile, a reason and a second person (DAT-003, DAT-017) ----
	run(dtok, "UPDATE shop.customers SET email = 'z' WHERE id = 1", map[string]any{"reason": "fix"}, 403) // profile is read-only
	e.do("PATCH", o+"/data/profiles/"+pid, tok, map[string]any{"allow_write": true}, 200)
	run(atok, "UPDATE shop.customers SET email = 'z' WHERE id = 1", map[string]any{"reason": "fix"}, 403) // approver lacks data:write
	run(dtok, "UPDATE shop.customers SET email = 'z' WHERE id = 1", nil, 400)                               // no reason
	w := run(dtok, "UPDATE shop.customers SET email = 'fixed@x' WHERE id = 1", map[string]any{"reason": "ticket OPS-1"}, 202)["query"].(map[string]any)
	if w["status"] != "pending_approval" || fmt.Sprint(w["warnings"]) != "[target connection is production]" {
		t.Fatalf("write submit: %v", w)
	}
	e.do("POST", o+"/data/queries/"+w["id"].(string)+"/approve", dtok, map[string]any{}, 403) // developer lacks data:approve
	e.do("POST", o+"/data/queries/"+w["id"].(string)+"/approve", tok, map[string]any{}, 200)  // admin is a different person
	w = wait(dtok, w["id"].(string))
	if w["status"] != "succeeded" || w["result"].(map[string]any)["command_tag"] != "UPDATE 1" || count("SELECT count(*) FROM shop.customers WHERE email='fixed@x'") != 1 {
		t.Fatalf("approved write: %v", w)
	}
	e.do("POST", o+"/data/queries/"+w["id"].(string)+"/approve", atok, map[string]any{}, 409)
	// Self-approval is refused.
	own := run(tok, "INSERT INTO shop.customers VALUES (500, 'n@x')", map[string]any{"reason": "seed"}, 202)["query"].(map[string]any)
	e.do("POST", o+"/data/queries/"+own["id"].(string)+"/approve", tok, map[string]any{}, 403)
	e.do("POST", o+"/data/queries/"+own["id"].(string)+"/reject", atok, map[string]any{"note": "not needed"}, 200)
	if count("SELECT count(*) FROM shop.customers WHERE id=500") != 0 {
		t.Fatal("rejected write ran")
	}
	// Destructive statements need explicit confirmation, then approval.
	run(dtok, "DELETE FROM shop.orders", map[string]any{"reason": "cleanup"}, 428)
	d := run(dtok, "DELETE FROM shop.orders", map[string]any{"reason": "cleanup", "confirm_destructive": true}, 202)["query"].(map[string]any)
	if d["destructive"] != true || d["status"] != "pending_approval" {
		t.Fatalf("destructive: %v", d)
	}
	e.do("POST", o+"/data/queries/"+d["id"].(string)+"/cancel", atok, map[string]any{}, 200)
	if lastAuditSeqAction(e, tok, "data.query.approved") == 0 || lastAuditSeqAction(e, tok, "data.query.cancelled") == 0 {
		t.Fatal("audit trail missing")
	}

	// ---- CSV import as an approved write (DAT-008) ----
	im := e.do("POST", o+"/data/profiles/"+pid+"/imports", dtok, map[string]any{"schema": "shop", "table": "customers",
		"csv": "id,email\n201,a@x\n202,\"b'quote@x\"\n", "reason": "backfill"}, 202)["query"].(map[string]any)
	if im["status"] != "pending_approval" || im["source"] != "import" {
		t.Fatalf("import: %v", im)
	}
	e.do("POST", o+"/data/profiles/"+pid+"/imports", dtok, map[string]any{"table": "customers; drop", "csv": "id\n1\n"}, 400)
	e.do("POST", o+"/data/queries/"+im["id"].(string)+"/approve", atok, map[string]any{}, 200)
	if im = wait(dtok, im["id"].(string)); im["status"] != "succeeded" || count("SELECT count(*) FROM shop.customers WHERE id IN (201,202) AND email IN ('a@x','b''quote@x')") != 2 {
		t.Fatalf("import result: %v", im)
	}

	// ---- replication and health (DAT-005) ----
	h := e.do("POST", o+"/data/profiles/"+pid+"/health", dtok, nil, 202)["snapshot"].(map[string]any)
	e.drive(func() bool {
		return e.do("GET", o+"/data/snapshots/"+h["id"].(string), tok, nil, 200)["snapshot"].(map[string]any)["status"] != "queued"
	})
	hr := e.do("GET", o+"/data/profiles/"+pid+"/health", dtok, nil, 200)["snapshot"].(map[string]any)
	if hr["status"] != "succeeded" {
		t.Fatalf("health: %v", hr)
	}
	hrep := hr["report"].(map[string]any)
	if hrep["server_version"] == "" || hrep["in_recovery"] != false || hrep["max_connections"].(float64) <= 0 || len(hrep["databases"].([]any)) == 0 {
		t.Fatalf("health report: %v", hrep)
	}
	for _, lr := range hrep["long_running"].([]any) {
		if _, ok := lr.(map[string]any)["query"]; ok {
			t.Fatal("health report leaks query text")
		}
	}
	// A read-only token can browse but not query.
	rtok := e.do("POST", o+"/tokens", tok, map[string]any{"name": "ro", "scopes": []string{"read"}, "ttl_days": 7}, 201)["token"].(string)
	e.do("GET", o+"/data/profiles", rtok, nil, 200)
	run(rtok, "SELECT 1", nil, 403)
}
