package api_test

// End-to-end tests for kernel reliability: change ledger (CHG-008), cancellation semantics
// (CHG-009), dead letters and controlled replay (KRN-009) with normalized provider errors
// (PRV-009), against the real control plane, worker API and PostgreSQL.

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestChangeLedgerAndCancellation(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	sim := e.do("POST", o+"/connections", tok, map[string]any{"name": "sim", "provider": "simulated", "discover": true}, 201)["connection"].(map[string]any)["id"].(string)
	e.drive(func() bool {
		return e.do("GET", o+"/connections/"+sim, tok, nil, 200)["connection"].(map[string]any)["status"] == "connected"
	})
	create := func() string {
		return e.do("POST", o+"/changes", tok, map[string]any{"connection_id": sim, "operation": "simulated.scale_deployment", "environment": "development",
			"params": map[string]any{"deployment": "search", "replicas": 3}}, 201)["id"].(string)
	}
	toExecuting := func(id string) {
		e.drive(func() bool { return e.changeStatus(tok, "acme", id) == "executing" })
	}

	// Apply step not yet picked up: cancellation is clean.
	c1 := create()
	toExecuting(c1)
	got := e.do("POST", o+"/changes/"+c1+"/cancel", tok, map[string]any{"reason": "wrong replica count"}, 200)
	if got["status"] != "cancelled" {
		t.Fatalf("queued apply must cancel cleanly: %v", got["status"])
	}

	// Apply step already running: the cancel is recorded and the outcome is partially_applied.
	c2 := create()
	toExecuting(c2)
	job, err := e.srv.Engine.Claim(e.ctx, []string{"changes"}, "slow-worker", time.Minute)
	if err != nil || job == nil || job.Kind != "change.apply" {
		t.Fatalf("claim apply: %+v %v", job, err)
	}
	got = e.do("POST", o+"/changes/"+c2+"/cancel", tok, map[string]any{"reason": "changed my mind"}, 200)
	if got["status"] != "executing" {
		t.Fatalf("running apply cannot be cancelled outright: %v", got["status"])
	}
	if err := e.srv.Engine.Complete(e.ctx, job.ID, "slow-worker", json.RawMessage(`{"applied":true,"output":{"replicas":3}}`)); err != nil {
		t.Fatal(err)
	}
	got = e.do("GET", o+"/changes/"+c2, tok, nil, 200)
	if got["status"] != "partially_applied" || got["evidence_id"] == nil || !strings.Contains(fmt.Sprint(got["timeline"]), "not compensable") {
		t.Fatalf("partially applied: %v", got["status"])
	}
	if len(e.do("GET", o+"/audit?action=change.cancel_requested", tok, nil, 200)["items"].([]any)) != 1 {
		t.Fatal("cancel request must be audited")
	}

	// A change that is verifying cannot be cancelled.
	c3 := create()
	e.drive(func() bool { s := e.changeStatus(tok, "acme", c3); return s == "verifying" || s == "succeeded" })
	if e.changeStatus(tok, "acme", c3) == "verifying" {
		e.do("POST", o+"/changes/"+c3+"/cancel", tok, map[string]any{"reason": "x"}, 409)
	}
	e.waitTerminal(tok, "acme", c3)

	// Ledger: every transition chained, verifiable, append-only.
	led := e.do("GET", o+"/change-ledger?limit=500", tok, nil, 200)["items"].([]any)
	if len(led) < 10 {
		t.Fatalf("ledger entries: %d", len(led))
	}
	v := e.do("GET", o+"/change-ledger/verify", tok, nil, 200)
	if v["valid"] != true || int(v["entries"].(float64)) != len(led) {
		t.Fatalf("ledger verify: %v", v)
	}
	if _, err := e.srv.DB.Pool.Exec(e.ctx, `UPDATE change_events SET note='tampered' WHERE seq=1`); err == nil || !strings.Contains(err.Error(), "append-only") {
		t.Fatalf("ledger rows must be immutable: %v", err)
	}
	if _, err := e.srv.DB.Pool.Exec(e.ctx, `DELETE FROM change_events WHERE seq=1`); err == nil {
		t.Fatal("ledger rows must not be deletable")
	}
	// Tampering below the trigger (as a superuser disabling it) is detected by verification.
	if _, err := e.srv.DB.Pool.Exec(e.ctx, `ALTER TABLE change_events DISABLE TRIGGER change_events_immutable;
		UPDATE change_events SET note='tampered' WHERE seq=2;
		ALTER TABLE change_events ENABLE TRIGGER change_events_immutable`); err != nil {
		t.Fatal(err)
	}
	v = e.do("GET", o+"/change-ledger/verify", tok, nil, 200)
	if v["valid"] != false || v["broken_at_seq"].(float64) != 2 {
		t.Fatalf("tampering must be detected: %v", v)
	}
}

func TestDeadLetterReplayE2E(t *testing.T) {
	e := setup(t)
	prepareTarget(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	host, user, pass, dbname := targetDSN()
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, fmt.Sprintf("postgres://%s:%s@%s:5432/%s?sslmode=disable", user, pass, host, dbname))
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close(ctx)
	_, _ = admin.Exec(ctx, `DROP ROLE IF EXISTS dl_reader`)
	if _, err := admin.Exec(ctx, `CREATE ROLE dl_reader LOGIN PASSWORD 'rotated-elsewhere'`); err != nil {
		t.Fatal(err)
	}
	defer admin.Exec(context.Background(), `DROP OWNED BY dl_reader; DROP ROLE IF EXISTS dl_reader`) //nolint:errcheck

	ref := e.do("POST", o+"/secrets", tok, map[string]any{"name": "dl", "value": "stale-password"}, 201)["ref"].(string)
	conn := e.do("POST", o+"/connections", tok, map[string]any{"name": "dl", "provider": "postgresql", "tier": "non_production", "discover": true, "secret_ref": ref,
		"config": map[string]any{"host": host, "user": "dl_reader", "database": dbname, "sslmode": "disable"}}, 201)["connection"].(map[string]any)["id"].(string)
	var dls []any
	e.drive(func() bool {
		dls = e.do("GET", o+"/dead-letters", tok, nil, 200)["items"].([]any)
		return len(dls) == 1
	})
	dl := dls[0].(map[string]any)
	if dl["kind"] != "discovery.run" || dl["replayable"] != true || dl["attempt"].(float64) != 1 || !strings.Contains(fmt.Sprint(dl["error"]), "28P01") {
		t.Fatalf("auth failure is permanent: one attempt, a dead letter: %v", dl)
	}
	if strings.Contains(fmt.Sprint(dl["input"]), ref) {
		t.Fatal("secret references must be redacted from dead letters")
	}
	var code string
	_ = e.srv.DB.Pool.QueryRow(ctx, `SELECT error_code FROM jobs WHERE id=$1`, dl["id"]).Scan(&code)
	if code != "auth_failed" {
		t.Fatalf("normalized code: %q", code)
	}

	// Viewers cannot replay; a reason is required.
	e.do("POST", o+"/members", tok, map[string]any{"email": "v@example.test", "password": "viewer-password-123", "role": "viewer"}, 201)
	vt := e.login("v@example.test", "viewer-password-123")
	e.do("POST", o+"/dead-letters/"+dl["id"].(string)+"/replay", vt, map[string]any{"reason": "x"}, 403)
	e.do("POST", o+"/dead-letters/"+dl["id"].(string)+"/replay", tok, map[string]any{"reason": ""}, 409)

	// The credential is fixed at the source; the dead letter is re-driven and succeeds.
	if _, err := admin.Exec(ctx, `ALTER ROLE dl_reader PASSWORD 'stale-password'`); err != nil {
		t.Fatal(err)
	}
	rp := e.do("POST", o+"/dead-letters/"+dl["id"].(string)+"/replay", tok, map[string]any{"reason": "password rotated back"}, 202)
	if rp["replay_of"] != dl["id"] {
		t.Fatalf("replay: %v", rp)
	}
	e.do("POST", o+"/dead-letters/"+dl["id"].(string)+"/replay", tok, map[string]any{"reason": "again"}, 409)
	e.drive(func() bool {
		return e.do("GET", o+"/connections/"+conn, tok, nil, 200)["connection"].(map[string]any)["status"] == "connected"
	})
	if n := len(e.do("GET", o+"/dead-letters", tok, nil, 200)["items"].([]any)); n != 0 {
		t.Fatalf("replayed dead letter must leave the default view: %d", n)
	}
	all := e.do("GET", o+"/dead-letters?include_replayed=true", tok, nil, 200)["items"].([]any)
	if len(all) != 1 || all[0].(map[string]any)["replay_job_id"] != rp["job_id"] || all[0].(map[string]any)["replayed_by"] == nil {
		t.Fatalf("history keeps the replay link: %v", all)
	}
	if len(e.do("GET", o+"/audit?action=job.replay", tok, nil, 200)["items"].([]any)) != 1 {
		t.Fatal("replay must be audited")
	}
}

func TestDiagnosticsBundle(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	e.do("POST", o+"/secrets", tok, map[string]any{"name": "s1", "value": "very-secret-connection-password"}, 201)
	b := e.do("GET", o+"/diagnostics", tok, nil, 200)
	if b["format"] != "aetherion.diagnostics/v1" || len(b["migrations"].([]any)) < 10 || b["database"] == nil || b["jobs_by_status"] == nil {
		t.Fatalf("bundle: %v", b)
	}
	raw, _ := json.Marshal(b)
	for _, secret := range []string{workerTok, adminPass, "very-secret-connection-password", "postgres://"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("diagnostics must not contain %q", secret)
		}
	}
	if b["config"].(map[string]any)["worker_token_set"] != true {
		t.Fatal("config presence is reported as booleans")
	}
	e.do("POST", o+"/members", tok, map[string]any{"email": "op@example.test", "password": "operator-password-1", "role": "operator"}, 201)
	e.do("GET", o+"/diagnostics", e.login("op@example.test", "operator-password-1"), nil, 403)
	if len(e.do("GET", o+"/audit?action=diagnostics.export", tok, nil, 200)["items"].([]any)) != 1 {
		t.Fatal("exports are audited")
	}
}
