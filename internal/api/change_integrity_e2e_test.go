package api_test

// Failure paths of the change pipeline: approvals hold only for the plan they were given for, only
// people approve, and an apply step nobody heard back from is checked instead of guessed.

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/change"
	"github.com/aetherion/aetherion/internal/jobs"
	"github.com/aetherion/aetherion/internal/providers"
	"github.com/aetherion/aetherion/pkg/provider"
)

const acme = "/api/v1/orgs/acme"

func simConnection(e *env, tok string, extra map[string]any) string {
	e.t.Helper()
	in := map[string]any{"name": "sim", "provider": "simulated", "discover": true}
	for k, v := range extra {
		in[k] = v
	}
	return e.do("POST", acme+"/connections", tok, in, 201)["connection"].(map[string]any)["id"].(string)
}

func scaleCheckout(e *env, tok, conn, environment string, n int, extra map[string]any) string {
	e.t.Helper()
	params := map[string]any{"deployment": "checkout", "replicas": n}
	for k, v := range extra {
		params[k] = v
	}
	return e.do("POST", acme+"/changes", tok, map[string]any{"connection_id": conn, "operation": "simulated.scale_deployment",
		"environment": environment, "params": params}, 201)["id"].(string)
}

func addMember(e *env, tok, email, role string) string {
	e.t.Helper()
	e.do("POST", acme+"/members", tok, map[string]any{"email": email, "display_name": email, "role": role, "password": "long-password-1"}, 201)
	return e.login(email, "long-password-1")
}

func planDetail(c map[string]any) string {
	return c["plan"].(map[string]any)["changes"].([]any)[0].(map[string]any)["detail"].(string)
}

func TestApprovalHoldsOnlyForItsPlan(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	approver := addMember(e, tok, "approver@example.test", "approver")
	conn := simConnection(e, tok, nil)

	// The target moves from 2 to 9 after "2 -> 3" was planned and before it is approved.
	id := scaleCheckout(e, tok, conn, "production", 3, nil)
	c := e.waitTerminal(tok, "acme", id)
	if c["status"] != "awaiting_approval" || planDetail(c) != "replicas 2 -> 3" {
		t.Fatalf("first plan: %v %v", c["status"], c["plan"])
	}
	if s := e.waitTerminal(tok, "acme", scaleCheckout(e, tok, conn, "development", 9, nil))["status"]; s != "succeeded" {
		t.Fatalf("other change: %v", s)
	}
	e.do("POST", acme+"/changes/"+id+"/approve", approver, nil, 200)
	e.drive(func() bool { return e.changeStatus(tok, "acme", id) == "awaiting_approval" })
	c = e.do("GET", acme+"/changes/"+id, tok, nil, 200)
	if planDetail(c) != "replicas 9 -> 3" || c["replans"] != float64(1) {
		t.Fatalf("the change must wait for approval of the new plan: %v replans=%v", c["plan"], c["replans"])
	}
	old := c["approvals"].([]any)[0].(map[string]any)
	if old["invalidated_at"] == nil || old["plan_digest"] == c["plan_digest"] {
		t.Fatalf("the earlier approval must stay on record and stop counting: %v", old)
	}
	// The same approver may decide on the new plan, which then runs.
	e.do("POST", acme+"/changes/"+id+"/approve", approver, nil, 200)
	if c = e.waitTerminal(tok, "acme", id); c["status"] != "succeeded" || c["execution"] != "reported" {
		t.Fatalf("approved new plan: %v %v", c["status"], c["execution"])
	}

	// Nothing moved: an approval runs without a second round.
	id = scaleCheckout(e, tok, conn, "production", 4, nil)
	e.waitTerminal(tok, "acme", id)
	e.do("POST", acme+"/changes/"+id+"/approve", approver, nil, 200)
	if c = e.waitTerminal(tok, "acme", id); c["status"] != "succeeded" || c["replans"] != float64(0) {
		t.Fatalf("unchanged target: %v replans=%v", c["status"], c["replans"])
	}

	// A plan that waited too long is made again instead of being approved.
	id = scaleCheckout(e, tok, conn, "production", 5, nil)
	e.waitTerminal(tok, "acme", id)
	execSQL(e, `UPDATE change_requests SET plan_expires_at=now()-interval '1 second' WHERE id=$1`, id)
	if c = e.do("POST", acme+"/changes/"+id+"/approve", approver, nil, 200); c["status"] != "planning" || len(list(c, "approvals")) != 0 {
		t.Fatalf("expired plan: %v %v", c["status"], c["approvals"])
	}
	e.drive(func() bool { return e.changeStatus(tok, "acme", id) == "awaiting_approval" })
	e.do("POST", acme+"/changes/"+id+"/reject", approver, nil, 200)

	// Editing the connection after the plan was made also invalidates it.
	id = scaleCheckout(e, tok, conn, "production", 6, nil)
	e.waitTerminal(tok, "acme", id)
	execSQL(e, `UPDATE connections SET config=config || '{"note":"moved"}' WHERE id=$1`, conn)
	if c = e.do("POST", acme+"/changes/"+id+"/approve", approver, nil, 200); c["status"] != "planning" {
		t.Fatalf("edited connection: %v", c["status"])
	}
	e.drive(func() bool { return e.changeStatus(tok, "acme", id) == "awaiting_approval" })

	// A target that never holds still ends the change; it does not loop.
	execSQL(e, `UPDATE change_requests SET replans=$2 WHERE id=$1`, id, change.MaxReplans)
	e.do("POST", acme+"/changes/"+id+"/approve", approver, nil, 200)
	execSQL(e, `UPDATE jobs SET input=jsonb_set(input,'{plan_digest}','"sha256:other"') WHERE kind='change.apply' AND status='queued'`)
	if c = e.waitTerminal(tok, "acme", id); c["status"] != "failed" || c["execution"] != "not_executed" {
		t.Fatalf("too many stale plans: %v %v", c["status"], c["execution"])
	}
}

func execSQL(e *env, sql string, args ...any) {
	e.t.Helper()
	if err := e.srv.DB.System(e.ctx, func(tx pgx.Tx) error { _, err := tx.Exec(e.ctx, sql, args...); return err }); err != nil {
		e.t.Fatal(err)
	}
}

func list(m map[string]any, k string) []any { l, _ := m[k].([]any); return l }

func TestOnlyPeopleApprove(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	id := scaleCheckout(e, tok, simConnection(e, tok, nil), "production", 3, nil)
	e.waitTerminal(tok, "acme", id)
	e.do("POST", acme+"/changes/"+id+"/approve", tok, nil, 403) // own change
	sa := e.do("POST", acme+"/service-accounts", tok, map[string]any{"name": "bot", "role": "approver"}, 201)["id"].(string)
	bot := e.do("POST", acme+"/service-accounts/"+sa+"/tokens", tok, map[string]any{"name": "t", "scopes": []string{"*"}}, 201)["token"].(string)
	e.do("GET", acme+"/changes/"+id, bot, nil, 200)
	e.do("POST", acme+"/changes/"+id+"/approve", bot, nil, 403) // own change through an account of one's own
	if s := e.changeStatus(tok, "acme", id); s != "awaiting_approval" {
		t.Fatalf("status %s", s)
	}
}

func TestConcurrentApprovalsExecuteOnce(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	toks := []string{addMember(e, tok, "a1@example.test", "approver"), addMember(e, tok, "a2@example.test", "approver")}
	id := scaleCheckout(e, tok, simConnection(e, tok, nil), "production", 3, nil)
	e.waitTerminal(tok, "acme", id)
	// Two approvals are required, and both arrive at the same moment.
	execSQL(e, `UPDATE change_requests SET policy=jsonb_set(policy,'{min_approvals}','2') WHERE id=$1`, id)
	var wg sync.WaitGroup
	codes := make([]int, len(toks))
	for i, tk := range toks {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, _ := http.NewRequest("POST", e.ts.URL+acme+"/changes/"+id+"/approve", nil)
			req.Header.Set("Authorization", "Bearer "+tk)
			if resp, err := http.DefaultClient.Do(req); err == nil {
				codes[i] = resp.StatusCode
				resp.Body.Close()
			}
		}()
	}
	wg.Wait()
	if codes[0] != 200 || codes[1] != 200 {
		t.Fatalf("both approvals count: %v", codes)
	}
	if c := e.waitTerminal(tok, "acme", id); c["status"] != "succeeded" {
		t.Fatalf("two simultaneous approvals must start the change: %v", c["status"])
	}
}

// actionProvider declares the simulated provider's operations as actions rather than states.
type actionProvider struct{ provider.Provider }

func (p actionProvider) Describe() provider.Capabilities {
	c := p.Provider.Describe()
	c.Operations = slices.Clone(c.Operations)
	for i := range c.Operations {
		c.Operations[i].Idempotent = false
	}
	return c
}

// The worker vanishes during the apply step. Whether the change took effect is for the verifier
// to say, both ways.
func TestUnknownApplyOutcomeIsVerified(t *testing.T) {
	e := setup(t)
	e.srv.Changes.UnknownDelays = [2]time.Duration{time.Millisecond, time.Millisecond}
	tok := e.login(adminEmail, adminPass)
	conn := simConnection(e, tok, nil)
	sim, _ := e.w.Registry.Get("simulated")
	for _, tc := range []struct {
		name     string
		applied  bool
		action   bool // an operation whose effect does not show in the target's state
		replicas int
		status   string
	}{{"applied before it vanished", true, false, 7, "succeeded"}, {"vanished before applying", false, false, 8, "failed"},
		{"an action that leaves no trace", true, true, 9, "inconclusive"}} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.action {
				only := providers.Empty()
				only.Register(actionProvider{sim})
				e.srv.Changes.Registry = only
			}
			id := scaleCheckout(e, tok, conn, "development", tc.replicas, nil)
			e.drive(func() bool { return e.changeStatus(tok, "acme", id) == "executing" })
			j, err := e.srv.Engine.Claim(e.ctx, []string{"changes"}, "lost-worker", time.Minute)
			if err != nil || j == nil || j.Kind != jobs.KindChangeApply {
				t.Fatalf("claim: %v %v", j, err)
			}
			if tc.applied {
				in, err := applyInput(j.Input)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := sim.Apply(context.Background(), providerConn(in), in.Request); err != nil {
					t.Fatal(err)
				}
			}
			execSQL(e, `UPDATE jobs SET lease_expires_at=now()-interval '1 second' WHERE id=$1`, j.ID)
			c := e.waitTerminal(tok, "acme", id)
			if c["status"] != tc.status || c["execution"] != "unknown" {
				t.Fatalf("status=%v execution=%v, want %s/unknown", c["status"], c["execution"], tc.status)
			}
			tl := list(c, "timeline")
			if last := tl[len(tl)-1].(map[string]any)["note"].(string); !strings.Contains(last, "never reported back") {
				t.Fatalf("the record must say the outcome was inferred by verification: %q", last)
			}
		})
	}
}

// A failure before the provider is asked to do anything must not read like a half-applied change.
func TestFailureBeforeExecutionSaysSo(t *testing.T) {
	t.Setenv("AETHER_SECRET_SIM", "x")
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	approver := addMember(e, tok, "approver@example.test", "approver")
	id := scaleCheckout(e, tok, simConnection(e, tok, map[string]any{"secret_ref": "env:AETHER_SECRET_SIM"}), "production", 3, nil)
	if s := e.waitTerminal(tok, "acme", id)["status"]; s != "awaiting_approval" {
		t.Fatalf("status %v", s)
	}
	os.Unsetenv("AETHER_SECRET_SIM")
	e.do("POST", acme+"/changes/"+id+"/approve", approver, nil, 200)
	c := e.waitTerminal(tok, "acme", id)
	tl := list(c, "timeline")
	last := tl[len(tl)-1].(map[string]any)["note"].(string)
	if c["status"] != "failed" || c["execution"] != "not_executed" || strings.Contains(last, "partially applied") || !strings.Contains(last, "nothing was executed") {
		t.Fatalf("status=%v execution=%v note=%q", c["status"], c["execution"], last)
	}
}

func TestIdempotencyKeyReuseWithOtherContent(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	conn := simConnection(e, tok, nil)
	post := func(n int) int {
		req, _ := http.NewRequest("POST", e.ts.URL+acme+"/changes", strings.NewReader(toJSON(map[string]any{"connection_id": conn,
			"operation": "simulated.scale_deployment", "params": map[string]any{"deployment": "checkout", "replicas": n}})))
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Idempotency-Key", "k1")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if a, b, c := post(3), post(3), post(4); a != 201 || b != 200 || c != 409 {
		t.Fatalf("new, replay, other content = %d, %d, %d", a, b, c)
	}
}

func applyInput(raw []byte) (jobs.ChangeInput, error) {
	var in jobs.ChangeInput
	return in, json.Unmarshal(raw, &in)
}

func providerConn(in jobs.ChangeInput) provider.Connection {
	return provider.Connection{ID: in.Connection.ID, Config: in.Connection.Config}
}
