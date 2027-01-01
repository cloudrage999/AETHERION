package workflow_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/internal/workflow"
)

func claim(t *testing.T, e *workflow.Engine, pool string) *workflow.Job {
	t.Helper()
	for i := 0; i < 200; i++ {
		j, err := e.Claim(context.Background(), []string{pool}, "w", time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		if j != nil {
			return j
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("nothing to claim")
	return nil
}

// TestVersionedRunsFinishOnStartVersion: a run started on v1 keeps using the v1 handler
// after v2 is deployed; new runs use v2 (CAP-KRN-013).
func TestVersionedRunsFinishOnStartVersion(t *testing.T) {
	d, tenant := setup(t)
	ctx := context.Background()
	e := workflow.New(d)
	var seen []string
	e.Register("step", workflow.Handler{OnSuccess: func(ctx context.Context, tx pgx.Tx, j *workflow.Job, _ json.RawMessage) error {
		seen = append(seen, "v1")
		return nil
	}})
	var oldRun string
	_ = d.InTenant(ctx, tenant, func(tx pgx.Tx) error {
		oldRun, _ = e.StartRun(ctx, tx, tenant, "c1", "flow", "s", "c", "t")
		_, err := e.Enqueue(ctx, tx, workflow.Spec{TenantID: tenant, CellID: "c1", RunID: oldRun, Pool: "p", Kind: "step", Key: "old", Input: 1})
		return err
	})
	// Deploy v2 while the v1 run is in flight.
	e.RegisterVersion("step", 2, workflow.Handler{OnSuccess: func(ctx context.Context, tx pgx.Tx, j *workflow.Job, _ json.RawMessage) error {
		seen = append(seen, "v2")
		return nil
	}})
	e.SetVersion("flow", 2)
	_ = d.InTenant(ctx, tenant, func(tx pgx.Tx) error {
		r, _ := e.StartRun(ctx, tx, tenant, "c1", "flow", "s", "c", "t")
		_, err := e.Enqueue(ctx, tx, workflow.Spec{TenantID: tenant, CellID: "c1", RunID: r, Pool: "p", Kind: "step", Key: "new", Input: 1, Delay: 50 * time.Millisecond})
		return err
	})
	for i := 0; i < 2; i++ {
		j := claim(t, e, "p")
		if err := e.Complete(ctx, j.ID, "w", json.RawMessage(`{}`)); err != nil {
			t.Fatal(err)
		}
	}
	if len(seen) != 2 || seen[0] != "v1" || seen[1] != "v2" {
		t.Fatalf("handlers: %v", seen)
	}
	var v int
	_ = d.Pool.QueryRow(ctx, `SELECT definition_version FROM workflow_runs WHERE id=$1`, oldRun).Scan(&v)
	if v != 1 {
		t.Fatalf("old run version %d", v)
	}
}

// TestDeadLetterReplay: a permanently failed job is a dead letter; replay re-drives it once in
// a new run, only for replayable kinds, and with a reason (CAP-KRN-009).
func TestDeadLetterReplay(t *testing.T) {
	d, tenant := setup(t)
	ctx := context.Background()
	e := workflow.New(d)
	succeeded := 0
	e.Register("idem", workflow.Handler{Replayable: true, OnSuccess: func(ctx context.Context, tx pgx.Tx, j *workflow.Job, _ json.RawMessage) error {
		succeeded++
		return nil
	}})
	e.Register("stateful", workflow.Handler{})
	_ = d.InTenant(ctx, tenant, func(tx pgx.Tx) error {
		r, _ := e.StartRun(ctx, tx, tenant, "c1", "discovery", "conn:1", "c", "t")
		if _, err := e.Enqueue(ctx, tx, workflow.Spec{TenantID: tenant, CellID: "c1", RunID: r, Pool: "p", Kind: "idem", Key: "dl1", Input: map[string]any{"a": 1}, MaxAttempts: 1}); err != nil {
			return err
		}
		_, err := e.Enqueue(ctx, tx, workflow.Spec{TenantID: tenant, CellID: "c1", Pool: "q", Kind: "stateful", Key: "dl2", Input: 1, MaxAttempts: 1})
		return err
	})
	j := claim(t, e, "p")
	if err := e.FailWith(ctx, j.ID, "w", workflow.Failure{Class: workflow.ClassTransient, Code: "unavailable", Msg: "down"}); err != nil {
		t.Fatal(err)
	}
	j2 := claim(t, e, "q")
	_ = e.Fail(ctx, j2.ID, "w", workflow.ClassPermanent, "bad")

	var dls []workflow.DeadLetter
	_ = d.InTenant(ctx, tenant, func(tx pgx.Tx) error {
		var err error
		dls, err = e.DeadLetters(ctx, tx, false, "", 10)
		return err
	})
	if len(dls) != 2 {
		t.Fatalf("dead letters: %d", len(dls))
	}
	var replayID string
	err := d.InTenant(ctx, tenant, func(tx pgx.Tx) error {
		var nr *workflow.ErrNotReplayable
		if _, err := e.Replay(ctx, tx, j.ID, "ops", ""); !errors.As(err, &nr) {
			t.Fatalf("reason required: %v", err)
		}
		if _, err := e.Replay(ctx, tx, j2.ID, "ops", "retry"); !errors.As(err, &nr) {
			t.Fatalf("stateful kinds are not replayable: %v", err)
		}
		var err error
		replayID, err = e.Replay(ctx, tx, j.ID, "ops", "target recovered")
		if err != nil {
			return err
		}
		if _, err := e.Replay(ctx, tx, j.ID, "ops", "again"); !errors.As(err, &nr) {
			t.Fatalf("a dead letter is replayed once: %v", err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	r := claim(t, e, "p")
	if r.ID != replayID || r.Attempt != 1 || string(r.Input) != `{"a": 1}` {
		t.Fatalf("replay job: %+v %s", r, r.Input)
	}
	if err := e.Complete(ctx, r.ID, "w", json.RawMessage(`{}`)); err != nil {
		t.Fatal(err)
	}
	if succeeded != 1 {
		t.Fatal("replay must reach the handler")
	}
	var code string
	_ = d.Pool.QueryRow(ctx, `SELECT error_code FROM jobs WHERE id=$1`, j.ID).Scan(&code)
	if code != "unavailable" {
		t.Fatalf("normalized code must be kept: %q", code)
	}
	_ = d.InTenant(ctx, tenant, func(tx pgx.Tx) error {
		dls, _ = e.DeadLetters(ctx, tx, false, "", 10)
		return nil
	})
	if len(dls) != 1 {
		t.Fatalf("replayed dead letters drop out of the default view: %d", len(dls))
	}
}

// TestSagaCompensatesInReverse: completed steps are undone newest first, one at a time;
// a step that cannot be undone is reported, not hidden (CAP-KRN-012).
func TestSagaCompensatesInReverse(t *testing.T) {
	d, tenant := setup(t)
	ctx := context.Background()
	e := workflow.New(d)
	var order []string
	e.Register("undo", workflow.Handler{OnSuccess: func(ctx context.Context, tx pgx.Tx, j *workflow.Job, _ json.RawMessage) error {
		var in map[string]string
		_ = json.Unmarshal(j.Input, &in)
		order = append(order, in["step"])
		return nil
	}})
	var run string
	err := d.InTenant(ctx, tenant, func(tx pgx.Tx) error {
		var err error
		run, err = e.StartRun(ctx, tx, tenant, "c1", "provision", "s", "c", "t")
		if err != nil {
			return err
		}
		for _, st := range []workflow.Step{
			{Name: "create-db", Compensable: true, Pool: "p", Kind: "undo", Input: map[string]string{"step": "create-db"}},
			{Name: "send-email", Compensable: false},
			{Name: "create-schema", Compensable: true, Pool: "p", Kind: "undo", Input: map[string]string{"step": "create-schema"}},
		} {
			if _, err := e.RecordStep(ctx, tx, tenant, "c1", run, st); err != nil {
				return err
			}
		}
		if _, err := e.RecordStep(ctx, tx, tenant, "c1", run, workflow.Step{Name: "bad", Compensable: true}); err == nil {
			t.Fatal("compensable step without a job must be refused")
		}
		n, err := e.Compensate(ctx, tx, run, "step 4 failed")
		if n != 2 {
			t.Fatalf("compensable steps: %d", n)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		j := claim(t, e, "p")
		if err := e.Complete(ctx, j.ID, "w", json.RawMessage(`{}`)); err != nil {
			t.Fatal(err)
		}
	}
	if len(order) != 2 || order[0] != "create-schema" || order[1] != "create-db" {
		t.Fatalf("compensation order: %v", order)
	}
	var status string
	var steps []workflow.SagaStep
	_ = d.InTenant(ctx, tenant, func(tx pgx.Tx) error {
		r, err := e.GetRun(ctx, tx, run)
		if err == nil {
			status, steps = r.Status, r.Saga
		}
		return err
	})
	if status != "compensated" || len(steps) != 3 || steps[1].Status != "not_compensable" || steps[0].Status != "compensated" {
		t.Fatalf("run %s steps %+v", status, steps)
	}
	_ = d.InTenant(ctx, tenant, func(tx pgx.Tx) error {
		if _, err := e.Compensate(ctx, tx, run, "again"); !errors.Is(err, workflow.ErrNotRunning) {
			t.Fatalf("compensating a settled run: %v", err)
		}
		return nil
	})
}

// TestBackpressureAndFairness: a full tenant queue refuses new jobs; claims favour the
// tenant with fewer jobs in flight (CAP-KRN-014).
func TestBackpressureAndFairness(t *testing.T) {
	d, busy := setup(t)
	ctx := context.Background()
	quiet := ids.New()
	if _, err := d.Pool.Exec(ctx, `INSERT INTO organizations(id,slug,name,cell_id) VALUES ($1,'t2','T2','c1')`, quiet); err != nil {
		t.Fatal(err)
	}
	e := workflow.New(d)
	e.MaxQueuedPerTenant = 3
	_ = d.InTenant(ctx, busy, func(tx pgx.Tx) error {
		for i := 0; i < 3; i++ {
			if _, err := e.Enqueue(ctx, tx, workflow.Spec{TenantID: busy, CellID: "c1", Pool: "p", Kind: "k", Key: "b" + string(rune('0'+i)), Input: i}); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := e.Enqueue(ctx, tx, workflow.Spec{TenantID: busy, CellID: "c1", Pool: "p", Kind: "k", Key: "b9", Input: 9}); !errors.Is(err, workflow.ErrBackpressure) {
			t.Fatalf("full queue must push back: %v", err)
		}
		if _, err := e.Enqueue(ctx, tx, workflow.Spec{TenantID: busy, CellID: "c1", Pool: "p", Kind: "k", Key: "b0", Input: 0}); err != nil {
			t.Fatalf("an idempotent re-enqueue is not new load: %v", err)
		}
		return nil
	})
	first := claim(t, e, "p") // busy tenant now has one in flight
	if first.TenantID != busy {
		t.Fatal("only the busy tenant had work")
	}
	_ = d.InTenant(ctx, quiet, func(tx pgx.Tx) error {
		_, err := e.Enqueue(ctx, tx, workflow.Spec{TenantID: quiet, CellID: "c1", Pool: "p", Kind: "k", Key: "q0", Input: 0, Delay: 10 * time.Millisecond})
		return err
	})
	time.Sleep(20 * time.Millisecond)
	next := claim(t, e, "p")
	if next.TenantID != quiet {
		t.Fatal("the tenant with nothing in flight must be served before the busy tenant's older jobs")
	}
}

// One job whose outcome handler keeps failing must not stop other jobs, of this or any tenant.
func TestExpiredJobWithBrokenHandlerIsIsolated(t *testing.T) {
	d, tenant := setup(t)
	ctx := context.Background()
	e := workflow.New(d)
	calls, seenTenant := 0, ""
	broken := true
	e.Register("bad", workflow.Handler{OnFailure: func(ctx context.Context, tx pgx.Tx, j *workflow.Job, c, m string) error {
		calls++
		_ = tx.QueryRow(ctx, `SELECT current_setting('app.tenant_id', true)`).Scan(&seenTenant)
		if broken {
			return errors.New("handler bug")
		}
		return nil
	}})
	enq := func(kind string) {
		t.Helper()
		if err := d.InTenant(ctx, tenant, func(tx pgx.Tx) error {
			_, err := e.Enqueue(ctx, tx, workflow.Spec{TenantID: tenant, CellID: "c1", Pool: "p", Kind: kind, Key: kind, Input: 1, MaxAttempts: 1})
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	enq("bad")
	bad, err := e.Claim(ctx, []string{"p"}, "w", time.Millisecond)
	if err != nil || bad == nil {
		t.Fatalf("claim: %v %v", bad, err)
	}
	time.Sleep(20 * time.Millisecond)
	enq("good")
	j, err := e.Claim(ctx, []string{"p"}, "w", time.Minute)
	if err != nil || j == nil || j.Kind != "good" {
		t.Fatalf("a healthy job must still be claimable: %v %v", j, err)
	}
	if calls != 1 || seenTenant != tenant {
		t.Fatalf("handler calls=%d tenant=%q (want 1, %s)", calls, seenTenant, tenant)
	}
	if err := e.Complete(ctx, bad.ID, "w", []byte(`{}`)); !errors.Is(err, workflow.ErrLeaseLost) {
		t.Fatalf("the worker that lost the lease must not report any more: %v", err)
	}
	// Set aside, not forgotten: once the handler works, the job is settled.
	broken = false
	if err := d.System(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE jobs SET lease_expires_at=now()-interval '1 second' WHERE id=$1`, bad.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.Expire(ctx); err != nil {
		t.Fatal(err)
	}
	var status string
	_ = d.System(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT status FROM jobs WHERE id=$1`, bad.ID).Scan(&status)
	})
	if status != "failed" || calls != 2 {
		t.Fatalf("status=%s calls=%d", status, calls)
	}
}
