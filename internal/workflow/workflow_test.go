package workflow_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/internal/workflow"
)

func setup(t *testing.T) (*db.DB, string) {
	url := os.Getenv("AETHER_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("AETHER_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	d, err := db.Open(ctx, url, 5)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
	if _, err := d.Pool.Exec(ctx, `DROP SCHEMA public CASCADE; CREATE SCHEMA public;`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	tenant := ids.New()
	err = d.System(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO cells(id,name) VALUES ('c1','c1')`); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO organizations(id,slug,name,cell_id) VALUES ($1,'t1','T1','c1')`, tenant)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return d, tenant
}

// TestCrashResumeNoDuplicateSideEffects: worker A claims a job and "crashes" (lease expires);
// worker B reclaims and completes it; A's late completion is rejected; the success handler
// (the side effect in the control plane) runs exactly once.
func TestCrashResumeNoDuplicateSideEffects(t *testing.T) {
	d, tenant := setup(t)
	ctx := context.Background()
	e := workflow.New(d)
	handled := 0
	e.Register("test.kind", workflow.Handler{OnSuccess: func(ctx context.Context, tx pgx.Tx, j *workflow.Job, r json.RawMessage) error {
		handled++
		return nil
	}})
	err := d.InTenant(ctx, tenant, func(tx pgx.Tx) error {
		run, err := e.StartRun(ctx, tx, tenant, "c1", "test", "s", "corr", "tester")
		if err != nil {
			return err
		}
		_, err = e.Enqueue(ctx, tx, workflow.Spec{TenantID: tenant, CellID: "c1", RunID: run, Pool: "p", Kind: "test.kind", Key: "k1", Input: map[string]any{"x": 1}})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	a, err := e.Claim(ctx, []string{"p"}, "worker-a", time.Minute)
	if err != nil || a == nil {
		t.Fatalf("claim A: %v %v", a, err)
	}
	if again, _ := e.Claim(ctx, []string{"p"}, "worker-b", time.Minute); again != nil {
		t.Fatal("a leased job must not be claimable while the lease is valid")
	}
	// Simulate A crashing: its lease expires.
	if _, err := d.Pool.Exec(ctx, `UPDATE jobs SET lease_expires_at = now() - interval '1 second' WHERE id=$1`, a.ID); err != nil {
		t.Fatal(err)
	}
	b, err := e.Claim(ctx, []string{"p"}, "worker-b", time.Minute)
	if err != nil || b == nil || b.ID != a.ID || b.Attempt != 2 {
		t.Fatalf("worker B should reclaim the same job on attempt 2: %+v %v", b, err)
	}
	if err := e.Complete(ctx, a.ID, "worker-a", json.RawMessage(`{}`)); !errors.Is(err, workflow.ErrLeaseLost) {
		t.Fatalf("late completion from A must be rejected, got %v", err)
	}
	if err := e.Complete(ctx, b.ID, "worker-b", json.RawMessage(`{"ok":true}`)); err != nil {
		t.Fatal(err)
	}
	if err := e.Complete(ctx, b.ID, "worker-b", json.RawMessage(`{"ok":true}`)); !errors.Is(err, workflow.ErrLeaseLost) {
		t.Fatalf("duplicate completion must be rejected, got %v", err)
	}
	if handled != 1 {
		t.Fatalf("side effect ran %d times, want exactly 1", handled)
	}
}

func TestTransientRetryBackoffAndBudget(t *testing.T) {
	d, tenant := setup(t)
	ctx := context.Background()
	e := workflow.New(d)
	e.BackoffBase, e.BackoffCap = time.Millisecond, 5*time.Millisecond
	failures := 0
	e.Register("flaky", workflow.Handler{OnFailure: func(ctx context.Context, tx pgx.Tx, j *workflow.Job, class, msg string) error {
		failures++
		return nil
	}})
	_ = d.InTenant(ctx, tenant, func(tx pgx.Tx) error {
		_, err := e.Enqueue(ctx, tx, workflow.Spec{TenantID: tenant, CellID: "c1", Pool: "p", Kind: "flaky", Key: "f1", Input: map[string]any{}, MaxAttempts: 3})
		return err
	})
	for attempt := 1; attempt <= 3; attempt++ {
		var j *workflow.Job
		for i := 0; i < 100 && j == nil; i++ {
			j, _ = e.Claim(ctx, []string{"p"}, "w", time.Minute)
			if j == nil {
				time.Sleep(5 * time.Millisecond)
			}
		}
		if j == nil || j.Attempt != attempt {
			t.Fatalf("attempt %d not claimed: %+v", attempt, j)
		}
		if err := e.Fail(ctx, j.ID, "w", workflow.ClassTransient, "boom"); err != nil {
			t.Fatal(err)
		}
	}
	if failures != 1 {
		t.Fatalf("OnFailure should run once after the attempt budget, ran %d", failures)
	}
	var status string
	_ = d.Pool.QueryRow(ctx, `SELECT status FROM jobs WHERE idempotency_key='f1'`).Scan(&status)
	if status != "failed" {
		t.Fatalf("status %s", status)
	}
}

func TestEnqueueIsIdempotent(t *testing.T) {
	d, tenant := setup(t)
	ctx := context.Background()
	e := workflow.New(d)
	var a, b string
	_ = d.InTenant(ctx, tenant, func(tx pgx.Tx) error {
		a, _ = e.Enqueue(ctx, tx, workflow.Spec{TenantID: tenant, CellID: "c1", Pool: "p", Kind: "k", Key: "same", Input: 1})
		b, _ = e.Enqueue(ctx, tx, workflow.Spec{TenantID: tenant, CellID: "c1", Pool: "p", Kind: "k", Key: "same", Input: 2})
		return nil
	})
	if a == "" || a != b {
		t.Fatalf("same idempotency key must return the same job: %s %s", a, b)
	}
}

func TestBackoffBounded(t *testing.T) {
	e := &workflow.Engine{BackoffBase: time.Second, BackoffCap: 10 * time.Second}
	for i := 1; i < 40; i++ {
		if d := e.Backoff(i); d <= 0 || d > 10*time.Second {
			t.Fatalf("backoff out of bounds at %d: %v", i, d)
		}
	}
}
