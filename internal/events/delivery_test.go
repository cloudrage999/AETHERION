package events

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/db/dbtest"
	"github.com/aetherion/aetherion/internal/platform/ids"
)

func deliveryDB(t *testing.T) (*db.DB, string) {
	t.Helper()
	ctx := context.Background()
	d, err := db.Open(ctx, dbtest.Fresh(t, "events"), 4)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
	if _, err := d.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	return d, ids.New()
}

func publish(t *testing.T, d *db.DB, tenant string) string {
	t.Helper()
	var id string
	if err := d.System(context.Background(), func(tx pgx.Tx) error {
		var err error
		id, err = Publish(context.Background(), tx, tenant, "c1", "environment.status_changed", "corr", "", map[string]any{"environment_id": "x", "from": "a", "to": "b"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return id
}

// due makes every waiting event deliverable now, so tests do not sleep through the backoff.
func due(t *testing.T, d *db.DB) {
	t.Helper()
	if err := d.System(context.Background(), func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), `UPDATE outbox SET next_attempt_at=now()`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// A consumer that fails is offered the event again; the others run exactly once and are not
// held up by it, whatever the order they subscribed in.
func TestFailingConsumerIsRetriedAlone(t *testing.T) {
	d, tenant := deliveryDB(t)
	ctx := context.Background()
	disp := &Dispatcher{DB: d, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	flaky, after := 0, 0
	disp.Subscribe("flaky", "", func(context.Context, Event) error {
		if flaky++; flaky < 3 {
			return errors.New("broker down")
		}
		return nil
	})
	disp.Subscribe("after", "environment.", func(context.Context, Event) error { after++; return nil })
	live, stop := disp.Listen(tenant)
	defer stop()
	publish(t, d, tenant)
	for i := 0; i < 5; i++ {
		if _, err := disp.DeliverBatch(ctx, 10); err != nil {
			t.Fatal(err)
		}
		if i == 0 { // backoff: not due again at once
			if n, _ := disp.DeliverBatch(ctx, 10); n != 0 {
				t.Fatalf("a failed event must wait before its next attempt, got %d", n)
			}
		}
		due(t, d)
	}
	if flaky != 3 || after != 1 || len(live) != 1 {
		t.Fatalf("flaky=%d after=%d live=%d, want 3, 1, 1", flaky, after, len(live))
	}
}

func TestDeadEventsAreListedAndRetried(t *testing.T) {
	d, tenant := deliveryDB(t)
	ctx := context.Background()
	disp := &Dispatcher{DB: d, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	down := true
	disp.Subscribe("sync", "", func(context.Context, Event) error {
		if down {
			return errors.New("still down")
		}
		return nil
	})
	id := publish(t, d, tenant)
	for range MaxAttempts + 2 {
		if _, err := disp.DeliverBatch(ctx, 10); err != nil {
			t.Fatal(err)
		}
		due(t, d)
	}
	list := func(tenant string) []DeadEvent {
		var out []DeadEvent
		if err := d.System(ctx, func(tx pgx.Tx) error { var err error; out, err = Dead(ctx, tx, tenant, 10); return err }); err != nil {
			t.Fatal(err)
		}
		return out
	}
	dead := list(tenant)
	if len(dead) != 1 || dead[0].ID != id || dead[0].Attempts != MaxAttempts || dead[0].LastError != "sync: still down" {
		t.Fatalf("dead events: %+v", dead)
	}
	if other := list(ids.New()); len(other) != 0 {
		t.Fatalf("another tenant sees %v", other)
	}
	down = false
	if err := d.System(ctx, func(tx pgx.Tx) error { _, err := RetryDead(ctx, tx, tenant, id); return err }); err != nil {
		t.Fatal(err)
	}
	if _, err := disp.DeliverBatch(ctx, 10); err != nil {
		t.Fatal(err)
	}
	if dead = list(tenant); len(dead) != 0 {
		t.Fatalf("still dead after retry: %+v", dead)
	}
}

func TestPruneKeepsUndelivered(t *testing.T) {
	d, tenant := deliveryDB(t)
	ctx := context.Background()
	disp := &Dispatcher{DB: d, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	disp.Subscribe("ok", "", func(context.Context, Event) error { return nil })
	publish(t, d, tenant)
	if _, err := disp.DeliverBatch(ctx, 10); err != nil {
		t.Fatal(err)
	}
	publish(t, d, tenant) // stays undelivered
	if err := d.System(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE outbox SET delivered_at=now()-interval '31 days' WHERE delivered_at IS NOT NULL`); err != nil {
			return err
		}
		// Old jobs: one that is done, one that is part of a run's history, and one that failed.
		if _, err := tx.Exec(ctx, `INSERT INTO workflow_runs(id,tenant_id,cell_id,kind,subject,status,correlation_id,started_by,finished_at) VALUES ($1,$2,'c','k','s','succeeded','x','t',now()-interval '31 days')`, ids.New(), tenant); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO jobs(id,tenant_id,cell_id,pool,kind,idempotency_key,input,status,max_attempts,finished_at,run_id)
			SELECT gen_random_uuid(),$1,'c','p','k','k'||n,'{}',s,1,now()-interval '31 days',CASE WHEN n=2 THEN (SELECT id FROM workflow_runs LIMIT 1) END
			FROM (VALUES (1,'succeeded'),(2,'succeeded'),(3,'failed')) v(n,s)`, tenant); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE inbox SET processed_at=now()-interval '31 days'`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if n, err := disp.Prune(ctx, Retention); err != nil || n != 3 { // one event, one receipt, one job
		t.Fatalf("pruned %d: %v", n, err)
	}
	var left int
	_ = d.System(ctx, func(tx pgx.Tx) error { return tx.QueryRow(ctx, `SELECT count(*) FROM outbox`).Scan(&left) })
	if left != 1 {
		t.Fatalf("%d events left, want the undelivered one", left)
	}
	_ = d.System(ctx, func(tx pgx.Tx) error { return tx.QueryRow(ctx, `SELECT count(*) FROM jobs`).Scan(&left) })
	if left != 2 {
		t.Fatalf("%d jobs left, want the one in a run and the failed one", left)
	}
}

func TestBackoffGrowsAndIsBounded(t *testing.T) {
	if Backoff(1) != time.Second || Backoff(4) != 8*time.Second || Backoff(50) != 2*time.Hour {
		t.Fatalf("%v %v %v", Backoff(1), Backoff(4), Backoff(50))
	}
}
