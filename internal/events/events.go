// Package events implements the transactional outbox, inbox deduplication and an
// in-process dispatcher (ADR-0005). Delivery is at-least-once; consumers are idempotent.
package events

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/internal/platform/metrics"
)

// Event is the envelope every domain event carries.
type Event struct {
	ID            string          `json:"id"`
	Type          string          `json:"type"`
	SchemaVersion int             `json:"schema_version"`
	TenantID      string          `json:"tenant_id"`
	CellID        string          `json:"cell_id"`
	CorrelationID string          `json:"correlation_id"`
	CausationID   string          `json:"causation_id,omitempty"`
	OccurredAt    time.Time       `json:"occurred_at"`
	Payload       json.RawMessage `json:"payload"`
}

// Publish writes an event to the outbox inside the caller's transaction.
func Publish(ctx context.Context, tx pgx.Tx, tenantID, cellID, typ, correlationID, causationID string, payload any) (string, error) {
	b, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	if len(b) > 64<<10 {
		b = shrink(typ, b)
	}
	version, err := Validate(typ, b)
	if err != nil {
		return "", err
	}
	id := ids.New()
	_, err = tx.Exec(ctx, `INSERT INTO outbox(id,tenant_id,cell_id,type,schema_version,correlation_id,causation_id,payload) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		id, tenantID, cellID, typ, version, correlationID, causationID, b)
	return id, err
}

// Handler consumes an event. It must be idempotent.
type Handler func(ctx context.Context, e Event) error

type subscription struct {
	consumer string
	prefix   string
	h        Handler
}

// Dispatcher delivers outbox events to subscribers and to live listeners.
type Dispatcher struct {
	DB   *db.DB
	Log  *slog.Logger
	mu   sync.RWMutex
	subs []subscription
	live map[chan Event]string // channel -> tenant filter
	// Bus, when set, carries every delivered event to an external broker (Kafka/Redpanda or
	// NATS JetStream) and back: live listeners on every node are fed from the bus, so a
	// browser connected to node B sees events delivered by node A (CAP-KRN-010/011).
	bus Bus
}

// Bus is an external event broker.
type Bus interface {
	// Publish sends one event; it must be safe to call again for the same event id.
	Publish(ctx context.Context, e Event) error
	// Run receives events published by any node and calls fn until ctx ends.
	Run(ctx context.Context, fn func(Event)) error
	Name() string
	Close() error
}

// UseBus attaches an external broker: delivered events are published through a durable
// consumer (so a failed publish is retried with the outbox) and live fan-out comes from the
// broker instead of from local delivery.
func (d *Dispatcher) UseBus(ctx context.Context, b Bus) {
	d.mu.Lock()
	d.bus = b
	d.mu.Unlock()
	d.Subscribe("bus:"+b.Name(), "", func(ctx context.Context, e Event) error { return b.Publish(ctx, e) })
	go func() {
		for ctx.Err() == nil {
			if err := b.Run(ctx, func(e Event) { d.fanout([]Event{e}) }); err != nil && ctx.Err() == nil {
				d.Log.Warn("event bus receive failed; retrying", "bus", b.Name(), "err", err)
				select {
				case <-ctx.Done():
				case <-time.After(2 * time.Second):
				}
			}
		}
	}()
}

// Subscribe registers a durable consumer (deduplicated through the inbox table).
func (d *Dispatcher) Subscribe(consumer, typePrefix string, h Handler) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.subs = append(d.subs, subscription{consumer, typePrefix, h})
}

// Listen returns a channel of live events for one tenant (best effort, non-durable, for UIs).
func (d *Dispatcher) Listen(tenantID string) (<-chan Event, func()) {
	ch := make(chan Event, 64)
	d.mu.Lock()
	if d.live == nil {
		d.live = map[chan Event]string{}
	}
	d.live[ch] = tenantID
	d.mu.Unlock()
	return ch, func() {
		d.mu.Lock()
		delete(d.live, ch)
		d.mu.Unlock()
	}
}

// Run polls the outbox until ctx is cancelled.
func (d *Dispatcher) Run(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		for {
			n, err := d.DeliverBatch(ctx, 100)
			if err != nil && ctx.Err() == nil {
				d.Log.Warn("outbox delivery failed", "err", err)
			}
			if n < 100 || err != nil { // a failing batch waits for the next tick
				break
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// MaxAttempts bounds how often one event is offered to a failing consumer. With Backoff the last
// attempt is about a day after the first; then the event is dead until an operator retries it.
const MaxAttempts = 20

// Backoff is the delay after failed attempt n (1-based): 1 s doubling up to 2 h.
func Backoff(n int) time.Duration {
	if n < 1 {
		n = 1
	}
	if n > 13 {
		return 2 * time.Hour
	}
	return min(time.Second<<(n-1), 2*time.Hour)
}

// DeliverBatch delivers up to limit due events and returns how many were processed.
func (d *Dispatcher) DeliverBatch(ctx context.Context, limit int) (int, error) {
	n := 0
	var fresh []Event // first attempt: live listeners see an event once, not on every retry
	err := d.DB.System(ctx, func(tx pgx.Tx) error {
		type pending struct {
			Event
			attempts int
		}
		rows, err := tx.Query(ctx, `SELECT id,type,schema_version,tenant_id,cell_id,correlation_id,causation_id,occurred_at,payload,attempts
			FROM outbox WHERE delivered_at IS NULL AND attempts < $2 AND next_attempt_at <= now()
			ORDER BY occurred_at LIMIT $1 FOR UPDATE SKIP LOCKED`, limit, MaxAttempts)
		if err != nil {
			return err
		}
		batch, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (pending, error) {
			var e pending
			err := r.Scan(&e.ID, &e.Type, &e.SchemaVersion, &e.TenantID, &e.CellID, &e.CorrelationID, &e.CausationID, &e.OccurredAt, &e.Payload, &e.attempts)
			return e, err
		})
		if err != nil {
			return err
		}
		n = len(batch)
		for _, e := range batch {
			if e.attempts == 0 {
				fresh = append(fresh, e.Event)
			}
			if derr := d.deliver(ctx, tx, e.Event); derr != nil {
				tries := e.attempts + 1
				if _, err := tx.Exec(ctx, `UPDATE outbox SET attempts=$2, last_error=$3, next_attempt_at=now() + $4::interval WHERE id=$1`,
					e.ID, tries, trunc(derr.Error(), 2000), fmt.Sprintf("%d milliseconds", Backoff(tries).Milliseconds())); err != nil {
					return err
				}
				if tries >= MaxAttempts && d.Log != nil {
					d.Log.Error("event is dead: a consumer kept failing", "event_id", e.ID, "type", e.Type, "tenant_id", e.TenantID, "err", derr)
				}
				continue
			}
			if _, err := tx.Exec(ctx, `UPDATE outbox SET delivered_at=now(), attempts=attempts+1, last_error=NULL WHERE id=$1`, e.ID); err != nil {
				return err
			}
			metrics.OutboxDelivered.Inc()
		}
		return nil
	})
	if err == nil {
		d.mu.RLock()
		viaBus := d.bus != nil
		d.mu.RUnlock()
		if !viaBus {
			d.fanout(fresh)
		}
	}
	return n, err
}

func trunc(s string, n int) string {
	if len(s) > n {
		s = strings.ToValidUTF8(s[:n], "")
	}
	return strings.ToValidUTF8(s, "")
}

// deliver offers e to every subscribed consumer that has not processed it. Each consumer runs in
// its own savepoint: when one fails, its work and its inbox row are undone, so it is offered the
// event again, and the other consumers are unaffected.
func (d *Dispatcher) deliver(ctx context.Context, tx pgx.Tx, e Event) error {
	d.mu.RLock()
	subs := append([]subscription(nil), d.subs...)
	d.mu.RUnlock()
	var errs []error
	for _, s := range subs {
		if !strings.HasPrefix(e.Type, s.prefix) {
			continue
		}
		if err := pgx.BeginFunc(ctx, tx, func(sp pgx.Tx) error {
			tag, err := sp.Exec(ctx, `INSERT INTO inbox(consumer,message_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`, s.consumer, e.ID)
			if err != nil || tag.RowsAffected() == 0 { // already processed by this consumer
				return err
			}
			return s.h(ctx, e)
		}); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", s.consumer, err))
		}
	}
	return errors.Join(errs...)
}

// DeadEvent is an event some consumer never managed to process.
type DeadEvent struct {
	ID         string    `json:"id"`
	Type       string    `json:"type"`
	OccurredAt time.Time `json:"occurred_at"`
	Attempts   int       `json:"attempts"`
	LastError  string    `json:"last_error"`
}

// Dead lists the tenant's dead events, newest first.
func Dead(ctx context.Context, tx pgx.Tx, tenantID string, limit int) ([]DeadEvent, error) {
	rows, err := tx.Query(ctx, `SELECT id::text,type,occurred_at,attempts,COALESCE(last_error,'') FROM outbox
		WHERE tenant_id=$1 AND delivered_at IS NULL AND attempts >= $2 ORDER BY occurred_at DESC LIMIT $3`, tenantID, MaxAttempts, limit)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, pgx.RowToStructByPos[DeadEvent])
	if out == nil {
		out = []DeadEvent{}
	}
	return out, err
}

// RetryDead offers the tenant's dead events (or one of them) to their failed consumers again.
func RetryDead(ctx context.Context, tx pgx.Tx, tenantID, id string) (int64, error) {
	tag, err := tx.Exec(ctx, `UPDATE outbox SET attempts=0, next_attempt_at=now()
		WHERE tenant_id=$1 AND delivered_at IS NULL AND attempts >= $2 AND ($3='' OR id::text=$3)`, tenantID, MaxAttempts, id)
	return tag.RowsAffected(), err
}

// Retention is how long delivered events, consumer receipts, ended sessions, finished discovery runs and finished jobs outside a run are kept.
const Retention = 30 * 24 * time.Hour

// Prune deletes delivered events, consumer receipts, ended sessions, discovery runs and jobs outside a run older than keep. Undelivered and dead
// events are kept, and so are the receipts that stop their consumers running twice.
func (d *Dispatcher) Prune(ctx context.Context, keep time.Duration) (int64, error) {
	var n int64
	err := d.DB.System(ctx, func(tx pgx.Tx) error {
		n = 0
		for _, q := range []string{
			`DELETE FROM outbox WHERE delivered_at < now() - $1::interval`,
			`DELETE FROM inbox i WHERE i.processed_at < now() - $1::interval AND NOT EXISTS (SELECT 1 FROM outbox o WHERE o.id=i.message_id)`,
			// Discovery runs on a schedule; what it learned is in the inventory and its history.
			`DELETE FROM workflow_runs WHERE kind='discovery' AND status<>'running' AND finished_at < now() - $1::interval`,
			// Jobs outside a workflow run: what they did is in the records they wrote. Failed ones stay
			// until somebody deals with them.
			`DELETE FROM jobs WHERE id IN (SELECT id FROM jobs WHERE run_id IS NULL AND status IN ('succeeded','cancelled') AND finished_at < now() - $1::interval LIMIT 20000)`,
			`DELETE FROM sessions WHERE LEAST(expires_at, COALESCE(revoked_at, expires_at)) < now() - $1::interval`,
		} {
			tag, err := tx.Exec(ctx, q, fmt.Sprintf("%d seconds", int64(keep.Seconds())))
			if err != nil {
				return err
			}
			n += tag.RowsAffected()
		}
		return nil
	})
	return n, err
}

// RunPrune prunes every interval until ctx ends.
func (d *Dispatcher) RunPrune(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		if n, err := d.Prune(ctx, Retention); err != nil && ctx.Err() == nil {
			d.Log.Warn("event retention failed", "err", err)
		} else if n > 0 {
			d.Log.Info("event retention", "deleted", n)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (d *Dispatcher) fanout(batch []Event) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	for _, e := range batch {
		for ch, tenant := range d.live {
			if tenant == e.TenantID {
				select {
				case ch <- e:
				default: // slow listener: drop rather than block delivery
				}
			}
		}
	}
}
