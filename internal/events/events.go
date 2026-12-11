// Package events implements the transactional outbox, inbox deduplication and an
// in-process dispatcher (ADR-0005). Delivery is at-least-once; consumers are idempotent.
package events

import (
	"context"
	"encoding/json"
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
			if n < 100 {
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

// DeliverBatch delivers up to limit pending events and returns how many were processed.
func (d *Dispatcher) DeliverBatch(ctx context.Context, limit int) (int, error) {
	var batch []Event
	err := d.DB.System(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id,type,schema_version,tenant_id,cell_id,correlation_id,causation_id,occurred_at,payload
			FROM outbox WHERE delivered_at IS NULL AND attempts < 20 ORDER BY occurred_at LIMIT $1 FOR UPDATE SKIP LOCKED`, limit)
		if err != nil {
			return err
		}
		batch, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Event, error) {
			var e Event
			err := r.Scan(&e.ID, &e.Type, &e.SchemaVersion, &e.TenantID, &e.CellID, &e.CorrelationID, &e.CausationID, &e.OccurredAt, &e.Payload)
			return e, err
		})
		if err != nil {
			return err
		}
		for _, e := range batch {
			if derr := d.deliver(ctx, tx, e); derr != nil {
				if _, err := tx.Exec(ctx, `UPDATE outbox SET attempts=attempts+1, last_error=$2 WHERE id=$1`, e.ID, derr.Error()); err != nil {
					return err
				}
				continue
			}
			if _, err := tx.Exec(ctx, `UPDATE outbox SET delivered_at=now(), attempts=attempts+1 WHERE id=$1`, e.ID); err != nil {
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
			d.fanout(batch)
		}
	}
	return len(batch), err
}

func (d *Dispatcher) deliver(ctx context.Context, tx pgx.Tx, e Event) error {
	d.mu.RLock()
	subs := append([]subscription(nil), d.subs...)
	d.mu.RUnlock()
	for _, s := range subs {
		if !strings.HasPrefix(e.Type, s.prefix) {
			continue
		}
		tag, err := tx.Exec(ctx, `INSERT INTO inbox(consumer,message_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`, s.consumer, e.ID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			continue // already processed by this consumer
		}
		if err := s.h(ctx, e); err != nil {
			return err
		}
	}
	return nil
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
