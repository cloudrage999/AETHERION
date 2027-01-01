package discovery

import (
	"context"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
)

// StartDue starts discovery for connections whose interval has passed and returns how many it
// started. One connection that cannot start does not hold up the others.
func (s *Service) StartDue(ctx context.Context, log *slog.Logger) (int, error) {
	type due struct{ id, tenant, cell string }
	var list []due
	err := s.DB.System(ctx, func(tx pgx.Tx) error {
		// Moving the time first means a connection that fails to start waits for its next turn.
		rows, err := tx.Query(ctx, `UPDATE connections c SET next_discovery_at = now() + c.discover_every_minutes * interval '1 minute'
			WHERE c.id IN (SELECT id FROM connections WHERE next_discovery_at <= now() AND discover_every_minutes > 0 AND status <> 'retired'
				ORDER BY next_discovery_at LIMIT 50 FOR UPDATE SKIP LOCKED)
			RETURNING c.id::text, c.tenant_id::text, c.cell_id`)
		if err != nil {
			return err
		}
		list, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (due, error) {
			var d due
			err := r.Scan(&d.id, &d.tenant, &d.cell)
			return d, err
		})
		return err
	})
	if err != nil {
		return 0, err
	}
	n := 0
	for _, d := range list {
		err := s.DB.InTenant(ctx, d.tenant, func(tx pgx.Tx) error {
			c, err := s.Get(ctx, tx, d.id)
			if err != nil {
				return err
			}
			_, err = s.Start(ctx, tx, d.tenant, d.cell, c, "system:schedule", "schedule")
			return err
		})
		if err != nil {
			log.Warn("scheduled discovery not started", "connection_id", d.id, "err", err)
			continue
		}
		n++
	}
	return n, nil
}

// RunScheduler starts due discoveries every interval until ctx ends.
func (s *Service) RunScheduler(ctx context.Context, interval time.Duration, log *slog.Logger) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		if _, err := s.StartDue(ctx, log); err != nil && ctx.Err() == nil {
			log.Warn("discovery schedule failed", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
