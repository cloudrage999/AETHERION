package ops

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

type dueRow struct{ id, tenant, cell string }

func collect(ctx context.Context, tx pgx.Tx, q string, args ...any) ([]dueRow, error) {
	rows, err := tx.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (dueRow, error) {
		var d dueRow
		return d, r.Scan(&d.id, &d.tenant, &d.cell)
	})
}

// Tick escalates unacknowledged incidents whose wait elapsed and re-evaluates SLO burn-rate
// alerts. It is safe to run concurrently (escalation claims rows with SKIP LOCKED).
func (s *Service) Tick(ctx context.Context) (escalated, evaluated int, err error) {
	var incs, slos []dueRow
	err = s.DB.System(ctx, func(tx pgx.Tx) error {
		var err error
		if incs, err = collect(ctx, tx, `SELECT id,tenant_id,cell_id FROM incidents WHERE status='triggered' AND next_escalation_at <= $1
			ORDER BY next_escalation_at LIMIT 200`, s.now()); err != nil {
			return err
		}
		slos, err = collect(ctx, tx, `SELECT o.id,o.tenant_id,o.cell_id FROM slos o WHERE o.alerting
			AND EXISTS (SELECT 1 FROM slo_samples x WHERE x.slo_id=o.id AND x.at > $1) ORDER BY o.id LIMIT 1000`, s.now().Add(-6*time.Hour))
		return err
	})
	if err != nil {
		return 0, 0, err
	}
	for _, d := range incs {
		var did bool
		if err := s.DB.InTenant(ctx, d.tenant, func(tx pgx.Tx) error {
			var err error
			did, err = s.Escalate(ctx, tx, d.tenant, d.cell, d.id)
			return err
		}); err != nil {
			s.Log.Warn("escalation failed", "incident", d.id, "err", err)
			continue
		}
		if did {
			escalated++
		}
	}
	for _, d := range slos {
		if err := s.DB.InTenant(ctx, d.tenant, func(tx pgx.Tx) error {
			o, err := s.GetSLO(ctx, tx, d.id)
			if err != nil {
				return err
			}
			return s.evaluateSLO(ctx, tx, d.tenant, d.cell, o)
		}); err != nil {
			s.Log.Warn("slo evaluation failed", "slo", d.id, "err", err)
			continue
		}
		evaluated++
	}
	return escalated, evaluated, nil
}

// RunTicker runs Tick every interval until ctx ends.
func (s *Service) RunTicker(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if e, v, err := s.Tick(ctx); err != nil {
				s.Log.Warn("ops tick failed", "err", err)
			} else if e > 0 {
				s.Log.Info("ops tick", "escalated", e, "slos_evaluated", v)
			}
		}
	}
}
