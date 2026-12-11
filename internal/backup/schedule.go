package backup

import (
	"context"
	"errors"
	"os"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/discovery"
	"github.com/aetherion/aetherion/pkg/provider"
)

type due struct{ id, tenant, cell string }

func collectDue(ctx context.Context, tx pgx.Tx, q string) ([]due, error) {
	rows, err := tx.Query(ctx, q)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (due, error) {
		var d due
		return d, r.Scan(&d.id, &d.tenant, &d.cell)
	})
}

// Tick starts due scheduled backups and expires backups past retention, always keeping each
// policy's newest keep_last good backups (CAP-BDR-001/008). It is safe to run concurrently.
func (s *Service) Tick(ctx context.Context) (started, expired int, err error) {
	var policies, old []due
	err = s.DB.System(ctx, func(tx pgx.Tx) error {
		var err error
		if policies, err = collectDue(ctx, tx, `SELECT id,tenant_id,cell_id FROM backup_policies WHERE enabled AND next_run_at <= now()
			ORDER BY next_run_at LIMIT 50`); err != nil {
			return err
		}
		old, err = collectDue(ctx, tx, `SELECT b.id,b.tenant_id,b.cell_id FROM backups b
			WHERE b.expires_at < now() AND b.status IN ('completed','verified','verification_failed','failed')
			AND NOT (b.status IN ('completed','verified') AND b.policy_id IS NOT NULL AND
				(SELECT count(*) FROM backups n WHERE n.policy_id=b.policy_id AND n.status IN ('completed','verified') AND n.started_at > b.started_at)
				< (SELECT keep_last FROM backup_policies p WHERE p.id=b.policy_id))
			ORDER BY b.expires_at LIMIT 200`)
		return err
	})
	if err != nil {
		return 0, 0, err
	}
	for _, p := range policies {
		err := s.DB.InTenant(ctx, p.tenant, func(tx pgx.Tx) error {
			// Claim the slot atomically so concurrent schedulers start one backup.
			tag, err := tx.Exec(ctx, `UPDATE backup_policies SET next_run_at = now() + make_interval(hours => interval_hours)
				WHERE id=$1 AND enabled AND next_run_at <= now()`, p.id)
			if err != nil || tag.RowsAffected() == 0 {
				return err
			}
			_, err = s.Start(ctx, tx, p.tenant, p.cell, "schedule", "system:backup-scheduler", StartInput{PolicyID: p.id})
			return err
		})
		switch {
		case err == nil:
			started++
		case errors.Is(err, discovery.ErrRetired):
			s.disable(ctx, p, "connection retired")
		default:
			var be *Error
			if errors.As(err, &be) && be.Code == 400 {
				s.disable(ctx, p, be.Msg)
			} else if s.Log != nil {
				s.Log.Error("scheduled backup", "policy", p.id, "err", err)
			}
		}
	}
	for _, b := range old {
		err := s.DB.InTenant(ctx, b.tenant, func(tx pgx.Tx) error {
			tag, err := tx.Exec(ctx, `UPDATE backups SET status='expired' WHERE id=$1 AND status<>'expired' AND expires_at < now()`, b.id)
			if err != nil || tag.RowsAffected() == 0 {
				return err
			}
			rmErr := os.Remove(s.artifactPath(b.tenant, b.id))
			deleted := rmErr == nil || errors.Is(rmErr, os.ErrNotExist)
			if !deleted {
				return rmErr // keep the row unexpired so the next tick retries the delete
			}
			_, err = audit.Append(ctx, tx, b.tenant, b.cell, audit.Entry{Actor: "system:backup-retention", ActorKind: "system", Action: "backup.expired",
				Target: "backup:" + b.id, Outcome: "success", Payload: map[string]any{"artifact_deleted": true}})
			return err
		})
		if err == nil {
			expired++
		} else if s.Log != nil {
			s.Log.Error("backup retention", "backup", b.id, "err", err)
		}
	}
	return started, expired, nil
}

// disable turns off a policy whose backups can no longer start, so it fails loudly once
// instead of every interval.
func (s *Service) disable(ctx context.Context, p due, reason string) {
	_ = s.DB.InTenant(ctx, p.tenant, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE backup_policies SET enabled=false WHERE id=$1`, p.id); err != nil {
			return err
		}
		_, err := audit.Append(ctx, tx, p.tenant, p.cell, audit.Entry{Actor: "system:backup-scheduler", ActorKind: "system", Action: "backup_policy.disabled",
			Target: "backup_policy:" + p.id, Outcome: "failure", Payload: map[string]any{"reason": reason}})
		return err
	})
}

// RunScheduler ticks until ctx ends.
func (s *Service) RunScheduler(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			started, expired, err := s.Tick(ctx)
			if err != nil && s.Log != nil {
				s.Log.Error("backup scheduler", "err", err)
			} else if (started > 0 || expired > 0) && s.Log != nil {
				s.Log.Info("backup scheduler", "started", started, "expired", expired)
			}
		}
	}
}

// ---- RPO/RTO reporting (CAP-BDR-012) ----

// PolicyReport is the recovery posture of one policy.
type PolicyReport struct {
	PolicyID          string     `json:"policy_id"`
	Name              string     `json:"name"`
	Connection        string     `json:"connection"`
	Enabled           bool       `json:"enabled"`
	RPOMinutes        *int       `json:"rpo_target_minutes,omitempty"`
	RTOMinutes        *int       `json:"rto_target_minutes,omitempty"`
	LastGoodAt        *time.Time `json:"last_good_backup_at,omitempty"`
	LastVerifiedAt    *time.Time `json:"last_verified_backup_at,omitempty"`
	ExposureMinutes   *int64     `json:"current_rpo_exposure_minutes,omitempty"`
	RPOMet            *bool      `json:"rpo_met,omitempty"`
	LastRestoreMS     *int64     `json:"last_restore_test_ms,omitempty"`
	RTOMet            *bool      `json:"rto_met,omitempty"`
	Backups30d        int        `json:"backups_30d"`
	Failed30d         int        `json:"failed_30d"`
	Verified30d       int        `json:"verified_30d"`
	VerificationFails int        `json:"verification_failed_30d"`
	Offsite           bool       `json:"offsite_configured"`
	LastOffsiteAt     *time.Time `json:"last_offsite_copy_at,omitempty"`
	Status            string     `json:"status"` // ok | at_risk | breached | unverified | disabled
	Notes             []string   `json:"notes"`
}

// Report computes RPO exposure from the newest verified-or-completed backup and RTO from the
// newest restore test's measured duration. A completed-but-unverified backup counts towards
// RPO only when no verified one is newer, and the report says so.
func (s *Service) Report(ctx context.Context, tx pgx.Tx, now time.Time) ([]PolicyReport, error) {
	rows, err := tx.Query(ctx, `SELECT p.id,p.name,c.name,p.enabled,p.rpo_minutes,p.rto_minutes,
		(SELECT max(completed_at) FROM backups b WHERE b.policy_id=p.id AND b.status IN ('completed','verified')),
		(SELECT max(completed_at) FROM backups b WHERE b.policy_id=p.id AND b.status='verified'),
		(SELECT r.duration_ms FROM restore_runs r JOIN backups b ON b.id=r.backup_id WHERE b.policy_id=p.id AND r.purpose='test'
			AND r.status='succeeded' ORDER BY r.finished_at DESC LIMIT 1),
		(SELECT count(*) FROM backups b WHERE b.policy_id=p.id AND b.started_at > $1::timestamptz - interval '30 days'),
		(SELECT count(*) FROM backups b WHERE b.policy_id=p.id AND b.status='failed' AND b.started_at > $1::timestamptz - interval '30 days'),
		(SELECT count(*) FROM backups b WHERE b.policy_id=p.id AND b.status='verified' AND b.started_at > $1::timestamptz - interval '30 days'),
		(SELECT count(*) FROM backups b WHERE b.policy_id=p.id AND b.status='verification_failed' AND b.started_at > $1::timestamptz - interval '30 days'),
		p.offsite_connection_id IS NOT NULL,
		(SELECT max(x.finished_at) FROM backup_copies x JOIN backups b ON b.id=x.backup_id WHERE b.policy_id=p.id AND x.kind='copy' AND x.status='copied')
		FROM backup_policies p JOIN connections c ON c.id=p.connection_id ORDER BY p.name`, now)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (PolicyReport, error) {
		var x PolicyReport
		err := r.Scan(&x.PolicyID, &x.Name, &x.Connection, &x.Enabled, &x.RPOMinutes, &x.RTOMinutes, &x.LastGoodAt, &x.LastVerifiedAt,
			&x.LastRestoreMS, &x.Backups30d, &x.Failed30d, &x.Verified30d, &x.VerificationFails, &x.Offsite, &x.LastOffsiteAt)
		return x, err
	})
	if err != nil {
		return nil, err
	}
	for i := range out {
		x := &out[i]
		x.Notes = []string{}
		if x.LastGoodAt != nil {
			e := int64(now.Sub(*x.LastGoodAt).Minutes())
			x.ExposureMinutes = &e
			if x.RPOMinutes != nil {
				met := e <= int64(*x.RPOMinutes)
				x.RPOMet = &met
			}
			if x.LastVerifiedAt == nil || x.LastVerifiedAt.Before(*x.LastGoodAt) {
				x.Notes = append(x.Notes, "newest backup is not yet verified by a restore test")
			}
		} else {
			x.Notes = append(x.Notes, "no completed backup yet")
			if x.RPOMinutes != nil {
				f := false
				x.RPOMet = &f
			}
		}
		if x.RTOMinutes != nil {
			if x.LastRestoreMS != nil {
				met := *x.LastRestoreMS <= int64(*x.RTOMinutes)*60_000
				x.RTOMet = &met
				x.Notes = append(x.Notes, "RTO is the measured duration of the newest successful restore test; it excludes detection and decision time")
			} else {
				x.Notes = append(x.Notes, "no successful restore test yet, so RTO is unmeasured")
			}
		}
		offsiteStale := x.Offsite && x.LastGoodAt != nil && (x.LastOffsiteAt == nil || x.LastOffsiteAt.Before(*x.LastGoodAt))
		if offsiteStale {
			x.Notes = append(x.Notes, "the newest backup has no offsite copy yet")
		}
		switch {
		case !x.Enabled:
			x.Status = "disabled"
		case (x.RPOMet != nil && !*x.RPOMet) || (x.RTOMet != nil && !*x.RTOMet):
			x.Status = "breached"
		case x.LastVerifiedAt == nil:
			x.Status = "unverified"
		case x.Failed30d > 0 || x.VerificationFails > 0 || (offsiteStale && now.Sub(*x.LastGoodAt) > time.Hour):
			x.Status = "at_risk"
		default:
			x.Status = "ok"
		}
	}
	return out, nil
}

// ---- coverage (CAP-BDR-016) ----

// Coverage is the backup posture of one connection.
type Coverage struct {
	ConnectionID string                  `json:"connection_id"`
	Connection   string                  `json:"connection"`
	Provider     string                  `json:"provider"`
	Support      *provider.BackupSupport `json:"backup_support,omitempty"`
	Policies     int                     `json:"enabled_policies"`
	LastVerified *time.Time              `json:"last_verified_at,omitempty"`
	Status       string                  `json:"status"` // protected | unverified | unprotected | unsupported
}

// Coverage lists every active connection with its backup support, documented limitations and
// whether an enabled policy has produced a verified backup.
func (s *Service) Coverage(ctx context.Context, tx pgx.Tx) ([]Coverage, error) {
	rows, err := tx.Query(ctx, `SELECT c.id,c.name,c.provider,
		(SELECT count(*) FROM backup_policies p WHERE p.connection_id=c.id AND p.enabled),
		(SELECT max(verified_at) FROM backups b WHERE b.connection_id=c.id AND b.status='verified')
		FROM connections c WHERE c.status<>'retired' ORDER BY c.name`)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Coverage, error) {
		var x Coverage
		return x, r.Scan(&x.ConnectionID, &x.Connection, &x.Provider, &x.Policies, &x.LastVerified)
	})
	if err != nil {
		return nil, err
	}
	for i := range out {
		x := &out[i]
		caps, _ := s.Registry.Describe(x.Provider)
		x.Support = caps.Backup
		switch {
		case caps.Backup == nil || caps.Backup.Support != provider.Supported:
			x.Status = "unsupported"
		case x.Policies == 0:
			x.Status = "unprotected"
		case x.LastVerified == nil:
			x.Status = "unverified"
		default:
			x.Status = "protected"
		}
	}
	return out, nil
}
