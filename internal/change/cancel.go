package change

import (
	"context"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/workflow"
)

// cancelExecuting implements cancellation semantics once execution was dispatched (CAP-CHG-009).
// If the apply step has not been picked up, it is withdrawn and the change is cancelled cleanly.
// If a worker already holds it, the step cannot be stopped or compensated: the request is
// recorded and the change ends as partially_applied when the step reports back.
func (s *Service) cancelExecuting(ctx context.Context, tx pgx.Tx, tenantID, cellID string, c *Change, actor, reason, requestID string) (*Change, error) {
	tag, err := tx.Exec(ctx, `UPDATE jobs SET status='cancelled', finished_at=now() WHERE tenant_id=$1 AND idempotency_key=$2 AND status='queued'`,
		tenantID, applyKey(c.ID, c.Replans))
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 1 {
		if _, err := tx.Exec(ctx, `UPDATE change_requests SET execution='not_executed' WHERE id=$1`, c.ID); err != nil {
			return nil, err
		}
		if _, err := s.transition(ctx, tx, tenantID, cellID, c.ID, []string{StatusExecuting}, StatusCancelled, actor, "cancelled before the execution plane picked up the apply step: "+reason); err != nil {
			return nil, err
		}
		if c.RunID != nil {
			if err := s.Engine.FinishRun(ctx, tx, *c.RunID, "cancelled", ""); err != nil {
				return nil, err
			}
		}
		if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "change.cancel", Target: "change:" + c.ID,
			Outcome: "success", RequestID: requestID, Payload: map[string]any{"reason": reason, "stage": "executing", "apply_started": false}}); err != nil {
			return nil, err
		}
		if err := s.terminalHooks(ctx, tx, tenantID, cellID, c.ID, StatusCancelled); err != nil {
			return nil, err
		}
		return s.Get(ctx, tx, c.ID)
	}
	if _, err := tx.Exec(ctx, `UPDATE change_requests SET cancel_requested_at=COALESCE(cancel_requested_at, now()), cancel_requested_by=COALESCE(cancel_requested_by, $2) WHERE id=$1`,
		c.ID, actor); err != nil {
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "change.cancel_requested", Target: "change:" + c.ID,
		Outcome: "success", RequestID: requestID, Payload: map[string]any{"reason": reason, "stage": "executing", "apply_started": true}}); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, c.ID)
}

// settleCancelled ends a change whose cancellation was requested while its apply step ran.
// The step is not compensable, so the honest outcome is partially_applied, never cancelled.
func (s *Service) settleCancelled(ctx context.Context, tx pgx.Tx, job *workflow.Job, changeID string, applied bool) error {
	note := "cancellation was requested during execution; the apply step had already started, is not compensable and completed. " +
		"Verification was not run: review the target (discovery is refreshing it) before further changes."
	if !applied {
		note = "cancellation was requested during execution; the provider reported a no-op, so nothing was changed. Verification was not run."
	}
	if _, err := tx.Exec(ctx, `UPDATE change_requests SET outcome='partially_applied' WHERE id=$1`, changeID); err != nil {
		return err
	}
	if _, err := s.transition(ctx, tx, job.TenantID, job.CellID, changeID, []string{StatusExecuted}, StatusPartiallyApplied, "system", note); err != nil {
		return err
	}
	return s.finish(ctx, tx, job, changeID, StatusPartiallyApplied, nil)
}
