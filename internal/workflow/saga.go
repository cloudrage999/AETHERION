package workflow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/platform/ids"
)

// Step is a completed forward step of a saga (CAP-KRN-012). A compensable step names the
// job that undoes it; a step that cannot be undone is recorded as such so compensation
// reports it instead of pretending.
type Step struct {
	Name        string
	Compensable bool
	Pool, Kind  string // compensation job
	Input       any
}

// SagaStep is a recorded step and its compensation state.
type SagaStep struct {
	Seq           int        `json:"seq"`
	Name          string     `json:"name"`
	Compensable   bool       `json:"compensable"`
	Kind          string     `json:"compensation_kind,omitempty"`
	Status        string     `json:"status"`
	JobID         *string    `json:"compensation_job,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
	CompensatedAt *time.Time `json:"compensated_at,omitempty"`
}

// ErrNotRunning is returned when compensation is requested for a run that is not active.
var ErrNotRunning = errors.New("run is not running")

// RecordStep appends a completed forward step to the run's saga.
func (e *Engine) RecordStep(ctx context.Context, tx pgx.Tx, tenantID, cellID, runID string, st Step) (int, error) {
	if st.Compensable && (st.Kind == "" || st.Pool == "") {
		return 0, errors.New("a compensable step needs a compensation pool and kind")
	}
	var in []byte
	if st.Compensable {
		var err error
		if in, err = json.Marshal(st.Input); err != nil {
			return 0, err
		}
	}
	var seq int
	err := tx.QueryRow(ctx, `INSERT INTO saga_steps(id,tenant_id,cell_id,run_id,seq,name,compensable,compensation_pool,compensation_kind,compensation_input)
		SELECT $1,$2,$3,$4,COALESCE(max(seq),0)+1,$5,$6,NULLIF($7,''),NULLIF($8,''),$9 FROM saga_steps WHERE run_id=$4
		RETURNING seq`, ids.New(), tenantID, cellID, runID, st.Name, st.Compensable, st.Pool, st.Kind, in).Scan(&seq)
	return seq, err
}

// Compensate undoes the run's completed steps in reverse order, one at a time. Steps that
// cannot be undone are marked not_compensable and skipped. It returns the number of steps
// that will be compensated.
func (e *Engine) Compensate(ctx context.Context, tx pgx.Tx, runID, reason string) (int, error) {
	tag, err := tx.Exec(ctx, `UPDATE workflow_runs SET status='compensating', error=$2 WHERE id=$1 AND status IN ('running','failed')`, runID, reason)
	if err != nil {
		return 0, err
	}
	if tag.RowsAffected() == 0 {
		return 0, ErrNotRunning
	}
	if _, err := tx.Exec(ctx, `UPDATE jobs SET status='cancelled', finished_at=now() WHERE run_id=$1 AND status='queued'`, runID); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(ctx, `UPDATE saga_steps SET status='not_compensable' WHERE run_id=$1 AND status='done' AND NOT compensable`, runID); err != nil {
		return 0, err
	}
	var n int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM saga_steps WHERE run_id=$1 AND status='done'`, runID).Scan(&n); err != nil {
		return 0, err
	}
	return n, e.compensateNext(ctx, tx, runID)
}

// compensateNext enqueues the compensation of the latest step still done, or settles the run.
func (e *Engine) compensateNext(ctx context.Context, tx pgx.Tx, runID string) error {
	var id, tenant, cell, pool, kind string
	var seq int
	var in json.RawMessage
	err := tx.QueryRow(ctx, `SELECT id,tenant_id,cell_id,seq,compensation_pool,compensation_kind,compensation_input FROM saga_steps
		WHERE run_id=$1 AND status='done' ORDER BY seq DESC LIMIT 1`, runID).Scan(&id, &tenant, &cell, &seq, &pool, &kind, &in)
	if errors.Is(err, pgx.ErrNoRows) {
		_, err := tx.Exec(ctx, `UPDATE workflow_runs SET status='compensated', finished_at=now() WHERE id=$1 AND status='compensating'`, runID)
		return err
	}
	if err != nil {
		return err
	}
	jid, err := e.Enqueue(ctx, tx, Spec{TenantID: tenant, CellID: cell, RunID: runID, Pool: pool, Kind: kind,
		Key: fmt.Sprintf("saga:%s:%d:compensate", runID, seq), Input: in, MaxAttempts: 5})
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE saga_steps SET status='compensating', compensation_job=$2 WHERE id=$1`, id, jid)
	return err
}

// sagaProgress advances compensation when j was a compensation job.
func (e *Engine) sagaProgress(ctx context.Context, tx pgx.Tx, j *Job, ok bool, msg string) error {
	var stepID, runID string
	err := tx.QueryRow(ctx, `SELECT id, run_id FROM saga_steps WHERE compensation_job=$1 AND status='compensating'`, j.ID).Scan(&stepID, &runID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if !ok {
		if _, err := tx.Exec(ctx, `UPDATE saga_steps SET status='compensation_failed' WHERE id=$1`, stepID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE workflow_runs SET status='compensation_failed', finished_at=now(), error=$2 WHERE id=$1`, runID,
			"compensation failed: "+msg)
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE saga_steps SET status='compensated', compensated_at=now() WHERE id=$1`, stepID); err != nil {
		return err
	}
	return e.compensateNext(ctx, tx, runID)
}

// SagaSteps lists the run's steps in order.
func (e *Engine) SagaSteps(ctx context.Context, tx pgx.Tx, runID string) ([]SagaStep, error) {
	rows, err := tx.Query(ctx, `SELECT seq,name,compensable,COALESCE(compensation_kind,''),status,compensation_job::text,created_at,compensated_at
		FROM saga_steps WHERE run_id=$1 ORDER BY seq`, runID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (SagaStep, error) {
		var s SagaStep
		err := r.Scan(&s.Seq, &s.Name, &s.Compensable, &s.Kind, &s.Status, &s.JobID, &s.CreatedAt, &s.CompensatedAt)
		return s, err
	})
}
