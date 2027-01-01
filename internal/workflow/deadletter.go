package workflow

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// DeadLetter is a job that exhausted its attempts or failed permanently (CAP-KRN-009).
type DeadLetter struct {
	Job
	RunKind      string     `json:"run_kind"`
	RunSubject   string     `json:"run_subject"`
	Replayable   bool       `json:"replayable"`
	ReplayedAt   *time.Time `json:"replayed_at,omitempty"`
	ReplayedBy   *string    `json:"replayed_by,omitempty"`
	ReplayReason *string    `json:"replay_reason,omitempty"`
	ReplayJobID  *string    `json:"replay_job_id,omitempty"`
}

// ErrNotReplayable is returned for dead letters whose kind cannot be safely re-driven.
type ErrNotReplayable struct{ Msg string }

func (e *ErrNotReplayable) Error() string { return e.Msg }

// DeadLetters lists failed jobs of the tenant in tx, newest first.
func (e *Engine) DeadLetters(ctx context.Context, tx pgx.Tx, includeReplayed bool, before string, limit int) ([]DeadLetter, error) {
	rows, err := tx.Query(ctx, `SELECT `+jobColsAs("j")+`, COALESCE(r.kind,''), COALESCE(r.subject,''), j.replayed_at, j.replayed_by, j.replay_reason,
		(SELECT x.id::text FROM jobs x WHERE x.replay_of=j.id ORDER BY x.created_at DESC LIMIT 1)
		FROM jobs j LEFT JOIN workflow_runs r ON r.id=j.run_id
		WHERE j.status='failed' AND j.kind<>'connection.test' AND ($1 OR j.replayed_at IS NULL) AND ($3='' OR (coalesce(j.finished_at,j.created_at),j.id) < (SELECT coalesce(finished_at,created_at),id FROM jobs WHERE id=nullif($3,'')::uuid))
		ORDER BY coalesce(j.finished_at,j.created_at) DESC, j.id DESC LIMIT $2`, includeReplayed, limit, before)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []DeadLetter{}
	for rows.Next() {
		var d DeadLetter
		j := &d.Job
		if err := rows.Scan(&j.ID, &j.TenantID, &j.CellID, &j.RunID, &j.Pool, &j.Kind, &j.Version, &j.IdempotencyKey, &j.Input, &j.Result, &j.Status,
			&j.Attempt, &j.MaxAttempts, &j.NextRunAt, &j.LeaseOwner, &j.LeaseExpiresAt, &j.ErrorClass, &j.Error, &j.CreatedAt, &j.FinishedAt,
			&d.RunKind, &d.RunSubject, &d.ReplayedAt, &d.ReplayedBy, &d.ReplayReason, &d.ReplayJobID); err != nil {
			return nil, err
		}
		d.Replayable = e.handler(j.Kind, j.Version).Replayable
		out = append(out, d)
	}
	return out, rows.Err()
}

func jobColsAs(alias string) string {
	out := ""
	for i, c := range splitCols(jobCols) {
		if i > 0 {
			out += ","
		}
		if c == "COALESCE(run_id::text,'')" {
			out += "COALESCE(" + alias + ".run_id::text,'')"
		} else {
			out += alias + "." + c
		}
	}
	return out
}

// Replay re-drives a dead letter as a new job in a new run with a fresh attempt budget.
// Each dead letter is replayed at most once; the replay links back to it.
func (e *Engine) Replay(ctx context.Context, tx pgx.Tx, jobID, actor, reason string) (string, error) {
	if reason == "" {
		return "", &ErrNotReplayable{"a reason is required to replay a dead letter"}
	}
	var j Job
	var runKind, subject, corr string
	var replayed bool
	err := tx.QueryRow(ctx, `SELECT j.tenant_id,j.cell_id,j.pool,j.kind,j.definition_version,j.idempotency_key,j.input,j.max_attempts,j.status,
		COALESCE(r.kind,j.kind), COALESCE(r.subject,''), COALESCE(r.correlation_id,''), j.replayed_at IS NOT NULL
		FROM jobs j LEFT JOIN workflow_runs r ON r.id=j.run_id WHERE j.id=$1 FOR UPDATE OF j`, jobID).
		Scan(&j.TenantID, &j.CellID, &j.Pool, &j.Kind, &j.Version, &j.IdempotencyKey, &j.Input, &j.MaxAttempts, &j.Status, &runKind, &subject, &corr, &replayed)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", pgx.ErrNoRows
	}
	if err != nil {
		return "", err
	}
	switch {
	case j.Status != "failed":
		return "", &ErrNotReplayable{"only failed jobs are dead letters; this job is " + j.Status}
	case replayed:
		return "", &ErrNotReplayable{"this dead letter was already replayed"}
	case !e.handler(j.Kind, j.Version).Replayable:
		return "", &ErrNotReplayable{fmt.Sprintf("%s jobs advance a state machine that has already settled; start a new request instead of replaying", j.Kind)}
	}
	run, err := e.StartRun(ctx, tx, j.TenantID, j.CellID, runKind, subject, "replay:"+jobID, actor)
	if err != nil {
		return "", err
	}
	var n int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM jobs WHERE replay_of IS NOT NULL AND idempotency_key LIKE $1 || ':replay:%'`, j.IdempotencyKey).Scan(&n); err != nil {
		return "", err
	}
	id, err := e.Enqueue(ctx, tx, Spec{TenantID: j.TenantID, CellID: j.CellID, RunID: run, Pool: j.Pool, Kind: j.Kind,
		Key: fmt.Sprintf("%s:replay:%d", j.IdempotencyKey, n+1), Input: j.Input, MaxAttempts: j.MaxAttempts})
	if err != nil {
		return "", err
	}
	if _, err := tx.Exec(ctx, `UPDATE jobs SET replay_of=$2 WHERE id=$1`, id, jobID); err != nil {
		return "", err
	}
	_, err = tx.Exec(ctx, `UPDATE jobs SET replayed_at=now(), replayed_by=$2, replay_reason=$3 WHERE id=$1`, jobID, actor, reason)
	return id, err
}
