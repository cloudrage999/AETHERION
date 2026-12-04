// Package workflow is AETHERION's durable workflow engine on PostgreSQL (ADR-0004).
//
// Runs group jobs. Jobs are claimed by execution-plane workers with FOR UPDATE SKIP LOCKED
// and a time-bound lease; an expired lease makes the job claimable again, so job handlers
// must be idempotent. Failures are classified; transient failures retry with exponential
// backoff and full jitter inside an attempt budget.
package workflow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/internal/platform/metrics"
)

// Error classes.
const (
	ClassTransient = "transient"
	ClassPermanent = "permanent"
	ClassBusiness  = "business"
)

// Job is a unit of work for the execution plane.
type Job struct {
	ID             string          `json:"id"`
	TenantID       string          `json:"tenant_id"`
	CellID         string          `json:"cell_id"`
	RunID          string          `json:"run_id"`
	Pool           string          `json:"pool"`
	Kind           string          `json:"kind"`
	IdempotencyKey string          `json:"idempotency_key"`
	Input          json.RawMessage `json:"input"`
	Result         json.RawMessage `json:"result,omitempty"`
	Status         string          `json:"status"`
	Attempt        int             `json:"attempt"`
	MaxAttempts    int             `json:"max_attempts"`
	NextRunAt      time.Time       `json:"next_run_at"`
	LeaseOwner     *string         `json:"lease_owner,omitempty"`
	LeaseExpiresAt *time.Time      `json:"lease_expires_at,omitempty"`
	ErrorClass     *string         `json:"error_class,omitempty"`
	Error          *string         `json:"error,omitempty"`
	CreatedAt      time.Time       `json:"created_at"`
	FinishedAt     *time.Time      `json:"finished_at,omitempty"`
}

// Run is a workflow instance.
type Run struct {
	ID                string     `json:"id"`
	Kind              string     `json:"kind"`
	DefinitionVersion int        `json:"definition_version"`
	Subject           string     `json:"subject"`
	Status            string     `json:"status"`
	CorrelationID     string     `json:"correlation_id"`
	StartedBy         string     `json:"started_by"`
	CreatedAt         time.Time  `json:"created_at"`
	FinishedAt        *time.Time `json:"finished_at,omitempty"`
	Error             *string    `json:"error,omitempty"`
	Jobs              []Job      `json:"jobs,omitempty"`
}

// Spec describes a job to enqueue.
type Spec struct {
	TenantID, CellID, RunID string
	Pool, Kind, Key         string
	Input                   any
	MaxAttempts             int
	Delay                   time.Duration
}

// Handler reacts to job outcomes in the control plane, inside the same transaction that
// records the outcome (so state transitions and follow-up jobs are atomic).
type Handler struct {
	OnSuccess func(ctx context.Context, tx pgx.Tx, job *Job, result json.RawMessage) error
	OnFailure func(ctx context.Context, tx pgx.Tx, job *Job, class, msg string) error
}

// Engine is the PostgreSQL-backed engine. A Temporal adapter could implement the same surface.
type Engine struct {
	DB                *db.DB
	TenantConcurrency int // max leased jobs per tenant (admission control)
	BackoffBase       time.Duration
	BackoffCap        time.Duration
	mu                sync.RWMutex
	handlers          map[string]Handler
}

// New returns an engine with sane bounds.
func New(d *db.DB) *Engine {
	return &Engine{DB: d, TenantConcurrency: 8, BackoffBase: 2 * time.Second, BackoffCap: 5 * time.Minute, handlers: map[string]Handler{}}
}

// Register sets the control-plane handler for a job kind.
func (e *Engine) Register(kind string, h Handler) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.handlers[kind] = h
}

func (e *Engine) handler(kind string) Handler {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.handlers[kind]
}

// StartRun creates a run inside tx.
func (e *Engine) StartRun(ctx context.Context, tx pgx.Tx, tenantID, cellID, kind, subject, correlationID, startedBy string) (string, error) {
	id := ids.New()
	_, err := tx.Exec(ctx, `INSERT INTO workflow_runs(id,tenant_id,cell_id,kind,subject,status,correlation_id,started_by)
		VALUES ($1,$2,$3,$4,$5,'running',$6,$7)`, id, tenantID, cellID, kind, subject, correlationID, startedBy)
	return id, err
}

// FinishRun marks a run terminal inside tx.
func (e *Engine) FinishRun(ctx context.Context, tx pgx.Tx, runID, status, errMsg string) error {
	var em *string
	if errMsg != "" {
		em = &errMsg
	}
	_, err := tx.Exec(ctx, `UPDATE workflow_runs SET status=$2, finished_at=now(), error=$3 WHERE id=$1 AND status='running'`, runID, status, em)
	return err
}

// Enqueue inserts a job idempotently (same tenant + key returns the existing job).
func (e *Engine) Enqueue(ctx context.Context, tx pgx.Tx, s Spec) (string, error) {
	in, err := json.Marshal(s.Input)
	if err != nil {
		return "", err
	}
	if len(in) > 256<<10 {
		return "", errors.New("job input exceeds 256KiB; pass references instead")
	}
	if s.MaxAttempts <= 0 {
		s.MaxAttempts = 5
	}
	var runID *string
	if s.RunID != "" {
		runID = &s.RunID
	}
	id := ids.New()
	var got string
	err = tx.QueryRow(ctx, `INSERT INTO jobs(id,tenant_id,cell_id,run_id,pool,kind,idempotency_key,input,status,max_attempts,next_run_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'queued',$9, now() + $10::interval)
		ON CONFLICT (tenant_id,idempotency_key) DO UPDATE SET idempotency_key=EXCLUDED.idempotency_key
		RETURNING id`, id, s.TenantID, s.CellID, runID, s.Pool, s.Kind, s.Key, in, s.MaxAttempts, fmt.Sprintf("%d milliseconds", s.Delay.Milliseconds())).Scan(&got)
	if err == nil && got == id {
		metrics.JobsEnqueued.WithLabelValues(s.Kind).Inc()
	}
	return got, err
}

const jobCols = `id,tenant_id,cell_id,COALESCE(run_id::text,''),pool,kind,idempotency_key,input,result,status,attempt,max_attempts,next_run_at,lease_owner,lease_expires_at,error_class,error,created_at,finished_at`

func scanJob(r pgx.Row) (*Job, error) {
	j := &Job{}
	err := r.Scan(&j.ID, &j.TenantID, &j.CellID, &j.RunID, &j.Pool, &j.Kind, &j.IdempotencyKey, &j.Input, &j.Result, &j.Status,
		&j.Attempt, &j.MaxAttempts, &j.NextRunAt, &j.LeaseOwner, &j.LeaseExpiresAt, &j.ErrorClass, &j.Error, &j.CreatedAt, &j.FinishedAt)
	return j, err
}

// Claim leases the next runnable job from one of pools, or returns (nil, nil).
// Expired leases are reclaimable; tenants at their concurrency cap are skipped.
func (e *Engine) Claim(ctx context.Context, pools []string, workerID string, lease time.Duration) (*Job, error) {
	var job *Job
	err := e.DB.System(ctx, func(tx pgx.Tx) error {
		if err := e.expire(ctx, tx); err != nil {
			return err
		}
		row := tx.QueryRow(ctx, `
			WITH c AS (
			  SELECT id FROM jobs j
			  WHERE pool = ANY($1)
			    AND ((status='queued' AND next_run_at <= now())
			      OR (status='leased' AND lease_expires_at < now() AND attempt < max_attempts))
			    AND (SELECT count(*) FROM jobs l WHERE l.tenant_id=j.tenant_id AND l.status='leased' AND l.lease_expires_at >= now()) < $4
			  ORDER BY next_run_at
			  FOR UPDATE SKIP LOCKED
			  LIMIT 1)
			UPDATE jobs SET status='leased', attempt=attempt+1, lease_owner=$2, lease_expires_at=now() + $3::interval
			FROM c WHERE jobs.id=c.id
			RETURNING `+qualified(jobCols), pools, workerID, fmt.Sprintf("%d milliseconds", lease.Milliseconds()), e.TenantConcurrency)
		j, err := scanJob(row)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		job = j
		return err
	})
	return job, err
}

func qualified(cols string) string {
	// RETURNING after UPDATE ... FROM needs table-qualified columns.
	out := ""
	for i, c := range splitCols(cols) {
		if i > 0 {
			out += ","
		}
		switch c {
		case "COALESCE(run_id::text,'')":
			out += "COALESCE(jobs.run_id::text,'')"
		default:
			out += "jobs." + c
		}
	}
	return out
}

func splitCols(s string) []string {
	var out []string
	depth, start := 0, 0
	for i, r := range s {
		switch r {
		case '(':
			depth++
		case ')':
			depth--
		case ',':
			if depth == 0 {
				out = append(out, s[start:i])
				start = i + 1
			}
		}
	}
	return append(out, s[start:])
}

// expire fails jobs whose lease expired on their final attempt (bounded retries).
func (e *Engine) expire(ctx context.Context, tx pgx.Tx) error {
	rows, err := tx.Query(ctx, `UPDATE jobs SET status='failed', error_class='transient', error='lease expired on final attempt', finished_at=now()
		WHERE status='leased' AND lease_expires_at < now() AND attempt >= max_attempts RETURNING `+jobCols)
	if err != nil {
		return err
	}
	var expired []*Job
	for rows.Next() {
		j, err := scanJob(rows)
		if err != nil {
			rows.Close()
			return err
		}
		expired = append(expired, j)
	}
	rows.Close()
	for _, j := range expired {
		metrics.JobsFinished.WithLabelValues(j.Kind, "failed").Inc()
		if h := e.handler(j.Kind); h.OnFailure != nil {
			if err := h.OnFailure(ctx, tx, j, ClassTransient, "lease expired on final attempt"); err != nil {
				return err
			}
		}
	}
	return nil
}

// ErrLeaseLost means the worker no longer owns the job (it expired and was reclaimed).
var ErrLeaseLost = errors.New("lease lost")

// Heartbeat extends a lease held by workerID.
func (e *Engine) Heartbeat(ctx context.Context, jobID, workerID string, lease time.Duration) error {
	return e.DB.System(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE jobs SET lease_expires_at=now() + $3::interval
			WHERE id=$1 AND status='leased' AND lease_owner=$2`, jobID, workerID, fmt.Sprintf("%d milliseconds", lease.Milliseconds()))
		if err == nil && tag.RowsAffected() == 0 {
			return ErrLeaseLost
		}
		return err
	})
}

// LeasedJob returns the job if workerID currently holds its lease.
func (e *Engine) LeasedJob(ctx context.Context, jobID, workerID string) (*Job, error) {
	var j *Job
	err := e.DB.System(ctx, func(tx pgx.Tx) error {
		var err error
		j, err = scanJob(tx.QueryRow(ctx, `SELECT `+jobCols+` FROM jobs WHERE id=$1 AND status='leased' AND lease_owner=$2 AND lease_expires_at > now()`, jobID, workerID))
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrLeaseLost
	}
	return j, err
}

// Complete records success and runs the kind's OnSuccess handler atomically.
func (e *Engine) Complete(ctx context.Context, jobID, workerID string, result json.RawMessage) error {
	return e.DB.System(ctx, func(tx pgx.Tx) error {
		j, err := scanJob(tx.QueryRow(ctx, `UPDATE jobs SET status='succeeded', result=$3, finished_at=now(), lease_expires_at=NULL
			WHERE id=$1 AND status='leased' AND lease_owner=$2 RETURNING `+jobCols, jobID, workerID, result))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrLeaseLost
		}
		if err != nil {
			return err
		}
		metrics.JobsFinished.WithLabelValues(j.Kind, "succeeded").Inc()
		if _, err := tx.Exec(ctx, `SELECT set_config('app.tenant_id', $1, true)`, j.TenantID); err != nil {
			return err
		}
		if h := e.handler(j.Kind); h.OnSuccess != nil {
			return h.OnSuccess(ctx, tx, j, result)
		}
		return nil
	})
}

// Backoff returns the delay before retry number attempt (1-based) using full jitter.
func (e *Engine) Backoff(attempt int) time.Duration {
	ceil := e.BackoffBase << min(attempt, 20)
	if ceil > e.BackoffCap || ceil <= 0 {
		ceil = e.BackoffCap
	}
	return time.Duration(rand.Int64N(int64(ceil)) + 1)
}

// Fail records a failure. Transient failures with attempts left are re-queued with backoff;
// otherwise the job fails and OnFailure runs atomically.
func (e *Engine) Fail(ctx context.Context, jobID, workerID, class, msg string) error {
	if class != ClassTransient && class != ClassPermanent && class != ClassBusiness {
		class = ClassPermanent
	}
	if len(msg) > 4000 {
		msg = msg[:4000]
	}
	return e.DB.System(ctx, func(tx pgx.Tx) error {
		j, err := scanJob(tx.QueryRow(ctx, `SELECT `+jobCols+` FROM jobs WHERE id=$1 AND status='leased' AND lease_owner=$2 FOR UPDATE`, jobID, workerID))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrLeaseLost
		}
		if err != nil {
			return err
		}
		if class == ClassTransient && j.Attempt < j.MaxAttempts {
			delay := e.Backoff(j.Attempt)
			_, err := tx.Exec(ctx, `UPDATE jobs SET status='queued', lease_owner=NULL, lease_expires_at=NULL, error_class=$2, error=$3,
				next_run_at=now() + $4::interval WHERE id=$1`, jobID, class, msg, fmt.Sprintf("%d milliseconds", delay.Milliseconds()))
			metrics.JobsFinished.WithLabelValues(j.Kind, "retry").Inc()
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE jobs SET status='failed', error_class=$2, error=$3, finished_at=now(), lease_expires_at=NULL WHERE id=$1`, jobID, class, msg); err != nil {
			return err
		}
		metrics.JobsFinished.WithLabelValues(j.Kind, "failed").Inc()
		if _, err := tx.Exec(ctx, `SELECT set_config('app.tenant_id', $1, true)`, j.TenantID); err != nil {
			return err
		}
		if h := e.handler(j.Kind); h.OnFailure != nil {
			return h.OnFailure(ctx, tx, j, class, msg)
		}
		return nil
	})
}

// CancelRun cancels queued jobs of a run (cooperative: leased jobs finish their step).
func (e *Engine) CancelRun(ctx context.Context, tx pgx.Tx, runID string) error {
	if _, err := tx.Exec(ctx, `UPDATE jobs SET status='cancelled', finished_at=now() WHERE run_id=$1 AND status='queued'`, runID); err != nil {
		return err
	}
	return e.FinishRun(ctx, tx, runID, "cancelled", "")
}

// ListRuns lists runs for the tenant in tx (RLS-scoped).
func (e *Engine) ListRuns(ctx context.Context, tx pgx.Tx, limit int) ([]Run, error) {
	rows, err := tx.Query(ctx, `SELECT id,kind,definition_version,subject,status,correlation_id,started_by,created_at,finished_at,error
		FROM workflow_runs ORDER BY created_at DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Run, error) {
		var x Run
		err := r.Scan(&x.ID, &x.Kind, &x.DefinitionVersion, &x.Subject, &x.Status, &x.CorrelationID, &x.StartedBy, &x.CreatedAt, &x.FinishedAt, &x.Error)
		return x, err
	})
}

// GetRun returns a run with its jobs.
func (e *Engine) GetRun(ctx context.Context, tx pgx.Tx, id string) (*Run, error) {
	x := &Run{}
	err := tx.QueryRow(ctx, `SELECT id,kind,definition_version,subject,status,correlation_id,started_by,created_at,finished_at,error
		FROM workflow_runs WHERE id=$1`, id).Scan(&x.ID, &x.Kind, &x.DefinitionVersion, &x.Subject, &x.Status, &x.CorrelationID, &x.StartedBy, &x.CreatedAt, &x.FinishedAt, &x.Error)
	if err != nil {
		return nil, db.NotFound(err)
	}
	rows, err := tx.Query(ctx, `SELECT `+jobCols+` FROM jobs WHERE run_id=$1 ORDER BY created_at`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		j, err := scanJob(rows)
		if err != nil {
			return nil, err
		}
		x.Jobs = append(x.Jobs, *j)
	}
	return x, rows.Err()
}
