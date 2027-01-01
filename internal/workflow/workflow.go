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
	"github.com/aetherion/aetherion/internal/jobs"
	"github.com/aetherion/aetherion/pkg/clip"
	"log/slog"
	"math/rand/v2"
	"strings"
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

// Job is a unit of work leased to a worker. The type lives in internal/jobs so
// the execution plane can use it without linking database code.
type Job = jobs.Job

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
	Saga              []SagaStep `json:"saga,omitempty"`
}

// Spec describes a job to enqueue.
type Spec struct {
	TenantID, CellID, RunID string
	Pool, Kind, Key         string
	Input                   any
	MaxAttempts             int
	Delay                   time.Duration
	// Site pins the job to the edge agents of one site (CAP-KRN-003). When empty, the site
	// of the input's connection (or target connection) applies, if it has one.
	Site string
}

// Placement is where a claiming worker runs: central workers have none; an edge agent
// belongs to one organization and site and claims only that site's jobs.
type Placement struct {
	TenantID, Site string
}

// ErrSiteMismatch is returned when a job's connections are pinned to different sites, so
// no single edge agent could reach both.
var ErrSiteMismatch = errors.New("the job's connections are pinned to different sites")

// Handler reacts to job outcomes in the control plane, inside the same transaction that
// records the outcome (so state transitions and follow-up jobs are atomic).
type Handler struct {
	OnSuccess func(ctx context.Context, tx pgx.Tx, job *Job, result json.RawMessage) error
	OnFailure func(ctx context.Context, tx pgx.Tx, job *Job, class, msg string) error
	// Replayable marks kinds whose dead letters may be re-driven: the work is idempotent and
	// its handlers accept a fresh run. Kinds that advance a terminal state machine are not.
	Replayable bool
}

// Engine is the PostgreSQL-backed engine. A Temporal adapter could implement the same surface.
type Engine struct {
	DB                 *db.DB
	TenantConcurrency  int // max leased jobs per tenant (admission control)
	MaxQueuedPerTenant int // backpressure: Enqueue refuses new jobs beyond this queue depth
	BackoffBase        time.Duration
	BackoffCap         time.Duration
	mu                 sync.RWMutex
	handlers           map[string]map[int]Handler // kind -> definition version -> handler
	versions           map[string]int             // run kind -> current definition version
}

// ErrBackpressure means the tenant's queue is full; callers should retry later.
var ErrBackpressure = errors.New("job queue for this tenant is full; retry later")

// New returns an engine with sane bounds.
func New(d *db.DB) *Engine {
	return &Engine{DB: d, TenantConcurrency: 8, MaxQueuedPerTenant: 10000, BackoffBase: 2 * time.Second, BackoffCap: 5 * time.Minute,
		handlers: map[string]map[int]Handler{}, versions: map[string]int{}}
}

// Register sets the version-1 control-plane handler for a job kind.
func (e *Engine) Register(kind string, h Handler) { e.RegisterVersion(kind, 1, h) }

// RegisterVersion sets the handler for jobs of kind that belong to runs started on definition
// version v. Older versions stay registered so in-flight runs finish on the version they
// started with (CAP-KRN-013).
func (e *Engine) RegisterVersion(kind string, v int, h Handler) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.handlers[kind] == nil {
		e.handlers[kind] = map[int]Handler{}
	}
	e.handlers[kind][v] = h
}

// SetVersion declares the definition version new runs of runKind start on.
func (e *Engine) SetVersion(runKind string, v int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.versions[runKind] = v
}

func (e *Engine) version(runKind string) int {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if v := e.versions[runKind]; v > 0 {
		return v
	}
	return 1
}

// handler returns the handler of the highest registered version not newer than v.
func (e *Engine) handler(kind string, v int) Handler {
	e.mu.RLock()
	defer e.mu.RUnlock()
	best, h := 0, Handler{}
	for hv, hh := range e.handlers[kind] {
		if hv <= v && hv > best {
			best, h = hv, hh
		}
	}
	return h
}

// StartRun creates a run inside tx.
func (e *Engine) StartRun(ctx context.Context, tx pgx.Tx, tenantID, cellID, kind, subject, correlationID, startedBy string) (string, error) {
	id := ids.New()
	_, err := tx.Exec(ctx, `INSERT INTO workflow_runs(id,tenant_id,cell_id,kind,subject,status,correlation_id,started_by,definition_version)
		VALUES ($1,$2,$3,$4,$5,'running',$6,$7,$8)`, id, tenantID, cellID, kind, subject, correlationID, startedBy, e.version(kind))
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
	version := 1
	if s.RunID != "" {
		runID = &s.RunID
		if err := tx.QueryRow(ctx, `SELECT definition_version FROM workflow_runs WHERE id=$1`, s.RunID).Scan(&version); err != nil {
			return "", fmt.Errorf("run %s: %w", s.RunID, err)
		}
	}
	var existing string
	if err := tx.QueryRow(ctx, `SELECT id FROM jobs WHERE tenant_id=$1 AND idempotency_key=$2`, s.TenantID, s.Key).Scan(&existing); err == nil {
		return existing, nil
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return "", err
	}
	if e.MaxQueuedPerTenant > 0 {
		var queued int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM jobs WHERE tenant_id=$1 AND status='queued'`, s.TenantID).Scan(&queued); err != nil {
			return "", err
		}
		if queued >= e.MaxQueuedPerTenant {
			metrics.JobsFinished.WithLabelValues(s.Kind, "rejected").Inc()
			return "", ErrBackpressure
		}
	}
	site, err := jobSite(ctx, tx, s.Site, in)
	if err != nil {
		return "", err
	}
	id := ids.New()
	var got string
	err = tx.QueryRow(ctx, `INSERT INTO jobs(id,tenant_id,cell_id,run_id,pool,kind,idempotency_key,input,status,max_attempts,next_run_at,definition_version,site)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'queued',$9, now() + $10::interval, $11, $12)
		ON CONFLICT (tenant_id,idempotency_key) DO UPDATE SET idempotency_key=EXCLUDED.idempotency_key
		RETURNING id`, id, s.TenantID, s.CellID, runID, s.Pool, s.Kind, s.Key, in, s.MaxAttempts, fmt.Sprintf("%d milliseconds", s.Delay.Milliseconds()), version, site).Scan(&got)
	if err == nil && got == id {
		metrics.JobsEnqueued.WithLabelValues(s.Kind).Inc()
	}
	return got, err
}

// connectionFields are the job input fields that can hold a connection reference.
var connectionFields = []string{"connection", "target", "loki", "prometheus", "builder", "tracker"}

// jobSite resolves where a job must run: the explicit site, else the site of the connections its
// input refers to. They must agree, whatever part each connection plays, because the worker that
// runs the job gets the credentials of all of them.
func jobSite(ctx context.Context, tx pgx.Tx, explicit string, input []byte) (*string, error) {
	if explicit != "" {
		return &explicit, nil
	}
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(input, &fields)
	var conns []string
	for _, f := range connectionFields {
		var ref struct {
			ID string `json:"id"`
		}
		if json.Unmarshal(fields[f], &ref) == nil && ids.Valid(ref.ID) {
			conns = append(conns, ref.ID)
		}
	}
	if len(conns) == 0 {
		return nil, nil
	}
	var sites []string
	if err := tx.QueryRow(ctx, `SELECT COALESCE(array_agg(DISTINCT site) FILTER (WHERE site IS NOT NULL), '{}') FROM connections WHERE id = ANY($1::uuid[])`, conns).Scan(&sites); err != nil {
		return nil, err
	}
	switch len(sites) {
	case 0:
		return nil, nil
	case 1:
		return &sites[0], nil
	}
	return nil, ErrSiteMismatch
}

const jobCols = `id,tenant_id,cell_id,COALESCE(run_id::text,''),pool,kind,definition_version,idempotency_key,input,result,status,attempt,max_attempts,next_run_at,lease_owner,lease_expires_at,error_class,error,created_at,finished_at`

func scanJob(r pgx.Row) (*Job, error) {
	j := &Job{}
	err := r.Scan(&j.ID, &j.TenantID, &j.CellID, &j.RunID, &j.Pool, &j.Kind, &j.Version, &j.IdempotencyKey, &j.Input, &j.Result, &j.Status,
		&j.Attempt, &j.MaxAttempts, &j.NextRunAt, &j.LeaseOwner, &j.LeaseExpiresAt, &j.ErrorClass, &j.Error, &j.CreatedAt, &j.FinishedAt)
	return j, err
}

// Claim leases the next runnable job from one of pools, or returns (nil, nil).
// Expired leases are reclaimable; tenants at their concurrency cap are skipped.
//
// Central workers (no placement) claim only jobs without a site; an edge agent claims only
// its own organization's jobs for its site (CAP-KRN-003).
func (e *Engine) Claim(ctx context.Context, pools []string, workerID string, lease time.Duration, at ...Placement) (*Job, error) {
	return e.claim(ctx, "", pools, workerID, lease, at...)
}

// ClaimJob leases one named job if it is runnable now from one of pools under the same rules
// as Claim, or returns (nil, nil). External dispatchers such as the Temporal adapter use it:
// they learn which jobs are runnable and hand each id to an executor (CAP-KRN-005).
func (e *Engine) ClaimJob(ctx context.Context, id string, pools []string, workerID string, lease time.Duration, at ...Placement) (*Job, error) {
	if id == "" {
		return nil, nil
	}
	return e.claim(ctx, id, pools, workerID, lease, at...)
}

// Runnable lists jobs claimable now from pools (id and the attempt a claim would start),
// oldest first, without leasing them.
func (e *Engine) Runnable(ctx context.Context, pools []string, limit int, at ...Placement) ([]RunnableJob, error) {
	var pl Placement
	if len(at) > 0 {
		pl = at[0]
	}
	var out []RunnableJob
	err := e.DB.System(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `WITH busy AS (SELECT tenant_id, count(*) AS n FROM jobs WHERE status='leased' AND lease_expires_at >= now() GROUP BY tenant_id)
			SELECT j.id::text, j.attempt+1 FROM jobs j LEFT JOIN busy b ON b.tenant_id=j.tenant_id
			LEFT JOIN org_quotas q ON q.tenant_id=j.tenant_id AND q.kind='concurrent_jobs'
			WHERE j.pool = ANY($1)
			  AND (CASE WHEN $2 = '' THEN j.site IS NULL ELSE j.site = $3 AND j.tenant_id::text = $2 END)
			  AND ((j.status='queued' AND j.next_run_at <= now())
			    OR (j.status='leased' AND j.lease_expires_at < now() AND j.attempt < j.max_attempts))
			  AND COALESCE(b.n,0) < COALESCE(q.limit_value, $5)
			ORDER BY j.next_run_at LIMIT $4`, pools, pl.TenantID, pl.Site, limit, e.TenantConcurrency)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (RunnableJob, error) {
			var j RunnableJob
			return j, r.Scan(&j.ID, &j.Attempt)
		})
		return err
	})
	return out, err
}

// RunnableJob names a job that a claim would lease now.
type RunnableJob struct {
	ID      string `json:"id"`
	Attempt int    `json:"attempt"`
}

func (e *Engine) claim(ctx context.Context, id string, pools []string, workerID string, lease time.Duration, at ...Placement) (*Job, error) {
	var pl Placement
	if len(at) > 0 {
		pl = at[0]
	}
	if err := e.Expire(ctx); err != nil {
		return nil, err
	}
	ttl := fmt.Sprintf("%d milliseconds", lease.Milliseconds())
	var job *Job
	err := e.DB.System(ctx, func(tx pgx.Tx) error {
		if id != "" {
			j, err := scanJob(tx.QueryRow(ctx, `
				WITH c AS (
				  SELECT id FROM jobs j
				  WHERE j.id=$7::uuid AND pool = ANY($1)
				    AND (CASE WHEN $5 = '' THEN j.site IS NULL ELSE j.site = $6 AND j.tenant_id::text = $5 END)
				    AND ((status='queued' AND next_run_at <= now())
				      OR (status='leased' AND lease_expires_at < now() AND attempt < max_attempts))
				    AND (SELECT count(*) FROM jobs l WHERE l.tenant_id=j.tenant_id AND l.status='leased' AND l.lease_expires_at >= now())
				      < COALESCE((SELECT q.limit_value FROM org_quotas q WHERE q.tenant_id=j.tenant_id AND q.kind='concurrent_jobs'), $4)
				  FOR UPDATE SKIP LOCKED)
				UPDATE jobs SET status='leased', attempt=attempt+1, lease_owner=$2, lease_expires_at=now() + $3::interval
				FROM c WHERE jobs.id=c.id
				RETURNING `+qualified(jobCols), pools, workerID, ttl, e.TenantConcurrency, pl.TenantID, pl.Site, id))
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			job = j
			return err
		}
		queues, err := e.queues(ctx, tx, pools, pl)
		if err != nil {
			return err
		}
		for _, q := range queues {
			state := `status='queued' AND next_run_at <= now()`
			if q.Lapsed {
				state = `status='leased' AND lease_expires_at < now() AND attempt < max_attempts`
			}
			j, err := scanJob(tx.QueryRow(ctx, `UPDATE jobs SET status='leased', attempt=attempt+1, lease_owner=$3, lease_expires_at=now() + $4::interval
				WHERE id = (SELECT id FROM jobs WHERE tenant_id=$1 AND pool=$2 AND `+siteIs(pl, "$5")+` AND `+state+`
				  ORDER BY site, next_run_at LIMIT 1 FOR UPDATE SKIP LOCKED)
				RETURNING `+jobCols, q.TenantID, q.Pool, workerID, ttl, pl.Site))
			if errors.Is(err, pgx.ErrNoRows) {
				continue // another worker was faster
			}
			job = j
			return err
		}
		return nil
	})
	return job, err
}

// siteIs is the placement condition on jobs; arg is the parameter that holds the site.
func siteIs(pl Placement, arg string) string {
	if pl.TenantID == "" {
		return "site IS NULL AND " + arg + "::text IS NOT NULL"
	}
	return "site = " + arg
}

// queue is one organization's runnable jobs in one pool.
type queue struct {
	TenantID, Pool string
	Lapsed         bool // jobs whose worker went away, rather than waiting ones
}

// queues lists what a claim may take from, in the order to try: the organization with the fewest
// jobs in flight goes first, then the job that has waited longest. Organizations at their limit
// are left out. It reads the head of each queue from an index, so its cost grows with the number
// of organizations that have work and not with how much work waits. (Sorting by the one site it
// reads lets PostgreSQL take the order from the index; it does not see that IS NULL is one value.)
func (e *Engine) queues(ctx context.Context, tx pgx.Tx, pools []string, pl Placement) ([]queue, error) {
	rows, err := tx.Query(ctx, `WITH RECURSIVE t AS (
		  (SELECT tenant_id FROM jobs WHERE status='queued' ORDER BY tenant_id LIMIT 1)
		  UNION ALL
		  SELECT (SELECT j.tenant_id FROM jobs j WHERE j.status='queued' AND j.tenant_id > t.tenant_id ORDER BY j.tenant_id LIMIT 1) FROM t WHERE t.tenant_id IS NOT NULL
		), heads AS (
		  SELECT t.tenant_id, p.pool, false AS lapsed, h.next_run_at FROM t CROSS JOIN unnest($1::text[]) AS p(pool)
		  CROSS JOIN LATERAL (SELECT next_run_at FROM jobs WHERE tenant_id=t.tenant_id AND pool=p.pool AND `+siteIs(pl, "$2")+` AND status='queued' AND next_run_at <= now()
		    ORDER BY site, next_run_at LIMIT 1) h
		  WHERE t.tenant_id IS NOT NULL
		  UNION ALL
		  SELECT tenant_id, pool, true, min(next_run_at) FROM jobs
		  WHERE status='leased' AND lease_expires_at < now() AND attempt < max_attempts AND pool = ANY($1) AND `+siteIs(pl, "$2")+` GROUP BY tenant_id, pool
		), busy AS (SELECT tenant_id, count(*) AS n FROM jobs WHERE status='leased' AND lease_expires_at >= now() GROUP BY tenant_id)
		SELECT h.tenant_id::text, h.pool, h.lapsed FROM heads h LEFT JOIN busy b ON b.tenant_id=h.tenant_id
		LEFT JOIN org_quotas q ON q.tenant_id=h.tenant_id AND q.kind='concurrent_jobs'
		WHERE COALESCE(b.n,0) < COALESCE(q.limit_value, $3) AND ($4 = '' OR h.tenant_id::text = $4)
		ORDER BY COALESCE(b.n,0), h.next_run_at LIMIT 64`, pools, pl.Site, e.TenantConcurrency, pl.TenantID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (queue, error) {
		var q queue
		return q, r.Scan(&q.TenantID, &q.Pool, &q.Lapsed)
	})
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

// expiredBatch bounds how many expired jobs one claim settles.
const expiredBatch = 50

// Expire fails jobs whose lease expired on their final attempt (bounded retries). Every job is
// settled in its own transaction: a job whose outcome handler fails is logged, set aside for a
// minute and tried again, and never stops other jobs or other tenants.
func (e *Engine) Expire(ctx context.Context) error {
	for range expiredBatch {
		var j *Job
		err := e.DB.System(ctx, func(tx pgx.Tx) error {
			var err error
			j, err = scanJob(tx.QueryRow(ctx, `UPDATE jobs SET status='failed', error_class='transient', error_code='lease_expired',
				error='lease expired on final attempt', finished_at=now()
				WHERE id = (SELECT id FROM jobs WHERE status='leased' AND lease_expires_at < now() AND attempt >= max_attempts
				  ORDER BY lease_expires_at LIMIT 1 FOR UPDATE SKIP LOCKED) RETURNING `+jobCols))
			if errors.Is(err, pgx.ErrNoRows) {
				j = nil
				return nil
			}
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `SELECT set_config('app.tenant_id', $1, true)`, j.TenantID); err != nil {
				return err
			}
			if off, err := e.calledOff(ctx, tx, j); err != nil || off {
				return err
			}
			if h := e.handler(j.Kind, j.Version); h.OnFailure != nil {
				if err := h.OnFailure(ctx, tx, j, ClassTransient, "lease expired on final attempt"); err != nil {
					return err
				}
			}
			return e.sagaProgress(ctx, tx, j, false, "lease expired on final attempt")
		})
		switch {
		case j == nil:
			return err
		case err == nil:
			metrics.JobsFinished.WithLabelValues(j.Kind, "failed").Inc()
			continue
		case ctx.Err() != nil:
			return ctx.Err()
		}
		slog.Error("could not settle an expired job; retrying in a minute", "job_id", j.ID, "kind", j.Kind, "tenant_id", j.TenantID, "err", err)
		if err := e.DB.System(ctx, func(tx pgx.Tx) error {
			// The worker that held the lease can no longer report: only a later Expire settles the job.
			_, uerr := tx.Exec(ctx, `UPDATE jobs SET lease_owner=NULL, lease_expires_at=now() + interval '1 minute', error=$2 WHERE id=$1 AND status='leased'`,
				j.ID, "outcome handler failed: "+err.Error())
			return uerr
		}); err != nil {
			return err
		}
	}
	return nil
}

// ErrLeaseLost means the worker no longer owns the job (it expired and was reclaimed).
var ErrLeaseLost = errors.New("lease lost")

// An attempt is one lease of a job. The same worker can hold an old and a new attempt at once:
// its first lease ran out, and it claimed the job again. So whoever speaks for a job says which
// attempt it is, and an old one is told that its lease is lost. Workers from before this rule do
// not say; they are matched by their name alone.
func attemptOf(attempt []int) int {
	if len(attempt) > 0 {
		return attempt[0]
	}
	return 0
}

// Heartbeat extends a lease held by workerID.
func (e *Engine) Heartbeat(ctx context.Context, jobID, workerID string, lease time.Duration, progress json.RawMessage, attempt ...int) error {
	if len(progress) == 0 || len(progress) > 4096 || !json.Valid(progress) {
		progress = nil
	}
	return e.DB.System(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE jobs SET lease_expires_at=now() + $3::interval, progress=COALESCE($4, progress)
			WHERE id=$1 AND status='leased' AND lease_owner=$2 AND ($5=0 OR attempt=$5)`, jobID, workerID, fmt.Sprintf("%d milliseconds", lease.Milliseconds()), progress, attemptOf(attempt))
		if err == nil && tag.RowsAffected() == 0 {
			return ErrLeaseLost
		}
		return err
	})
}

// LeasedJob returns the job if workerID currently holds its lease.
func (e *Engine) LeasedJob(ctx context.Context, jobID, workerID string, attempt ...int) (*Job, error) {
	var j *Job
	err := e.DB.System(ctx, func(tx pgx.Tx) error {
		var err error
		j, err = scanJob(tx.QueryRow(ctx, `SELECT `+jobCols+` FROM jobs WHERE id=$1 AND status='leased' AND lease_owner=$2 AND lease_expires_at > now() AND ($3=0 OR attempt=$3)`, jobID, workerID, attemptOf(attempt)))
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrLeaseLost
	}
	return j, err
}

// Complete records success and runs the kind's OnSuccess handler atomically.
func (e *Engine) Complete(ctx context.Context, jobID, workerID string, result json.RawMessage, attempt ...int) error {
	return e.DB.System(ctx, func(tx pgx.Tx) error {
		j, err := scanJob(tx.QueryRow(ctx, `UPDATE jobs SET status='succeeded', result=$3, finished_at=now(), lease_expires_at=NULL
			WHERE id=$1 AND status='leased' AND lease_owner=$2 AND ($4=0 OR attempt=$4) RETURNING `+jobCols, jobID, workerID, result, attemptOf(attempt)))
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
		if off, err := e.calledOff(ctx, tx, j); err != nil || off {
			return err // the result is kept with the job; nothing follows from it
		}
		if h := e.handler(j.Kind, j.Version); h.OnSuccess != nil {
			if err := h.OnSuccess(ctx, tx, j, result); err != nil {
				return err
			}
		}
		return e.sagaProgress(ctx, tx, j, true, "")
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
	return e.FailWith(ctx, jobID, workerID, Failure{Class: class, Msg: msg})
}

// Failure is a classified job failure reported by a worker.
type Failure struct {
	Class      string
	Code       string // normalized provider error code
	Msg        string
	RetryAfter time.Duration // minimum delay before a retry, e.g. from a rate limit
	Attempt    int           // the attempt that failed; 0 when the worker does not say
}

// FailWith records a classified failure. A retry waits for the larger of the backoff and
// RetryAfter (bounded by BackoffCap).
func (e *Engine) FailWith(ctx context.Context, jobID, workerID string, f Failure) error {
	class, msg := f.Class, strings.ReplaceAll(f.Msg, "\x00", "") // PostgreSQL stores no NUL
	if len(f.Code) > 32 {
		f.Code = f.Code[:32]
	}
	if class != ClassTransient && class != ClassPermanent && class != ClassBusiness {
		class = ClassPermanent
	}
	if len(msg) > 4000 {
		msg = clip.Text(msg, 4000)
	}
	return e.DB.System(ctx, func(tx pgx.Tx) error {
		j, err := scanJob(tx.QueryRow(ctx, `SELECT `+jobCols+` FROM jobs WHERE id=$1 AND status='leased' AND lease_owner=$2 AND ($3=0 OR attempt=$3) FOR UPDATE`, jobID, workerID, f.Attempt))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrLeaseLost
		}
		if err != nil {
			return err
		}
		off, err := e.calledOff(ctx, tx, j)
		if err != nil {
			return err
		}
		if class == ClassTransient && j.Attempt < j.MaxAttempts && !off {
			delay := e.Backoff(j.Attempt)
			if f.RetryAfter > delay {
				delay = min(f.RetryAfter, e.BackoffCap)
			}
			_, err := tx.Exec(ctx, `UPDATE jobs SET status='queued', lease_owner=NULL, lease_expires_at=NULL, error_class=$2, error=$3,
				next_run_at=now() + $4::interval, error_code=NULLIF($5,'') WHERE id=$1`, jobID, class, msg, fmt.Sprintf("%d milliseconds", delay.Milliseconds()), f.Code)
			metrics.JobsFinished.WithLabelValues(j.Kind, "retry").Inc()
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE jobs SET status='failed', error_class=$2, error=$3, finished_at=now(), lease_expires_at=NULL, error_code=NULLIF($4,'') WHERE id=$1`, jobID, class, msg, f.Code); err != nil {
			return err
		}
		metrics.JobsFinished.WithLabelValues(j.Kind, "failed").Inc()
		if _, err := tx.Exec(ctx, `SELECT set_config('app.tenant_id', $1, true)`, j.TenantID); err != nil {
			return err
		}
		if off {
			return nil
		}
		if h := e.handler(j.Kind, j.Version); h.OnFailure != nil {
			if err := h.OnFailure(ctx, tx, j, class, msg); err != nil {
				return err
			}
		}
		return e.sagaProgress(ctx, tx, j, false, msg)
	})
}

// calledOff reports whether the job's run was cancelled while a worker had the job. Its outcome is
// recorded with the job, but the run's handlers must not act on it: they would try to move on a
// workflow that somebody stopped.
func (e *Engine) calledOff(ctx context.Context, tx pgx.Tx, j *Job) (bool, error) {
	if j.RunID == "" {
		return false, nil
	}
	var off bool
	err := tx.QueryRow(ctx, `SELECT status='cancelled' FROM workflow_runs WHERE id=$1`, j.RunID).Scan(&off)
	return off, err
}

// CancelRun cancels queued jobs of a run (cooperative: leased jobs finish their
// step, and its outcome is recorded without consequences).
func (e *Engine) CancelRun(ctx context.Context, tx pgx.Tx, runID string) error {
	if _, err := tx.Exec(ctx, `UPDATE jobs SET status='cancelled', finished_at=now() WHERE run_id=$1 AND status='queued'`, runID); err != nil {
		return err
	}
	return e.FinishRun(ctx, tx, runID, "cancelled", "")
}

// ListRuns lists runs for the tenant in tx (RLS-scoped).
func (e *Engine) ListRuns(ctx context.Context, tx pgx.Tx, before string, limit int) ([]Run, error) {
	rows, err := tx.Query(ctx, `SELECT id,kind,definition_version,subject,status,correlation_id,started_by,created_at,finished_at,error
		FROM workflow_runs WHERE $2='' OR (created_at,id) < (SELECT created_at,id FROM workflow_runs WHERE id=nullif($2,'')::uuid)
		ORDER BY created_at DESC, id DESC LIMIT $1`, limit, before)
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
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	x.Saga, err = e.SagaSteps(ctx, tx, id)
	return x, err
}
