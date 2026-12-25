package worker

// Temporal adapter (CAP-KRN-005). For large installations, job dispatch can run through a
// Temporal cluster instead of every worker polling the control plane:
//
//   - a dispatcher asks the control plane which jobs are runnable (ids and attempts only)
//     and starts one Temporal workflow per job attempt, with the workflow id
//     aeth-job-<job id>-<attempt>, so a job attempt is dispatched at most once however many
//     dispatchers run;
//   - Temporal workers run the workflow's single activity, which claims that job by id from
//     the control plane under its own worker identity and runs it exactly as the polling
//     worker does (same lease, heartbeats, credentials broker and result reporting).
//
// The control plane stays the system of record: queues, leases, retries, backoff, tenant
// concurrency caps, placement and dead letters are still decided by the workflow engine in
// PostgreSQL. Temporal histories carry job ids only, never inputs, results or credentials.

import (
	"context"
	"errors"
	"fmt"
	"time"

	enumspb "go.temporal.io/api/enums/v1"
	"go.temporal.io/api/serviceerror"
	"go.temporal.io/sdk/activity"
	"go.temporal.io/sdk/client"
	tlog "go.temporal.io/sdk/log"
	"go.temporal.io/sdk/temporal"
	tworker "go.temporal.io/sdk/worker"
	tworkflow "go.temporal.io/sdk/workflow"

	"github.com/aetherion/aetherion/internal/jobs"
)

// TemporalConfig configures the Temporal adapter.
type TemporalConfig struct {
	HostPort  string
	Namespace string
	TaskQueue string
	Dispatch  bool          // also run a dispatcher in this process
	Interval  time.Duration // dispatcher poll interval
}

const (
	temporalWorkflow = "aetherion.job"
	temporalActivity = "aetherion.run_job"
)

// JobTask is the only data a Temporal history holds about a job.
type JobTask struct {
	JobID   string   `json:"job_id"`
	Attempt int      `json:"attempt"`
	Pools   []string `json:"pools"`
}

// JobOutcome is the activity's result.
type JobOutcome struct {
	Outcome string `json:"outcome"` // processed | not_runnable
	Kind    string `json:"kind,omitempty"`
}

// TemporalWorkflowID is the deduplicating workflow id of a job attempt.
func TemporalWorkflowID(jobID string, attempt int) string {
	return fmt.Sprintf("aeth-job-%s-%d", jobID, attempt)
}

// jobWorkflow runs one job attempt as a single activity. Claiming is idempotent: a retried
// activity whose job was already claimed gets not_runnable.
func jobWorkflow(timeout time.Duration) func(ctx tworkflow.Context, t JobTask) (JobOutcome, error) {
	return func(ctx tworkflow.Context, t JobTask) (JobOutcome, error) {
		ctx = tworkflow.WithActivityOptions(ctx, tworkflow.ActivityOptions{
			StartToCloseTimeout: timeout + time.Minute,
			HeartbeatTimeout:    time.Minute,
			RetryPolicy:         &temporal.RetryPolicy{InitialInterval: time.Second, MaximumAttempts: 5},
		})
		var out JobOutcome
		if err := tworkflow.ExecuteActivity(ctx, temporalActivity, t).Get(ctx, &out); err != nil {
			return out, err
		}
		if out.Outcome == "not_runnable" {
			// Fail the run so a later dispatch of the same attempt is allowed (the job may have
			// been held back by a tenant concurrency cap); a job leased elsewhere is simply no
			// longer listed as runnable.
			return out, temporal.NewNonRetryableApplicationError("job not runnable at claim time", "not_runnable", nil)
		}
		return out, nil
	}
}

// runJobActivity claims the job by id and processes it.
func (w *Worker) runJobActivity(ctx context.Context, t JobTask) (JobOutcome, error) {
	var claim struct {
		Job          jobs.Job `json:"job"`
		LeaseSeconds int      `json:"lease_seconds"`
	}
	if err := w.call(ctx, "/worker/v1/claim", map[string]any{"pools": t.Pools, "job_id": t.JobID}, &claim); err != nil {
		if errors.Is(err, errNoJob) {
			return JobOutcome{Outcome: "not_runnable"}, nil
		}
		return JobOutcome{}, err // transient: Temporal retries the claim
	}
	done := make(chan struct{})
	go func() { // keep the Temporal activity alive while the job runs
		tk := time.NewTicker(15 * time.Second)
		defer tk.Stop()
		for {
			select {
			case <-done:
				return
			case <-tk.C:
				activity.RecordHeartbeat(ctx, claim.Job.ID)
			}
		}
	}()
	w.process(ctx, &claim.Job, time.Duration(claim.LeaseSeconds)*time.Second)
	close(done)
	return JobOutcome{Outcome: "processed", Kind: claim.Job.Kind}, nil
}

// Dispatch starts a Temporal workflow for every runnable job once and reports how many it
// started.
func (w *Worker) Dispatch(ctx context.Context, c client.Client, cfg TemporalConfig) (int, error) {
	var list struct {
		Items []struct {
			ID      string `json:"id"`
			Attempt int    `json:"attempt"`
		} `json:"items"`
	}
	if err := w.call(ctx, "/worker/v1/runnable", map[string]any{"pools": w.Cfg.Pools, "limit": 200}, &list); err != nil {
		if errors.Is(err, errNoJob) {
			return 0, nil
		}
		return 0, err
	}
	n := 0
	for _, j := range list.Items {
		_, err := c.ExecuteWorkflow(ctx, client.StartWorkflowOptions{ID: TemporalWorkflowID(j.ID, j.Attempt), TaskQueue: cfg.TaskQueue,
			WorkflowIDReusePolicy:    enumspb.WORKFLOW_ID_REUSE_POLICY_ALLOW_DUPLICATE_FAILED_ONLY, // a running or completed attempt is never dispatched twice
			WorkflowIDConflictPolicy: enumspb.WORKFLOW_ID_CONFLICT_POLICY_FAIL,
			WorkflowExecutionTimeout: w.Cfg.JobTimeout + 10*time.Minute},
			temporalWorkflow, JobTask{JobID: j.ID, Attempt: j.Attempt, Pools: w.Cfg.Pools})
		var started *serviceerror.WorkflowExecutionAlreadyStarted
		switch {
		case err == nil:
			n++
		case errors.As(err, &started):
		default:
			return n, err
		}
	}
	return n, nil
}

// RunTemporal runs a Temporal worker (and, if configured, a dispatcher) until ctx ends.
func (w *Worker) RunTemporal(ctx context.Context, cfg TemporalConfig) error {
	if cfg.Namespace == "" {
		cfg.Namespace = "default"
	}
	if cfg.TaskQueue == "" {
		cfg.TaskQueue = "aetherion-jobs"
	}
	if cfg.Interval <= 0 {
		cfg.Interval = time.Second
	}
	c, err := client.Dial(client.Options{HostPort: cfg.HostPort, Namespace: cfg.Namespace, Logger: tlog.NewStructuredLogger(w.Log.With("component", "temporal"))})
	if err != nil {
		return fmt.Errorf("temporal: %w", err)
	}
	defer c.Close()
	tw := tworker.New(c, cfg.TaskQueue, tworker.Options{MaxConcurrentActivityExecutionSize: w.Cfg.Concurrency})
	tw.RegisterWorkflowWithOptions(jobWorkflow(w.Cfg.JobTimeout), tworkflow.RegisterOptions{Name: temporalWorkflow})
	tw.RegisterActivityWithOptions(w.runJobActivity, activity.RegisterOptions{Name: temporalActivity})
	if err := tw.Start(); err != nil {
		return fmt.Errorf("temporal worker: %w", err)
	}
	defer tw.Stop()
	if !cfg.Dispatch {
		<-ctx.Done()
		return nil
	}
	backoff := cfg.Interval
	for ctx.Err() == nil {
		if _, err := w.Dispatch(ctx, c, cfg); err != nil && ctx.Err() == nil {
			w.Log.Warn("temporal dispatch failed", "err", err)
			backoff = min(backoff*2, 30*time.Second)
		} else {
			backoff = cfg.Interval
		}
		select {
		case <-ctx.Done():
		case <-time.After(backoff):
		}
	}
	return nil
}
