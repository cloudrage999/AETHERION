package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/jobs"
	"github.com/aetherion/aetherion/internal/platform/httpx"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/internal/workflow"
)

const workerLease = 60 * time.Second

func workerID(r *http.Request) string { return r.Header.Get("X-Aether-Worker-ID") }

// jobAttempt is the attempt the worker speaks for, or 0 for a worker that does not say.
func jobAttempt(r *http.Request) int {
	n, _ := strconv.Atoi(r.Header.Get(jobs.AttemptHeader))
	return max(n, 0)
}

// placement is where the calling worker runs. Only a worker proven by its certificate can be an
// edge agent; a token-authenticated worker is always central, whatever id it presents (CAP-KRN-003).
func (s *Server) placement(r *http.Request) (workflow.Placement, error) {
	id, ok := r.Context().Value(certWorkerKey{}).(string)
	if !ok {
		return workflow.Placement{}, nil
	}
	t, site, err := s.Workload.Placement(r.Context(), id)
	return workflow.Placement{TenantID: t, Site: site}, err
}

// certWorkerKey carries the worker id proven by a client certificate.
type certWorkerKey struct{}

// protocolErr refuses a worker that this control plane cannot work with. Refusing at the claim keeps
// its jobs for a worker that fits, instead of failing them one by one.
func protocolErr(r *http.Request) error {
	v := 1
	if h := r.Header.Get(jobs.ProtocolHeader); h != "" {
		v, _ = strconv.Atoi(h)
	}
	switch {
	case v < jobs.MinWorkerProtocol:
		return httpx.Errorf(426, "worker_too_old", "this worker speaks protocol %d and the control plane needs at least %d; upgrade the worker", v, jobs.MinWorkerProtocol)
	case v > jobs.WorkerProtocol:
		return httpx.Errorf(426, "worker_too_new", "this worker speaks protocol %d and the control plane up to %d; upgrade the control plane first", v, jobs.WorkerProtocol)
	}
	return nil
}

func (s *Server) workerClaim(w http.ResponseWriter, r *http.Request) {
	if err := protocolErr(r); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	var in struct {
		Pools []string `json:"pools"`
		JobID string   `json:"job_id,omitempty"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if len(in.Pools) == 0 || len(in.Pools) > 16 {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid", "1-16 pools required"))
		return
	}
	at, err := s.placement(r)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	var job *workflow.Job
	if in.JobID != "" {
		// A dispatcher handed this worker one job (CAP-KRN-005); the same rules apply.
		if !ids.Valid(in.JobID) {
			httpx.Fail(w, r, httpx.Errorf(400, "invalid", "job_id is not an id"))
			return
		}
		job, err = s.Engine.ClaimJob(r.Context(), in.JobID, in.Pools, workerID(r), workerLease, at)
	} else {
		job, err = s.Engine.Claim(r.Context(), in.Pools, workerID(r), workerLease, at)
	}
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if job == nil {
		w.WriteHeader(204)
		return
	}
	httpx.JSON(w, 200, map[string]any{"job": job, "lease_seconds": int(workerLease.Seconds())})
}

func (s *Server) leaseErr(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, workflow.ErrLeaseLost) {
		httpx.Fail(w, r, httpx.Errorf(409, "lease_lost", "job lease is no longer held by this worker"))
		return
	}
	httpx.Fail(w, r, err)
}

func (s *Server) workerHeartbeat(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Progress json.RawMessage `json:"progress"`
	}
	_ = httpx.Decode(r, &body)
	if err := s.Engine.Heartbeat(r.Context(), r.PathValue("id"), workerID(r), workerLease, body.Progress, jobAttempt(r)); err != nil {
		s.leaseErr(w, r, err)
		return
	}
	w.WriteHeader(204)
}

// workerCredentials brokers the connection secret for exactly the job the worker holds.
func (s *Server) workerCredentials(w http.ResponseWriter, r *http.Request) {
	job, err := s.Engine.LeasedJob(r.Context(), r.PathValue("id"), workerID(r), jobAttempt(r))
	if err != nil {
		s.leaseErr(w, r, err)
		return
	}
	var req struct {
		Role string `json:"role"`
	}
	_ = httpx.Decode(r, &req)
	if req.Role == "workspace" {
		s.workspaceToken(w, r, job)
		return
	}
	if req.Role == "agent_run" {
		s.agentRunCredentials(w, r, job)
		return
	}
	if req.Role == "reissue" {
		s.reissueCredential(w, r, job)
		return
	}
	// A role names the job input field that holds the connection: "" is the job's connection,
	// "target" a transfer or migration target, "loki" and "prometheus" a correlation's sources,
	// "builder" the build host of a sandboxed build, "tracker" the experiment tracker of a training.
	field := map[string]string{"": "connection", "target": "target", "loki": "loki", "prometheus": "prometheus", "builder": "builder", "tracker": "tracker"}[req.Role]
	if field == "" {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid", "unknown credential role"))
		return
	}
	var fields map[string]json.RawMessage
	var in struct{ Connection jobs.ConnectionRef }
	if err := json.Unmarshal(job.Input, &fields); err == nil && fields[field] != nil {
		_ = json.Unmarshal(fields[field], &in.Connection)
	}
	if err := json.Unmarshal(job.Input, &struct{}{}); err != nil || in.Connection.ID == "" {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid", "job has no connection"))
		return
	}
	// Re-read the reference from the connection row so a tampered job input cannot redirect it.
	// A connection that is only being tested has no row, or an edit that the row does not have
	// yet; its reference was checked when the test was requested, and Resolve checks it again.
	ref := in.Connection.SecretRef
	at, err := s.placement(r)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	var site *string
	if err := s.DB.InTenant(r.Context(), job.TenantID, func(tx pgx.Tx) error {
		stored := ref
		err := tx.QueryRow(r.Context(), `SELECT secret_ref, site FROM connections WHERE id=$1 AND tenant_id=$2`, in.Connection.ID, job.TenantID).Scan(&stored, &site)
		if job.Kind == jobs.KindConnectionTest {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			return err
		}
		ref = stored
		return err
	}); err != nil {
		httpx.Fail(w, r, missing(err, httpx.ErrNotFound))
		return
	}
	// A connection that belongs to a site hands its credential to that site's agents only. The job
	// was placed by its connections when it was queued; this also covers one that moved since.
	if site != nil && (at.TenantID != job.TenantID || at.Site != *site) {
		httpx.Fail(w, r, httpx.Errorf(424, "credential_unavailable", "this connection belongs to site %q and its credential is given only to an agent there; run the job again", *site))
		return
	}
	secret, err := s.Secrets.Resolve(r.Context(), job.TenantID, ref)
	if err != nil {
		if httpx.Unavailable(err) { // the worker tries a 503 again and gives up on a 424
			httpx.Fail(w, r, err)
			return
		}
		httpx.Fail(w, r, httpx.Errorf(424, "credential_unavailable", "%v", err))
		return
	}
	_ = s.DB.InTenant(r.Context(), job.TenantID, func(tx pgx.Tx) error {
		_, err := audit.Append(r.Context(), tx, job.TenantID, job.CellID, audit.Entry{Actor: "worker:" + workerID(r), ActorKind: "worker",
			Action: "credential.issued", Target: "connection:" + in.Connection.ID, Outcome: "success",
			Payload: map[string]any{"job_id": job.ID, "job_kind": job.Kind, "role": req.Role, "has_secret": secret != ""}})
		return err
	})
	w.Header().Set("Cache-Control", "no-store")
	httpx.JSON(w, 200, map[string]any{"secret": secret})
}

func (s *Server) workerComplete(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 32<<20))
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	var in struct {
		Result json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal(body, &in); err != nil || len(in.Result) == 0 {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid", "result required"))
		return
	}
	if err := s.Engine.Complete(r.Context(), r.PathValue("id"), workerID(r), httpx.DropNUL(in.Result), jobAttempt(r)); err != nil {
		s.leaseErr(w, r, err)
		return
	}
	w.WriteHeader(204)
}

func (s *Server) workerFail(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Class        string `json:"class"`
		Code         string `json:"code"`
		Message      string `json:"message"`
		RetryAfterMS int64  `json:"retry_after_ms"`
	}
	if body, err := io.ReadAll(io.LimitReader(r.Body, httpx.MaxBodyBytes)); err != nil || json.Unmarshal(httpx.DropNUL(body), &in) != nil {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid_body", "class, code and message of the failure required"))
		return
	}
	f := workflow.Failure{Class: in.Class, Code: in.Code, Msg: in.Message, RetryAfter: time.Duration(min(max(in.RetryAfterMS, 0), 3_600_000)) * time.Millisecond, Attempt: jobAttempt(r)}
	if err := s.Engine.FailWith(r.Context(), r.PathValue("id"), workerID(r), f); err != nil {
		s.leaseErr(w, r, err)
		return
	}
	w.WriteHeader(204)
}

// workspaceToken brokers a developer workspace's access token to the worker running one of
// its jobs (CAP-DEV-007): the token is never in the job's input or result.
func (s *Server) workspaceToken(w http.ResponseWriter, r *http.Request, job *workflow.Job) {
	if job.Kind != jobs.KindWorkspace {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid", "job has no workspace"))
		return
	}
	tok, wsID, err := s.Workspaces.BrokerToken(r.Context(), job.TenantID, job.Input)
	if err != nil {
		httpx.Fail(w, r, httpx.Errorf(424, "credential_unavailable", "%v", err))
		return
	}
	_ = s.DB.InTenant(r.Context(), job.TenantID, func(tx pgx.Tx) error {
		_, err := audit.Append(r.Context(), tx, job.TenantID, job.CellID, audit.Entry{Actor: "worker:" + workerID(r), ActorKind: "worker",
			Action: "credential.issued", Target: "workspace:" + wsID, Outcome: "success", Payload: map[string]any{"job_id": job.ID, "job_kind": job.Kind, "role": "workspace"}})
		return err
	})
	w.Header().Set("Cache-Control", "no-store")
	httpx.JSON(w, 200, map[string]any{"secret": tok})
}

// agentRunCredentials brokers a sandboxed agent run's token and granted secrets to the
// worker running it (CAP-AIF-009).
func (s *Server) agentRunCredentials(w http.ResponseWriter, r *http.Request, job *workflow.Job) {
	if job.Kind != jobs.KindAgentRun {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid", "job has no agent run"))
		return
	}
	tok, vals, err := s.AgentRuns.Broker(r.Context(), job.TenantID, job.CellID, workerID(r), job.Input)
	if err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpx.JSON(w, 200, map[string]any{"secret": tok, "secrets": vals})
}

// workerRunnable lists job ids a claim would lease now, for an external dispatcher
// (CAP-KRN-005). Only ids and attempts leave the control plane; inputs stay until a claim.
func (s *Server) workerRunnable(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Pools []string `json:"pools"`
		Limit int      `json:"limit"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if len(in.Pools) == 0 || len(in.Pools) > 16 {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid", "1-16 pools required"))
		return
	}
	if in.Limit <= 0 || in.Limit > 500 {
		in.Limit = 100
	}
	at, err := s.placement(r)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	out, err := s.Engine.Runnable(r.Context(), in.Pools, in.Limit, at)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if out == nil {
		out = []workflow.RunnableJob{}
	}
	httpx.JSON(w, 200, map[string]any{"items": out})
}
