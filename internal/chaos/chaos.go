// Package chaos runs fault-injection experiments for the resilience lab (CAP-NEX-029).
//
// An experiment is isolated, authorized and bounded:
//   - isolated: it never targets the production environment, and the provider refuses any
//     target that has not opted in (the io.aetherion.chaos=allowed label);
//   - authorized: a second person with an approver, admin or owner role approves it before it
//     runs, and never the person who requested it;
//   - bounded: one fault, at most 10 minutes, on one target, run by a worker that probes the
//     service throughout and aborts automatically after a number of consecutive failed probes.
//
// The fault is always reverted, and the run reports whether the service recovered and how long it
// took. Each run is saved as evidence.
package chaos

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/discovery"
	"github.com/aetherion/aetherion/internal/evidence"
	"github.com/aetherion/aetherion/internal/jobs"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/internal/providers"
	"github.com/aetherion/aetherion/internal/workflow"
	"github.com/aetherion/aetherion/pkg/provider"
)

// Error is a typed failure with an HTTP status.
type Error struct {
	Code int
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

func bad(f string, a ...any) error { return &Error{400, fmt.Sprintf(f, a...)} }

// Service wires experiments.
type Service struct {
	DB        *db.DB
	Engine    *workflow.Engine
	Discovery *discovery.Service
	Registry  *providers.Registry
	Evidence  *evidence.Service
}

// Register installs the job handlers.
func (s *Service) Register() {
	s.Engine.Register(jobs.KindFaultExperiment, workflow.Handler{OnSuccess: s.onSuccess, OnFailure: s.onFailure})
}

// Input defines an experiment.
type Input struct {
	Name               string         `json:"name"`
	Hypothesis         string         `json:"hypothesis"`
	Environment        string         `json:"environment"`
	ConnectionID       string         `json:"connection_id"`
	Fault              provider.Fault `json:"fault"`
	DurationS          int            `json:"duration_s"`
	Probe              jobs.Probe     `json:"probe"`
	IntervalMS         int            `json:"interval_ms"`
	AbortAfterFailures int            `json:"abort_after_failures"`
	RecoveryTimeoutS   int            `json:"recovery_timeout_s"`
}

// Experiment is one experiment and its outcome.
type Experiment struct {
	ID          string          `json:"id"`
	Name        string          `json:"name"`
	Hypothesis  string          `json:"hypothesis"`
	Environment string          `json:"environment"`
	Definition  json.RawMessage `json:"definition"`
	Status      string          `json:"status"` // pending_approval | running | completed | aborted | failed | rejected
	Result      json.RawMessage `json:"result,omitempty"`
	Error       *string         `json:"error,omitempty"`
	RequestedBy string          `json:"requested_by"`
	ApprovedBy  *string         `json:"approved_by,omitempty"`
	EvidenceID  *string         `json:"evidence_id,omitempty"`
	CreatedAt   time.Time       `json:"created_at"`
	FinishedAt  *time.Time      `json:"finished_at,omitempty"`
}

var (
	nameRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	targetRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	envs     = []string{"development", "test", "staging", "dr", "preview", "sandbox", "performance"}
	kinds    = []string{"pause", "stop", "disconnect"}
)

// Create validates and stores an experiment waiting for approval.
func (s *Service) Create(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, userID string, in Input) (*Experiment, error) {
	if userID == "" {
		return nil, bad("experiments are requested by a signed-in person")
	}
	if !nameRe.MatchString(in.Name) {
		return nil, bad("name must be lowercase letters, digits, - or _")
	}
	if len(in.Hypothesis) > 2000 {
		return nil, bad("hypothesis is longer than 2000 characters")
	}
	if in.Environment == "" {
		in.Environment = "test"
	}
	if in.Environment == "production" {
		return nil, bad("fault injection is isolated from production: choose a test, staging, DR or other non-production environment")
	}
	if !slices.Contains(envs, in.Environment) {
		return nil, bad("unknown environment %s", in.Environment)
	}
	if !slices.Contains(kinds, in.Fault.Kind) {
		return nil, bad("fault.kind must be pause, stop or disconnect")
	}
	if !targetRe.MatchString(in.Fault.Target) {
		return nil, bad("fault.target must name one container (Docker) or namespace.deployment (Kubernetes with Chaos Mesh)")
	}
	if in.Fault.Kind == "disconnect" && !targetRe.MatchString(in.Fault.Network) {
		return nil, bad("fault.network is required for disconnect")
	}
	if in.Fault.Kind != "disconnect" {
		in.Fault.Network = ""
	}
	if in.DurationS < 1 || in.DurationS > 600 {
		return nil, bad("duration_s must be 1-600")
	}
	u, err := url.Parse(in.Probe.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, bad("probe.url must be an http or https URL")
	}
	in.Probe.Name, in.Probe.Samples, in.Probe.MinTLSDays = "steady-state", 1, 0
	if in.Probe.Method != "" && in.Probe.Method != "GET" && in.Probe.Method != "HEAD" {
		return nil, bad("probe.method must be GET or HEAD")
	}
	def := func(v *int, d, lo, hi int, name string) error {
		if *v == 0 {
			*v = d
		}
		if *v < lo || *v > hi {
			return bad("%s must be %d-%d", name, lo, hi)
		}
		return nil
	}
	for _, e := range []error{def(&in.IntervalMS, 1000, 200, 10000, "interval_ms"), def(&in.AbortAfterFailures, 3, 1, 100, "abort_after_failures"),
		def(&in.RecoveryTimeoutS, 60, 1, 600, "recovery_timeout_s")} {
		if e != nil {
			return nil, e
		}
	}
	c, err := s.Discovery.Get(ctx, tx, in.ConnectionID)
	if err != nil {
		return nil, bad("connection not found")
	}
	if c.Status == "retired" {
		return nil, discovery.ErrRetired
	}
	if p, ok := s.Registry.Get(c.Provider); !ok {
		return nil, bad("provider %s is not installed", c.Provider)
	} else if _, ok := p.(provider.FaultInjector); !ok {
		return nil, bad("provider %s cannot inject faults", c.Provider)
	}
	id := ids.New()
	def2, _ := json.Marshal(in)
	if _, err := tx.Exec(ctx, `INSERT INTO fault_experiments(id,tenant_id,cell_id,name,hypothesis,environment,connection_id,definition,status,requested_by,requester_id)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'pending_approval',$9,$10)`, id, tenantID, cellID, in.Name, in.Hypothesis, in.Environment, in.ConnectionID, def2, actor, userID); err != nil {
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "fault_experiment.requested", Target: "fault_experiment:" + id,
		Outcome: "success", Payload: map[string]any{"name": in.Name, "fault": in.Fault, "duration_s": in.DurationS, "environment": in.Environment}}); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, id)
}

var approverRoles = []string{"approver", "admin", "owner"}

// Decide approves (and starts) or rejects an experiment. The requester cannot decide their own.
func (s *Service) Decide(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, userID, role, id string, approve bool, comment string) (*Experiment, error) {
	var status, requester string
	var defRaw []byte
	var connID string
	err := tx.QueryRow(ctx, `SELECT status, requester_id::text, definition, connection_id::text FROM fault_experiments WHERE id=$1 FOR UPDATE`, id).Scan(&status, &requester, &defRaw, &connID)
	if errors.Is(err, pgx.ErrNoRows) || !ids.Valid(id) {
		return nil, &Error{404, "experiment not found"}
	}
	if err != nil {
		return nil, err
	}
	if status != "pending_approval" {
		return nil, &Error{409, "the experiment is " + status}
	}
	if userID == "" || userID == requester {
		return nil, &Error{403, "a second person must decide: the requester cannot approve or reject their own experiment"}
	}
	if !slices.Contains(approverRoles, role) {
		return nil, &Error{403, "role " + role + " cannot approve experiments (approver, admin or owner)"}
	}
	verb := "rejected"
	if approve {
		verb = "approved"
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "fault_experiment." + verb, Target: "fault_experiment:" + id,
		Outcome: "success", Payload: map[string]any{"comment": comment}}); err != nil {
		return nil, err
	}
	if !approve {
		_, err := tx.Exec(ctx, `UPDATE fault_experiments SET status='rejected', approved_by=$2, finished_at=now() WHERE id=$1`, id, actor)
		if err != nil {
			return nil, err
		}
		return s.Get(ctx, tx, id)
	}
	var in Input
	if err := json.Unmarshal(defRaw, &in); err != nil {
		return nil, err
	}
	c, err := s.Discovery.Get(ctx, tx, connID)
	if err != nil {
		return nil, bad("connection not found")
	}
	runID, err := s.Engine.StartRun(ctx, tx, tenantID, cellID, "fault_experiment", "fault_experiment:"+id, id, actor)
	if err != nil {
		return nil, err
	}
	if _, err := s.Engine.Enqueue(ctx, tx, workflow.Spec{TenantID: tenantID, CellID: cellID, RunID: runID, Pool: jobs.PoolChanges, Kind: jobs.KindFaultExperiment,
		Key: "fault_experiment:" + id, MaxAttempts: 1, Input: jobs.FaultInput{ExperimentID: id, Target: c.Ref(), Fault: in.Fault, DurationS: in.DurationS,
			Probe: in.Probe, IntervalMS: in.IntervalMS, AbortAfter: in.AbortAfterFailures, RecoveryTimeoutS: in.RecoveryTimeoutS}}); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE fault_experiments SET status='running', approved_by=$2, run_id=$3 WHERE id=$1`, id, actor, runID); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, id)
}

const cols = `id,name,hypothesis,environment,definition,status,result,error,requested_by,approved_by,evidence_id::text,created_at,finished_at`

func scan(r pgx.Row) (*Experiment, error) {
	e := &Experiment{}
	var def, res []byte
	err := r.Scan(&e.ID, &e.Name, &e.Hypothesis, &e.Environment, &def, &e.Status, &res, &e.Error, &e.RequestedBy, &e.ApprovedBy, &e.EvidenceID, &e.CreatedAt, &e.FinishedAt)
	e.Definition, e.Result = def, res
	return e, err
}

// Get returns one experiment.
func (s *Service) Get(ctx context.Context, tx pgx.Tx, id string) (*Experiment, error) {
	if !ids.Valid(id) {
		return nil, &Error{404, "experiment not found"}
	}
	e, err := scan(tx.QueryRow(ctx, `SELECT `+cols+` FROM fault_experiments WHERE id=$1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, &Error{404, "experiment not found"}
	}
	return e, err
}

// List returns recent experiments without their probe samples.
func (s *Service) List(ctx context.Context, tx pgx.Tx, before string) ([]Experiment, error) {
	rows, err := tx.Query(ctx, `SELECT `+cols+` FROM fault_experiments WHERE ($1='' OR (created_at,id) < (SELECT created_at,id FROM fault_experiments WHERE id=nullif($1,'')::uuid)) ORDER BY created_at DESC, id DESC LIMIT 100`, before)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Experiment, error) {
		e, err := scan(r)
		e.Result = nil
		return *e, err
	})
	if out == nil {
		out = []Experiment{}
	}
	return out, err
}

func (s *Service) onSuccess(ctx context.Context, tx pgx.Tx, job *workflow.Job, raw json.RawMessage) error {
	var in jobs.FaultInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return err
	}
	var r jobs.FaultResult
	if err := json.Unmarshal(raw, &r); err != nil {
		return err
	}
	status, msg := "completed", ""
	switch {
	case r.Injected && !r.Reverted:
		status, msg = "failed", "the fault could not be reverted: "+r.RevertError+"; restore the target by hand"
	case r.Injected && !r.Recovered:
		status, msg = "failed", fmt.Sprintf("the fault was reverted but the probe did not pass within %d s", in.RecoveryTimeoutS)
	case r.Aborted:
		status, msg = "aborted", r.AbortReason
	}
	summary := map[string]any{"status": status, "fault": in.Fault, "injected": r.Injected, "aborted": r.Aborted, "abort_reason": r.AbortReason, "fault_ms": r.FaultMS,
		"failed_during_fault": r.FailedDuringFault, "reverted": r.Reverted, "recovered": r.Recovered, "recovery_ms": r.RecoveryMS}
	item, err := evidence.NewItem("samples", r.Samples)
	if err != nil {
		return err
	}
	rec, err := s.Evidence.Save(ctx, tx, job.TenantID, job.CellID, &evidence.Bundle{Subject: "fault_experiment:" + in.ExperimentID, Kind: "fault_experiment",
		CreatedAt: time.Now().UTC(), Items: []evidence.BundleItem{item}, Summary: summary})
	if err != nil {
		return err
	}
	var em *string
	if msg != "" {
		em = &msg
	}
	if _, err := tx.Exec(ctx, `UPDATE fault_experiments SET status=$2, result=$3, error=$4, evidence_id=$5, finished_at=now() WHERE id=$1 AND status='running'`,
		in.ExperimentID, status, raw, em, rec.ID); err != nil {
		return err
	}
	outcome := "success"
	if status == "failed" {
		outcome = "failure"
	}
	if _, err := audit.Append(ctx, tx, job.TenantID, job.CellID, audit.Entry{Actor: "system", ActorKind: "system", Action: "fault_experiment." + status,
		Target: "fault_experiment:" + in.ExperimentID, Outcome: outcome, Payload: summary}); err != nil {
		return err
	}
	runStatus := "succeeded" // the experiment ran as designed, including an automatic abort
	if status == "failed" {
		runStatus = "failed"
	}
	return s.Engine.FinishRun(ctx, tx, job.RunID, runStatus, msg)
}

func (s *Service) onFailure(ctx context.Context, tx pgx.Tx, job *workflow.Job, class, msg string) error {
	var in jobs.FaultInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE fault_experiments SET status='failed', error=$2, finished_at=now() WHERE id=$1 AND status='running'`, in.ExperimentID, msg); err != nil {
		return err
	}
	return s.Engine.FinishRun(ctx, tx, job.RunID, "failed", msg)
}
