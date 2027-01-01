// Package change implements the change pipeline (Blueprint ch.8, ADR-0011):
// intent → plan (execution plane) → impact + risk + policy → approval → execute (execution
// plane) → independent verification (execution plane) → evidence → graph refresh.
package change

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/discovery"
	"github.com/aetherion/aetherion/internal/events"
	"github.com/aetherion/aetherion/internal/evidence"
	"github.com/aetherion/aetherion/internal/inventory"
	"github.com/aetherion/aetherion/internal/jobs"
	"github.com/aetherion/aetherion/internal/nexus"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/internal/platform/metrics"
	"github.com/aetherion/aetherion/internal/providers"
	"github.com/aetherion/aetherion/internal/workflow"
	"github.com/aetherion/aetherion/pkg/provider"
)

// Statuses of a change request.
const (
	StatusPlanning           = "planning"
	StatusPolicyDenied       = "policy_denied"
	StatusAwaitingApproval   = "awaiting_approval"
	StatusApproved           = "approved"
	StatusRejected           = "rejected"
	StatusExecuting          = "executing"
	StatusExecuted           = "executed"
	StatusVerifying          = "verifying"
	StatusSucceeded          = "succeeded"
	StatusVerificationFailed = "verification_failed"
	StatusInconclusive       = "inconclusive"
	StatusFailed             = "failed"
	StatusCancelled          = "cancelled"
	StatusPartiallyApplied   = "partially_applied"
)

// Terminal reports whether status is final.
func Terminal(s string) bool {
	switch s {
	case StatusPolicyDenied, StatusRejected, StatusSucceeded, StatusVerificationFailed, StatusInconclusive, StatusFailed, StatusCancelled, StatusPartiallyApplied:
		return true
	}
	return false
}

// Change is a change request.
type Change struct {
	ID             string          `json:"id"`
	ProjectID      *string         `json:"project_id,omitempty"`
	ConnectionID   string          `json:"connection_id"`
	ConnectionName string          `json:"connection_name"`
	Provider       string          `json:"provider"`
	Simulated      bool            `json:"simulated"`
	Title          string          `json:"title"`
	Operation      string          `json:"operation"`
	Params         map[string]any  `json:"params"`
	Environment    string          `json:"environment"`
	TargetEntityID *string         `json:"target_entity_id,omitempty"`
	Status         string          `json:"status"`
	RiskLevel      *string         `json:"risk_level,omitempty"`
	Risk           json.RawMessage `json:"risk,omitempty"`
	Plan           json.RawMessage `json:"plan,omitempty"`
	Impact         json.RawMessage `json:"impact,omitempty"`
	Intelligence   json.RawMessage `json:"intelligence,omitempty"`
	Comparison     json.RawMessage `json:"comparison,omitempty"`
	Policy         json.RawMessage `json:"policy,omitempty"`
	Verification   json.RawMessage `json:"verification,omitempty"`
	Outcome        *string         `json:"outcome,omitempty"`
	RequestedBy    string          `json:"requested_by"`
	RequesterEmail string          `json:"requester_email"`
	RunID          *string         `json:"run_id,omitempty"`
	EvidenceID     *string         `json:"evidence_id,omitempty"`
	Origin         string          `json:"origin"`
	EnvironmentID  *string         `json:"environment_id,omitempty"`
	Undoes         *string         `json:"undoes,omitempty"` // the change that this one takes back
	// PlanDigest identifies the plan that approvals are given for and that execution is held to.
	PlanDigest    string     `json:"plan_digest,omitempty"`
	PlanExpiresAt *time.Time `json:"plan_expires_at,omitempty"` // approvals are accepted until then
	Replans       int        `json:"replans"`                   // times the plan went stale and was made again
	// Execution says what is known about the apply step: not_started, not_executed, running,
	// reported (the provider said it finished), failed, or unknown.
	Execution string `json:"execution"`
	// ScheduledFor is set while an approved change waits for a maintenance window.
	ScheduledFor *time.Time `json:"scheduled_for,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
	connDigest   string
	policyInput  *authz.ChangeInput
	Timeline     []Event    `json:"timeline,omitempty"`
	Approvals    []Approval `json:"approvals,omitempty"`
}

// Event is a status transition.
type Event struct {
	From  string    `json:"from"`
	To    string    `json:"to"`
	Actor string    `json:"actor"`
	Note  string    `json:"note"`
	At    time.Time `json:"at"`
}

// Approval is an approval decision.
type Approval struct {
	DecidedBy string    `json:"decided_by"`
	Email     string    `json:"email"`
	Decision  string    `json:"decision"`
	Comment   string    `json:"comment"`
	DecidedAt time.Time `json:"decided_at"`
	// PlanDigest is the plan this decision was about. InvalidatedAt is set when that plan went
	// stale: the decision stays on record and no longer counts.
	PlanDigest    string     `json:"plan_digest,omitempty"`
	InvalidatedAt *time.Time `json:"invalidated_at,omitempty"`
	// OnBehalfOf is the person a stand-in decided for.
	OnBehalfOf *string `json:"on_behalf_of,omitempty"`
	forUser    *string
}

// Service runs the pipeline.
type Service struct {
	DB        *db.DB
	Engine    *workflow.Engine
	Registry  *providers.Registry
	Evidence  *evidence.Service
	Discovery *discovery.Service
	Policy    authz.PolicyEngine
	// Custom, when set, layers organization-defined policies (Rego) on the built-in decision.
	// It may only tighten the decision.
	Custom CustomPolicies
	// OnTerminal hooks run in the same transaction after a change reaches a terminal status (and its
	// evidence is written),
	// so dependent orchestration (environments) advances atomically with the change.
	OnTerminal []func(ctx context.Context, tx pgx.Tx, tenantID, cellID, changeID, status string) error
	// PlanTTL is how long a plan may wait for approval (default DefaultPlanTTL).
	PlanTTL time.Duration
	// UnknownDelays are the waits before the first and the second verification of an apply step
	// whose outcome is unknown (default 10 s and 1 min): the step may still be finishing.
	UnknownDelays [2]time.Duration
}

// DefaultPlanTTL is how long a plan may wait for approval before it must be made again.
const DefaultPlanTTL = 72 * time.Hour

// MaxReplans bounds how often a change is planned again because its plan went stale.
const MaxReplans = 3

// maxDiscoveryWaits bounds how long an environment teardown waits for discovery (about a minute);
// after that it is decided on what the inventory knows, which at worst asks for approval.
const maxDiscoveryWaits = 60

// CustomPolicies applies organization-defined change policies.
type CustomPolicies interface {
	Apply(ctx context.Context, tx pgx.Tx, tenantID string, in authz.ChangeInput, d authz.ChangeDecision) authz.ChangeDecision
}

// EvaluatePolicy evaluates the built-in rules and then the organization's own policies.
func (s *Service) EvaluatePolicy(ctx context.Context, tx pgx.Tx, tenantID string, in authz.ChangeInput) authz.ChangeDecision {
	d := s.Policy.EvaluateChange(in)
	if s.Custom != nil {
		d = s.Custom.Apply(ctx, tx, tenantID, in, d)
	}
	return freeze(ctx, tx, tenantID, in.Environment, d)
}

// Register installs job handlers.
func (s *Service) Register() {
	s.Engine.Register(jobs.KindChangePlan, workflow.Handler{OnSuccess: s.onPlanned, OnFailure: s.onFailed("planning")})
	s.Engine.Register(jobs.KindChangeApply, workflow.Handler{OnSuccess: s.onApplied, OnFailure: s.onFailed("execution")})
	s.Engine.Register(jobs.KindChangeVerify, workflow.Handler{OnSuccess: s.onVerified, OnFailure: s.onVerifyError})
}

// Request is the create-change input.
type Request struct {
	ConnectionID   string         `json:"connection_id"`
	Operation      string         `json:"operation"`
	Params         map[string]any `json:"params"`
	Environment    string         `json:"environment"`
	Title          string         `json:"title"`
	ProjectID      string         `json:"project_id,omitempty"`
	IdempotencyKey string         `json:"-"`
	ActorKind      string         `json:"-"` // defaults to "user"; "system" for orchestrated changes
	Origin         string         `json:"-"` // user | environment_apply | environment_teardown | drift_remediation | failover
	EnvironmentID  string         `json:"-"`
	Undoes         string         `json:"-"`
}

// ErrInvalid wraps validation errors.
type ErrInvalid struct{ Msg string }

func (e *ErrInvalid) Error() string { return e.Msg }

// ErrConflict signals a state conflict.
type ErrConflict struct{ Msg string }

func (e *ErrConflict) Error() string { return e.Msg }

var environments = map[string]bool{"development": true, "test": true, "staging": true, "production": true, "dr": true, "preview": true, "sandbox": true, "performance": true}

const defaultEnvironment = "development"

// sameRequest reports whether r asks for what c already is, so a replayed Idempotency-Key may
// return c. A key reused for something else is a client error, not a replay.
func sameRequest(c *Change, r Request) bool {
	if r.Environment == "" {
		r.Environment = defaultEnvironment
	}
	if r.Params == nil {
		r.Params = map[string]any{}
	}
	a, _ := json.Marshal(c.Params)
	b, _ := json.Marshal(r.Params)
	return c.ConnectionID == r.ConnectionID && c.Operation == r.Operation && c.Environment == r.Environment && bytes.Equal(a, b)
}

// Create records the intent and schedules planning in the execution plane.
func (s *Service) Create(ctx context.Context, tx pgx.Tx, tenantID, cellID, userID, actor string, r Request, correlationID string) (*Change, bool, error) {
	if r.IdempotencyKey != "" {
		var id string
		if err := tx.QueryRow(ctx, `SELECT id FROM change_requests WHERE tenant_id=$1 AND idempotency_key=$2`, tenantID, r.IdempotencyKey).Scan(&id); err == nil {
			c, err := s.Get(ctx, tx, id)
			if err == nil && !sameRequest(c, r) {
				return nil, false, &ErrConflict{"this Idempotency-Key was already used for a different change request"}
			}
			return c, false, err
		}
	}
	if r.Environment == "" {
		r.Environment = defaultEnvironment
	}
	if !environments[r.Environment] {
		return nil, false, &ErrInvalid{"unknown environment " + r.Environment}
	}
	conn, err := s.Discovery.Get(ctx, tx, r.ConnectionID)
	if err != nil {
		return nil, false, &ErrInvalid{"connection not found"}
	}
	if conn.Status == "retired" {
		return nil, false, &ErrInvalid{"connection is retired"}
	}
	caps, ok := s.Registry.Describe(conn.Provider)
	if !ok {
		return nil, false, &ErrInvalid{"provider not installed: " + conn.Provider}
	}
	if _, ok := caps.Operation(r.Operation); !ok {
		return nil, false, &ErrInvalid{fmt.Sprintf("provider %s does not declare operation %q", conn.Provider, r.Operation)}
	}
	if r.Params == nil {
		r.Params = map[string]any{}
	}
	if pb, _ := json.Marshal(r.Params); len(pb) > 16<<10 {
		return nil, false, &ErrInvalid{"params too large"}
	}
	if r.Title == "" {
		r.Title = r.Operation
	}
	var project *string
	if r.ProjectID != "" {
		project = &r.ProjectID
	}
	var key *string
	if r.IdempotencyKey != "" {
		key = &r.IdempotencyKey
	}
	if r.Origin == "" {
		r.Origin = "user"
	}
	var envID *string
	if r.EnvironmentID != "" {
		envID = &r.EnvironmentID
	}
	id := ids.New()
	runID, err := s.Engine.StartRun(ctx, tx, tenantID, cellID, "change", "change:"+id, correlationID, actor)
	if err != nil {
		return nil, false, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO change_requests(id,tenant_id,cell_id,project_id,connection_id,title,operation,params,environment,status,requested_by,run_id,idempotency_key,origin,environment_id,undoes)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,'planning',$10,$11,$12,$13,$14,nullif($15,'')::uuid)`, id, tenantID, cellID, project, conn.ID, r.Title, r.Operation, r.Params, r.Environment, userID, runID, key, r.Origin, envID, r.Undoes); err != nil {
		return nil, false, err
	}
	if err := s.event(ctx, tx, tenantID, cellID, id, "", StatusPlanning, actor, "change requested"); err != nil {
		return nil, false, err
	}
	in := jobs.ChangeInput{ChangeID: id, Connection: conn.Ref(), Request: provider.ChangeRequest{Operation: r.Operation, Params: r.Params}}
	if _, err := s.Engine.Enqueue(ctx, tx, workflow.Spec{TenantID: tenantID, CellID: cellID, RunID: runID, Pool: jobs.PoolChanges,
		Kind: jobs.KindChangePlan, Key: "change:" + id + ":plan", Input: in, MaxAttempts: 3}); err != nil {
		return nil, false, err
	}
	actorKind := r.ActorKind
	if actorKind == "" {
		actorKind = "user"
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: actorKind, Action: "change.create", Target: "change:" + id,
		Outcome: "success", RequestID: correlationID, Payload: map[string]any{"operation": r.Operation, "environment": r.Environment, "connection_id": conn.ID, "params": r.Params}}); err != nil {
		return nil, false, err
	}
	if _, err := events.Publish(ctx, tx, tenantID, cellID, "change.created", correlationID, "", map[string]any{"change_id": id, "operation": r.Operation}); err != nil {
		return nil, false, err
	}
	c, err := s.Get(ctx, tx, id)
	return c, true, err
}

func (s *Service) event(ctx context.Context, tx pgx.Tx, tenantID, cellID, changeID, from, to, actor, note string) error {
	return appendLedger(ctx, tx, tenantID, cellID, changeID, from, to, actor, note)
}

// transition moves a change from one of allowed statuses to `to`, optimistically.
func (s *Service) transition(ctx context.Context, tx pgx.Tx, tenantID, cellID, id string, allowed []string, to, actor, note string) (string, error) {
	var from string
	err := tx.QueryRow(ctx, `UPDATE change_requests c SET status=$3, updated_at=now()
		FROM (SELECT status FROM change_requests WHERE id=$1 AND tenant_id=$2 FOR UPDATE) old
		WHERE c.id=$1 AND c.tenant_id=$2 AND c.status = ANY($4) RETURNING old.status`, id, tenantID, to, allowed).Scan(&from)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", &ErrConflict{fmt.Sprintf("change is not in a state that allows moving to %s", to)}
	}
	if err != nil {
		return "", err
	}
	if Terminal(to) {
		metrics.ChangesByOutcome.WithLabelValues(to).Inc()
	}
	if err := s.event(ctx, tx, tenantID, cellID, id, from, to, actor, note); err != nil {
		return "", err
	}
	if _, err = events.Publish(ctx, tx, tenantID, cellID, "change.status_changed", id, "", map[string]any{"change_id": id, "from": from, "to": to, "note": note}); err != nil {
		return "", err
	}
	return from, nil
}

func (s *Service) input(job *workflow.Job) (jobs.ChangeInput, error) {
	var in jobs.ChangeInput
	err := json.Unmarshal(job.Input, &in)
	return in, err
}

func (s *Service) onPlanned(ctx context.Context, tx pgx.Tx, job *workflow.Job, result json.RawMessage) error {
	in, err := s.input(job)
	if err != nil {
		return err
	}
	var plan provider.Plan
	if err := json.Unmarshal(result, &plan); err != nil {
		return err
	}
	return s.decideOnPlan(ctx, tx, job, in, plan)
}

// decideOnPlan analyses a plan (the first, or one made again because the previous went stale),
// evaluates policy and either denies, asks for approval or dispatches the change.
func (s *Service) decideOnPlan(ctx context.Context, tx pgx.Tx, job *workflow.Job, in jobs.ChangeInput, plan provider.Plan) error {
	in.PlanDigest = plan.Digest()
	var env, origin string
	if err := tx.QueryRow(ctx, `SELECT environment,origin FROM change_requests WHERE id=$1 AND tenant_id=$2`, in.ChangeID, job.TenantID).Scan(&env, &origin); err != nil {
		return err
	}
	if origin == "environment_teardown" && in.Waits < maxDiscoveryWaits {
		// Teardown runs right behind the changes it undoes. While discovery is still reading their
		// results, the inventory lists what is already gone or misses what was just made, and the
		// blast radius would be wrong. Plan again once it is done.
		var reading bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM jobs WHERE tenant_id=$1 AND kind=$2 AND status IN ('queued','leased') AND input->'connection'->>'id'=$3)`,
			job.TenantID, jobs.KindDiscovery, in.Connection.ID).Scan(&reading); err != nil {
			return err
		}
		if reading {
			in.Waits++
			in.PlanDigest = ""
			_, err := s.Engine.Enqueue(ctx, tx, workflow.Spec{TenantID: job.TenantID, CellID: job.CellID, RunID: job.RunID, Pool: jobs.PoolChanges,
				Kind: jobs.KindChangePlan, Key: fmt.Sprintf("change:%s:plan:wait:%d", in.ChangeID, in.Waits), Input: in, MaxAttempts: 3, Delay: time.Second})
			return err
		}
	}
	caps, _ := s.Registry.Describe(in.Connection.Provider)
	op, supported := caps.Operation(in.Request.Operation)
	plan.Warnings = append(plan.Warnings, provider.DeprecationWarnings(caps, op)...) // CAP-PRV-010

	var impact *nexus.Impact
	var targetID *string
	impactKnown := false
	if plan.TargetRef != "" {
		if e, err := inventory.FindByRef(ctx, tx, in.Connection.Provider, plan.TargetRef); err == nil {
			targetID = &e.ID
			if impact, err = nexus.BlastRadius(ctx, tx, e.ID, 6); err == nil {
				impactKnown = true
			}
		}
	}
	impactCount, restricted := 0, 0
	if impact != nil {
		impactCount = len(impact.Impacted)
		if len(impact.Impacted) > 200 {
			impact.Impacted = impact.Impacted[:200]
		}
		_ = tx.QueryRow(ctx, `SELECT count(*) FROM entities WHERE id = ANY($1) AND classification='restricted'`, impactIDs(impact)).Scan(&restricted)
	} else {
		impact = &nexus.Impact{Level: nexus.LevelUnknown, Impacted: []nexus.ImpactedEntity{}, Summary: map[string]int{}, ComputedAt: time.Now().UTC(),
			Assumptions: []string{"target not found in the resource graph"},
			Unknowns:    []nexus.Unknown{{Question: "What depends on the target?", ResolvedBy: "Run discovery on the connection before changing it."}}}
		if plan.Noop || (len(plan.Changes) > 0 && plan.Changes[0].Action == "create") {
			impact.Level = nexus.LevelDeterministic
			impact.Assumptions = []string{"the plan creates a new resource; nothing can depend on it yet"}
			impact.Unknowns = nil
			impactKnown = true
		}
	}
	risk := Assess(op, &plan, env, impactCount, impactKnown)
	if origin == "environment_teardown" && impact != nil && impactCount > 0 {
		// What the environment made itself is no reason to stop its teardown.
		n, err := s.outsideEnvironment(ctx, tx, in, impact)
		if err != nil {
			return err
		}
		impactCount = n
	}
	pin := authz.ChangeInput{Operation: in.Request.Operation, OperationSupported: supported && op.Support != provider.Unsupported,
		Destructive: op.Destructive, RiskLevel: risk.Level, Environment: env, PlanExact: plan.Exact, ImpactCount: impactCount,
		ImpactUnknown: !impactKnown, Simulated: caps.Simulated, RestrictedTargets: restricted, EnvironmentOwnedTeardown: origin == "environment_teardown"}
	decision := s.EvaluatePolicy(ctx, tx, job.TenantID, pin)

	// Customer-managed resources (management mode external, CAP-ENV-009) are operated by
	// someone else: AETHERION records them but never changes them.
	if targetID != nil {
		var mode, owner string
		if err := tx.QueryRow(ctx, `SELECT management_mode, coalesce(owner_ref,'') FROM entities WHERE id=$1`, *targetID).Scan(&mode, &owner); err == nil && mode == "external" {
			msg := "target is customer-managed (management mode external)"
			if owner != "" {
				msg += "; operated by " + owner
			}
			decision.Effect = authz.EffectDeny
			decision.Reasons = append(decision.Reasons, authz.Reason{Rule: "external_management", Effect: authz.EffectDeny, Message: msg})
		}
	}

	tid := ""
	if targetID != nil {
		tid = *targetID
	}
	// Read-only analyses run in a savepoint so a failed read cannot abort the transaction.
	var intel *nexus.Intelligence
	sp, err := tx.Begin(ctx)
	if err != nil {
		return err
	}
	intel = nexus.Analyze(ctx, sp, nexus.IntelInput{TenantID: job.TenantID, ConnectionID: in.Connection.ID, Provider: in.Connection.Provider, Op: op, Plan: plan,
		Params: in.Request.Params, Environment: env, TargetID: tid, Impact: impact, Restricted: restricted})
	if err := sp.Rollback(ctx); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE change_requests SET plan=$2, impact=$3, risk=$4, risk_level=$5, policy=$6, target_entity_id=$7, intelligence=$8,
		plan_digest=$9, connection_digest=$10, policy_input=$11, plan_expires_at=$12, execution='not_started', updated_at=now() WHERE id=$1`,
		in.ChangeID, plan, impact, risk, risk.Level, decision, targetID, intel, in.PlanDigest, connectionDigest(in.Connection), pin, time.Now().Add(s.planTTL())); err != nil {
		return err
	}
	if _, err := audit.Append(ctx, tx, job.TenantID, job.CellID, audit.Entry{Actor: "system", ActorKind: "system", Action: "change.policy_evaluated",
		Target: "change:" + in.ChangeID, Outcome: decision.Effect, Payload: map[string]any{"decision": decision, "risk": risk.Level}}); err != nil {
		return err
	}
	switch decision.Effect {
	case authz.EffectDeny:
		if _, err := s.transition(ctx, tx, job.TenantID, job.CellID, in.ChangeID, []string{StatusPlanning}, StatusPolicyDenied, "policy", reasonsText(decision)); err != nil {
			return err
		}
		return s.finish(ctx, tx, job, in.ChangeID, StatusPolicyDenied, nil)
	case authz.EffectRequireApproval:
		_, err := s.transition(ctx, tx, job.TenantID, job.CellID, in.ChangeID, []string{StatusPlanning}, StatusAwaitingApproval, "policy", reasonsText(decision))
		return err
	default:
		if _, err := s.transition(ctx, tx, job.TenantID, job.CellID, in.ChangeID, []string{StatusPlanning}, StatusApproved, "policy", "auto-approved: "+reasonsText(decision)); err != nil {
			return err
		}
		return s.start(ctx, tx, job.TenantID, job.CellID, in, "policy")
	}
}

func impactIDs(i *nexus.Impact) []string {
	out := make([]string, 0, len(i.Impacted))
	for _, e := range i.Impacted {
		out = append(out, e.ID)
	}
	return out
}

func reasonsText(d authz.ChangeDecision) string {
	s := ""
	for i, r := range d.Reasons {
		if i > 0 {
			s += "; "
		}
		s += r.Message
	}
	return s
}

// applyKey is the idempotency key of a change's apply job. A change is executed again only after
// a stale plan, when the previous apply job ran nothing.
func applyKey(changeID string, replans int) string {
	if replans == 0 {
		return "change:" + changeID + ":apply"
	}
	return fmt.Sprintf("change:%s:apply:%d", changeID, replans)
}

// connectionDigest identifies the system a plan was made against. The credential reference is left
// out, so rotating a secret does not make plans stale.
func connectionDigest(c jobs.ConnectionRef) string {
	b, _ := json.Marshal([]any{c.ID, c.Provider, c.Config})
	h := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(h[:])
}

func (s *Service) planTTL() time.Duration {
	if s.PlanTTL > 0 {
		return s.PlanTTL
	}
	return DefaultPlanTTL
}

func (s *Service) dispatchApply(ctx context.Context, tx pgx.Tx, tenantID, cellID string, in jobs.ChangeInput, actor string) error {
	var runID string
	var replans int
	if err := tx.QueryRow(ctx, `UPDATE change_requests SET execution='running' WHERE id=$1 RETURNING run_id, replans`, in.ChangeID).Scan(&runID, &replans); err != nil {
		return err
	}
	if _, err := s.transition(ctx, tx, tenantID, cellID, in.ChangeID, []string{StatusApproved}, StatusExecuting, actor, "dispatched to execution plane"); err != nil {
		return err
	}
	// Apply is not retried: after a step that may have run, the verifier decides what happened.
	_, err := s.Engine.Enqueue(ctx, tx, workflow.Spec{TenantID: tenantID, CellID: cellID, RunID: runID, Pool: jobs.PoolChanges,
		Kind: jobs.KindChangeApply, Key: applyKey(in.ChangeID, replans), Input: in, MaxAttempts: 1})
	return err
}

// goStale moves a change back to planning because its plan can no longer be used. Approvals of the
// old plan stay on record and stop counting. It fails the change after MaxReplans.
func (s *Service) goStale(ctx context.Context, tx pgx.Tx, tenantID, cellID, changeID, from, actor, why string) (replans int, err error) {
	if err := tx.QueryRow(ctx, `UPDATE change_requests SET replans=replans+1, execution=CASE WHEN status='executing' THEN 'not_executed' ELSE execution END
		WHERE id=$1 RETURNING replans`, changeID).Scan(&replans); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(ctx, `UPDATE approvals SET invalidated_at=now() WHERE change_id=$1 AND invalidated_at IS NULL`, changeID); err != nil {
		return 0, err
	}
	if replans > MaxReplans {
		return replans, nil
	}
	if _, err := s.transition(ctx, tx, tenantID, cellID, changeID, []string{from}, StatusPlanning, actor, why+"; planning again, earlier approvals no longer count"); err != nil {
		return 0, err
	}
	_, err = audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "system", Action: "change.plan_stale", Target: "change:" + changeID,
		Outcome: "success", Payload: map[string]any{"reason": why, "replans": replans}})
	return replans, err
}

// replan plans a change again whose plan can no longer be used, or ends it after MaxReplans.
func (s *Service) replan(ctx context.Context, tx pgx.Tx, tenantID, cellID string, c *Change, in jobs.ChangeInput, from, actor, why string) error {
	job := workflow.Job{TenantID: tenantID, CellID: cellID}
	if c.RunID != nil {
		job.RunID = *c.RunID
	}
	replans, err := s.goStale(ctx, tx, tenantID, cellID, c.ID, from, actor, why)
	if err != nil {
		return err
	}
	if replans > MaxReplans {
		note := fmt.Sprintf("%s, and the change was already planned again %d times; nothing was executed", why, MaxReplans)
		if _, err := tx.Exec(ctx, `UPDATE change_requests SET outcome='failed', verification=jsonb_build_object('error',$2::text,'stage','planning') WHERE id=$1`, c.ID, note); err != nil {
			return err
		}
		if _, err := s.transition(ctx, tx, tenantID, cellID, c.ID, []string{from}, StatusFailed, "system", note); err != nil {
			return err
		}
		return s.finish(ctx, tx, &job, c.ID, StatusFailed, nil)
	}
	in.PlanDigest = ""
	_, err = s.Engine.Enqueue(ctx, tx, workflow.Spec{TenantID: tenantID, CellID: cellID, RunID: job.RunID, Pool: jobs.PoolChanges,
		Kind: jobs.KindChangePlan, Key: fmt.Sprintf("change:%s:plan:%d", c.ID, replans), Input: in, MaxAttempts: 3})
	return err
}

// Approver is who decides, with the authority they have beyond their role for a while.
type Approver struct {
	UserID, Actor, Role string
	Also                []StandIn
}

// StandIn is the role a person decides with in place of their own. ForUser is who they stand in for,
// and empty for emergency access.
type StandIn struct{ Role, ForUser, ForEmail string }

// pick chooses the role a decision is taken with, their own first. A stand-in cannot decide on what
// the other person asked for, and together the two of them decide once.
func (a Approver) pick(d authz.ChangeDecision, c *Change) (role, onBehalfOf, why string) {
	for _, x := range c.Approvals {
		if x.InvalidatedAt == nil && x.forUser != nil && *x.forUser == a.UserID {
			return "", "", "separation_of_duties: " + x.Email + " already decided in your place"
		}
	}
	ok, why := authz.CanApprove(d, a.Role, a.UserID, c.RequestedBy)
	if ok {
		return a.Role, "", ""
	}
	if a.UserID == c.RequestedBy {
		return "", "", why
	}
	for _, x := range a.Also {
		ok, no := authz.CanApprove(d, x.Role, a.UserID, c.RequestedBy)
		if !ok {
			why = no
			continue
		}
		if x.ForUser != "" {
			if x.ForUser == c.RequestedBy {
				why = "separation_of_duties: " + x.ForEmail + " asked for this change, so nobody can approve it in their place"
				continue
			}
			decided := false
			for _, y := range c.Approvals {
				decided = decided || (y.InvalidatedAt == nil && (y.DecidedBy == x.ForUser || (y.forUser != nil && *y.forUser == x.ForUser)))
			}
			if decided {
				why = "separation_of_duties: " + x.ForEmail + " or a stand-in already decided on this change"
				continue
			}
		}
		return x.Role, x.ForUser, ""
	}
	return "", "", why
}

// staleBeforeApproval says why the plan a change is waiting on can no longer be approved ("" when
// it can): it expired, or the connection it was made against was edited.
func (s *Service) staleBeforeApproval(c *Change, conn *discovery.Connection) string {
	if c.PlanExpiresAt != nil && time.Now().After(*c.PlanExpiresAt) {
		return "the plan waited too long for approval and expired"
	}
	if c.connDigest != "" && c.connDigest != connectionDigest(conn.Ref()) {
		return "the connection was edited after the plan was made"
	}
	return ""
}

// Decide records an approval or rejection with separation of duties. An approval is given for the
// plan on record: if that plan can no longer be used, the approval is not recorded and the change
// is planned again.
func (s *Service) Decide(ctx context.Context, tx pgx.Tx, tenantID, cellID, changeID string, by Approver, decision, comment, requestID string) (*Change, error) {
	actor := by.Actor
	// Decisions on one change are taken one at a time, so two last approvals cannot miss each other.
	if err := tx.QueryRow(ctx, `SELECT id FROM change_requests WHERE id=$1 AND tenant_id=$2 FOR UPDATE`, changeID, tenantID).Scan(new(string)); err != nil {
		return nil, db.NotFound(err)
	}
	c, err := s.Get(ctx, tx, changeID)
	if err != nil {
		return nil, err
	}
	if c.Status != StatusAwaitingApproval {
		return nil, &ErrConflict{"change is not awaiting approval (status " + c.Status + ")"}
	}
	var job workflow.Job
	job.TenantID, job.CellID = tenantID, cellID
	if c.RunID != nil {
		job.RunID = *c.RunID
	}
	conn, err := s.Discovery.Get(ctx, tx, c.ConnectionID)
	if err != nil {
		return nil, err
	}
	var pd authz.ChangeDecision
	_ = json.Unmarshal(c.Policy, &pd)
	frozenNow := false
	if decision == "approve" && c.policyInput != nil {
		// Policy may have been tightened since the plan was made.
		now := s.EvaluatePolicy(ctx, tx, tenantID, *c.policyInput)
		frozenNow = frozen(now)
		switch now.Effect {
		case authz.EffectDeny:
			if _, err := tx.Exec(ctx, `UPDATE change_requests SET policy=$2 WHERE id=$1`, changeID, now); err != nil {
				return nil, err
			}
			if _, err := s.transition(ctx, tx, tenantID, cellID, changeID, []string{StatusAwaitingApproval}, StatusPolicyDenied, "policy",
				"denied by policy at approval: "+reasonsText(now)); err != nil {
				return nil, err
			}
			if err := s.finish(ctx, tx, &job, changeID, StatusPolicyDenied, nil); err != nil {
				return nil, err
			}
			return s.Get(ctx, tx, changeID)
		case authz.EffectRequireApproval:
			now.MinApprovals = max(now.MinApprovals, pd.MinApprovals)
			pd = now
			if _, err := tx.Exec(ctx, `UPDATE change_requests SET policy=$2 WHERE id=$1`, changeID, now); err != nil {
				return nil, err
			}
		default:
			if frozen(pd) { // only the freeze, now over, asked for a senior
				pd.RequiredRoles = []string{"approver", "admin", "owner"}
			}
		}
	}
	approverRole, onBehalfOf, why := by.pick(pd, c)
	if approverRole == "" {
		_, _ = audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "change." + decision, Target: "change:" + changeID,
			Outcome: "denied", RequestID: requestID, Payload: map[string]any{"reason": why}})
		return nil, &ErrForbidden{why}
	}
	if decision == "approve" && frozenNow && strings.TrimSpace(comment) == "" {
		return nil, &ErrInvalid{"a change freeze is in force; say in the comment why this change cannot wait"}
	}
	in := jobs.ChangeInput{ChangeID: changeID, Connection: conn.Ref(), Request: provider.ChangeRequest{Operation: c.Operation, Params: c.Params}, PlanDigest: c.PlanDigest}
	if decision == "approve" {
		if why := s.staleBeforeApproval(c, conn); why != "" {
			if c.Replans >= MaxReplans {
				return nil, &ErrConflict{why + ", and the change was already planned again " + fmt.Sprint(MaxReplans) + " times; create a new change"}
			}
			if err := s.replan(ctx, tx, tenantID, cellID, c, in, StatusAwaitingApproval, actor, why); err != nil {
				return nil, err
			}
			return s.Get(ctx, tx, changeID)
		}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO approvals(id,tenant_id,cell_id,change_id,decided_by,decision,comment,plan_digest,on_behalf_of) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,nullif($9,'')::uuid)`,
		ids.New(), tenantID, cellID, changeID, by.UserID, map[string]string{"approve": "approved", "reject": "rejected"}[decision], comment, c.PlanDigest, onBehalfOf); err != nil {
		if db.IsUniqueViolation(err) {
			return nil, &ErrConflict{"you already decided on this change"}
		}
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "change." + decision, Target: "change:" + changeID,
		Outcome: "success", RequestID: requestID, Payload: map[string]any{"comment": comment, "role": approverRole, "on_behalf_of": onBehalfOf, "plan_digest": c.PlanDigest}}); err != nil {
		return nil, err
	}
	if decision == "reject" {
		if _, err := s.transition(ctx, tx, tenantID, cellID, changeID, []string{StatusAwaitingApproval}, StatusRejected, actor, comment); err != nil {
			return nil, err
		}
		if err := s.finish(ctx, tx, &job, changeID, StatusRejected, nil); err != nil {
			return nil, err
		}
		return s.Get(ctx, tx, changeID)
	}
	var approvals int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM approvals WHERE change_id=$1 AND decision='approved' AND invalidated_at IS NULL`, changeID).Scan(&approvals); err != nil {
		return nil, err
	}
	if approvals >= max(pd.MinApprovals, 1) {
		if _, err := s.transition(ctx, tx, tenantID, cellID, changeID, []string{StatusAwaitingApproval}, StatusApproved, actor, "approved: "+comment); err != nil {
			return nil, err
		}
		if in.PlanDigest == "" { // planned before plans carried a digest
			var plan provider.Plan
			if err := json.Unmarshal(c.Plan, &plan); err != nil {
				return nil, err
			}
			in.PlanDigest = plan.Digest()
		}
		if err := s.start(ctx, tx, tenantID, cellID, in, actor); err != nil {
			return nil, err
		}
	}
	return s.Get(ctx, tx, changeID)
}

// ErrForbidden signals a policy/SoD denial.
type ErrForbidden struct{ Msg string }

func (e *ErrForbidden) Error() string { return e.Msg }

// Cancel cancels a change that has not started executing.
func (s *Service) Cancel(ctx context.Context, tx pgx.Tx, tenantID, cellID, changeID, actor, reason, requestID string) (*Change, error) {
	c, err := s.Get(ctx, tx, changeID)
	if err != nil {
		return nil, err
	}
	if c.Status == StatusExecuted || c.Status == StatusVerifying {
		return nil, &ErrConflict{"the change has already been applied and is being verified; cancelling now would hide its real outcome"}
	}
	if c.Status == StatusExecuting {
		return s.cancelExecuting(ctx, tx, tenantID, cellID, c, actor, reason, requestID)
	}
	if _, err := s.transition(ctx, tx, tenantID, cellID, changeID, []string{StatusPlanning, StatusAwaitingApproval, StatusApproved}, StatusCancelled, actor, reason); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE change_requests SET scheduled_for=NULL WHERE id=$1`, changeID); err != nil {
		return nil, err
	}
	if c.RunID != nil {
		if err := s.Engine.CancelRun(ctx, tx, *c.RunID); err != nil {
			return nil, err
		}
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "change.cancel", Target: "change:" + changeID,
		Outcome: "success", RequestID: requestID, Payload: map[string]any{"reason": reason}}); err != nil {
		return nil, err
	}
	if err := s.terminalHooks(ctx, tx, tenantID, cellID, changeID, StatusCancelled); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, changeID)
}

func (s *Service) onApplied(ctx context.Context, tx pgx.Tx, job *workflow.Job, result json.RawMessage) error {
	in, err := s.input(job)
	if err != nil {
		return err
	}
	var ar jobs.ChangeApplyResult
	_ = json.Unmarshal(result, &ar)
	var cancelAt *time.Time
	if err := tx.QueryRow(ctx, `SELECT cancel_requested_at FROM change_requests WHERE id=$1`, in.ChangeID).Scan(&cancelAt); err != nil {
		return err
	}
	if ar.StalePlan != nil {
		return s.onStalePlan(ctx, tx, job, in, *ar.StalePlan, cancelAt != nil)
	}
	note := "provider reported applied (not yet trusted)"
	if !ar.Applied {
		note = "provider reported no-op (target already in desired state)"
	}
	if _, err := s.transition(ctx, tx, job.TenantID, job.CellID, in.ChangeID, []string{StatusExecuting}, StatusExecuted, "worker", note); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE change_requests SET execution='reported', verification=jsonb_build_object('apply_output',$2::jsonb) WHERE id=$1`, in.ChangeID, ar.Output); err != nil {
		return err
	}
	if cancelAt != nil {
		return s.settleCancelled(ctx, tx, job, in.ChangeID, ar.Applied)
	}
	if _, err := audit.Append(ctx, tx, job.TenantID, job.CellID, audit.Entry{Actor: "worker", ActorKind: "worker", Action: "change.executed",
		Target: "change:" + in.ChangeID, Outcome: "success", Payload: map[string]any{"applied": ar.Applied, "output": ar.Output}}); err != nil {
		return err
	}
	if _, err := s.transition(ctx, tx, job.TenantID, job.CellID, in.ChangeID, []string{StatusExecuted}, StatusVerifying, "system", "independent verification scheduled"); err != nil {
		return err
	}
	_, err = s.Engine.Enqueue(ctx, tx, workflow.Spec{TenantID: job.TenantID, CellID: job.CellID, RunID: job.RunID, Pool: jobs.PoolChanges,
		Kind: jobs.KindChangeVerify, Key: "change:" + in.ChangeID + ":verify", Input: in, MaxAttempts: 4, Delay: time.Second})
	return err
}

// onStalePlan handles an apply step that found the target no longer matches the approved plan.
// Nothing was run, so the new plan is decided on from the start.
func (s *Service) onStalePlan(ctx context.Context, tx pgx.Tx, job *workflow.Job, in jobs.ChangeInput, plan provider.Plan, cancelled bool) error {
	const why = "the target changed after the plan was approved; nothing was executed"
	if cancelled {
		if _, err := tx.Exec(ctx, `UPDATE change_requests SET execution='not_executed' WHERE id=$1`, in.ChangeID); err != nil {
			return err
		}
		if _, err := s.transition(ctx, tx, job.TenantID, job.CellID, in.ChangeID, []string{StatusExecuting}, StatusCancelled, "system", "cancelled as requested; nothing was executed"); err != nil {
			return err
		}
		if err := s.Engine.FinishRun(ctx, tx, job.RunID, "cancelled", ""); err != nil {
			return err
		}
		return s.finish(ctx, tx, job, in.ChangeID, StatusCancelled, nil)
	}
	replans, err := s.goStale(ctx, tx, job.TenantID, job.CellID, in.ChangeID, StatusExecuting, "worker", why)
	if err != nil {
		return err
	}
	if replans > MaxReplans {
		note := fmt.Sprintf("the target changed again after each of %d plans; nothing was executed", MaxReplans+1)
		if _, err := tx.Exec(ctx, `UPDATE change_requests SET outcome='failed', verification=jsonb_build_object('error',$2::text,'stage','execution') WHERE id=$1`, in.ChangeID, note); err != nil {
			return err
		}
		if _, err := s.transition(ctx, tx, job.TenantID, job.CellID, in.ChangeID, []string{StatusExecuting}, StatusFailed, "worker", note); err != nil {
			return err
		}
		return s.finish(ctx, tx, job, in.ChangeID, StatusFailed, nil)
	}
	return s.decideOnPlan(ctx, tx, job, in, plan)
}

// outsideEnvironment counts the impacted entities that the change's environment did not create.
func (s *Service) outsideEnvironment(ctx context.Context, tx pgx.Tx, in jobs.ChangeInput, impact *nexus.Impact) (int, error) {
	if len(impact.Impacted) >= 200 {
		return len(impact.Impacted), nil // cut off: assume others are affected
	}
	var n int
	err := tx.QueryRow(ctx, `SELECT count(*) FROM entities e WHERE e.id = ANY($1) AND NOT EXISTS (
		SELECT 1 FROM change_requests c, jsonb_array_elements(CASE WHEN jsonb_typeof(c.plan->'changes')='array' THEN c.plan->'changes' ELSE '[]'::jsonb END) pc
		WHERE c.environment_id = (SELECT environment_id FROM change_requests WHERE id=$2) AND c.status='succeeded' AND c.connection_id=e.connection_id
		  AND pc->>'action'='create' AND pc->>'provider_ref'=e.provider_ref)`, impactIDs(impact), in.ChangeID).Scan(&n)
	return n, err
}

func (s *Service) unknownDelay(i int) time.Duration {
	if d := s.UnknownDelays[i]; d > 0 {
		return d
	}
	return [2]time.Duration{10 * time.Second, time.Minute}[i]
}

// onOutcomeUnknown handles an apply step that may have run although nobody can say so: the worker
// vanished, timed out or lost contact. Calling it failed would be a guess, so the verifier looks.
func (s *Service) onOutcomeUnknown(ctx context.Context, tx pgx.Tx, job *workflow.Job, in jobs.ChangeInput, msg string) error {
	if _, err := tx.Exec(ctx, `UPDATE change_requests SET execution='unknown', verification=COALESCE(verification,'{}'::jsonb) || jsonb_build_object('apply_error',$2::text) WHERE id=$1`,
		in.ChangeID, msg); err != nil {
		return err
	}
	if _, err := audit.Append(ctx, tx, job.TenantID, job.CellID, audit.Entry{Actor: "worker", ActorKind: "worker", Action: "change.outcome_unknown",
		Target: "change:" + in.ChangeID, Outcome: "failure", Payload: map[string]any{"error": msg}}); err != nil {
		return err
	}
	if _, err := s.transition(ctx, tx, job.TenantID, job.CellID, in.ChangeID, []string{StatusExecuting}, StatusVerifying, "system",
		"the outcome of the apply step is unknown ("+msg+"); the verifier checks the target"); err != nil {
		return err
	}
	_, err := s.Engine.Enqueue(ctx, tx, workflow.Spec{TenantID: job.TenantID, CellID: job.CellID, RunID: job.RunID, Pool: jobs.PoolChanges,
		Kind: jobs.KindChangeVerify, Key: "change:" + in.ChangeID + ":verify", Input: in, MaxAttempts: 4, Delay: s.unknownDelay(0)})
	return err
}

func (s *Service) onVerified(ctx context.Context, tx pgx.Tx, job *workflow.Job, result json.RawMessage) error {
	in, err := s.input(job)
	if err != nil {
		return err
	}
	var vr provider.VerifyResult
	if err := json.Unmarshal(result, &vr); err != nil {
		return err
	}
	to := map[string]string{provider.Verified: StatusSucceeded, provider.VerifyFailed: StatusVerificationFailed, provider.PartiallyApplied: StatusPartiallyApplied}[vr.Outcome]
	if to == "" {
		to = StatusInconclusive
	}
	note := "verifier outcome: " + vr.Outcome
	var execution string
	if err := tx.QueryRow(ctx, `SELECT execution FROM change_requests WHERE id=$1`, in.ChangeID).Scan(&execution); err != nil {
		return err
	}
	if execution == "unknown" {
		switch {
		case vr.Outcome == provider.Verified:
			proven, err := s.stateProves(ctx, tx, in)
			if err != nil {
				return err
			}
			if !proven {
				// A restarted service looks like one that was never restarted.
				to, vr.Outcome = StatusInconclusive, provider.Inconclusive
				note = "the apply step never reported back. The target looks right, but this operation leaves nothing behind that shows whether it ran, or how often; check the target before you repeat it"
				break
			}
			note += "; the apply step never reported back, and the verifier found the change in place"
		case vr.Outcome == provider.VerifyFailed && !in.Recheck:
			// The step may have been slow rather than lost: look once more before concluding.
			in.Recheck = true
			_, err := s.Engine.Enqueue(ctx, tx, workflow.Spec{TenantID: job.TenantID, CellID: job.CellID, RunID: job.RunID, Pool: jobs.PoolChanges,
				Kind: jobs.KindChangeVerify, Key: "change:" + in.ChangeID + ":verify:again", Input: in, MaxAttempts: 4, Delay: s.unknownDelay(1)})
			return err
		case vr.Outcome == provider.VerifyFailed:
			to = StatusFailed
			note += "; the apply step never reported back, and the change is not in place"
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE change_requests SET verification=COALESCE(verification,'{}'::jsonb) || jsonb_build_object('outcome',$2::text,'checks',$3::jsonb,'facts',$4::jsonb,'verified_at',now()), outcome=$2 WHERE id=$1`,
		in.ChangeID, vr.Outcome, vr.Checks, vr.Facts); err != nil {
		return err
	}
	if err := s.compare(ctx, tx, in.ChangeID, vr); err != nil {
		return err
	}
	if _, err := s.transition(ctx, tx, job.TenantID, job.CellID, in.ChangeID, []string{StatusVerifying}, to, "verifier", note); err != nil {
		return err
	}
	return s.finish(ctx, tx, job, in.ChangeID, to, &vr)
}

// stateProves reports whether finding the target in the planned state shows that the operation ran.
// It does when the operation describes a state, or removes something. It does not for an action
// such as a restart, a build or a command.
func (s *Service) stateProves(ctx context.Context, tx pgx.Tx, in jobs.ChangeInput) (bool, error) {
	caps, _ := s.Registry.Describe(in.Connection.Provider)
	if op, ok := caps.Operation(in.Request.Operation); ok && op.Idempotent {
		return true, nil
	}
	var removes bool
	err := tx.QueryRow(ctx, `SELECT coalesce((SELECT bool_and(pc->>'action'='delete') FROM jsonb_array_elements(CASE WHEN jsonb_typeof(plan->'changes')='array' THEN plan->'changes' ELSE '[]'::jsonb END) pc), false)
		FROM change_requests WHERE id=$1`, in.ChangeID).Scan(&removes)
	return removes, err
}

// compare records what the plan and intelligence predicted against what happened (CAP-NEX-013).
func (s *Service) compare(ctx context.Context, tx pgx.Tx, changeID string, vr provider.VerifyResult) error {
	var planRaw, intelRaw []byte
	var applySeconds *int64
	if err := tx.QueryRow(ctx, `
		SELECT c.plan, c.intelligence,
		       (SELECT extract(epoch FROM d.at - e.at)::bigint FROM change_events e JOIN change_events d ON d.change_id=e.change_id AND d.to_status='executed'
		         WHERE e.change_id=c.id AND e.to_status='executing' ORDER BY e.id DESC, d.id DESC LIMIT 1)
		  FROM change_requests c WHERE c.id=$1`, changeID).Scan(&planRaw, &intelRaw, &applySeconds); err != nil {
		return err
	}
	var plan provider.Plan
	_ = json.Unmarshal(planRaw, &plan)
	var intel *nexus.Intelligence
	if len(intelRaw) > 0 {
		intel = &nexus.Intelligence{}
		if json.Unmarshal(intelRaw, intel) != nil {
			intel = nil
		}
	}
	passed := 0
	for _, c := range vr.Checks {
		if c.Passed {
			passed++
		}
	}
	cmp := nexus.Compare(plan, intel, vr.Outcome, passed, len(vr.Checks), applySeconds)
	_, err := tx.Exec(ctx, `UPDATE change_requests SET comparison=$2 WHERE id=$1`, changeID, cmp)
	return err
}

func (s *Service) onVerifyError(ctx context.Context, tx pgx.Tx, job *workflow.Job, class, msg string) error {
	in, err := s.input(job)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE change_requests SET verification=COALESCE(verification,'{}'::jsonb) || jsonb_build_object('outcome','inconclusive','error',$2::text), outcome='inconclusive' WHERE id=$1`, in.ChangeID, msg); err != nil {
		return err
	}
	if _, err := s.transition(ctx, tx, job.TenantID, job.CellID, in.ChangeID, []string{StatusVerifying}, StatusInconclusive, "verifier", "verification could not run: "+msg); err != nil {
		return err
	}
	return s.finish(ctx, tx, job, in.ChangeID, StatusInconclusive, nil)
}

func (s *Service) onFailed(stage string) func(ctx context.Context, tx pgx.Tx, job *workflow.Job, class, msg string) error {
	return func(ctx context.Context, tx pgx.Tx, job *workflow.Job, class, msg string) error {
		in, err := s.input(job)
		if err != nil {
			return err
		}
		from := []string{StatusPlanning}
		execution, advice := "not_started", ""
		if stage == "execution" {
			from = []string{StatusExecuting}
			var code string
			if err := tx.QueryRow(ctx, `SELECT COALESCE(error_code,'') FROM jobs WHERE id=$1`, job.ID).Scan(&code); err != nil {
				return err
			}
			switch {
			case code == jobs.CodeNotExecuted:
				execution = "not_executed"
			case class == workflow.ClassTransient:
				return s.onOutcomeUnknown(ctx, tx, job, in, msg)
			default:
				execution, advice = "failed", ". The target may be partially applied; re-run discovery and review before retrying."
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE change_requests SET outcome='failed', execution=$5, verification=COALESCE(verification,'{}'::jsonb) || jsonb_build_object('error',$2::text,'error_class',$3::text,'stage',$4::text) WHERE id=$1`,
			in.ChangeID, msg, class, stage, execution); err != nil {
			return err
		}
		note := fmt.Sprintf("%s failed (%s): %s", stage, class, msg) + advice
		if _, err := s.transition(ctx, tx, job.TenantID, job.CellID, in.ChangeID, from, StatusFailed, "worker", note); err != nil {
			return err
		}
		return s.finish(ctx, tx, job, in.ChangeID, StatusFailed, nil)
	}
}

// finish closes the run, writes the evidence bundle, audits, and refreshes the graph.
func (s *Service) finish(ctx context.Context, tx pgx.Tx, job *workflow.Job, changeID, status string, vr *provider.VerifyResult) error {
	c, err := s.Get(ctx, tx, changeID)
	if err != nil {
		return err
	}
	runStatus := "failed"
	if status == StatusSucceeded {
		runStatus = "succeeded"
	}
	if c.RunID != nil {
		if err := s.Engine.FinishRun(ctx, tx, *c.RunID, runStatus, ""); err != nil {
			return err
		}
	}
	items := []evidence.BundleItem{}
	add := func(name string, v any) {
		if it, err := evidence.NewItem(name, v); err == nil {
			items = append(items, it)
		}
	}
	add("change_request", map[string]any{"id": c.ID, "title": c.Title, "operation": c.Operation, "params": c.Params, "environment": c.Environment,
		"requested_by": c.RequesterEmail, "provider": c.Provider, "simulated": c.Simulated, "created_at": c.CreatedAt})
	if len(c.Plan) > 0 {
		add("plan", c.Plan)
	}
	if len(c.Impact) > 0 {
		add("impact", c.Impact)
	}
	if len(c.Intelligence) > 0 {
		add("intelligence", c.Intelligence)
	}
	if len(c.Comparison) > 0 {
		add("predicted_vs_actual", c.Comparison)
	}
	if len(c.Risk) > 0 {
		add("risk", c.Risk)
	}
	if len(c.Policy) > 0 {
		add("policy_decision", c.Policy)
	}
	add("approvals", c.Approvals)
	if len(c.Verification) > 0 {
		add("execution_and_verification", c.Verification)
	}
	add("timeline", c.Timeline)
	summary := map[string]any{"change_id": c.ID, "status": status, "operation": c.Operation, "environment": c.Environment, "simulated": c.Simulated}
	if vr != nil {
		summary["verifier_outcome"] = vr.Outcome
	}
	ev, err := s.Evidence.Save(ctx, tx, job.TenantID, job.CellID, &evidence.Bundle{Subject: "change:" + c.ID, Kind: "change", CreatedAt: time.Now().UTC(), Items: items, Summary: summary})
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE change_requests SET evidence_id=$2 WHERE id=$1`, c.ID, ev.ID); err != nil {
		return err
	}
	outcome := "success"
	if status != StatusSucceeded {
		outcome = "failure"
	}
	if _, err := audit.Append(ctx, tx, job.TenantID, job.CellID, audit.Entry{Actor: "system", ActorKind: "system", Action: "change.completed",
		Target: "change:" + c.ID, Outcome: outcome, Payload: map[string]any{"status": status, "evidence_id": ev.ID, "evidence_sha256": ev.BlobSHA256}}); err != nil {
		return err
	}
	// Refresh the living system model when the target may have changed.
	if status == StatusSucceeded || status == StatusVerificationFailed || status == StatusInconclusive || status == StatusFailed || status == StatusPartiallyApplied {
		if conn, err := s.Discovery.Get(ctx, tx, c.ConnectionID); err == nil {
			if _, err := s.Discovery.Start(ctx, tx, job.TenantID, job.CellID, conn, "system", "change:"+c.ID); err != nil {
				return err
			}
		}
	}
	return s.terminalHooks(ctx, tx, job.TenantID, job.CellID, c.ID, status)
}

// terminalHooks runs OnTerminal hooks after the change's evidence is written.
func (s *Service) terminalHooks(ctx context.Context, tx pgx.Tx, tenantID, cellID, changeID, status string) error {
	for _, h := range s.OnTerminal {
		if err := h(ctx, tx, tenantID, cellID, changeID, status); err != nil {
			return fmt.Errorf("terminal hook: %w", err)
		}
	}
	return nil
}

const changeCols = `c.id,c.project_id,c.connection_id,cn.name,cn.provider,c.title,c.operation,c.params,c.environment,c.target_entity_id,c.status,
	c.risk_level,c.risk,c.plan,c.impact,c.intelligence,c.comparison,c.policy,c.verification,c.outcome,c.requested_by,u.email,c.run_id,c.evidence_id,c.origin,c.environment_id,c.created_at,c.updated_at,
	c.plan_digest,c.connection_digest,c.plan_expires_at,c.replans,c.execution,c.policy_input,c.undoes,c.scheduled_for`

func (s *Service) scan(r pgx.Row) (*Change, error) {
	c := &Change{}
	err := r.Scan(&c.ID, &c.ProjectID, &c.ConnectionID, &c.ConnectionName, &c.Provider, &c.Title, &c.Operation, &c.Params, &c.Environment, &c.TargetEntityID,
		&c.Status, &c.RiskLevel, &c.Risk, &c.Plan, &c.Impact, &c.Intelligence, &c.Comparison, &c.Policy, &c.Verification, &c.Outcome, &c.RequestedBy, &c.RequesterEmail, &c.RunID,
		&c.EvidenceID, &c.Origin, &c.EnvironmentID, &c.CreatedAt, &c.UpdatedAt,
		&c.PlanDigest, &c.connDigest, &c.PlanExpiresAt, &c.Replans, &c.Execution, &c.policyInput, &c.Undoes, &c.ScheduledFor)
	if err != nil {
		return nil, err
	}
	if caps, ok := s.Registry.Describe(c.Provider); ok {
		c.Simulated = caps.Simulated
	}
	return c, nil
}

// Get loads a change with timeline and approvals.
func (s *Service) Get(ctx context.Context, tx pgx.Tx, id string) (*Change, error) {
	c, err := s.scan(tx.QueryRow(ctx, `SELECT `+changeCols+` FROM change_requests c JOIN connections cn ON cn.id=c.connection_id JOIN users u ON u.id=c.requested_by WHERE c.id=$1`, id))
	if err != nil {
		return nil, db.NotFound(err)
	}
	rows, err := tx.Query(ctx, `SELECT from_status,to_status,actor,note,at FROM change_events WHERE change_id=$1 ORDER BY id`, id)
	if err != nil {
		return nil, err
	}
	c.Timeline, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Event, error) {
		var e Event
		err := r.Scan(&e.From, &e.To, &e.Actor, &e.Note, &e.At)
		return e, err
	})
	if err != nil {
		return nil, err
	}
	rows, err = tx.Query(ctx, `SELECT a.decided_by,u.email,a.decision,a.comment,a.decided_at,a.plan_digest,a.invalidated_at,a.on_behalf_of::text,f.email FROM approvals a JOIN users u ON u.id=a.decided_by LEFT JOIN users f ON f.id=a.on_behalf_of WHERE a.change_id=$1 ORDER BY a.decided_at`, id)
	if err != nil {
		return nil, err
	}
	c.Approvals, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Approval, error) {
		var a Approval
		err := r.Scan(&a.DecidedBy, &a.Email, &a.Decision, &a.Comment, &a.DecidedAt, &a.PlanDigest, &a.InvalidatedAt, &a.forUser, &a.OnBehalfOf)
		return a, err
	})
	return c, err
}

// List lists changes, optionally filtered by status.
func (s *Service) List(ctx context.Context, tx pgx.Tx, status, before string, limit int) ([]Change, error) {
	rows, err := tx.Query(ctx, `SELECT `+changeCols+` FROM change_requests c JOIN connections cn ON cn.id=c.connection_id JOIN users u ON u.id=c.requested_by
		WHERE ($1='' OR c.status=$1) AND ($3='' OR (c.created_at,c.id) < (SELECT created_at,id FROM change_requests WHERE id=nullif($3,'')::uuid))
		ORDER BY c.created_at DESC, c.id DESC LIMIT $2`, status, limit, before)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Change{}
	for rows.Next() {
		c, err := s.scan(rows)
		if err != nil {
			return nil, err
		}
		c.Plan, c.Impact, c.Verification = nil, nil, nil
		out = append(out, *c)
	}
	return out, rows.Err()
}
