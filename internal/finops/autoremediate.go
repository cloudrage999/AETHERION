package finops

// Automatic remediation of cost waste, only for low-risk, pre-approved cases (CAP-FIN-014).
//
//   - Only recommendation kinds that are low risk and whose action is verified and evidenced
//     elsewhere can be automated. Today that is expired_environment (a verified teardown that
//     can be reinstalled from the same signed blueprint version). idle_resource (medium risk),
//     orphan_cost and unattributed_cost (no executable action) are refused.
//   - A policy is proposed by one person and becomes active only when a different admin or owner
//     approves it. Production environments are never in scope, by validation and by a database
//     constraint, and are checked again at execution time.
//   - Each run acts on at most max_per_run recommendations, skips anything above max_impact, and
//     never retries a recommendation whose automatic remediation failed: a person takes over.

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/platform/ids"
)

// AutoRemediable lists the recommendation kinds a policy may automate.
var AutoRemediable = []string{"expired_environment"}

var policyApprovers = []string{"admin", "owner"}

// RemediationPolicy pre-approves automatic action on one recommendation kind.
type RemediationPolicy struct {
	ID           string     `json:"id"`
	Kind         string     `json:"kind"`
	EnvTypes     []string   `json:"env_types"`
	MaxImpact    *float64   `json:"max_impact"`
	MaxPerRun    int        `json:"max_per_run"`
	Reason       string     `json:"reason"`
	Status       string     `json:"status"`
	ProposedBy   string     `json:"proposed_by"`
	DecidedBy    *string    `json:"decided_by,omitempty"`
	DecidedAt    *time.Time `json:"decided_at,omitempty"`
	DecisionNote *string    `json:"decision_note,omitempty"`
	LastRunAt    *time.Time `json:"last_run_at,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
}

const polCols = `id,kind,env_types,max_impact::float8,max_per_run,reason,status,proposed_by,decided_by,decided_at,decision_note,last_run_at,created_at`

func scanPolicy(r pgx.CollectableRow) (RemediationPolicy, error) {
	var p RemediationPolicy
	err := r.Scan(&p.ID, &p.Kind, &p.EnvTypes, &p.MaxImpact, &p.MaxPerRun, &p.Reason, &p.Status, &p.ProposedBy, &p.DecidedBy, &p.DecidedAt, &p.DecisionNote, &p.LastRunAt, &p.CreatedAt)
	return p, err
}

// ProposePolicy records a policy awaiting a second person's approval.
func (s *Service) ProposePolicy(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, userID string, in RemediationPolicy) (*RemediationPolicy, error) {
	if !slices.Contains(AutoRemediable, in.Kind) {
		return nil, bad("only low-risk recommendation kinds with a verified action can be automated: %s", strings.Join(AutoRemediable, ", "))
	}
	if len(in.EnvTypes) == 0 {
		return nil, bad("env_types is required (for example [\"preview\", \"test\"])")
	}
	for _, t := range in.EnvTypes {
		if t == "production" || t == "" {
			return nil, bad("production environments are never remediated automatically")
		}
	}
	if in.MaxPerRun == 0 {
		in.MaxPerRun = 5
	}
	if in.MaxPerRun < 1 || in.MaxPerRun > 50 {
		return nil, bad("max_per_run must be between 1 and 50")
	}
	if in.MaxImpact != nil && *in.MaxImpact < 0 {
		return nil, bad("max_impact must not be negative")
	}
	if strings.TrimSpace(in.Reason) == "" {
		return nil, bad("a reason is required")
	}
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO cost_remediation_policies(id,tenant_id,cell_id,kind,env_types,max_impact,max_per_run,reason,status,proposed_by,proposer_id)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'proposed',$9,$10)`, id, tenantID, cellID, in.Kind, in.EnvTypes, in.MaxImpact, in.MaxPerRun, in.Reason, actor, userID); err != nil {
		if strings.Contains(err.Error(), "cost_remediation_policies_live") {
			return nil, &Error{Code: 409, Msg: "a proposed or active policy for " + in.Kind + " already exists"}
		}
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "cost.remediation_policy_proposed", Target: "cost_remediation_policy:" + id,
		Outcome: "success", Payload: map[string]any{"kind": in.Kind, "env_types": in.EnvTypes, "max_impact": in.MaxImpact, "max_per_run": in.MaxPerRun}}); err != nil {
		return nil, err
	}
	return s.policy(ctx, tx, id)
}

func (s *Service) policy(ctx context.Context, tx pgx.Tx, id string) (*RemediationPolicy, error) {
	if !ids.Valid(id) {
		return nil, &Error{Code: 404, Msg: "policy not found"}
	}
	rows, err := tx.Query(ctx, `SELECT `+polCols+` FROM cost_remediation_policies WHERE id=$1`, id)
	if err != nil {
		return nil, err
	}
	p, err := pgx.CollectExactlyOneRow(rows, scanPolicy)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, &Error{Code: 404, Msg: "policy not found"}
	}
	return &p, err
}

// Policies lists remediation policies, newest first.
func (s *Service) Policies(ctx context.Context, tx pgx.Tx, before string) ([]RemediationPolicy, error) {
	rows, err := tx.Query(ctx, `SELECT `+polCols+` FROM cost_remediation_policies WHERE ($1='' OR (created_at,id) < (SELECT created_at,id FROM cost_remediation_policies WHERE id=nullif($1,'')::uuid)) ORDER BY created_at DESC, id DESC LIMIT 200`, before)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanPolicy)
}

// DecidePolicy approves, rejects or disables a policy. Approval needs a different person with
// the admin or owner role; anyone with cost write access may disable an active policy.
func (s *Service) DecidePolicy(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, userID, role, id, decision, note string) (*RemediationPolicy, error) {
	var status, proposer string
	err := tx.QueryRow(ctx, `SELECT status, proposer_id::text FROM cost_remediation_policies WHERE id=$1 FOR UPDATE`, id).Scan(&status, &proposer)
	if errors.Is(err, pgx.ErrNoRows) || !ids.Valid(id) {
		return nil, &Error{Code: 404, Msg: "policy not found"}
	}
	if err != nil {
		return nil, err
	}
	next := ""
	switch decision {
	case "approve", "reject":
		if status != "proposed" {
			return nil, &Error{Code: 409, Msg: "the policy is " + status}
		}
		if userID == "" || userID == proposer {
			return nil, &Error{Code: 403, Msg: "a second person must decide: the proposer cannot approve or reject their own policy"}
		}
		if !slices.Contains(policyApprovers, role) {
			return nil, &Error{Code: 403, Msg: "role " + role + " cannot approve remediation policies (admin or owner)"}
		}
		next = map[string]string{"approve": "active", "reject": "rejected"}[decision]
	case "disable":
		if status != "active" && status != "proposed" {
			return nil, &Error{Code: 409, Msg: "the policy is " + status}
		}
		next = "disabled"
	default:
		return nil, bad("decision must be approve, reject or disable")
	}
	if _, err := tx.Exec(ctx, `UPDATE cost_remediation_policies SET status=$2, decided_by=$3, decided_at=now(), decision_note=$4 WHERE id=$1`, id, next, actor, note); err != nil {
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "cost.remediation_policy_" + next, Target: "cost_remediation_policy:" + id,
		Outcome: "success", Payload: map[string]any{"note": note}}); err != nil {
		return nil, err
	}
	return s.policy(ctx, tx, id)
}

// RemediationAction is one thing a run did, or would do in a dry run.
type RemediationAction struct {
	RecommendationID string  `json:"recommendation_id"`
	Subject          string  `json:"subject"`
	PolicyID         string  `json:"policy_id"`
	Impact           float64 `json:"impact_monthly"`
	Outcome          string  `json:"outcome"` // started | would_start | skipped | failed | completed
	Detail           string  `json:"detail,omitempty"`
}

// Remediate settles earlier automatic remediations, then acts on open recommendations covered
// by an active policy. With dryRun it reports what it would do and changes nothing.
func (s *Service) Remediate(ctx context.Context, tx pgx.Tx, tenantID, cellID, requestID string, dryRun bool) ([]RemediationAction, error) {
	out := []RemediationAction{}
	if !dryRun {
		settled, err := s.settle(ctx, tx, tenantID, cellID)
		if err != nil {
			return nil, err
		}
		out = append(out, settled...)
	}
	rows, err := tx.Query(ctx, `SELECT `+polCols+` FROM cost_remediation_policies WHERE status='active' ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	pols, err := pgx.CollectRows(rows, scanPolicy)
	if err != nil {
		return nil, err
	}
	for _, p := range pols {
		rows, err := tx.Query(ctx, `SELECT id, subject, impact::float8, risk FROM cost_recommendations
			WHERE kind=$1 AND status IN ('open','accepted') AND NOT COALESCE((remediation->>'failed')::boolean, false)
			ORDER BY impact DESC, created_at`, p.Kind)
		if err != nil {
			return nil, err
		}
		type cand struct {
			id, subject, risk string
			impact            float64
		}
		cands, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (cand, error) {
			var c cand
			return c, r.Scan(&c.id, &c.subject, &c.impact, &c.risk)
		})
		if err != nil {
			return nil, err
		}
		acted := 0
		for _, c := range cands {
			a := RemediationAction{RecommendationID: c.id, Subject: c.subject, PolicyID: p.ID, Impact: c.impact}
			envID, ok := strings.CutPrefix(c.subject, "environment:")
			var envType, envStatus string
			if ok {
				_ = tx.QueryRow(ctx, `SELECT type, status FROM environments WHERE id=$1`, envID).Scan(&envType, &envStatus)
			}
			switch {
			case c.risk != "low":
				a.Outcome, a.Detail = "skipped", "recommendation risk is "+c.risk
			case !ok || envType == "":
				a.Outcome, a.Detail = "skipped", "environment not found"
			case envType == "production":
				a.Outcome, a.Detail = "skipped", "production environments are never remediated automatically"
			case !slices.Contains(p.EnvTypes, envType):
				a.Outcome, a.Detail = "skipped", "environment type "+envType+" is not covered by the policy"
			case p.MaxImpact != nil && c.impact > *p.MaxImpact:
				a.Outcome, a.Detail = "skipped", fmt.Sprintf("impact %.2f is above the policy limit %.2f", c.impact, *p.MaxImpact)
			case acted >= p.MaxPerRun:
				a.Outcome, a.Detail = "skipped", fmt.Sprintf("policy limit of %d per run reached", p.MaxPerRun)
			case dryRun:
				a.Outcome, acted = "would_start", acted+1
			default:
				acted++
				a.Outcome = "started"
				if err := s.startTeardown(ctx, tx, tenantID, cellID, requestID, p, c.id, envID); err != nil {
					a.Outcome, a.Detail = "failed", err.Error()
				}
			}
			out = append(out, a)
		}
		if !dryRun {
			if _, err := tx.Exec(ctx, `UPDATE cost_remediation_policies SET last_run_at=now() WHERE id=$1`, p.ID); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

func (s *Service) startTeardown(ctx context.Context, tx pgx.Tx, tenantID, cellID, requestID string, p RemediationPolicy, recID, envID string) error {
	if s.TeardownEnvironment == nil {
		return errors.New("environment teardown is not wired")
	}
	actor := "system:cost-autoremediation"
	reason := fmt.Sprintf("automatic cost remediation: policy %s (proposed by %s, approved by %s)", p.ID, p.ProposedBy, deref(p.DecidedBy))
	// A savepoint keeps a failed teardown from aborting the rest of the run.
	sp, err := tx.Begin(ctx)
	if err != nil {
		return err
	}
	status, terr := s.TeardownEnvironment(ctx, sp, tenantID, cellID, envID, actor, reason, requestID)
	if terr != nil {
		_ = sp.Rollback(ctx)
		rem := map[string]any{"policy_id": p.ID, "failed": true, "error": terr.Error(), "at": time.Now().UTC()}
		_, _ = tx.Exec(ctx, `UPDATE cost_recommendations SET remediation=$2, updated_at=now() WHERE id=$1`, recID, rem)
		_, _ = audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "system", Action: "cost.auto_remediation", Target: "cost_recommendation:" + recID,
			Outcome: "failure", RequestID: requestID, Payload: map[string]any{"policy_id": p.ID, "environment_id": envID, "error": terr.Error()}})
		return terr
	}
	if err := sp.Commit(ctx); err != nil {
		return err
	}
	rem := map[string]any{"policy_id": p.ID, "environment_id": envID, "environment_status": status, "started_at": time.Now().UTC(), "approved_by": deref(p.DecidedBy)}
	if _, err := tx.Exec(ctx, `UPDATE cost_recommendations SET status='remediating', remediation=$2, updated_at=now() WHERE id=$1`, recID, rem); err != nil {
		return err
	}
	_, err = audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "system", Action: "cost.auto_remediation", Target: "cost_recommendation:" + recID,
		Outcome: "success", RequestID: requestID, Payload: map[string]any{"policy_id": p.ID, "environment_id": envID, "step": "teardown_started"}})
	return err
}

// settle closes remediations whose teardown finished: verified teardown resolves the
// recommendation; a failed teardown hands it back to a person and is never retried automatically.
func (s *Service) settle(ctx context.Context, tx pgx.Tx, tenantID, cellID string) ([]RemediationAction, error) {
	rows, err := tx.Query(ctx, `SELECT r.id, r.subject, r.impact::float8, r.remediation, COALESCE(e.status,'')
		FROM cost_recommendations r LEFT JOIN environments e ON 'environment:'||e.id::text = r.subject
		WHERE r.status='remediating'`)
	if err != nil {
		return nil, err
	}
	type rec struct {
		id, subject, envStatus string
		impact                 float64
		rem                    map[string]any
	}
	recs, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (rec, error) {
		var x rec
		return x, r.Scan(&x.id, &x.subject, &x.impact, &x.rem, &x.envStatus)
	})
	if err != nil {
		return nil, err
	}
	var out []RemediationAction
	for _, x := range recs {
		if x.rem == nil {
			x.rem = map[string]any{}
		}
		pid, _ := x.rem["policy_id"].(string)
		a := RemediationAction{RecommendationID: x.id, Subject: x.subject, PolicyID: pid, Impact: x.impact}
		x.rem["environment_status"] = x.envStatus
		switch x.envStatus {
		case "torn_down":
			a.Outcome, a.Detail = "completed", "teardown verified"
			x.rem["completed_at"] = time.Now().UTC()
			if _, err := tx.Exec(ctx, `UPDATE cost_recommendations SET status='resolved', remediation=$2, decision_note='remediated automatically; teardown verified', updated_at=now() WHERE id=$1`, x.id, x.rem); err != nil {
				return nil, err
			}
		case "teardown_failed":
			a.Outcome, a.Detail = "failed", "teardown failed; handed back for a person to decide"
			x.rem["failed"] = true
			if _, err := tx.Exec(ctx, `UPDATE cost_recommendations SET status='open', remediation=$2, updated_at=now() WHERE id=$1`, x.id, x.rem); err != nil {
				return nil, err
			}
		default:
			continue // still tearing down
		}
		if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: "system:cost-autoremediation", ActorKind: "system", Action: "cost.auto_remediation",
			Target: "cost_recommendation:" + x.id, Outcome: map[bool]string{true: "success", false: "failure"}[a.Outcome == "completed"],
			Payload: map[string]any{"policy_id": pid, "step": a.Outcome, "environment_status": x.envStatus}}); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, nil
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// AutoRemediateAll refreshes recommendations and runs active policies for every organization
// that has one. It is safe on every replica: each organization's run takes an advisory lock.
func (s *Service) AutoRemediateAll(ctx context.Context, idleDays int) (int, error) {
	type org struct{ id, cell string }
	var orgs []org
	if err := s.DB.System(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT DISTINCT tenant_id::text, cell_id FROM cost_remediation_policies WHERE status='active'
			UNION SELECT DISTINCT tenant_id::text, cell_id FROM cost_recommendations WHERE status='remediating'`)
		if err != nil {
			return err
		}
		orgs, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (org, error) {
			var o org
			return o, r.Scan(&o.id, &o.cell)
		})
		return err
	}); err != nil {
		return 0, err
	}
	n := 0
	for _, o := range orgs {
		err := s.DB.InTenant(ctx, o.id, func(tx pgx.Tx) error {
			var got bool
			if err := tx.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock(hashtext('cost-autoremediation:'||$1))`, o.id).Scan(&got); err != nil || !got {
				return err
			}
			if _, _, err := s.Refresh(ctx, tx, o.id, o.cell, idleDays, time.Now().UTC()); err != nil {
				return err
			}
			acts, err := s.Remediate(ctx, tx, o.id, o.cell, "cost-autoremediation", false)
			for _, a := range acts {
				if a.Outcome == "started" {
					n++
				}
			}
			return err
		})
		if err != nil && s.Log != nil {
			s.Log.Error("cost auto-remediation failed", "org", o.id, "err", err)
		}
	}
	return n, nil
}

// RunAutoRemediation runs AutoRemediateAll every interval until ctx ends.
func (s *Service) RunAutoRemediation(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			_, _ = s.AutoRemediateAll(ctx, 14)
		}
	}
}
