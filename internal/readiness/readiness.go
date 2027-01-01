// Package readiness evaluates whether a product (an operated service) is ready, from what the
// platform actually knows: ownership, on-call, runbooks, alerting, SLOs, delivery (pipeline,
// passing tests, an approved and admitted release, a deployment to the last stage), backups,
// disaster-recovery drills and incidents. Every check reads real records and names them; a check
// with nothing to read fails rather than passing by default (CAP-RPF-011, CAP-S2P-014).
package readiness

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/evidence"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/internal/supplychain"
)

// Error is a typed failure with an HTTP-like status.
type Error struct {
	Code int
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

// Service evaluates readiness.
type Service struct {
	Evidence    *evidence.Service
	SupplyChain *supplychain.Service
	Now         func() time.Time
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

// Profiles name which checks are required. The rest are reported as warnings.
var Profiles = map[string][]string{
	// A product can be handed to users: someone owns it, it is built and tested, and what ships
	// is an approved release whose artifacts pass the supply-chain policy.
	"product": {"ownership", "pipeline", "tests", "release", "supply_chain", "runbook"},
	// Production readiness adds operations and recovery.
	"production": {"ownership", "oncall", "runbook", "alerting", "slo", "pipeline", "tests", "release", "supply_chain", "deployed",
		"backups", "dr_drill", "open_incidents"},
	// Pre-launch readiness is production readiness before the first production deployment: every
	// operational and recovery criterion, but the release is not required to run there yet. The
	// delivery workflow's readiness gate accepts it before the last stage (CAP-S2P-015).
	"prelaunch": {"ownership", "oncall", "runbook", "alerting", "slo", "pipeline", "tests", "release", "supply_chain",
		"backups", "dr_drill", "open_incidents"},
}

// Input selects the service, the profile and the recovery records that belong to it.
type Input struct {
	ServiceID      string   `json:"service_id"`
	Profile        string   `json:"profile"`
	BackupPolicies []string `json:"backup_policy_ids"`
	DRPlanID       string   `json:"dr_plan_id"`
}

// Check is one evaluated criterion.
type Check struct {
	ID       string         `json:"id"`
	Title    string         `json:"title"`
	Status   string         `json:"status"` // pass | fail | warn
	Required bool           `json:"required"`
	Detail   string         `json:"detail"`
	Refs     map[string]any `json:"refs,omitempty"`
}

// Evaluation is a stored readiness verdict.
type Evaluation struct {
	ID          string    `json:"id"`
	ServiceID   string    `json:"service_id"`
	ServiceName string    `json:"service_name"`
	Profile     string    `json:"profile"`
	Verdict     string    `json:"verdict"` // ready | not_ready
	Passed      int       `json:"passed"`
	Total       int       `json:"total"`
	Blocking    []string  `json:"blocking"`
	Checks      []Check   `json:"checks"`
	Inputs      Input     `json:"inputs"`
	EvidenceID  *string   `json:"evidence_id"`
	EvaluatedBy string    `json:"evaluated_by"`
	CreatedAt   time.Time `json:"created_at"`
}

// Evaluate runs every check, stores the result with an evidence bundle and audits it.
func (s *Service) Evaluate(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in Input) (*Evaluation, error) {
	if in.Profile == "" {
		in.Profile = "production"
	}
	req, ok := Profiles[in.Profile]
	if !ok {
		return nil, &Error{400, "profile must be product, prelaunch or production"}
	}
	if !ids.Valid(in.ServiceID) {
		return nil, &Error{400, "service_id is required"}
	}
	for _, id := range append(slices.Clone(in.BackupPolicies), in.DRPlanID) {
		if id != "" && !ids.Valid(id) {
			return nil, &Error{400, "invalid id " + id}
		}
	}
	var svc struct {
		name, team string
		owner, esc *string
	}
	err := tx.QueryRow(ctx, `SELECT name, team, owner_id::text, escalation_policy_id::text FROM ops_services WHERE id=$1`, in.ServiceID).Scan(&svc.name, &svc.team, &svc.owner, &svc.esc)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, &Error{404, "service not found"}
	}
	if err != nil {
		return nil, err
	}
	now := s.now()
	var checks []Check
	add := func(id, title, status, detail string, refs map[string]any) {
		checks = append(checks, Check{ID: id, Title: title, Status: status, Required: slices.Contains(req, id), Detail: detail, Refs: refs})
	}
	pf := func(ok bool) string {
		if ok {
			return "pass"
		}
		return "fail"
	}
	count := func(q string, args ...any) int {
		var n int
		_ = tx.QueryRow(ctx, q, args...).Scan(&n)
		return n
	}

	// Operations.
	add("ownership", "An owner and a team are named", pf(svc.owner != nil && svc.team != ""), fmt.Sprintf("owner set: %t, team: %q", svc.owner != nil, svc.team), nil)
	add("oncall", "An escalation policy pages someone", pf(svc.esc != nil), map[bool]string{true: "escalation policy attached", false: "no escalation policy"}[svc.esc != nil], refs("escalation_policy_id", svc.esc))
	n := count(`SELECT count(*) FROM runbooks WHERE service_id=$1`, in.ServiceID)
	add("runbook", "At least one runbook", pf(n > 0), fmt.Sprintf("%d runbooks", n), nil)
	n = count(`SELECT count(*) FROM alert_rules WHERE service_id=$1 AND enabled AND runbook_id IS NOT NULL`, in.ServiceID)
	add("alerting", "Enabled alert rules linked to a runbook", pf(n > 0), fmt.Sprintf("%d enabled alert rules with a runbook", n), nil)
	n = count(`SELECT count(*) FROM slos WHERE service_id=$1`, in.ServiceID)
	add("slo", "Service level objectives defined", pf(n > 0), fmt.Sprintf("%d SLOs", n), nil)

	// Delivery.
	n = count(`SELECT count(*) FROM dl_pipelines WHERE service_id=$1`, in.ServiceID)
	add("pipeline", "A CI pipeline is connected", pf(n > 0), fmt.Sprintf("%d pipelines", n), nil)
	var runID *string
	var tests, failed int
	_ = tx.QueryRow(ctx, `SELECT r.id::text, sum(t.tests)::int, sum(t.failures + t.errors)::int FROM dl_runs r JOIN dl_pipelines p ON p.id=r.pipeline_id
		JOIN dl_test_reports t ON t.run_id=r.id WHERE p.service_id=$1 GROUP BY r.id, r.started_at ORDER BY r.started_at DESC NULLS LAST LIMIT 1`, in.ServiceID).Scan(&runID, &tests, &failed)
	switch {
	case runID == nil:
		add("tests", "The latest tested run passes", "fail", "no test reports for any run", nil)
	default:
		add("tests", "The latest tested run passes", pf(tests > 0 && failed == 0), fmt.Sprintf("%d tests, %d failed or errored", tests, failed), refs("run_id", runID))
	}
	var relID, relVersion *string
	_ = tx.QueryRow(ctx, `SELECT id::text, version FROM dl_releases WHERE service_id=$1 AND status='approved' ORDER BY created_at DESC LIMIT 1`, in.ServiceID).Scan(&relID, &relVersion)
	add("release", "An approved release exists", pf(relID != nil), map[bool]string{true: "latest approved release " + deref(relVersion), false: "no approved release"}[relID != nil], refs("release_id", relID))
	switch {
	case relID == nil:
		add("supply_chain", "Release artifacts pass the supply-chain policy", "fail", "no approved release to check", nil)
	default:
		rows, err := tx.Query(ctx, `SELECT artifact_id::text FROM dl_release_artifacts WHERE release_id=$1`, *relID)
		if err != nil {
			return nil, err
		}
		arts, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return nil, err
		}
		var denied []string
		for _, a := range arts {
			d, err := s.SupplyChain.Verify(ctx, tx, tenantID, a)
			if err != nil {
				return nil, err
			}
			if !d.Allowed {
				for _, c := range d.Checks {
					if c.Status == "fail" {
						denied = append(denied, d.Digest+": "+c.Name)
					}
				}
			}
		}
		st, detail := "pass", fmt.Sprintf("%d artifacts admitted", len(arts))
		if len(arts) == 0 {
			st, detail = "fail", "the release has no artifacts"
		} else if len(denied) > 0 {
			st, detail = "fail", fmt.Sprintf("%d of %d artifacts refused: %v", len(denied), len(arts), denied)
		}
		add("supply_chain", "Release artifacts pass the supply-chain policy", st, detail, map[string]any{"artifact_ids": arts})
	}
	var stages []string
	var pathBackup *string
	_ = tx.QueryRow(ctx, `SELECT stages, backup_policy_id::text FROM dl_promotion_paths WHERE service_id=$1`, in.ServiceID).Scan(&stages, &pathBackup)
	final := "production"
	if len(stages) > 0 {
		final = stages[len(stages)-1]
	}
	switch {
	case relID == nil:
		add("deployed", "The approved release runs in "+final, "fail", "no approved release", nil)
	default:
		n = count(`SELECT count(*) FROM dl_deployments WHERE release_id=$1 AND stage=$2 AND status='succeeded'`, *relID, final)
		add("deployed", "The approved release runs in "+final, pf(n > 0), fmt.Sprintf("%d succeeded deployments of %s to %s", n, deref(relVersion), final), refs("release_id", relID))
	}

	// Recovery.
	policies := slices.Clone(in.BackupPolicies)
	if pathBackup != nil && !slices.Contains(policies, *pathBackup) {
		policies = append(policies, *pathBackup)
	}
	if len(policies) == 0 {
		add("backups", "Backups are taken and verified on schedule", "fail", "no backup policy is linked to this service", nil)
	} else {
		var stale []string
		for _, p := range policies {
			var name string
			var enabled bool
			var interval int
			var last *time.Time
			err := tx.QueryRow(ctx, `SELECT name, enabled, interval_hours, (SELECT max(completed_at) FROM backups b WHERE b.policy_id=p.id AND b.status='verified')
				FROM backup_policies p WHERE id=$1`, p).Scan(&name, &enabled, &interval, &last)
			switch {
			case err != nil:
				stale = append(stale, p+": not found")
			case !enabled:
				stale = append(stale, name+": disabled")
			case last == nil:
				stale = append(stale, name+": no verified backup")
			case now.Sub(*last) > 2*time.Duration(max(interval, 1))*time.Hour:
				stale = append(stale, fmt.Sprintf("%s: last verified backup %s ago (interval %dh)", name, now.Sub(*last).Round(time.Minute), interval))
			}
		}
		add("backups", "Backups are taken and verified on schedule", pf(len(stale) == 0), map[bool]string{true: fmt.Sprintf("%d policies with a recent verified backup", len(policies)), false: fmt.Sprint(stale)}[len(stale) == 0],
			map[string]any{"backup_policy_ids": policies})
	}
	if in.DRPlanID == "" {
		add("dr_drill", "A disaster-recovery drill passed recently", "fail", "no DR plan is linked to this service", nil)
	} else {
		var name string
		var interval int
		var last *time.Time
		err := tx.QueryRow(ctx, `SELECT name, drill_interval_days, (SELECT max(finished_at) FROM dr_drills d WHERE d.plan_id=p.id AND d.status='passed') FROM dr_plans p WHERE id=$1`, in.DRPlanID).
			Scan(&name, &interval, &last)
		switch {
		case err != nil:
			add("dr_drill", "A disaster-recovery drill passed recently", "fail", "DR plan not found", refs("dr_plan_id", &in.DRPlanID))
		case last == nil:
			add("dr_drill", "A disaster-recovery drill passed recently", "fail", name+": no passed drill", refs("dr_plan_id", &in.DRPlanID))
		default:
			age := now.Sub(*last)
			add("dr_drill", "A disaster-recovery drill passed recently", pf(age <= time.Duration(max(interval, 1))*24*time.Hour),
				fmt.Sprintf("%s: last passed drill %s ago (interval %d days)", name, age.Round(time.Minute), interval), refs("dr_plan_id", &in.DRPlanID))
		}
	}
	n = count(`SELECT count(*) FROM incidents WHERE service_id=$1 AND severity IN ('sev1','sev2') AND status IN ('triggered','acknowledged','mitigated')`, in.ServiceID)
	add("open_incidents", "No open sev1 or sev2 incidents", pf(n == 0), fmt.Sprintf("%d open sev1/sev2 incidents", n), nil)
	n = count(`SELECT count(*) FROM incidents i WHERE service_id=$1 AND severity IN ('sev1','sev2') AND status IN ('resolved','closed') AND started_at > $2
		AND NOT EXISTS (SELECT 1 FROM postmortems p WHERE p.incident_id=i.id AND p.status='published')`, in.ServiceID, now.AddDate(0, 0, -90))
	add("postmortems", "Recent major incidents have a published postmortem", pf(n == 0), fmt.Sprintf("%d resolved sev1/sev2 incidents in 90 days without a published postmortem", n), nil)

	ev := &Evaluation{ID: ids.New(), ServiceID: in.ServiceID, ServiceName: svc.name, Profile: in.Profile, Inputs: in, EvaluatedBy: actor, Blocking: []string{}}
	for i := range checks {
		c := &checks[i]
		if c.Status == "fail" && !c.Required {
			c.Status = "warn"
		}
		if c.Status == "pass" {
			ev.Passed++
		}
		if c.Status == "fail" {
			ev.Blocking = append(ev.Blocking, c.ID)
		}
	}
	ev.Checks, ev.Total = checks, len(checks)
	ev.Verdict = "ready"
	if len(ev.Blocking) > 0 {
		ev.Verdict = "not_ready"
	}
	item, err := evidence.NewItem("evaluation", ev)
	if err != nil {
		return nil, err
	}
	rec, err := s.Evidence.Save(ctx, tx, tenantID, cellID, &evidence.Bundle{Subject: "service:" + in.ServiceID, Kind: "readiness_evaluation", CreatedAt: now,
		Items:   []evidence.BundleItem{item},
		Summary: map[string]any{"profile": in.Profile, "verdict": ev.Verdict, "passed": ev.Passed, "total": ev.Total, "blocking": ev.Blocking}})
	if err != nil {
		return nil, err
	}
	ev.EvidenceID = &rec.ID
	cj, _ := json.Marshal(ev.Checks)
	ij, _ := json.Marshal(in)
	if err := tx.QueryRow(ctx, `INSERT INTO readiness_evaluations(id,tenant_id,cell_id,service_id,profile,verdict,passed,total,blocking,checks,inputs,evidence_id,evaluated_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) RETURNING created_at`, ev.ID, tenantID, cellID, in.ServiceID, in.Profile, ev.Verdict, ev.Passed, ev.Total, ev.Blocking, cj, ij, rec.ID, actor).
		Scan(&ev.CreatedAt); err != nil {
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "readiness.evaluated", Target: "service:" + in.ServiceID, Outcome: "success",
		Payload: map[string]any{"evaluation_id": ev.ID, "profile": in.Profile, "verdict": ev.Verdict, "blocking": ev.Blocking}}); err != nil {
		return nil, err
	}
	return ev, nil
}

func refs(k string, v *string) map[string]any {
	if v == nil {
		return nil
	}
	return map[string]any{k: *v}
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

const cols = `e.id, e.service_id::text, s.name, e.profile, e.verdict, e.passed, e.total, e.blocking, e.checks, e.inputs, e.evidence_id::text, e.evaluated_by, e.created_at`

func scan(r pgx.CollectableRow) (Evaluation, error) {
	var e Evaluation
	var cj, ij []byte
	err := r.Scan(&e.ID, &e.ServiceID, &e.ServiceName, &e.Profile, &e.Verdict, &e.Passed, &e.Total, &e.Blocking, &cj, &ij, &e.EvidenceID, &e.EvaluatedBy, &e.CreatedAt)
	_ = json.Unmarshal(cj, &e.Checks)
	_ = json.Unmarshal(ij, &e.Inputs)
	return e, err
}

// List returns evaluations, newest first, optionally for one service.
func (s *Service) List(ctx context.Context, tx pgx.Tx, serviceID string, before string) ([]Evaluation, error) {
	rows, err := tx.Query(ctx, `SELECT `+cols+` FROM readiness_evaluations e JOIN ops_services s ON s.id=e.service_id
		WHERE ($1 = '' OR e.service_id::text = $1) AND ($2='' OR (e.created_at,e.id) < (SELECT created_at,id FROM readiness_evaluations WHERE id=nullif($2,'')::uuid)) ORDER BY e.created_at DESC, e.id DESC LIMIT 100`, serviceID, before)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scan)
}

// Get returns one evaluation.
func (s *Service) Get(ctx context.Context, tx pgx.Tx, id string) (*Evaluation, error) {
	if !ids.Valid(id) {
		return nil, &Error{404, "evaluation not found"}
	}
	rows, err := tx.Query(ctx, `SELECT `+cols+` FROM readiness_evaluations e JOIN ops_services s ON s.id=e.service_id WHERE e.id=$1`, id)
	if err != nil {
		return nil, err
	}
	e, err := pgx.CollectExactlyOneRow(rows, scan)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, &Error{404, "evaluation not found"}
	}
	return &e, err
}
