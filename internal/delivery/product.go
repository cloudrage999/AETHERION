package delivery

// Product delivery workflow (CAP-RPF-010, CAP-S2P-013, CAP-S2P-015).
//
// A service's promotion stages can be bound to real environments. Deploying a release to a bound
// stage upgrades that environment, setting one blueprint input (for example a container image) to
// the release's value, and the deployment finishes when the environment settles: ready means the
// release runs there, failed fails the deployment and rolls the environment back to the release
// that ran before. The last stage can require a recent production readiness verdict. Delivery
// status puts the whole path in one view: what runs in each stage and what the next step needs.

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/blueprint"
	"github.com/aetherion/aetherion/internal/change"
	"github.com/aetherion/aetherion/internal/environment"
	"github.com/aetherion/aetherion/internal/platform/ids"
)

// StageTarget binds a promotion stage to the environment that runs it.
type StageTarget struct {
	ServiceID       string    `json:"service_id"`
	Stage           string    `json:"stage"`
	EnvironmentID   string    `json:"environment_id"`
	EnvironmentName string    `json:"environment_name"`
	EnvironmentType string    `json:"environment_type"`
	Input           string    `json:"input"`
	ValueTemplate   string    `json:"value_template"`
	UpdatedBy       string    `json:"updated_by"`
	UpdatedAt       time.Time `json:"updated_at"`
}

// StageTargetInput sets a stage's environment. ValueTemplate is the input's value for a release;
// {version} is replaced by the release version (default "{version}").
type StageTargetInput struct {
	EnvironmentID string `json:"environment_id"`
	Input         string `json:"input"`
	ValueTemplate string `json:"value_template"`
}

var inputNameRe = regexp.MustCompile(`^[a-z][a-zA-Z0-9_]{0,62}$`)

const targetCols = `t.service_id::text, t.stage, t.environment_id::text, e.name, e.type, t.input, t.value_template, t.updated_by, t.updated_at`
const targetFrom = ` FROM dl_stage_targets t JOIN environments e ON e.id=t.environment_id`

func scanTarget(r pgx.CollectableRow) (StageTarget, error) {
	var t StageTarget
	err := r.Scan(&t.ServiceID, &t.Stage, &t.EnvironmentID, &t.EnvironmentName, &t.EnvironmentType, &t.Input, &t.ValueTemplate, &t.UpdatedBy, &t.UpdatedAt)
	return t, err
}

// StageTargets lists a service's bound stages.
func (s *Service) StageTargets(ctx context.Context, tx pgx.Tx, serviceID string) ([]StageTarget, error) {
	if !ids.Valid(serviceID) {
		return nil, bad("invalid service id")
	}
	rows, err := tx.Query(ctx, `SELECT `+targetCols+targetFrom+` WHERE t.service_id=$1 ORDER BY t.stage`, serviceID)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, scanTarget)
	if out == nil {
		out = []StageTarget{}
	}
	return out, err
}

func (s *Service) stageTarget(ctx context.Context, tx pgx.Tx, serviceID, stage string) (*StageTarget, error) {
	rows, err := tx.Query(ctx, `SELECT `+targetCols+targetFrom+` WHERE t.service_id=$1 AND t.stage=$2`, serviceID, stage)
	if err != nil {
		return nil, err
	}
	t, err := pgx.CollectExactlyOneRow(rows, scanTarget)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return &t, err
}

// PutStageTarget binds a stage of the service's promotion path to an environment. The
// environment's blueprint must declare the input as a string, a production stage must be a
// production environment, and an environment runs at most one stage.
func (s *Service) PutStageTarget(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, serviceID, stage string, in StageTargetInput) (*StageTarget, error) {
	path, err := s.GetPath(ctx, tx, serviceID)
	if err != nil {
		return nil, err
	}
	if !path.Configured {
		return nil, bad("set the service's promotion path before binding stages to environments")
	}
	if !slices.Contains(path.Stages, stage) {
		return nil, bad("stage %q is not on this service's promotion path (%s)", stage, strings.Join(path.Stages, " → "))
	}
	if !ids.Valid(in.EnvironmentID) {
		return nil, bad("environment_id is required")
	}
	if !inputNameRe.MatchString(in.Input) {
		return nil, bad("input must name a blueprint input")
	}
	if in.ValueTemplate == "" {
		in.ValueTemplate = "{version}"
	}
	if len(in.ValueTemplate) > 300 || !strings.Contains(in.ValueTemplate, "{version}") {
		return nil, bad("value_template must contain {version} and be at most 300 characters")
	}
	env, err := s.Envs.Get(ctx, tx, in.EnvironmentID)
	if err != nil {
		return nil, bad("environment not found")
	}
	if env.Purpose == "blueprint_test" || env.Status == environment.StatusTornDown || env.Status == environment.StatusTearingDown {
		return nil, bad("environment %s cannot run a stage (%s)", env.Name, env.Status)
	}
	if stage == "production" && env.Type != "production" {
		return nil, bad("the production stage must run in a production environment; %s is %s", env.Name, env.Type)
	}
	if env.Type == "production" && stage != path.Stages[len(path.Stages)-1] {
		return nil, bad("production environment %s can only run the last stage (%s)", env.Name, path.Stages[len(path.Stages)-1])
	}
	bp, err := s.Envs.Blueprints.Get(ctx, tx, env.BlueprintID)
	if err != nil {
		return nil, err
	}
	spec, err := blueprint.FromJSON(bp.Spec)
	if err != nil {
		return nil, err
	}
	declared := false
	for _, i := range spec.Inputs {
		if i.Name == in.Input {
			if i.Type != "" && i.Type != "string" {
				return nil, bad("input %s of %s@%s is %s; a release value needs a string input", in.Input, bp.Name, bp.Version, i.Type)
			}
			declared = true
		}
	}
	if !declared {
		return nil, bad("blueprint %s@%s declares no input %q", bp.Name, bp.Version, in.Input)
	}
	var other string
	if err := tx.QueryRow(ctx, `SELECT service_id::text||'/'||stage FROM dl_stage_targets WHERE environment_id=$1 AND NOT (service_id=$2 AND stage=$3)`,
		in.EnvironmentID, serviceID, stage).Scan(&other); err == nil {
		return nil, conflict("environment %s already runs %s", env.Name, other)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO dl_stage_targets (tenant_id, cell_id, service_id, stage, environment_id, input, value_template, updated_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
		ON CONFLICT (tenant_id, service_id, stage) DO UPDATE SET environment_id=EXCLUDED.environment_id, input=EXCLUDED.input,
			value_template=EXCLUDED.value_template, updated_by=EXCLUDED.updated_by, updated_at=now()`,
		tenantID, cellID, serviceID, stage, in.EnvironmentID, in.Input, in.ValueTemplate, actor); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "stage_target.updated", "service:"+serviceID,
		map[string]any{"stage": stage, "environment_id": in.EnvironmentID, "input": in.Input}); err != nil {
		return nil, err
	}
	return s.stageTarget(ctx, tx, serviceID, stage)
}

// DeleteStageTarget unbinds a stage; its deployments are reported by the CD system again.
func (s *Service) DeleteStageTarget(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, serviceID, stage string) error {
	if !ids.Valid(serviceID) {
		return bad("invalid service id")
	}
	ct, err := tx.Exec(ctx, `DELETE FROM dl_stage_targets WHERE service_id=$1 AND stage=$2`, serviceID, stage)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return &Error{404, "stage is not bound to an environment"}
	}
	return s.audit(ctx, tx, tenantID, cellID, actor, "stage_target.deleted", "service:"+serviceID, map[string]any{"stage": stage})
}

// applyTarget upgrades the stage's environment to the release and links the deployment to the
// new environment revision.
func (s *Service) applyTarget(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, deploymentID string, t *StageTarget, version string) error {
	value := strings.ReplaceAll(t.ValueTemplate, "{version}", version)
	plan, env, err := s.Envs.Upgrade(ctx, tx, tenantID, cellID, "", actor, t.EnvironmentID, environment.UpgradeRequest{
		Inputs: map[string]any{t.Input: value}, Reason: "deployment " + deploymentID + ": release " + version}, deploymentID)
	if err != nil {
		var inv *change.ErrInvalid
		var cf *change.ErrConflict
		switch {
		case errors.As(err, &inv):
			return bad("environment %s: %s", t.EnvironmentName, inv.Msg)
		case errors.As(err, &cf):
			return conflict("environment %s: %s", t.EnvironmentName, cf.Msg)
		}
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE dl_deployments SET environment_id=$2, env_revision=$3 WHERE id=$1`, deploymentID, env.ID, plan.Revision)
	return err
}

// OnEnvironmentSettled finishes the deployment that is upgrading the environment, if any.
func (s *Service) OnEnvironmentSettled(ctx context.Context, tx pgx.Tx, tenantID, cellID, envID, to string) error {
	if to != environment.StatusReady && to != environment.StatusFailed {
		return nil
	}
	var id string
	var rev int
	err := tx.QueryRow(ctx, `SELECT d.id::text, d.env_revision FROM dl_deployments d JOIN environments e ON e.id=d.environment_id
		WHERE d.environment_id=$1 AND d.status='in_progress' AND d.env_revision=e.revision`, envID).Scan(&id, &rev)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	d, err := s.GetDeployment(ctx, tx, id)
	if err != nil {
		return err
	}
	now := s.now()
	for i := range d.Steps {
		d.Steps[i].CompletedAt = &now
		d.Steps[i].Note = fmt.Sprintf("environment revision %d is %s", rev, to)
		d.Steps[i].Status = map[string]string{environment.StatusReady: "succeeded", environment.StatusFailed: "failed"}[to]
	}
	if to == environment.StatusReady {
		_, err := s.finish(ctx, tx, tenantID, cellID, "system:delivery", d, "succeeded", "")
		return err
	}
	var envErr *string
	_ = tx.QueryRow(ctx, `SELECT error FROM environments WHERE id=$1`, envID).Scan(&envErr)
	reason := fmt.Sprintf("environment revision %d failed", rev)
	if envErr != nil && *envErr != "" {
		reason += ": " + *envErr
	}
	if _, err := s.finish(ctx, tx, tenantID, cellID, "system:delivery", d, "failed", reason); err != nil {
		return err
	}
	if d.PreviousID == nil {
		return nil
	}
	// Roll the environment back to the release that ran before. A refused rollback must not undo
	// the environment's own settlement, so it runs in a savepoint and is recorded on failure.
	sp, err := tx.Begin(ctx)
	if err != nil {
		return err
	}
	if _, err := s.startRollback(ctx, sp, tenantID, cellID, "system:delivery", d, *d.PreviousID, "automatic rollback: "+reason); err != nil {
		_ = sp.Rollback(ctx)
		return s.audit(ctx, tx, tenantID, cellID, "system:delivery", "deployment.rollback_refused", "deployment:"+d.ID, map[string]any{"error": err.Error()})
	}
	return sp.Commit(ctx)
}

// readinessGate requires a recent ready verdict before the last stage when the path asks for one.
func (s *Service) readinessGate(ctx context.Context, tx pgx.Tx, path *PromotionPath, r *Release, idx int, add func(n, st, d string)) error {
	if idx != len(path.Stages)-1 || len(path.Stages) < 2 {
		return nil
	}
	if !path.RequireReadiness {
		add("readiness", "skipped", "the promotion path does not require a production readiness verdict")
		return nil
	}
	var id, profile, verdict string
	var blocking []string
	var at time.Time
	err := tx.QueryRow(ctx, `SELECT id::text, profile, verdict, blocking, created_at FROM readiness_evaluations
		WHERE service_id=$1 AND profile IN ('prelaunch','production') ORDER BY created_at DESC LIMIT 1`, r.ServiceID).Scan(&id, &profile, &verdict, &blocking, &at)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		add("readiness", "fail", "no prelaunch or production readiness evaluation exists for the service")
	case err != nil:
		return err
	case at.Before(s.now().Add(-time.Duration(path.ReadinessMaxAgeHours) * time.Hour)):
		add("readiness", "fail", fmt.Sprintf("newest readiness evaluation %s is older than %d hours", id, path.ReadinessMaxAgeHours))
	case verdict != "ready":
		add("readiness", "fail", fmt.Sprintf("%s readiness evaluation %s is not ready: %s", profile, id, strings.Join(blocking, ", ")))
	default:
		add("readiness", "pass", fmt.Sprintf("%s readiness evaluation %s is ready", profile, id))
	}
	return nil
}

// StageStatus is one stage of the product delivery view.
type StageStatus struct {
	Stage       string       `json:"stage"`
	Target      *StageTarget `json:"target,omitempty"`
	Running     *string      `json:"running_version"`
	Active      *Deployment  `json:"active_deployment,omitempty"`
	Last        *Deployment  `json:"last_deployment,omitempty"`
	Candidate   *string      `json:"candidate_version,omitempty"`
	Gates       []Gate       `json:"gates,omitempty"`
	State       string       `json:"state"` // current | in_progress | ready | blocked | waiting | no_release
	Explanation string       `json:"explanation"`
}

// ProductDelivery is the delivery workflow of a service from first stage to production.
type ProductDelivery struct {
	ServiceID string         `json:"service_id"`
	Path      *PromotionPath `json:"path"`
	Release   *Release       `json:"release,omitempty"`
	Stages    []StageStatus  `json:"stages"`
	Next      string         `json:"next"`
}

// Delivery evaluates where the newest approved release stands on the path, stage by stage, and
// names the next step. It changes nothing.
func (s *Service) Delivery(ctx context.Context, tx pgx.Tx, tenantID, serviceID string) (*ProductDelivery, error) {
	if !ids.Valid(serviceID) {
		return nil, bad("invalid service id")
	}
	if _, err := s.Ops.GetService(ctx, tx, serviceID); err != nil {
		return nil, err
	}
	path, err := s.GetPath(ctx, tx, serviceID)
	if err != nil {
		return nil, err
	}
	out := &ProductDelivery{ServiceID: serviceID, Path: path}
	var relID string
	err = tx.QueryRow(ctx, `SELECT id::text FROM dl_releases WHERE service_id=$1 AND status='approved' ORDER BY approved_at DESC LIMIT 1`, serviceID).Scan(&relID)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	if relID != "" {
		if out.Release, err = s.GetRelease(ctx, tx, relID); err != nil {
			return nil, err
		}
	}
	next := ""
	for _, st := range path.Stages {
		ss := StageStatus{Stage: st}
		if ss.Target, err = s.stageTarget(ctx, tx, serviceID, st); err != nil {
			return nil, err
		}
		cur, err := s.current(ctx, tx, serviceID, st)
		if err != nil {
			return nil, err
		}
		if cur != nil {
			ss.Running = &cur.Version
		}
		if ds, err := s.Deployments(ctx, tx, serviceID, st, "", 1); err != nil {
			return nil, err
		} else if len(ds) > 0 {
			ss.Last = &ds[0]
			if ds[0].Status == "in_progress" {
				ss.Active = &ds[0]
			}
		}
		switch {
		case out.Release == nil:
			ss.State, ss.Explanation = "no_release", "no approved release yet"
		case ss.Active != nil:
			ss.State, ss.Explanation = "in_progress", "deploying "+ss.Active.Version
			if ss.Active.EnvironmentID != nil && ss.Target != nil {
				ss.Explanation += " by upgrading environment " + ss.Target.EnvironmentName
			}
		case cur != nil && cur.ReleaseID == out.Release.ID:
			ss.State, ss.Explanation = "current", out.Release.Version+" runs here"
		default:
			v := out.Release.Version
			ss.Candidate = &v
			gates, err := s.Gates(ctx, tx, tenantID, out.Release, st)
			if err != nil {
				return nil, err
			}
			ss.Gates = gates
			var failed []string
			for _, g := range gates {
				if g.Status == "fail" {
					failed = append(failed, g.Name)
				}
			}
			switch {
			case len(failed) == 0:
				ss.State, ss.Explanation = "ready", "every gate passes; "+v+" can be deployed"
			case len(failed) == 1 && failed[0] == "promotion":
				ss.State, ss.Explanation = "waiting", "waits for the previous stage"
			default:
				ss.State, ss.Explanation = "blocked", "failing gates: "+strings.Join(failed, ", ")
			}
		}
		if next == "" {
			switch ss.State {
			case "in_progress":
				next = "wait for the deployment of " + ss.Active.Version + " to " + st
			case "ready":
				next = "deploy " + out.Release.Version + " to " + st
			case "blocked":
				next = "fix the failing gates for " + st + ": " + strings.TrimPrefix(ss.Explanation, "failing gates: ")
			}
		}
		out.Stages = append(out.Stages, ss)
	}
	switch {
	case out.Release == nil:
		out.Next = "create a release and have someone other than its creator approve it"
	case next == "":
		out.Next = out.Release.Version + " runs in every stage"
	default:
		out.Next = next
	}
	return out, nil
}
