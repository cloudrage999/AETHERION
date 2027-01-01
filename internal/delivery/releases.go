package delivery

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/backup"
	"github.com/aetherion/aetherion/internal/evidence"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/internal/quality"
)

// ---- releases (CAP-DEL-007) ----

// DBMigration declares that a release changes a database schema (CAP-DEL-013).
type DBMigration struct {
	Description string `json:"description"`
	Reversible  bool   `json:"reversible"`
}

// Release is a versioned set of artifacts for one service.
type Release struct {
	ID          string       `json:"id"`
	ServiceID   string       `json:"service_id"`
	Version     string       `json:"version"`
	Notes       string       `json:"notes"`
	RunID       *string      `json:"run_id,omitempty"`
	DBMigration *DBMigration `json:"db_migration,omitempty"`
	Status      string       `json:"status"`
	CreatedBy   string       `json:"created_by"`
	ApprovedBy  *string      `json:"approved_by,omitempty"`
	ApprovedAt  *time.Time   `json:"approved_at,omitempty"`
	CreatedAt   time.Time    `json:"created_at"`
	ArtifactIDs []string     `json:"artifact_ids"`
	Deployed    []StageState `json:"deployed,omitempty"`
}

// StageState says what a stage runs now.
type StageState struct {
	Stage        string    `json:"stage"`
	DeploymentID string    `json:"deployment_id"`
	Status       string    `json:"status"`
	At           time.Time `json:"at"`
}

// ReleaseInput creates a release.
type ReleaseInput struct {
	ServiceID   string       `json:"service_id"`
	Version     string       `json:"version"`
	Notes       string       `json:"notes"`
	RunID       *string      `json:"run_id"`
	ArtifactIDs []string     `json:"artifact_ids"`
	DBMigration *DBMigration `json:"db_migration"`
}

// CreateRelease records a release. Artifacts default to those the linked run produced.
func (s *Service) CreateRelease(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in ReleaseInput) (*Release, error) {
	in.Version = strings.TrimSpace(in.Version)
	if in.Version == "" || len(in.Version) > 100 || strings.ContainsAny(in.Version, " /") {
		return nil, bad("version is required (no spaces or slashes)")
	}
	if _, err := s.Ops.GetService(ctx, tx, in.ServiceID); err != nil {
		return nil, bad("service not found")
	}
	if len(in.Notes) > 20000 {
		return nil, bad("notes are at most 20000 characters")
	}
	if in.RunID != nil {
		r, err := s.GetRun(ctx, tx, *in.RunID)
		if err != nil {
			return nil, bad("run not found")
		}
		if len(in.ArtifactIDs) == 0 {
			in.ArtifactIDs = r.ArtifactIDs
		}
	}
	if len(in.ArtifactIDs) == 0 || len(in.ArtifactIDs) > 50 {
		return nil, bad("a release needs 1 to 50 artifacts (or a run that produced them)")
	}
	for _, a := range in.ArtifactIDs {
		if _, err := s.SupplyChain.GetArtifact(ctx, tx, a); err != nil {
			return nil, bad("artifact %s not found", a)
		}
	}
	var mig []byte
	if in.DBMigration != nil {
		if strings.TrimSpace(in.DBMigration.Description) == "" {
			return nil, bad("db_migration needs a description")
		}
		mig, _ = json.Marshal(in.DBMigration)
	}
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO dl_releases (id, tenant_id, cell_id, service_id, version, notes, run_id, db_migration, status, created_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'draft',$9)`,
		id, tenantID, cellID, in.ServiceID, in.Version, in.Notes, in.RunID, mig, actor); err != nil {
		if db.IsUniqueViolation(err) {
			return nil, conflict("release %s already exists for this service", in.Version)
		}
		return nil, err
	}
	for _, a := range in.ArtifactIDs {
		if _, err := tx.Exec(ctx, `INSERT INTO dl_release_artifacts (tenant_id, cell_id, release_id, artifact_id) VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING`, tenantID, cellID, id, a); err != nil {
			return nil, err
		}
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "release.created", "release:"+id, map[string]any{"service_id": in.ServiceID, "version": in.Version, "artifacts": len(in.ArtifactIDs)}); err != nil {
		return nil, err
	}
	return s.GetRelease(ctx, tx, id)
}

const releaseCols = `id::text, service_id::text, version, notes, run_id::text, db_migration, status, created_by, approved_by, approved_at, created_at`

func scanRelease(r pgx.Row) (*Release, error) {
	var x Release
	var mig []byte
	if err := r.Scan(&x.ID, &x.ServiceID, &x.Version, &x.Notes, &x.RunID, &mig, &x.Status, &x.CreatedBy, &x.ApprovedBy, &x.ApprovedAt, &x.CreatedAt); err != nil {
		return nil, err
	}
	if len(mig) > 0 {
		x.DBMigration = &DBMigration{}
		if err := json.Unmarshal(mig, x.DBMigration); err != nil {
			return nil, err
		}
	}
	return &x, nil
}

// GetRelease returns a release with its artifacts and where it is deployed.
func (s *Service) GetRelease(ctx context.Context, tx pgx.Tx, id string) (*Release, error) {
	if !ids.Valid(id) {
		return nil, db.ErrNotFound
	}
	r, err := scanRelease(tx.QueryRow(ctx, `SELECT `+releaseCols+` FROM dl_releases WHERE id=$1`, id))
	if err != nil {
		return nil, db.NotFound(err)
	}
	return r, s.decorateRelease(ctx, tx, r)
}

func (s *Service) decorateRelease(ctx context.Context, tx pgx.Tx, r *Release) error {
	rows, err := tx.Query(ctx, `SELECT artifact_id::text FROM dl_release_artifacts WHERE release_id=$1 ORDER BY artifact_id`, r.ID)
	if err != nil {
		return err
	}
	if r.ArtifactIDs, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
		return err
	}
	rows, err = tx.Query(ctx, `SELECT DISTINCT ON (stage) stage, id::text, status, created_at FROM dl_deployments WHERE release_id=$1 ORDER BY stage, created_at DESC`, r.ID)
	if err != nil {
		return err
	}
	r.Deployed, err = pgx.CollectRows(rows, func(rw pgx.CollectableRow) (StageState, error) {
		var x StageState
		return x, rw.Scan(&x.Stage, &x.DeploymentID, &x.Status, &x.At)
	})
	return err
}

// Releases lists a service's releases, newest first.
func (s *Service) Releases(ctx context.Context, tx pgx.Tx, serviceID string, before string, limit int) ([]Release, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := tx.Query(ctx, `SELECT `+releaseCols+` FROM dl_releases WHERE ($1='' OR service_id::text=$1) AND ($3='' OR (created_at,id) < (SELECT created_at,id FROM dl_releases WHERE id=nullif($3,'')::uuid)) ORDER BY created_at DESC, id DESC LIMIT $2`, serviceID, limit, before)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Release, error) { x, err := scanRelease(r); return *x, err })
	if err != nil {
		return nil, err
	}
	for i := range out {
		if err := s.decorateRelease(ctx, tx, &out[i]); err != nil {
			return nil, err
		}
	}
	if out == nil {
		out = []Release{}
	}
	return out, nil
}

// ApproveRelease approves a draft. The creator can never approve their own release.
func (s *Service) ApproveRelease(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id string) (*Release, error) {
	r, err := s.GetRelease(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if r.Status != "draft" {
		return nil, conflict("release is %s", r.Status)
	}
	if r.CreatedBy == actor {
		return nil, forbidden("the person who created a release cannot approve it")
	}
	if _, err := tx.Exec(ctx, `UPDATE dl_releases SET status='approved', approved_by=$2, approved_at=now() WHERE id=$1`, id, actor); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "release.approved", "release:"+id, map[string]any{"version": r.Version}); err != nil {
		return nil, err
	}
	return s.GetRelease(ctx, tx, id)
}

// ---- promotion paths (CAP-DEL-008) ----

// PromotionPath orders the stages a service's releases move through.
type PromotionPath struct {
	ServiceID         string   `json:"service_id"`
	Stages            []string `json:"stages"`
	BackupPolicyID    *string  `json:"backup_policy_id,omitempty"`
	BackupMaxAgeHours int      `json:"backup_max_age_hours"`
	// RequireReadiness gates the last stage on a recent ready verdict from a prelaunch or
	// production readiness evaluation of the service (CAP-S2P-015).
	RequireReadiness     bool       `json:"require_readiness"`
	ReadinessMaxAgeHours int        `json:"readiness_max_age_hours"`
	UpdatedBy            string     `json:"updated_by,omitempty"`
	UpdatedAt            *time.Time `json:"updated_at,omitempty"`
	Configured           bool       `json:"configured"`
}

// GetPath returns a service's promotion path (default: development, staging, production).
func (s *Service) GetPath(ctx context.Context, tx pgx.Tx, serviceID string) (*PromotionPath, error) {
	p := &PromotionPath{ServiceID: serviceID}
	err := tx.QueryRow(ctx, `SELECT stages, backup_policy_id::text, backup_max_age_hours, require_readiness, readiness_max_age_hours, updated_by, updated_at
		FROM dl_promotion_paths WHERE service_id::text=$1`, serviceID).
		Scan(&p.Stages, &p.BackupPolicyID, &p.BackupMaxAgeHours, &p.RequireReadiness, &p.ReadinessMaxAgeHours, &p.UpdatedBy, &p.UpdatedAt)
	switch {
	case err == pgx.ErrNoRows:
		p.Stages, p.BackupMaxAgeHours, p.ReadinessMaxAgeHours = []string{"development", "staging", "production"}, 24, 72
		return p, nil
	case err != nil:
		return nil, err
	}
	p.Configured = true
	return p, nil
}

// PutPath sets a service's promotion path.
func (s *Service) PutPath(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, serviceID string, in PromotionPath) (*PromotionPath, error) {
	if _, err := s.Ops.GetService(ctx, tx, serviceID); err != nil {
		return nil, err
	}
	if len(in.Stages) == 0 || len(in.Stages) > 10 {
		return nil, bad("stages needs 1 to 10 entries")
	}
	seen := map[string]bool{}
	for _, st := range in.Stages {
		if st == "" || len(st) > 50 || strings.ContainsAny(st, " /") || seen[st] {
			return nil, bad("stage names must be unique, non-empty and contain no spaces")
		}
		seen[st] = true
	}
	if in.BackupMaxAgeHours == 0 {
		in.BackupMaxAgeHours = 24
	}
	if in.BackupMaxAgeHours < 1 || in.BackupMaxAgeHours > 720 {
		return nil, bad("backup_max_age_hours must be between 1 and 720")
	}
	if in.ReadinessMaxAgeHours == 0 {
		in.ReadinessMaxAgeHours = 72
	}
	if in.ReadinessMaxAgeHours < 1 || in.ReadinessMaxAgeHours > 720 {
		return nil, bad("readiness_max_age_hours must be between 1 and 720")
	}
	if in.BackupPolicyID != nil {
		if _, err := s.Backups.GetPolicy(ctx, tx, *in.BackupPolicyID); err != nil {
			return nil, bad("backup policy not found")
		}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO dl_promotion_paths (tenant_id, cell_id, service_id, stages, backup_policy_id, backup_max_age_hours, require_readiness, readiness_max_age_hours, updated_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
		ON CONFLICT (tenant_id, service_id) DO UPDATE SET stages=EXCLUDED.stages, backup_policy_id=EXCLUDED.backup_policy_id, backup_max_age_hours=EXCLUDED.backup_max_age_hours,
			require_readiness=EXCLUDED.require_readiness, readiness_max_age_hours=EXCLUDED.readiness_max_age_hours, updated_by=EXCLUDED.updated_by, updated_at=now()`,
		tenantID, cellID, serviceID, in.Stages, in.BackupPolicyID, in.BackupMaxAgeHours, in.RequireReadiness, in.ReadinessMaxAgeHours, actor); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "promotion_path.updated", "service:"+serviceID, map[string]any{"stages": in.Stages, "require_readiness": in.RequireReadiness}); err != nil {
		return nil, err
	}
	return s.GetPath(ctx, tx, serviceID)
}

// ---- deployments (CAP-DEL-008/009/010/011/013/015) ----

// Step is one step of a deployment strategy.
type Step struct {
	Name          string     `json:"name"`
	TrafficPct    int        `json:"traffic_pct"`
	Status        string     `json:"status"` // pending | in_progress | succeeded | failed
	Note          string     `json:"note,omitempty"`
	CompletedAt   *time.Time `json:"completed_at,omitempty"`
	HealthChecked *string    `json:"health_checked,omitempty"`
	// VerificationID is the external verification that decided the step (CAP-DEL-012).
	VerificationID *string `json:"verification_id,omitempty"`
}

// Gate is one pre-deployment check.
type Gate struct {
	Name   string `json:"name"`
	Status string `json:"status"` // pass | fail | skipped
	Detail string `json:"detail"`
}

// Deployment is a release moving into a stage.
type Deployment struct {
	ID         string     `json:"id"`
	ServiceID  string     `json:"service_id"`
	ReleaseID  string     `json:"release_id"`
	Version    string     `json:"version"`
	Stage      string     `json:"stage"`
	Strategy   string     `json:"strategy"`
	Steps      []Step     `json:"steps"`
	StepIndex  int        `json:"step_index"`
	Status     string     `json:"status"`
	Gates      []Gate     `json:"gates"`
	RollbackOf *string    `json:"rollback_of,omitempty"`
	PreviousID *string    `json:"previous_id,omitempty"`
	Reason     string     `json:"reason"`
	EvidenceID *string    `json:"evidence_id,omitempty"`
	StartedBy  string     `json:"started_by"`
	CreatedAt  time.Time  `json:"created_at"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
	// EnvironmentID is the environment that runs the stage, when the stage has a target: the
	// deployment then upgrades that environment and finishes when it settles (CAP-S2P-013).
	EnvironmentID *string `json:"environment_id,omitempty"`
	EnvRevision   *int    `json:"environment_revision,omitempty"`
}

// DeployInput starts a deployment.
type DeployInput struct {
	ReleaseID   string `json:"release_id"`
	Stage       string `json:"stage"`
	Strategy    string `json:"strategy"`
	CanarySteps []int  `json:"canary_steps"`
}

func strategySteps(strategy string, canary []int) ([]Step, error) {
	switch strategy {
	case "", "rolling":
		return []Step{{Name: "rollout", TrafficPct: 100, Status: "in_progress"}}, nil
	case "blue_green":
		return []Step{{Name: "deploy green alongside blue", TrafficPct: 0, Status: "in_progress"}, {Name: "switch traffic to green", TrafficPct: 100, Status: "pending"}, {Name: "retire blue", TrafficPct: 100, Status: "pending"}}, nil
	case "canary":
		if len(canary) == 0 {
			canary = []int{10, 50, 100}
		}
		if len(canary) > 10 || canary[len(canary)-1] != 100 {
			return nil, bad("canary_steps must end at 100 and have at most 10 steps")
		}
		var out []Step
		last := 0
		for i, p := range canary {
			if p <= last || p > 100 {
				return nil, bad("canary_steps must increase strictly between 1 and 100")
			}
			last = p
			st := "pending"
			if i == 0 {
				st = "in_progress"
			}
			out = append(out, Step{Name: fmt.Sprintf("canary %d%%", p), TrafficPct: p, Status: st})
		}
		return out, nil
	}
	return nil, bad("strategy must be rolling, blue_green or canary")
}

const deployCols = `d.id::text, d.service_id::text, d.release_id::text, r.version, d.stage, d.strategy, d.steps, d.step_index, d.status, d.gates, d.rollback_of::text, d.previous_id::text, d.reason, d.evidence_id::text, d.started_by, d.created_at, d.finished_at, d.environment_id::text, d.env_revision`
const deployFrom = ` FROM dl_deployments d JOIN dl_releases r ON r.id=d.release_id`

func scanDeployment(r pgx.Row) (*Deployment, error) {
	var d Deployment
	var steps, gates []byte
	if err := r.Scan(&d.ID, &d.ServiceID, &d.ReleaseID, &d.Version, &d.Stage, &d.Strategy, &steps, &d.StepIndex, &d.Status, &gates, &d.RollbackOf, &d.PreviousID, &d.Reason, &d.EvidenceID, &d.StartedBy, &d.CreatedAt, &d.FinishedAt, &d.EnvironmentID, &d.EnvRevision); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(steps, &d.Steps); err != nil {
		return nil, err
	}
	return &d, json.Unmarshal(gates, &d.Gates)
}

// GetDeployment returns a deployment.
func (s *Service) GetDeployment(ctx context.Context, tx pgx.Tx, id string) (*Deployment, error) {
	if !ids.Valid(id) {
		return nil, db.ErrNotFound
	}
	d, err := scanDeployment(tx.QueryRow(ctx, `SELECT `+deployCols+deployFrom+` WHERE d.id=$1`, id))
	return d, db.NotFound(err)
}

// Deployments lists deployments, newest first.
func (s *Service) Deployments(ctx context.Context, tx pgx.Tx, serviceID, stage string, before string, limit int) ([]Deployment, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := tx.Query(ctx, `SELECT `+deployCols+deployFrom+` WHERE ($1='' OR d.service_id::text=$1) AND ($2='' OR d.stage=$2) AND ($4='' OR (d.created_at,d.id) < (SELECT created_at,id FROM dl_deployments WHERE id=nullif($4,'')::uuid)) ORDER BY d.created_at DESC, d.id DESC LIMIT $3`, serviceID, stage, limit, before)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Deployment, error) { d, err := scanDeployment(r); return *d, err })
	if out == nil {
		out = []Deployment{}
	}
	return out, err
}

func (s *Service) current(ctx context.Context, tx pgx.Tx, serviceID, stage string) (*Deployment, error) {
	d, err := scanDeployment(tx.QueryRow(ctx, `SELECT `+deployCols+deployFrom+` WHERE d.service_id=$1 AND d.stage=$2 AND d.status='succeeded' ORDER BY d.finished_at DESC LIMIT 1`, serviceID, stage))
	if err == pgx.ErrNoRows {
		return nil, nil
	}
	return d, err
}

// Gates evaluates every pre-deployment check for a release and stage. Nothing is skipped
// silently: a check that does not apply says why.
func (s *Service) Gates(ctx context.Context, tx pgx.Tx, tenantID string, r *Release, stage string) ([]Gate, error) {
	path, err := s.GetPath(ctx, tx, r.ServiceID)
	if err != nil {
		return nil, err
	}
	var gates []Gate
	add := func(n, st, d string) { gates = append(gates, Gate{n, st, d}) }
	idx := slices.Index(path.Stages, stage)
	if idx < 0 {
		return nil, bad("stage %q is not on this service's promotion path (%s)", stage, strings.Join(path.Stages, " → "))
	}

	if r.Status == "approved" {
		add("release_approved", "pass", "approved by "+deref(r.ApprovedBy))
	} else {
		add("release_approved", "fail", "release is "+r.Status+"; someone other than its creator must approve it")
	}

	if idx == 0 {
		add("promotion", "pass", stage+" is the first stage")
	} else {
		prev := path.Stages[idx-1]
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM dl_deployments WHERE release_id=$1 AND stage=$2 AND status='succeeded'`, r.ID, prev).Scan(&n); err != nil {
			return nil, err
		}
		if n > 0 {
			add("promotion", "pass", "succeeded in "+prev)
		} else {
			add("promotion", "fail", "must succeed in "+prev+" first")
		}
	}

	// Supply-chain admission for every artifact (CAP-DEL-015).
	var denied []string
	for _, a := range r.ArtifactIDs {
		dec, err := s.SupplyChain.Verify(ctx, tx, tenantID, a)
		if err != nil {
			return nil, err
		}
		if !dec.Allowed {
			var why []string
			for _, c := range dec.Checks {
				if c.Status == "fail" {
					why = append(why, c.Name)
				}
			}
			denied = append(denied, dec.Digest[:19]+"… ("+strings.Join(why, ", ")+")")
		}
	}
	if len(denied) == 0 {
		add("supply_chain", "pass", fmt.Sprintf("%d artifact(s) admitted by the supply-chain policy", len(r.ArtifactIDs)))
	} else {
		add("supply_chain", "fail", "not admitted: "+strings.Join(denied, "; "))
	}

	// Tests on the build run (CAP-DEL-004).
	if r.RunID == nil {
		add("tests", "fail", "no build run is linked, so there are no test results")
	} else {
		run, err := s.GetRun(ctx, tx, *r.RunID)
		if err != nil {
			return nil, err
		}
		switch {
		case run.Status != "succeeded":
			add("tests", "fail", "build run is "+run.Status)
		case run.Tests == nil:
			add("tests", "fail", "build run has no test reports")
		case run.Tests.Failures+run.Tests.Errors > 0:
			add("tests", "fail", fmt.Sprintf("%d failing test(s) on the build run", run.Tests.Failures+run.Tests.Errors))
		default:
			add("tests", "pass", fmt.Sprintf("%d tests passed (%d skipped)", run.Tests.Tests-run.Tests.Skipped, run.Tests.Skipped))
		}
	}

	// Code quality gate (CAP-CQS-003).
	if err := s.qualityGate(ctx, tx, r, add); err != nil {
		return nil, err
	}

	// Database migration gate (CAP-DEL-013).
	switch {
	case r.DBMigration == nil:
		add("db_migration", "skipped", "release declares no database migration")
	case path.BackupPolicyID == nil:
		add("db_migration", "fail", "release changes a database schema but the promotion path names no backup policy to protect it")
	default:
		bs, err := s.Backups.List(ctx, tx, backup.Filter{PolicyID: *path.BackupPolicyID, Status: backup.StatusVerified, Limit: 1})
		if err != nil {
			return nil, err
		}
		cutoff := s.now().Add(-time.Duration(path.BackupMaxAgeHours) * time.Hour)
		switch {
		case len(bs) == 0 || bs[0].CompletedAt == nil:
			add("db_migration", "fail", "no restore-verified backup exists for the database")
		case bs[0].CompletedAt.Before(cutoff):
			add("db_migration", "fail", fmt.Sprintf("newest verified backup is older than %d hours", path.BackupMaxAgeHours))
		case !r.DBMigration.Reversible && idx == len(path.Stages)-1 && idx > 0 && !s.rehearsed(ctx, tx, r.ID, path.Stages[:idx]):
			add("db_migration", "fail", "irreversible migration must succeed in an earlier stage first")
		default:
			note := "restore-verified backup " + bs[0].ID + " is recent"
			if !r.DBMigration.Reversible {
				note += "; irreversible migration"
			}
			add("db_migration", "pass", note)
		}
	}

	// Production readiness before the last stage (CAP-S2P-015).
	if err := s.readinessGate(ctx, tx, path, r, idx, add); err != nil {
		return nil, err
	}
	return gates, nil
}

func (s *Service) rehearsed(ctx context.Context, tx pgx.Tx, releaseID string, stages []string) bool {
	var n int
	_ = tx.QueryRow(ctx, `SELECT count(*) FROM dl_deployments WHERE release_id=$1 AND stage=ANY($2) AND status='succeeded'`, releaseID, stages).Scan(&n)
	return n > 0
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// Deploy evaluates the gates and starts a deployment. When a gate fails the attempt is
// recorded as blocked, with every failing gate named, and nothing starts.
func (s *Service) Deploy(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in DeployInput) (*Deployment, error) {
	r, err := s.GetRelease(ctx, tx, in.ReleaseID)
	if err != nil {
		if err == db.ErrNotFound {
			return nil, bad("release not found")
		}
		return nil, err
	}
	steps, err := strategySteps(in.Strategy, in.CanarySteps)
	if err != nil {
		return nil, err
	}
	if in.Strategy == "" {
		in.Strategy = "rolling"
	}
	gates, err := s.Gates(ctx, tx, tenantID, r, in.Stage)
	if err != nil {
		return nil, err
	}
	target, err := s.stageTarget(ctx, tx, r.ServiceID, in.Stage)
	if err != nil {
		return nil, err
	}
	if target != nil && in.Strategy != "rolling" {
		return nil, bad("stage %s deploys by upgrading environment %s, which applies a release in one rollout; use the rolling strategy", in.Stage, target.EnvironmentName)
	}
	status, reason := "in_progress", ""
	var failed []string
	for _, g := range gates {
		if g.Status == "fail" {
			failed = append(failed, g.Name)
		}
	}
	if len(failed) > 0 {
		status, reason = "blocked", "gates failed: "+strings.Join(failed, ", ")
	} else {
		var active string
		if err := tx.QueryRow(ctx, `SELECT id::text FROM dl_deployments WHERE service_id=$1 AND stage=$2 AND status='in_progress'`, r.ServiceID, in.Stage).Scan(&active); err == nil {
			return nil, conflict("deployment %s is already in progress in %s", active, in.Stage)
		}
	}
	var prevID *string
	if cur, err := s.current(ctx, tx, r.ServiceID, in.Stage); err != nil {
		return nil, err
	} else if cur != nil {
		prevID = &cur.ID
	}
	id := ids.New()
	sj, _ := json.Marshal(steps)
	gj, _ := json.Marshal(gates)
	var finished *time.Time
	if status == "blocked" {
		t := s.now()
		finished = &t
	}
	if _, err := tx.Exec(ctx, `INSERT INTO dl_deployments (id, tenant_id, cell_id, service_id, release_id, stage, strategy, steps, status, gates, previous_id, reason, started_by, finished_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
		id, tenantID, cellID, r.ServiceID, r.ID, in.Stage, in.Strategy, sj, status, gj, prevID, reason, actor, finished); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "deployment."+map[string]string{"in_progress": "started", "blocked": "blocked"}[status], "deployment:"+id,
		map[string]any{"release": r.Version, "stage": in.Stage, "strategy": in.Strategy, "failed_gates": failed}); err != nil {
		return nil, err
	}
	if status == "in_progress" && target != nil {
		if err := s.applyTarget(ctx, tx, tenantID, cellID, actor, id, target, r.Version); err != nil {
			return nil, err
		}
	}
	return s.GetDeployment(ctx, tx, id)
}

// AdvanceInput reports the outcome of the current step from the CD system.
type AdvanceInput struct {
	Outcome string `json:"outcome"` // succeeded | failed
	Note    string `json:"note"`
	// verification is set when an external verification reports the outcome.
	verification string
}

// Advance completes the current step. A failed step fails the deployment and rolls back to
// the previous release in the stage. Before a canary takes more traffic, the service's health
// (incidents, alerts, SLO burn) must be healthy; otherwise the canary is failed and rolled back.
func (s *Service) Advance(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id string, in AdvanceInput) (*Deployment, error) {
	d, err := s.GetDeployment(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if d.Status != "in_progress" {
		return nil, conflict("deployment is %s", d.Status)
	}
	if d.EnvironmentID != nil {
		return nil, conflict("this deployment upgrades environment %s and finishes when the environment settles; its outcome is not reported by hand", *d.EnvironmentID)
	}
	if in.Outcome != "succeeded" && in.Outcome != "failed" {
		return nil, bad("outcome must be succeeded or failed")
	}
	if len(in.Note) > 1000 {
		return nil, bad("note is at most 1000 characters")
	}
	now := s.now()
	st := &d.Steps[d.StepIndex]
	st.Note, st.CompletedAt = in.Note, &now
	if in.verification != "" {
		v := in.verification
		st.VerificationID = &v
	}
	if in.Outcome == "failed" {
		st.Status = "failed"
		return s.fail(ctx, tx, tenantID, cellID, actor, d, "step "+st.Name+" failed: "+in.Note)
	}
	if d.Strategy == "canary" && d.StepIndex+1 < len(d.Steps) {
		state, signals, err := s.health(ctx, tx, d.ServiceID)
		if err != nil {
			return nil, err
		}
		chk := state
		st.HealthChecked = &chk
		if state != "healthy" && state != "unknown" {
			st.Status = "failed"
			return s.fail(ctx, tx, tenantID, cellID, "system:delivery", d, "service health is "+state+" during canary ("+strings.Join(signals, "; ")+")")
		}
	}
	st.Status = "succeeded"
	if d.StepIndex+1 < len(d.Steps) {
		d.StepIndex++
		d.Steps[d.StepIndex].Status = "in_progress"
		sj, _ := json.Marshal(d.Steps)
		if _, err := tx.Exec(ctx, `UPDATE dl_deployments SET steps=$2, step_index=$3 WHERE id=$1`, d.ID, sj, d.StepIndex); err != nil {
			return nil, err
		}
		if err := s.audit(ctx, tx, tenantID, cellID, actor, "deployment.step_completed", "deployment:"+d.ID, map[string]any{"step": st.Name, "next": d.Steps[d.StepIndex].Name}); err != nil {
			return nil, err
		}
		return s.GetDeployment(ctx, tx, d.ID)
	}
	return s.finish(ctx, tx, tenantID, cellID, actor, d, "succeeded", "")
}

func (s *Service) health(ctx context.Context, tx pgx.Tx, serviceID string) (string, []string, error) {
	hs, err := s.Ops.Health(ctx, tx)
	if err != nil {
		return "", nil, err
	}
	for _, h := range hs {
		if h.ServiceID == serviceID {
			return h.State, h.Signals, nil
		}
	}
	return "unknown", nil, nil
}

func (s *Service) finish(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, d *Deployment, status, reason string) (*Deployment, error) {
	sj, _ := json.Marshal(d.Steps)
	now := s.now()
	r, err := s.GetRelease(ctx, tx, d.ReleaseID)
	if err != nil {
		return nil, err
	}
	d.Status, d.Reason, d.FinishedAt = status, reason, &now
	b := &evidence.Bundle{Subject: "deployment:" + d.ID, Kind: "deployment", CreatedAt: now, Summary: map[string]any{
		"release": r.Version, "stage": d.Stage, "strategy": d.Strategy, "status": status, "reason": reason}}
	for _, part := range []struct {
		n string
		v any
	}{{"release", r}, {"gates", d.Gates}, {"steps", d.Steps}} {
		it, err := evidence.NewItem(part.n, part.v)
		if err != nil {
			return nil, err
		}
		b.Items = append(b.Items, it)
	}
	rec, err := s.Evidence.Save(ctx, tx, tenantID, cellID, b)
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE dl_deployments SET steps=$2, status=$3, reason=$4, finished_at=$5, evidence_id=$6 WHERE id=$1`, d.ID, sj, status, reason, now, rec.ID); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "deployment."+status, "deployment:"+d.ID, map[string]any{"release": r.Version, "stage": d.Stage, "reason": reason, "evidence_id": rec.ID}); err != nil {
		return nil, err
	}
	if status == "succeeded" && d.RollbackOf != nil {
		if _, err := tx.Exec(ctx, `UPDATE dl_deployments SET status='rolled_back' WHERE id=$1 AND status IN ('failed','succeeded')`, *d.RollbackOf); err != nil {
			return nil, err
		}
	}
	return s.GetDeployment(ctx, tx, d.ID)
}

// fail marks a deployment failed and, when an earlier release ran in the stage, starts a
// rollback to it automatically (CAP-DEL-011).
func (s *Service) fail(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, d *Deployment, reason string) (*Deployment, error) {
	out, err := s.finish(ctx, tx, tenantID, cellID, actor, d, "failed", reason)
	if err != nil {
		return nil, err
	}
	if d.PreviousID != nil {
		if _, err := s.startRollback(ctx, tx, tenantID, cellID, "system:delivery", d, *d.PreviousID, "automatic rollback: "+reason); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (s *Service) startRollback(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, from *Deployment, toID, reason string) (*Deployment, error) {
	to, err := s.GetDeployment(ctx, tx, toID)
	if err != nil {
		return nil, err
	}
	var active string
	if err := tx.QueryRow(ctx, `SELECT id::text FROM dl_deployments WHERE service_id=$1 AND stage=$2 AND status='in_progress'`, from.ServiceID, from.Stage).Scan(&active); err == nil {
		return nil, conflict("deployment %s is in progress in %s; finish or fail it before rolling back", active, from.Stage)
	}
	steps, _ := strategySteps("rolling", nil)
	steps[0].Name = "roll back to " + to.Version
	sj, _ := json.Marshal(steps)
	gj, _ := json.Marshal([]Gate{{Name: "rollback", Status: "pass", Detail: "restores " + to.Version + ", which ran successfully in " + from.Stage}})
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO dl_deployments (id, tenant_id, cell_id, service_id, release_id, stage, strategy, steps, status, gates, rollback_of, previous_id, reason, started_by)
		VALUES ($1,$2,$3,$4,$5,$6,'rolling',$7,'in_progress',$8,$9,$10,$11,$12)`,
		id, tenantID, cellID, from.ServiceID, to.ReleaseID, from.Stage, sj, gj, from.ID, to.PreviousID, reason, actor); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "deployment.rollback_started", "deployment:"+id, map[string]any{"rollback_of": from.ID, "to_release": to.Version, "reason": reason}); err != nil {
		return nil, err
	}
	target, err := s.stageTarget(ctx, tx, from.ServiceID, from.Stage)
	if err != nil {
		return nil, err
	}
	if target != nil {
		if err := s.applyTarget(ctx, tx, tenantID, cellID, actor, id, target, to.Version); err != nil {
			return nil, err
		}
	}
	return s.GetDeployment(ctx, tx, id)
}

// Rollback rolls a stage back from a succeeded deployment to the release that ran before it.
func (s *Service) Rollback(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id, reason string) (*Deployment, error) {
	d, err := s.GetDeployment(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if d.Status != "succeeded" && d.Status != "failed" {
		return nil, conflict("only a succeeded or failed deployment can be rolled back (this one is %s)", d.Status)
	}
	if d.PreviousID == nil {
		return nil, conflict("nothing ran in %s before this deployment, so there is nothing to roll back to", d.Stage)
	}
	if strings.TrimSpace(reason) == "" {
		return nil, bad("reason is required")
	}
	return s.startRollback(ctx, tx, tenantID, cellID, actor, d, *d.PreviousID, reason)
}

func (s *Service) qualityGate(ctx context.Context, tx pgx.Tx, r *Release, add func(n, st, d string)) error {
	if s.Quality == nil {
		return nil
	}
	g, err := s.Quality.GetGate(ctx, tx)
	if err != nil {
		return err
	}
	if !g.Configured {
		add("quality", "skipped", "no quality gate is configured")
		return nil
	}
	if r.RunID == nil {
		add("quality", "fail", "no build run is linked, so the commit to check is unknown")
		return nil
	}
	var repo, commit string
	if err := tx.QueryRow(ctx, `SELECT p.repo, r.commit_sha FROM dl_runs r JOIN dl_pipelines p ON p.id=r.pipeline_id WHERE r.id=$1`, *r.RunID).Scan(&repo, &commit); err != nil {
		return err
	}
	res, err := s.Quality.Evaluate(ctx, tx, repo, commit)
	if err != nil {
		var qe *quality.Error
		if errors.As(err, &qe) {
			add("quality", "fail", qe.Msg)
			return nil
		}
		return err
	}
	if res.Passed {
		add("quality", "pass", fmt.Sprintf("quality gate passed for %s (%d scans)", short(commit), res.Scans))
		return nil
	}
	var why []string
	for _, c := range res.Checks {
		if c.Status == "fail" {
			why = append(why, c.Name+": "+c.Detail)
		}
	}
	add("quality", "fail", strings.Join(why, "; "))
	return nil
}

func short(sha string) string {
	if len(sha) > 12 {
		return sha[:12]
	}
	return sha
}
