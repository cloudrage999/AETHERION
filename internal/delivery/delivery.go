// Package delivery records CI pipelines and their runs (from webhooks or the API), test
// reports, releases, promotion paths and gated deployments with rolling, blue-green and canary
// strategies and rollback, and answers commit-to-runtime lineage questions
// (CAP-DEL-001/002/004/006/007/008/009/010/011/012/013/014/015, CAP-PRJ-002/003, CAP-DEV-017).
//
// AETHERION does not run builds or push to clusters itself: CI systems report runs, and the
// CD system (Argo CD, Flux, a script) reports each deployment step back. AETHERION decides
// whether a deployment may start or proceed, keeps the history, and rolls back on failure.
package delivery

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/backup"
	"github.com/aetherion/aetherion/internal/environment"
	"github.com/aetherion/aetherion/internal/evidence"
	"github.com/aetherion/aetherion/internal/finops"
	"github.com/aetherion/aetherion/internal/ops"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/internal/quality"
	"github.com/aetherion/aetherion/internal/secrets"
	"github.com/aetherion/aetherion/internal/supplychain"
	"github.com/aetherion/aetherion/internal/workflow"
)

// Error is a typed failure with an HTTP-like status.
type Error struct {
	Code int
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

func bad(f string, a ...any) error      { return &Error{400, fmt.Sprintf(f, a...)} }
func conflict(f string, a ...any) error { return &Error{409, fmt.Sprintf(f, a...)} }
func forbidden(f string, a ...any) error {
	return &Error{403, fmt.Sprintf(f, a...)}
}

// Service wires delivery.
type Service struct {
	DB          *db.DB
	Evidence    *evidence.Service
	Secrets     *secrets.Service
	Ops         *ops.Service
	SupplyChain *supplychain.Service
	Backups     *backup.Service
	FinOps      *finops.Service
	Quality     *quality.Service
	Engine      *workflow.Engine
	Envs        *environment.Service
	Log         *slog.Logger
	Now         func() time.Time
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func kindOf(actor string) string {
	switch {
	case strings.HasPrefix(actor, "system"), strings.HasPrefix(actor, "webhook:"):
		return "system"
	case strings.HasPrefix(actor, "token:"):
		return "api_token"
	}
	return "user"
}

func (s *Service) audit(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, action, target string, payload map[string]any) error {
	_, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: kindOf(actor), Action: action, Target: target, Outcome: "success", Payload: payload})
	return err
}

// ---- pipelines and runs (CAP-DEL-001, CAP-DEV-017) ----

// Pipeline is a CI pipeline AETHERION receives runs for.
type Pipeline struct {
	ID               string     `json:"id"`
	Name             string     `json:"name"`
	ServiceID        *string    `json:"service_id,omitempty"`
	Repo             string     `json:"repo"`
	Provider         string     `json:"provider"`
	WebhookSecretRef *string    `json:"webhook_secret_ref,omitempty"`
	CreatedBy        string     `json:"created_by"`
	CreatedAt        time.Time  `json:"created_at"`
	LastRun          *Run       `json:"last_run,omitempty"`
	SuccessRate      *float64   `json:"success_rate,omitempty"`
	LastSuccessAt    *time.Time `json:"last_success_at,omitempty"`
}

// PipelineInput creates a pipeline.
type PipelineInput struct {
	Name             string  `json:"name"`
	ServiceID        *string `json:"service_id"`
	Repo             string  `json:"repo"`
	Provider         string  `json:"provider"`
	WebhookSecretRef *string `json:"webhook_secret_ref"`
}

// Stage is one stage or job of a run.
type Stage struct {
	Name       string     `json:"name"`
	Status     string     `json:"status"`
	StartedAt  *time.Time `json:"started_at,omitempty"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
}

// Run is one execution of a pipeline.
type Run struct {
	ID          string          `json:"id"`
	PipelineID  string          `json:"pipeline_id"`
	ExternalID  string          `json:"external_id"`
	Number      *int            `json:"number,omitempty"`
	CommitSHA   string          `json:"commit_sha"`
	Ref         string          `json:"ref"`
	Status      string          `json:"status"`
	URL         string          `json:"url"`
	TriggeredBy string          `json:"triggered_by"`
	Stages      []Stage         `json:"stages"`
	Source      string          `json:"source"`
	StartedAt   *time.Time      `json:"started_at,omitempty"`
	FinishedAt  *time.Time      `json:"finished_at,omitempty"`
	DurationS   *float64        `json:"duration_s,omitempty"`
	ArtifactIDs []string        `json:"artifact_ids"`
	Tests       *TestSummary    `json:"tests,omitempty"`
	Reports     []StoredReport  `json:"reports,omitempty"`
	Extra       json.RawMessage `json:"-"`
}

// RunInput records or updates a run.
type RunInput struct {
	ExternalID  string     `json:"external_id"`
	Number      *int       `json:"number"`
	CommitSHA   string     `json:"commit_sha"`
	Ref         string     `json:"ref"`
	Status      string     `json:"status"`
	URL         string     `json:"url"`
	TriggeredBy string     `json:"triggered_by"`
	Stages      []Stage    `json:"stages"`
	StartedAt   *time.Time `json:"started_at"`
	FinishedAt  *time.Time `json:"finished_at"`
}

var providers = []string{"github_actions", "gitlab_ci", "jenkins", "tekton", "woodpecker", "generic"}
var runStatuses = []string{"queued", "running", "succeeded", "failed", "cancelled"}

func terminal(st string) bool { return st == "succeeded" || st == "failed" || st == "cancelled" }

// CreatePipeline registers a pipeline.
func (s *Service) CreatePipeline(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in PipelineInput) (*Pipeline, error) {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len(in.Name) > 100 {
		return nil, bad("name is required (at most 100 characters)")
	}
	if in.Provider == "" {
		in.Provider = "generic"
	}
	if !slices.Contains(providers, in.Provider) {
		return nil, bad("provider must be one of %s", strings.Join(providers, ", "))
	}
	if in.WebhookSecretRef != nil && !secrets.ValidRef(*in.WebhookSecretRef) {
		return nil, bad("webhook_secret_ref must be a secret reference")
	}
	if in.ServiceID != nil {
		if _, err := s.Ops.GetService(ctx, tx, *in.ServiceID); err != nil {
			return nil, bad("service not found")
		}
	}
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO dl_pipelines (id, tenant_id, cell_id, name, service_id, repo, provider, webhook_secret_ref, created_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		id, tenantID, cellID, in.Name, in.ServiceID, in.Repo, in.Provider, in.WebhookSecretRef, actor); err != nil {
		if db.IsUniqueViolation(err) {
			return nil, conflict("a pipeline named %q already exists", in.Name)
		}
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "pipeline.created", "pipeline:"+id, map[string]any{"name": in.Name, "provider": in.Provider}); err != nil {
		return nil, err
	}
	return s.GetPipeline(ctx, tx, id)
}

const pipelineCols = `id::text, name, service_id::text, repo, provider, webhook_secret_ref, created_by, created_at`

func scanPipeline(r pgx.Row) (*Pipeline, error) {
	var p Pipeline
	err := r.Scan(&p.ID, &p.Name, &p.ServiceID, &p.Repo, &p.Provider, &p.WebhookSecretRef, &p.CreatedBy, &p.CreatedAt)
	return &p, err
}

func (s *Service) decoratePipeline(ctx context.Context, tx pgx.Tx, p *Pipeline) error {
	runs, err := s.Runs(ctx, tx, RunFilter{PipelineID: p.ID, Limit: 1})
	if err != nil {
		return err
	}
	if len(runs) > 0 {
		p.LastRun = &runs[0]
	}
	var done, ok int
	if err := tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE status IN ('succeeded','failed')), count(*) FILTER (WHERE status='succeeded'), max(finished_at) FILTER (WHERE status='succeeded')
		FROM (SELECT status, finished_at FROM dl_runs WHERE pipeline_id=$1 ORDER BY updated_at DESC LIMIT 50) r`, p.ID).Scan(&done, &ok, &p.LastSuccessAt); err != nil {
		return err
	}
	if done > 0 {
		r := float64(ok) / float64(done)
		p.SuccessRate = &r
	}
	return nil
}

// GetPipeline returns a pipeline with its last run and recent success rate.
func (s *Service) GetPipeline(ctx context.Context, tx pgx.Tx, id string) (*Pipeline, error) {
	if !ids.Valid(id) {
		return nil, db.ErrNotFound
	}
	p, err := scanPipeline(tx.QueryRow(ctx, `SELECT `+pipelineCols+` FROM dl_pipelines WHERE id=$1`, id))
	if err != nil {
		return nil, db.NotFound(err)
	}
	return p, s.decoratePipeline(ctx, tx, p)
}

// Pipelines lists pipelines, optionally for one service.
func (s *Service) Pipelines(ctx context.Context, tx pgx.Tx, serviceID string) ([]Pipeline, error) {
	rows, err := tx.Query(ctx, `SELECT `+pipelineCols+` FROM dl_pipelines WHERE $1='' OR service_id::text=$1 ORDER BY name`, serviceID)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Pipeline, error) { p, err := scanPipeline(r); return *p, err })
	if err != nil {
		return nil, err
	}
	for i := range out {
		if err := s.decoratePipeline(ctx, tx, &out[i]); err != nil {
			return nil, err
		}
	}
	if out == nil {
		out = []Pipeline{}
	}
	return out, nil
}

// PipelineTenant finds which organization owns a pipeline, for unauthenticated webhooks that
// are then checked against the pipeline's own secret.
func (s *Service) PipelineTenant(ctx context.Context, id string) (tenantID, cellID string, p *Pipeline, err error) {
	if !ids.Valid(id) {
		return "", "", nil, db.ErrNotFound
	}
	err = s.DB.System(ctx, func(tx pgx.Tx) error {
		if e := tx.QueryRow(ctx, `SELECT tenant_id::text, cell_id FROM dl_pipelines WHERE id=$1`, id).Scan(&tenantID, &cellID); e != nil {
			return db.NotFound(e)
		}
		var e error
		p, e = scanPipeline(tx.QueryRow(ctx, `SELECT `+pipelineCols+` FROM dl_pipelines WHERE id=$1`, id))
		return e
	})
	return
}

// WebhookSecret resolves a pipeline's webhook secret for signature checks only.
func (s *Service) WebhookSecret(ctx context.Context, tenantID string, p *Pipeline) (string, error) {
	if p.WebhookSecretRef == nil {
		return "", forbidden("this pipeline has no webhook secret; webhooks are refused")
	}
	return s.Secrets.Resolve(ctx, tenantID, *p.WebhookSecretRef)
}

// RecordRun creates or updates a run by its external id. A finished run is never moved back to
// a non-terminal state by a late, out-of-order event.
func (s *Service) RecordRun(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, pipelineID, source string, in RunInput) (*Run, error) {
	if _, err := s.GetPipeline(ctx, tx, pipelineID); err != nil {
		return nil, err
	}
	in.ExternalID = strings.TrimSpace(in.ExternalID)
	if in.ExternalID == "" || len(in.ExternalID) > 200 {
		return nil, bad("external_id is required")
	}
	if !slices.Contains(runStatuses, in.Status) {
		return nil, bad("status must be one of %s", strings.Join(runStatuses, ", "))
	}
	if in.CommitSHA != "" && (len(in.CommitSHA) < 7 || len(in.CommitSHA) > 64 || strings.Trim(strings.ToLower(in.CommitSHA), "0123456789abcdef") != "") {
		return nil, bad("commit_sha must be a hex commit id")
	}
	in.CommitSHA = strings.ToLower(in.CommitSHA)
	for _, st := range in.Stages {
		if st.Name == "" || (st.Status != "" && !slices.Contains(runStatuses, st.Status)) {
			return nil, bad("each stage needs a name and a valid status")
		}
	}
	if in.Stages == nil {
		in.Stages = []Stage{}
	}
	if terminal(in.Status) && in.FinishedAt == nil {
		t := s.now()
		in.FinishedAt = &t
	}
	stages, _ := json.Marshal(in.Stages)
	var id, prev string
	err := tx.QueryRow(ctx, `SELECT id::text, status FROM dl_runs WHERE pipeline_id=$1 AND external_id=$2`, pipelineID, in.ExternalID).Scan(&id, &prev)
	switch {
	case err == pgx.ErrNoRows:
		id = ids.New()
		if _, err := tx.Exec(ctx, `INSERT INTO dl_runs (id, tenant_id, cell_id, pipeline_id, external_id, number, commit_sha, ref, status, url, triggered_by, stages, source, started_at, finished_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)`,
			id, tenantID, cellID, pipelineID, in.ExternalID, in.Number, in.CommitSHA, in.Ref, in.Status, in.URL, in.TriggeredBy, stages, source, in.StartedAt, in.FinishedAt); err != nil {
			return nil, err
		}
	case err != nil:
		return nil, err
	case terminal(prev) && !terminal(in.Status):
		return s.GetRun(ctx, tx, id) // late event; keep the final state
	default:
		if _, err := tx.Exec(ctx, `UPDATE dl_runs SET number=coalesce($2,number), commit_sha=coalesce(nullif($3,''),commit_sha), ref=coalesce(nullif($4,''),ref), status=$5,
			url=coalesce(nullif($6,''),url), triggered_by=coalesce(nullif($7,''),triggered_by), stages=CASE WHEN $8::jsonb='[]' THEN stages ELSE $8::jsonb END,
			started_at=coalesce(started_at,$9), finished_at=coalesce($10,finished_at), updated_at=now() WHERE id=$1`,
			id, in.Number, in.CommitSHA, in.Ref, in.Status, in.URL, in.TriggeredBy, stages, in.StartedAt, in.FinishedAt); err != nil {
			return nil, err
		}
	}
	if terminal(in.Status) && prev != in.Status {
		if err := s.audit(ctx, tx, tenantID, cellID, actor, "pipeline.run_"+in.Status, "pipeline_run:"+id, map[string]any{"pipeline_id": pipelineID, "commit": in.CommitSHA, "source": source}); err != nil {
			return nil, err
		}
	}
	return s.GetRun(ctx, tx, id)
}

const runCols = `id::text, pipeline_id::text, external_id, number, commit_sha, ref, status, url, triggered_by, stages, source, started_at, finished_at`

func scanRun(r pgx.Row) (*Run, error) {
	var x Run
	var stages []byte
	if err := r.Scan(&x.ID, &x.PipelineID, &x.ExternalID, &x.Number, &x.CommitSHA, &x.Ref, &x.Status, &x.URL, &x.TriggeredBy, &stages, &x.Source, &x.StartedAt, &x.FinishedAt); err != nil {
		return nil, err
	}
	if x.StartedAt != nil && x.FinishedAt != nil {
		d := x.FinishedAt.Sub(*x.StartedAt).Seconds()
		x.DurationS = &d
	}
	return &x, json.Unmarshal(stages, &x.Stages)
}

// TestSummary totals a run's test reports.
type TestSummary struct {
	Reports  int `json:"reports"`
	Tests    int `json:"tests"`
	Failures int `json:"failures"`
	Errors   int `json:"errors"`
	Skipped  int `json:"skipped"`
}

func (s *Service) decorateRun(ctx context.Context, tx pgx.Tx, r *Run) error {
	rows, err := tx.Query(ctx, `SELECT artifact_id::text FROM dl_run_artifacts WHERE run_id=$1 ORDER BY artifact_id`, r.ID)
	if err != nil {
		return err
	}
	if r.ArtifactIDs, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
		return err
	}
	if r.ArtifactIDs == nil {
		r.ArtifactIDs = []string{}
	}
	var t TestSummary
	if err := tx.QueryRow(ctx, `SELECT count(*), coalesce(sum(tests),0), coalesce(sum(failures),0), coalesce(sum(errors),0), coalesce(sum(skipped),0) FROM dl_test_reports WHERE run_id=$1`, r.ID).
		Scan(&t.Reports, &t.Tests, &t.Failures, &t.Errors, &t.Skipped); err != nil {
		return err
	}
	if t.Reports > 0 {
		r.Tests = &t
	}
	return nil
}

// GetRun returns a run with its artifacts, test totals and reports.
func (s *Service) GetRun(ctx context.Context, tx pgx.Tx, id string) (*Run, error) {
	if !ids.Valid(id) {
		return nil, db.ErrNotFound
	}
	r, err := scanRun(tx.QueryRow(ctx, `SELECT `+runCols+` FROM dl_runs WHERE id=$1`, id))
	if err != nil {
		return nil, db.NotFound(err)
	}
	if err := s.decorateRun(ctx, tx, r); err != nil {
		return nil, err
	}
	r.Reports, err = s.reports(ctx, tx, id)
	return r, err
}

// RunFilter narrows Runs.
type RunFilter struct {
	Before                        string // id of the last entry of the previous page
	PipelineID, CommitSHA, Status string
	Limit                         int
}

// Runs lists runs, newest first.
func (s *Service) Runs(ctx context.Context, tx pgx.Tx, f RunFilter) ([]Run, error) {
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 100
	}
	rows, err := tx.Query(ctx, `SELECT `+runCols+` FROM dl_runs WHERE ($1='' OR pipeline_id::text=$1) AND ($2='' OR commit_sha LIKE lower($2)||'%') AND ($3='' OR status=$3) AND ($5='' OR (coalesce(started_at, updated_at),id) < (SELECT coalesce(started_at, updated_at),id FROM dl_runs WHERE id=nullif($5,'')::uuid))
		ORDER BY coalesce(started_at, updated_at) DESC, id DESC LIMIT $4`, f.PipelineID, f.CommitSHA, f.Status, f.Limit, f.Before)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Run, error) { x, err := scanRun(r); return *x, err })
	if err != nil {
		return nil, err
	}
	for i := range out {
		if err := s.decorateRun(ctx, tx, &out[i]); err != nil {
			return nil, err
		}
	}
	if out == nil {
		out = []Run{}
	}
	return out, nil
}

// LinkArtifact records that a run produced an artifact.
func (s *Service) LinkArtifact(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, runID, artifactID string) (*Run, error) {
	r, err := s.GetRun(ctx, tx, runID)
	if err != nil {
		return nil, err
	}
	a, err := s.SupplyChain.GetArtifact(ctx, tx, artifactID)
	if err != nil {
		if err == db.ErrNotFound {
			return nil, bad("artifact not found")
		}
		return nil, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO dl_run_artifacts (tenant_id, cell_id, run_id, artifact_id) VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING`, tenantID, cellID, r.ID, a.ID); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "pipeline.artifact_linked", "pipeline_run:"+r.ID, map[string]any{"artifact_id": a.ID, "digest": a.Digest}); err != nil {
		return nil, err
	}
	return s.GetRun(ctx, tx, runID)
}

// StoredReport is a stored test report.
type StoredReport struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Tool        string     `json:"tool"`
	Tests       int        `json:"tests"`
	Failures    int        `json:"failures"`
	Errors      int        `json:"errors"`
	Skipped     int        `json:"skipped"`
	DurationS   float64    `json:"duration_s"`
	FailedCases []TestCase `json:"failed_cases"`
	EvidenceID  *string    `json:"evidence_id,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
}

func (s *Service) reports(ctx context.Context, tx pgx.Tx, runID string) ([]StoredReport, error) {
	rows, err := tx.Query(ctx, `SELECT id::text, name, tool, tests, failures, errors, skipped, duration_s, failed_cases, evidence_id::text, created_at FROM dl_test_reports WHERE run_id=$1 ORDER BY created_at`, runID)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (StoredReport, error) {
		var x StoredReport
		var fc []byte
		if err := r.Scan(&x.ID, &x.Name, &x.Tool, &x.Tests, &x.Failures, &x.Errors, &x.Skipped, &x.DurationS, &fc, &x.EvidenceID, &x.CreatedAt); err != nil {
			return x, err
		}
		return x, json.Unmarshal(fc, &x.FailedCases)
	})
	if out == nil {
		out = []StoredReport{}
	}
	return out, err
}

// MaxReportBytes caps a test report upload.
const MaxReportBytes = 16 << 20

// AddTestReport parses and stores a JUnit XML report for a run; the raw report is kept as
// evidence (CAP-DEL-004).
func (s *Service) AddTestReport(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, runID, name, tool string, raw []byte) (*StoredReport, error) {
	r, err := s.GetRun(ctx, tx, runID)
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxReportBytes {
		return nil, bad("report is larger than %d bytes", MaxReportBytes)
	}
	rep, err := ParseJUnit(raw, tool)
	if err != nil {
		return nil, bad("%s", err.Error())
	}
	if name = strings.TrimSpace(name); name == "" {
		name = rep.Tool
	}
	item, err := evidence.NewItem("junit_xml", string(raw))
	if err != nil {
		return nil, err
	}
	summary, _ := evidence.NewItem("summary", rep)
	rec, err := s.Evidence.Save(ctx, tx, tenantID, cellID, &evidence.Bundle{Subject: "pipeline_run:" + r.ID, Kind: "test_report", CreatedAt: s.now(),
		Items: []evidence.BundleItem{item, summary}, Summary: map[string]any{"tool": rep.Tool, "tests": rep.Tests, "failures": rep.Failures, "errors": rep.Errors, "commit": r.CommitSHA}})
	if err != nil {
		return nil, err
	}
	fc, _ := json.Marshal(rep.FailedCases)
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO dl_test_reports (id, tenant_id, cell_id, run_id, name, tool, tests, failures, errors, skipped, duration_s, failed_cases, evidence_id)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`, id, tenantID, cellID, r.ID, name, rep.Tool, rep.Tests, rep.Failures, rep.Errors, rep.Skipped, rep.DurationS, fc, rec.ID); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "pipeline.test_report", "pipeline_run:"+r.ID, map[string]any{"tool": rep.Tool, "tests": rep.Tests, "failures": rep.Failures, "errors": rep.Errors}); err != nil {
		return nil, err
	}
	list, err := s.reports(ctx, tx, r.ID)
	if err != nil {
		return nil, err
	}
	for i := range list {
		if list[i].ID == id {
			return &list[i], nil
		}
	}
	return nil, db.ErrNotFound
}

// History summarizes a pipeline's recent runs and tests (CAP-DEV-017): success rate, durations,
// and tests that failed in more than one run (candidates for flakiness or a lasting break).
type History struct {
	Runs           int             `json:"runs"`
	Succeeded      int             `json:"succeeded"`
	Failed         int             `json:"failed"`
	SuccessRate    *float64        `json:"success_rate,omitempty"`
	MeanDurationS  *float64        `json:"mean_duration_s,omitempty"`
	Trend          []TrendPoint    `json:"trend"`
	RecurringFails []RecurringFail `json:"recurring_failures"`
}

// TrendPoint is one run in the history.
type TrendPoint struct {
	RunID     string     `json:"run_id"`
	Number    *int       `json:"number,omitempty"`
	Status    string     `json:"status"`
	Commit    string     `json:"commit"`
	DurationS *float64   `json:"duration_s,omitempty"`
	Tests     int        `json:"tests"`
	Failed    int        `json:"failed"`
	At        *time.Time `json:"at,omitempty"`
}

// RecurringFail is a test that failed in several runs.
type RecurringFail struct {
	Suite string `json:"suite"`
	Name  string `json:"name"`
	Runs  int    `json:"runs"`
}

// PipelineHistory returns the last n runs' history.
func (s *Service) PipelineHistory(ctx context.Context, tx pgx.Tx, pipelineID string, n int) (*History, error) {
	if _, err := s.GetPipeline(ctx, tx, pipelineID); err != nil {
		return nil, err
	}
	runs, err := s.Runs(ctx, tx, RunFilter{PipelineID: pipelineID, Limit: n})
	if err != nil {
		return nil, err
	}
	h := &History{Trend: []TrendPoint{}, RecurringFails: []RecurringFail{}}
	var dur float64
	var durN int
	fails := map[[2]string]int{}
	for _, r := range runs {
		h.Runs++
		switch r.Status {
		case "succeeded":
			h.Succeeded++
		case "failed":
			h.Failed++
		}
		if r.DurationS != nil {
			dur += *r.DurationS
			durN++
		}
		p := TrendPoint{RunID: r.ID, Number: r.Number, Status: r.Status, Commit: r.CommitSHA, DurationS: r.DurationS, At: r.StartedAt}
		if r.Tests != nil {
			p.Tests, p.Failed = r.Tests.Tests, r.Tests.Failures+r.Tests.Errors
		}
		h.Trend = append(h.Trend, p)
		reps, err := s.reports(ctx, tx, r.ID)
		if err != nil {
			return nil, err
		}
		seen := map[[2]string]bool{}
		for _, rep := range reps {
			for _, c := range rep.FailedCases {
				k := [2]string{c.Suite, c.Name}
				if !seen[k] {
					seen[k] = true
					fails[k]++
				}
			}
		}
	}
	if done := h.Succeeded + h.Failed; done > 0 {
		r := float64(h.Succeeded) / float64(done)
		h.SuccessRate = &r
	}
	if durN > 0 {
		m := dur / float64(durN)
		h.MeanDurationS = &m
	}
	for k, c := range fails {
		if c > 1 {
			h.RecurringFails = append(h.RecurringFails, RecurringFail{Suite: k[0], Name: k[1], Runs: c})
		}
	}
	slices.SortFunc(h.RecurringFails, func(a, b RecurringFail) int {
		if a.Runs != b.Runs {
			return b.Runs - a.Runs
		}
		return strings.Compare(a.Suite+a.Name, b.Suite+b.Name)
	})
	return h, nil
}
