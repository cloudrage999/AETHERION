// Package cimig migrates CI/CD pipelines (CAP-MIG-027), today from Jenkins freestyle jobs to
// Woodpecker CI. A worker reads the job's definition; the control plane translates it into a
// Woodpecker workflow and lists everything it could not carry; then ordinary change requests
// commit the workflow to the repository (git.commit_file), activate the repository in
// Woodpecker, run the migrated pipeline once to validate it, and optionally disable the
// Jenkins job. Each step is planned, policy-checked, approved where policy says so, verified
// and evidenced like any change. A dry run stops after the translation.
package cimig

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"gopkg.in/yaml.v3"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/change"
	"github.com/aetherion/aetherion/internal/discovery"
	"github.com/aetherion/aetherion/internal/evidence"
	"github.com/aetherion/aetherion/internal/jobs"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/internal/providers"
	"github.com/aetherion/aetherion/internal/workflow"
	"github.com/aetherion/aetherion/pkg/provider"
)

// Error is a typed failure with an HTTP-like status.
type Error struct {
	Code int
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

func bad(f string, a ...any) error { return &Error{400, fmt.Sprintf(f, a...)} }

var (
	nameRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}$`)
	repoRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}/[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)
	imageRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9._/-]{0,200}(:[A-Za-z0-9._-]{1,128})?(@sha256:[a-f0-9]{64})?$`)
	branchRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$`)
	paramRe  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
)

// Steps of a migration, in order.
var stepOrder = []string{"commit", "activate", "validate", "disable_source"}

// Service runs CI/CD pipeline migrations.
type Service struct {
	Engine    *workflow.Engine
	Changes   *change.Service
	Discovery *discovery.Service
	Registry  *providers.Registry
	Evidence  *evidence.Service
}

// Input starts a migration.
type Input struct {
	Name               string `json:"name"`
	SourceConnectionID string `json:"source_connection_id"` // Jenkins
	Job                string `json:"job"`
	GitConnectionID    string `json:"git_connection_id"`    // the forge, through the git provider
	TargetConnectionID string `json:"target_connection_id"` // Woodpecker
	Repository         string `json:"repository"`
	Branch             string `json:"branch"`
	Path               string `json:"path"`
	Image              string `json:"image"`
	Environment        string `json:"environment"`
	DisableSource      bool   `json:"disable_source"`
	DryRun             bool   `json:"dry_run"`
}

// Report is the translation.
type Report struct {
	Source      *provider.PipelineDef `json:"source"`
	Workflow    string                `json:"workflow"`
	NotMigrated []string              `json:"not_migrated"`
	Notes       []string              `json:"notes"`
}

// Step is one change of the migration.
type Step struct {
	Step     string `json:"step"`
	ChangeID string `json:"change_id"`
	Status   string `json:"status"`
}

// Migration is one pipeline migration.
type Migration struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Input      Input      `json:"input"`
	Status     string     `json:"status"`
	Report     *Report    `json:"report,omitempty"`
	Steps      []Step     `json:"steps"`
	EvidenceID *string    `json:"evidence_id,omitempty"`
	Error      *string    `json:"error,omitempty"`
	CreatedBy  string     `json:"created_by"`
	CreatedAt  time.Time  `json:"created_at"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
}

func (s *Service) conn(ctx context.Context, tx pgx.Tx, id, role, op string) (*discovery.Connection, error) {
	if !ids.Valid(id) {
		return nil, bad("%s connection is required", role)
	}
	c, err := s.Discovery.Get(ctx, tx, id)
	if err != nil {
		return nil, bad("%s connection not found", role)
	}
	caps, ok := s.Registry.Describe(c.Provider)
	if !ok {
		return nil, bad("provider %s is not installed", c.Provider)
	}
	if op != "" {
		if _, ok := caps.Operation(op); !ok {
			return nil, bad("%s connection %s (%s) does not offer %s", role, c.Name, c.Provider, op)
		}
	}
	return c, nil
}

// Start validates the input and enqueues the export of the source job.
func (s *Service) Start(ctx context.Context, tx pgx.Tx, tenantID, cellID, userID, actor, corrID string, in Input) (*Migration, error) {
	if !nameRe.MatchString(in.Name) {
		return nil, bad("name must be 2-63 lowercase letters, digits or dashes")
	}
	if in.Job == "" || len(in.Job) > 200 {
		return nil, bad("job is required")
	}
	if !repoRe.MatchString(in.Repository) {
		return nil, bad("repository must be owner/name")
	}
	if in.Branch == "" {
		in.Branch = "main"
	}
	if !branchRe.MatchString(in.Branch) || strings.Contains(in.Branch, "..") {
		return nil, bad("branch is not a valid branch name")
	}
	if in.Path == "" {
		in.Path = ".woodpecker.yaml"
	}
	if in.Path != ".woodpecker.yaml" && in.Path != ".woodpecker.yml" && !(strings.HasPrefix(in.Path, ".woodpecker/") && strings.HasSuffix(in.Path, ".yaml") && !strings.Contains(in.Path, "..")) {
		return nil, bad("path must be .woodpecker.yaml or .woodpecker/<name>.yaml")
	}
	if in.Image == "" {
		in.Image = "alpine:3.20"
	}
	if !imageRe.MatchString(in.Image) {
		return nil, bad("image is not an image reference")
	}
	if in.Environment == "" {
		in.Environment = "production"
	}
	src, err := s.conn(ctx, tx, in.SourceConnectionID, "source", "")
	if err != nil {
		return nil, err
	}
	if p, ok := s.Registry.Get(src.Provider); !ok {
		return nil, bad("provider %s is not installed", src.Provider)
	} else if _, ok := p.(provider.PipelineSource); !ok {
		return nil, bad("source connection %s (%s) cannot export pipelines", src.Name, src.Provider)
	}
	if in.DisableSource {
		if _, err := s.conn(ctx, tx, in.SourceConnectionID, "source", "jenkins.disable_job"); err != nil {
			return nil, err
		}
	}
	if _, err := s.conn(ctx, tx, in.GitConnectionID, "git", "git.commit_file"); err != nil {
		return nil, err
	}
	if _, err := s.conn(ctx, tx, in.TargetConnectionID, "target", "woodpecker.run_pipeline"); err != nil {
		return nil, err
	}
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO ci_migrations (id,tenant_id,cell_id,name,input,created_by,created_by_user) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
		id, tenantID, cellID, in.Name, in, actor, userID); err != nil {
		if db.IsUniqueViolation(err) {
			return nil, &Error{409, "a pipeline migration with this name exists"}
		}
		return nil, err
	}
	runID, err := s.Engine.StartRun(ctx, tx, tenantID, cellID, "ci.migrate", "ci_migration:"+id, corrID, actor)
	if err != nil {
		return nil, err
	}
	if _, err := s.Engine.Enqueue(ctx, tx, workflow.Spec{TenantID: tenantID, CellID: cellID, RunID: runID, Pool: jobs.PoolMigration, Kind: jobs.KindPipelineExport,
		Key: "ci_migration:" + id, Input: jobs.PipelineExportInput{MigrationID: id, Connection: src.Ref(), Job: in.Job}, MaxAttempts: 3}); err != nil {
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "ci.migration_started", Target: "ci_migration:" + id,
		Outcome: "success", Payload: map[string]any{"job": in.Job, "repository": in.Repository, "dry_run": in.DryRun}}); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, id)
}

const cols = `id::text,name,input,status,report,steps,evidence_id::text,error,created_by,created_at,finished_at`

func scan(r pgx.Row) (*Migration, error) {
	var x Migration
	err := r.Scan(&x.ID, &x.Name, &x.Input, &x.Status, &x.Report, &x.Steps, &x.EvidenceID, &x.Error, &x.CreatedBy, &x.CreatedAt, &x.FinishedAt)
	if x.Steps == nil {
		x.Steps = []Step{}
	}
	return &x, err
}

// Get reads a migration.
func (s *Service) Get(ctx context.Context, tx pgx.Tx, id string) (*Migration, error) {
	if !ids.Valid(id) {
		return nil, &Error{404, "migration not found"}
	}
	x, err := scan(tx.QueryRow(ctx, `SELECT `+cols+` FROM ci_migrations WHERE id=$1`, id))
	return x, db.NotFound(err)
}

// List lists migrations, newest first.
func (s *Service) List(ctx context.Context, tx pgx.Tx, before string) ([]Migration, error) {
	rows, err := tx.Query(ctx, `SELECT `+cols+` FROM ci_migrations WHERE ($1='' OR (created_at,id) < (SELECT created_at,id FROM ci_migrations WHERE id=nullif($1,'')::uuid)) ORDER BY created_at DESC, id DESC LIMIT 200`, before)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Migration{}
	for rows.Next() {
		x, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *x)
	}
	return out, rows.Err()
}

// Register installs the job and change hooks.
func (s *Service) Register() {
	s.Engine.Register(jobs.KindPipelineExport, workflow.Handler{OnSuccess: s.onExported, OnFailure: s.onFailed})
	s.Changes.OnTerminal = append(s.Changes.OnTerminal, s.onChangeTerminal)
}

func (s *Service) fail(ctx context.Context, tx pgx.Tx, tenantID, cellID, id, msg string) error {
	if _, err := tx.Exec(ctx, `UPDATE ci_migrations SET status='failed', error=$2, finished_at=now() WHERE id=$1`, id, msg); err != nil {
		return err
	}
	return s.finish(ctx, tx, tenantID, cellID, id, "failed")
}

func (s *Service) onFailed(ctx context.Context, tx pgx.Tx, job *workflow.Job, class, msg string) error {
	var in jobs.PipelineExportInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return err
	}
	return s.fail(ctx, tx, job.TenantID, job.CellID, in.MigrationID, "export: "+class+": "+msg)
}

// escape protects shell text from Woodpecker's own ${VAR} substitution: $$ is a literal $.
func escape(sh string) string { return strings.ReplaceAll(sh, "$", "$$") }

// Translate turns a neutral pipeline into a Woodpecker workflow.
func Translate(d *provider.PipelineDef, in Input) (*Report, error) {
	rep := &Report{Source: d, NotMigrated: append([]string{}, d.Unsupported...), Notes: []string{}}
	if len(d.Steps) == 0 {
		return rep, errors.New("the job has no shell steps to migrate")
	}
	var prelude []string
	for _, p := range d.Params {
		if !paramRe.MatchString(p.Name) {
			rep.NotMigrated = append(rep.NotMigrated, "parameter "+p.Name+" (not a shell identifier)")
			continue
		}
		// Inside "${NAME:=default}" the default is double-quoted text: escape \ " $ and `.
		def := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "$", `\$`, "`", "\\`").Replace(p.Default)
		// A manual run's variables arrive as environment variables; the Jenkins default applies otherwise.
		prelude = append(prelude, fmt.Sprintf(`: "${%s:=%s}"; export %s`, p.Name, def, p.Name))
		if p.Type == "choice" {
			rep.Notes = append(rep.Notes, fmt.Sprintf("choice parameter %s became a free variable defaulting to %q; Woodpecker does not enforce the choices %v", p.Name, p.Default, p.Choices))
		}
	}
	type wpStep struct {
		Name     string   `yaml:"name"`
		Image    string   `yaml:"image"`
		Commands []string `yaml:"commands"`
	}
	steps := make([]wpStep, 0, len(d.Steps))
	for _, st := range d.Steps {
		script := append([]string{"set -e"}, prelude...)
		script = append(script, st.Shell)
		steps = append(steps, wpStep{Name: st.Name, Image: in.Image, Commands: []string{escape(strings.Join(script, "\n"))}})
	}
	doc := map[string]any{
		"when":  []map[string]any{{"event": "manual"}},
		"steps": steps,
	}
	// A job without source checkout keeps none; with one, Woodpecker clones the repository
	// the workflow lives in.
	scm := false
	for _, u := range d.Unsupported {
		if strings.HasPrefix(u, "source checkout") {
			scm = true
		}
	}
	if !scm {
		doc["skip_clone"] = true
	}
	b, err := yaml.Marshal(doc)
	if err != nil {
		return rep, err
	}
	rep.Notes = append(rep.Notes, "steps run in the container image "+in.Image+" instead of a Jenkins agent; tools installed on the agent are not there",
		"the workflow runs on the manual event only; add push or cron triggers in Woodpecker after cutover")
	header := fmt.Sprintf("# Migrated by AETHERION from Jenkins job %s (config.xml sha256 %s).\n", d.Name, d.SourceSHA)
	for _, n := range rep.NotMigrated {
		header += "# Not migrated: " + strings.ReplaceAll(n, "\n", " ") + "\n"
	}
	rep.Workflow = header + string(b)
	return rep, nil
}

func (s *Service) onExported(ctx context.Context, tx pgx.Tx, job *workflow.Job, result json.RawMessage) error {
	var jin jobs.PipelineExportInput
	if err := json.Unmarshal(job.Input, &jin); err != nil {
		return err
	}
	var d provider.PipelineDef
	if err := json.Unmarshal(result, &d); err != nil {
		return err
	}
	m, err := s.Get(ctx, tx, jin.MigrationID)
	if err != nil {
		return err
	}
	rep, terr := Translate(&d, m.Input)
	if _, err := tx.Exec(ctx, `UPDATE ci_migrations SET report=$2 WHERE id=$1`, m.ID, rep); err != nil {
		return err
	}
	if terr != nil {
		return s.fail(ctx, tx, job.TenantID, job.CellID, m.ID, terr.Error())
	}
	if m.Input.DryRun {
		if _, err := tx.Exec(ctx, `UPDATE ci_migrations SET status='planned', finished_at=now() WHERE id=$1`, m.ID); err != nil {
			return err
		}
		return s.finish(ctx, tx, job.TenantID, job.CellID, m.ID, "planned")
	}
	m.Report = rep
	return s.next(ctx, tx, job.TenantID, job.CellID, m, "commit")
}

// next creates the change of step.
func (s *Service) next(ctx context.Context, tx pgx.Tx, tenantID, cellID string, m *Migration, step string) error {
	in := m.Input
	var req change.Request
	switch step {
	case "commit":
		req = change.Request{ConnectionID: in.GitConnectionID, Operation: "git.commit_file", Params: map[string]any{"repository": in.Repository, "branch": in.Branch,
			"path": in.Path, "content": m.Report.Workflow, "message": "Migrate Jenkins job " + in.Job + " to Woodpecker (AETHERION)"}}
	case "activate":
		req = change.Request{ConnectionID: in.TargetConnectionID, Operation: "woodpecker.activate_repo", Params: map[string]any{"repo": in.Repository}}
	case "validate":
		req = change.Request{ConnectionID: in.TargetConnectionID, Operation: "woodpecker.run_pipeline", Params: map[string]any{"repo": in.Repository, "branch": in.Branch, "wait_minutes": 30}}
	case "disable_source":
		req = change.Request{ConnectionID: in.SourceConnectionID, Operation: "jenkins.disable_job", Params: map[string]any{"job": in.Job}}
	}
	var userID string
	if err := tx.QueryRow(ctx, `SELECT created_by_user::text FROM ci_migrations WHERE id=$1`, m.ID).Scan(&userID); err != nil {
		return err
	}
	req.Environment, req.Origin = in.Environment, "migration"
	req.Title = "pipeline migration " + m.Name + ": " + step
	req.IdempotencyKey = "ci_migration:" + m.ID + ":" + step
	sp, err := tx.Begin(ctx)
	if err != nil {
		return err
	}
	c, _, err := s.Changes.Create(ctx, sp, tenantID, cellID, userID, m.CreatedBy, req, "ci_migration:"+m.ID)
	if err != nil {
		_ = sp.Rollback(ctx)
		return s.fail(ctx, tx, tenantID, cellID, m.ID, step+" change refused: "+err.Error())
	}
	if err := sp.Commit(ctx); err != nil {
		return err
	}
	steps := append(m.Steps, Step{Step: step, ChangeID: c.ID, Status: c.Status})
	_, err = tx.Exec(ctx, `UPDATE ci_migrations SET status=$2, steps=$3 WHERE id=$1`, m.ID, step, steps)
	return err
}

func (s *Service) onChangeTerminal(ctx context.Context, tx pgx.Tx, tenantID, cellID, changeID, status string) error {
	var id string
	err := tx.QueryRow(ctx, `SELECT id::text FROM ci_migrations WHERE steps @> jsonb_build_array(jsonb_build_object('change_id', $1::text)) FOR UPDATE`, changeID).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	m, err := s.Get(ctx, tx, id)
	if err != nil {
		return err
	}
	last := len(m.Steps) - 1
	if last < 0 || m.Steps[last].ChangeID != changeID || m.Status != m.Steps[last].Step {
		return nil
	}
	m.Steps[last].Status = status
	if _, err := tx.Exec(ctx, `UPDATE ci_migrations SET steps=$2 WHERE id=$1`, id, m.Steps); err != nil {
		return err
	}
	step := m.Steps[last].Step
	if status != change.StatusSucceeded {
		return s.fail(ctx, tx, tenantID, cellID, id, fmt.Sprintf("the %s change ended %s", step, status))
	}
	for i, st := range stepOrder {
		if st != step || i+1 >= len(stepOrder) {
			continue
		}
		nxt := stepOrder[i+1]
		if nxt == "disable_source" && !m.Input.DisableSource {
			break
		}
		return s.next(ctx, tx, tenantID, cellID, m, nxt)
	}
	if _, err := tx.Exec(ctx, `UPDATE ci_migrations SET status='completed', finished_at=now() WHERE id=$1`, id); err != nil {
		return err
	}
	return s.finish(ctx, tx, tenantID, cellID, id, "completed")
}

// finish writes the evidence bundle and the audit entry.
func (s *Service) finish(ctx context.Context, tx pgx.Tx, tenantID, cellID, id, outcome string) error {
	m, err := s.Get(ctx, tx, id)
	if err != nil {
		return err
	}
	sum := map[string]any{"job": m.Input.Job, "repository": m.Input.Repository, "status": m.Status, "dry_run": m.Input.DryRun, "steps": m.Steps}
	b := &evidence.Bundle{Subject: "ci_migration:" + id, Kind: "ci_migration", CreatedAt: time.Now().UTC(), Summary: sum}
	if m.Report != nil {
		sum["not_migrated"] = len(m.Report.NotMigrated)
		if m.Report.Source != nil {
			sum["source_sha256"] = m.Report.Source.SourceSHA
		}
		it, err := evidence.NewItem("report", m.Report)
		if err != nil {
			return err
		}
		b.Items = append(b.Items, it)
	}
	rec, err := s.Evidence.Save(ctx, tx, tenantID, cellID, b)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE ci_migrations SET evidence_id=$2 WHERE id=$1`, id, rec.ID); err != nil {
		return err
	}
	_, err = audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: "system", ActorKind: "system", Action: "ci.migration_" + outcome, Target: "ci_migration:" + id,
		Outcome: "success", Payload: sum})
	return err
}
