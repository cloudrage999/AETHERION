// Package mlops runs model training as governed pipelines (CAP-AIC-011, CAP-AIC-012,
// CAP-AIC-013). A training run takes code from a repository, runs it in the isolated build
// sandbox (no network, no credentials, hard limits), records the run in MLflow with its params,
// metrics, commit and image digest, registers the model files as a new version only when the
// metric gate passes, and can then open a change request that points an alias (such as
// "champion") at the new version. That change goes through the normal approval policy and
// re-checks the gate at plan and apply. Runs wait in a per-organization queue, ordered by
// priority and then age, with a concurrency limit.
package mlops

import (
	"context"
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/change"
	"github.com/aetherion/aetherion/internal/discovery"
	"github.com/aetherion/aetherion/internal/evidence"
	"github.com/aetherion/aetherion/internal/jobs"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/internal/workflow"
)

// Service wires training runs.
type Service struct {
	Engine    *workflow.Engine
	Discovery *discovery.Service
	Evidence  *evidence.Service
	Changes   *change.Service
}

// Error is a typed failure with an HTTP status.
type Error struct {
	Code int
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

func bad(f string, a ...any) error { return &Error{400, fmt.Sprintf(f, a...)} }

// Register installs the job handlers.
func (s *Service) Register() {
	s.Engine.Register(jobs.KindTraining, workflow.Handler{OnSuccess: s.onSuccess, OnFailure: s.onFailure})
}

// Input asks for a training run.
type Input struct {
	Name                string             `json:"name"`
	GitConnectionID     string             `json:"git_connection_id"`
	Repository          string             `json:"repository"`
	Ref                 string             `json:"ref"`
	Path                string             `json:"path"`
	Command             []string           `json:"command"`
	Params              map[string]string  `json:"params"`
	BuilderConnectionID string             `json:"builder_connection_id"`
	Image               string             `json:"image"`
	TimeoutS            int                `json:"timeout_s"`
	MemoryMB            int                `json:"memory_mb"`
	CPUs                float64            `json:"cpus"`
	TrackerConnectionID string             `json:"tracker_connection_id"`
	Experiment          string             `json:"experiment"`
	RegisterModel       string             `json:"register_model"`
	Gate                *jobs.TrainingGate `json:"gate"`
	PromoteAlias        string             `json:"promote_alias"`
	Priority            int                `json:"priority"`
}

// Run is one training run.
type Run struct {
	ID                string                   `json:"id"`
	Name              string                   `json:"name"`
	Repository        string                   `json:"repository"`
	Ref               string                   `json:"ref"`
	Path              string                   `json:"path"`
	Command           []string                 `json:"command"`
	Params            map[string]string        `json:"params"`
	Image             string                   `json:"image"`
	CPUs              float64                  `json:"cpus"`
	MemoryMB          int                      `json:"memory_mb"`
	TimeoutS          int                      `json:"timeout_s"`
	Experiment        string                   `json:"experiment"`
	RegisterModel     *string                  `json:"register_model,omitempty"`
	Gate              *jobs.TrainingGate       `json:"gate,omitempty"`
	PromoteAlias      *string                  `json:"promote_alias,omitempty"`
	Priority          int                      `json:"priority"`
	Status            string                   `json:"status"` // queued | running | succeeded | gate_failed | failed | cancelled
	QueuePosition     *int                     `json:"queue_position,omitempty"`
	Commit            *string                  `json:"commit,omitempty"`
	ExitCode          *int                     `json:"exit_code,omitempty"`
	TimedOut          bool                     `json:"timed_out"`
	Log               *string                  `json:"log,omitempty"`
	ImageDigest       *string                  `json:"image_digest,omitempty"`
	Sandbox           json.RawMessage          `json:"sandbox,omitempty"`
	Metrics           map[string]float64       `json:"metrics,omitempty"`
	GateResult        *jobs.TrainingGateResult `json:"gate_result,omitempty"`
	TrackerRunID      *string                  `json:"tracker_run_id,omitempty"`
	ModelVersion      *string                  `json:"model_version,omitempty"`
	ModelFiles        *int                     `json:"model_files,omitempty"`
	PromotionChangeID *string                  `json:"promotion_change_id,omitempty"`
	EvidenceID        *string                  `json:"evidence_id,omitempty"`
	Error             *string                  `json:"error,omitempty"`
	RequestedBy       string                   `json:"requested_by"`
	CreatedAt         time.Time                `json:"created_at"`
	StartedAt         *time.Time               `json:"started_at,omitempty"`
	FinishedAt        *time.Time               `json:"finished_at,omitempty"`
}

var (
	pathRe   = regexp.MustCompile(`^[A-Za-z0-9._/\-]{1,200}$`)
	imageRe  = regexp.MustCompile(`^[a-z0-9]+([._/:@-][a-zA-Z0-9_.-]+)*$`)
	nameRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,62}$`)
	paramRe  = regexp.MustCompile(`^[a-z][a-z0-9_]{0,39}$`)
	modelRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	aliasRe  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
	metricRe = regexp.MustCompile(`^[A-Za-z0-9_./-]{1,250}$`)
	secretRe = regexp.MustCompile(`(?i)(password|secret|token|api[_-]?key|credential)`)
)

func (s *Service) conn(ctx context.Context, tx pgx.Tx, id, want, field string) (*jobs.ConnectionRef, error) {
	if id == "" {
		return nil, bad("%s is required", field)
	}
	c, err := s.Discovery.Get(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if c.Status == "retired" {
		return nil, discovery.ErrRetired
	}
	if c.Provider != want {
		return nil, bad("%s must be a %s connection, not %s", field, want, c.Provider)
	}
	ref := c.Ref()
	return &ref, nil
}

// Settings is the organization's training queue policy.
type Settings struct {
	MaxConcurrent int        `json:"max_concurrent"`
	UpdatedBy     *string    `json:"updated_by,omitempty"`
	UpdatedAt     *time.Time `json:"updated_at,omitempty"`
}

// GetSettings returns the queue policy (one run at a time by default).
func (s *Service) GetSettings(ctx context.Context, tx pgx.Tx) (*Settings, error) {
	st := &Settings{MaxConcurrent: 1}
	err := tx.QueryRow(ctx, `SELECT max_concurrent, updated_by, updated_at FROM ml_training_settings`).Scan(&st.MaxConcurrent, &st.UpdatedBy, &st.UpdatedAt)
	if err == pgx.ErrNoRows {
		err = nil
	}
	return st, err
}

// PutSettings sets the queue policy and starts queued runs that now fit.
func (s *Service) PutSettings(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in Settings) (*Settings, error) {
	if in.MaxConcurrent < 1 || in.MaxConcurrent > 32 {
		return nil, bad("max_concurrent must be 1-32")
	}
	if _, err := tx.Exec(ctx, `INSERT INTO ml_training_settings (tenant_id, cell_id, max_concurrent, updated_by) VALUES ($1,$2,$3,$4)
		ON CONFLICT (tenant_id) DO UPDATE SET max_concurrent=EXCLUDED.max_concurrent, updated_by=EXCLUDED.updated_by, updated_at=now()`,
		tenantID, cellID, in.MaxConcurrent, actor); err != nil {
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "ml_training.settings_updated", Target: "ml_training_settings",
		Outcome: "success", Payload: map[string]any{"max_concurrent": in.MaxConcurrent}}); err != nil {
		return nil, err
	}
	if err := s.dispatch(ctx, tx, tenantID, cellID); err != nil {
		return nil, err
	}
	return s.GetSettings(ctx, tx)
}

// Start validates a training run and queues it; it starts at once when the queue allows.
func (s *Service) Start(ctx context.Context, tx pgx.Tx, tenantID, cellID, userID, actor string, in Input) (*Run, error) {
	if !nameRe.MatchString(in.Name) {
		return nil, bad("name must be 2-63 lowercase letters, digits, dots, dashes or underscores")
	}
	if in.Ref == "" {
		in.Ref = "main"
	}
	if in.Path == "" {
		in.Path = "."
	}
	in.Path = path.Clean(in.Path)
	if !pathRe.MatchString(in.Path) || path.IsAbs(in.Path) || strings.HasPrefix(in.Path, "..") || strings.HasPrefix(in.Path, "-") {
		return nil, bad("path must be a directory inside the repository")
	}
	if !pathRe.MatchString(in.Ref) || strings.Contains(in.Ref, "..") {
		return nil, bad("ref must be a branch or tag name")
	}
	if !pathRe.MatchString(in.Repository) || strings.Count(in.Repository, "/") < 1 || strings.Contains(in.Repository, "..") {
		return nil, bad("repository must be an owner/name path")
	}
	if in.Image == "" || !imageRe.MatchString(in.Image) {
		return nil, bad("image must name the training image")
	}
	if len(in.Command) == 0 || len(in.Command) > 32 {
		return nil, bad("command is 1-32 arguments, for example [\"python3\", \"train.py\"]")
	}
	for _, a := range in.Command {
		if a == "" || len(a) > 1000 || strings.ContainsRune(a, 0) {
			return nil, bad("command arguments must be 1-1000 characters")
		}
	}
	if len(in.Params) > 50 {
		return nil, bad("at most 50 params")
	}
	for k, v := range in.Params {
		if !paramRe.MatchString(k) || len(v) > 500 {
			return nil, bad("param names are lowercase letters, digits and underscores (up to 40); values up to 500 characters")
		}
		if secretRe.MatchString(k) {
			return nil, bad("param %s looks like a credential: training code runs without credentials", k)
		}
	}
	if in.Params == nil {
		in.Params = map[string]string{}
	}
	if in.TimeoutS == 0 {
		in.TimeoutS = 1800
	}
	if in.TimeoutS < 10 || in.TimeoutS > 86400 {
		return nil, bad("timeout_s must be 10-86400")
	}
	if in.MemoryMB == 0 {
		in.MemoryMB = 2048
	}
	if in.MemoryMB < 128 || in.MemoryMB > 65536 {
		return nil, bad("memory_mb must be 128-65536")
	}
	if in.CPUs == 0 {
		in.CPUs = 2
	}
	if in.CPUs < 0.1 || in.CPUs > 32 {
		return nil, bad("cpus must be 0.1-32")
	}
	if in.Priority < 0 || in.Priority > 9 {
		return nil, bad("priority must be 0-9")
	}
	if in.Experiment == "" {
		in.Experiment = in.Name
	}
	if !metricRe.MatchString(in.Experiment) {
		return nil, bad("experiment must be up to 250 letters, digits, dots, slashes, dashes or underscores")
	}
	if in.RegisterModel != "" && !modelRe.MatchString(in.RegisterModel) {
		return nil, bad("register_model must be a model name")
	}
	if in.Gate != nil {
		if !metricRe.MatchString(in.Gate.Metric) || (in.Gate.Min == nil && in.Gate.Max == nil) {
			return nil, bad("gate needs a metric and a min or max")
		}
		if in.RegisterModel == "" {
			return nil, bad("a gate decides registration: set register_model")
		}
	}
	if in.PromoteAlias != "" {
		if !aliasRe.MatchString(in.PromoteAlias) {
			return nil, bad("promote_alias must be an alias name")
		}
		if in.RegisterModel == "" {
			return nil, bad("promote_alias needs register_model")
		}
	}
	git, err := s.conn(ctx, tx, in.GitConnectionID, "git", "git_connection_id")
	if err != nil {
		return nil, err
	}
	if _, err := s.conn(ctx, tx, in.BuilderConnectionID, "docker", "builder_connection_id"); err != nil {
		return nil, err
	}
	if _, err := s.conn(ctx, tx, in.TrackerConnectionID, "mlflow", "tracker_connection_id"); err != nil {
		return nil, err
	}
	_ = git
	id := ids.New()
	var uid *string
	if userID != "" {
		uid = &userID
	}
	if _, err := tx.Exec(ctx, `INSERT INTO ml_training_runs (id,tenant_id,cell_id,name,git_connection_id,repository,ref,path,command,params,builder_connection_id,image,
		timeout_s,memory_mb,cpus,tracker_connection_id,experiment,register_model,gate,promote_alias,priority,status,requested_by,requester_user_id)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,NULLIF($18,''),$19,NULLIF($20,''),$21,'queued',$22,$23)`,
		id, tenantID, cellID, in.Name, in.GitConnectionID, in.Repository, in.Ref, in.Path, in.Command, in.Params, in.BuilderConnectionID, in.Image,
		in.TimeoutS, in.MemoryMB, in.CPUs, in.TrackerConnectionID, in.Experiment, in.RegisterModel, in.Gate, in.PromoteAlias, in.Priority, actor, uid); err != nil {
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "ml_training.requested", Target: "ml_training:" + id, Outcome: "success",
		Payload: map[string]any{"name": in.Name, "repository": in.Repository, "ref": in.Ref, "image": in.Image, "experiment": in.Experiment,
			"register_model": in.RegisterModel, "promote_alias": in.PromoteAlias, "priority": in.Priority}}); err != nil {
		return nil, err
	}
	if err := s.dispatch(ctx, tx, tenantID, cellID); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, id)
}

// dispatch starts queued runs, highest priority first and then oldest, while fewer than the
// organization's limit are running. A transaction-scoped advisory lock serializes it per
// organization, so two requests cannot both take the last slot.
func (s *Service) dispatch(ctx context.Context, tx pgx.Tx, tenantID, cellID string) error {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('ml_training:' || $1::text))`, tenantID); err != nil {
		return err
	}
	st, err := s.GetSettings(ctx, tx)
	if err != nil {
		return err
	}
	var running int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM ml_training_runs WHERE status='running'`).Scan(&running); err != nil {
		return err
	}
	if running >= st.MaxConcurrent {
		return nil
	}
	rows, err := tx.Query(ctx, `SELECT id FROM ml_training_runs WHERE status='queued' ORDER BY priority DESC, created_at, id LIMIT $1`, st.MaxConcurrent-running)
	if err != nil {
		return err
	}
	next, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, id := range next {
		if err := s.launch(ctx, tx, tenantID, cellID, id); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) launch(ctx context.Context, tx pgx.Tx, tenantID, cellID, id string) error {
	var in jobs.TrainingInput
	var gitID, builderID, trackerID, actor string
	var reg *string
	in.TrainingID = id
	if err := tx.QueryRow(ctx, `SELECT name, git_connection_id::text, repository, ref, path, command, params, builder_connection_id::text, image, timeout_s, memory_mb,
		cpus::float8, tracker_connection_id::text, experiment, register_model, gate, requested_by FROM ml_training_runs WHERE id=$1`, id).
		Scan(&in.Name, &gitID, &in.Repository, &in.Ref, &in.Path, &in.Command, &in.Params, &builderID, &in.Image, &in.TimeoutS, &in.MemoryMB,
			&in.CPUs, &trackerID, &in.Experiment, &reg, &in.Gate, &actor); err != nil {
		return err
	}
	if reg != nil {
		in.RegisterModel = *reg
	}
	refs := []*jobs.ConnectionRef{&in.Git, &in.Builder, &in.Tracker}
	for i, cid := range []string{gitID, builderID, trackerID} {
		c, err := s.Discovery.Get(ctx, tx, cid)
		if err != nil {
			return err
		}
		if c.Status == "retired" {
			msg := "connection " + c.Name + " was retired while the run was queued"
			_, err := tx.Exec(ctx, `UPDATE ml_training_runs SET status='failed', error=$2, finished_at=now() WHERE id=$1`, id, msg)
			return err
		}
		*refs[i] = c.Ref()
	}
	runID, err := s.Engine.StartRun(ctx, tx, tenantID, cellID, "ml_training", "ml_training:"+id, id, actor)
	if err != nil {
		return err
	}
	if _, err := s.Engine.Enqueue(ctx, tx, workflow.Spec{TenantID: tenantID, CellID: cellID, RunID: runID, Pool: jobs.PoolBuilds, Kind: jobs.KindTraining,
		Key: "ml_training:" + id, MaxAttempts: 1, Input: in}); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE ml_training_runs SET status='running', run_id=$2, started_at=now() WHERE id=$1`, id, runID)
	return err
}

// Cancel removes a queued run from the queue. A running run finishes; its sandbox has a deadline.
func (s *Service) Cancel(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id string) (*Run, error) {
	r, err := s.Get(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if r.Status != "queued" {
		return nil, &Error{409, "only a queued run can be cancelled; this one is " + r.Status}
	}
	if _, err := tx.Exec(ctx, `UPDATE ml_training_runs SET status='cancelled', finished_at=now() WHERE id=$1 AND status='queued'`, id); err != nil {
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "ml_training.cancelled", Target: "ml_training:" + id, Outcome: "success"}); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, id)
}

const cols = `id,name,repository,ref,path,command,params,image,cpus::float8,memory_mb,timeout_s,experiment,register_model,gate,promote_alias,priority,status,
	commit_sha,exit_code,timed_out,log,image_digest,sandbox,metrics,gate_result,tracker_run_id,model_version,model_files,promotion_change_id::text,evidence_id::text,
	error,requested_by,created_at,started_at,finished_at`

func scan(r pgx.Row) (*Run, error) {
	x := &Run{}
	var sb []byte
	err := r.Scan(&x.ID, &x.Name, &x.Repository, &x.Ref, &x.Path, &x.Command, &x.Params, &x.Image, &x.CPUs, &x.MemoryMB, &x.TimeoutS, &x.Experiment,
		&x.RegisterModel, &x.Gate, &x.PromoteAlias, &x.Priority, &x.Status, &x.Commit, &x.ExitCode, &x.TimedOut, &x.Log, &x.ImageDigest, &sb, &x.Metrics,
		&x.GateResult, &x.TrackerRunID, &x.ModelVersion, &x.ModelFiles, &x.PromotionChangeID, &x.EvidenceID, &x.Error, &x.RequestedBy, &x.CreatedAt,
		&x.StartedAt, &x.FinishedAt)
	x.Sandbox = sb
	return x, err
}

// Get returns one run, with its queue position while it waits.
func (s *Service) Get(ctx context.Context, tx pgx.Tx, id string) (*Run, error) {
	if !ids.Valid(id) {
		return nil, &Error{404, "training run not found"}
	}
	r, err := scan(tx.QueryRow(ctx, `SELECT `+cols+` FROM ml_training_runs WHERE id=$1`, id))
	if err == pgx.ErrNoRows {
		return nil, &Error{404, "training run not found"}
	}
	if err == nil && r.Status == "queued" {
		var pos int
		if err := tx.QueryRow(ctx, `SELECT count(*) + 1 FROM ml_training_runs WHERE status='queued' AND (priority > $1 OR (priority = $1 AND (created_at, id) < ($2, $3::uuid)))`,
			r.Priority, r.CreatedAt, r.ID).Scan(&pos); err != nil {
			return nil, err
		}
		r.QueuePosition = &pos
	}
	return r, err
}

// List returns recent runs; logs are left out.
func (s *Service) List(ctx context.Context, tx pgx.Tx, status string, before string) ([]Run, error) {
	rows, err := tx.Query(ctx, `SELECT `+cols+` FROM ml_training_runs WHERE ($1='' OR status=$1) AND ($2='' OR (created_at,id) < (SELECT created_at,id FROM ml_training_runs WHERE id=nullif($2,'')::uuid)) ORDER BY created_at DESC, id DESC LIMIT 200`, status, before)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Run, error) {
		x, err := scan(r)
		x.Log = nil
		return *x, err
	})
	if out == nil {
		out = []Run{}
	}
	return out, err
}

func (s *Service) onSuccess(ctx context.Context, tx pgx.Tx, job *workflow.Job, result json.RawMessage) error {
	var in jobs.TrainingInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return err
	}
	var r jobs.TrainingResult
	if err := json.Unmarshal(result, &r); err != nil {
		return err
	}
	status, errMsg := "succeeded", ""
	switch {
	case r.TimedOut:
		status, errMsg = "failed", fmt.Sprintf("training ran past its %d s limit and was killed", in.TimeoutS)
	case r.OOMKilled:
		status, errMsg = "failed", fmt.Sprintf("training ran out of its %d MB of memory", in.MemoryMB)
	case r.ExitCode != 0:
		status, errMsg = "failed", fmt.Sprintf("the training command exited with code %d", r.ExitCode)
	case r.OutputError != "":
		status, errMsg = "failed", r.OutputError
	case r.Gate != nil && !r.Gate.Passed:
		status, errMsg = "gate_failed", r.Gate.Reason
	case in.RegisterModel != "" && (r.ModelVersion == "" || r.VersionState != "READY"):
		status, errMsg = "failed", "the model version was not registered as READY (status "+r.VersionState+")"
	}
	// The control plane decides the gate again from the metrics it was given.
	if status == "succeeded" && in.Gate != nil && !jobs.EvaluateGate(in.Gate, r.Metrics).Passed {
		status, errMsg = "failed", "the gate result reported by the worker does not match the metrics"
	}
	tenantID, cellID := job.TenantID, job.CellID
	logItem, err := evidence.NewItem("training-log", r.Log)
	if err != nil {
		return err
	}
	rec, err := s.Evidence.Save(ctx, tx, tenantID, cellID, &evidence.Bundle{Subject: "repo:" + in.Repository + "@" + r.Commit, Kind: "ml_training", CreatedAt: time.Now().UTC(),
		Items: []evidence.BundleItem{logItem}, Summary: map[string]any{"training_id": in.TrainingID, "commit": r.Commit, "image": in.Image, "image_digest": r.ImageDigest,
			"exit_code": r.ExitCode, "status": status, "metrics": r.Metrics, "gate": r.Gate, "experiment_id": r.ExperimentID, "tracker_run_id": r.TrackerRunID,
			"model": in.RegisterModel, "model_version": r.ModelVersion, "model_files": r.ModelFiles, "model_bytes": r.ModelBytes, "sandbox": r.Sandbox}})
	if err != nil {
		return err
	}
	var em *string
	if errMsg != "" {
		em = &errMsg
	}
	sandbox, _ := json.Marshal(r.Sandbox)
	if _, err := tx.Exec(ctx, `UPDATE ml_training_runs SET status=$2, commit_sha=$3, exit_code=$4, timed_out=$5, log=$6, image_digest=$7, sandbox=$8, metrics=$9,
		gate_result=$10, tracker_run_id=NULLIF($11,''), model_version=NULLIF($12,''), model_files=$13, error=$14, evidence_id=$15, finished_at=now()
		WHERE id=$1 AND status='running'`, in.TrainingID, status, r.Commit, r.ExitCode, r.TimedOut, r.Log, r.ImageDigest, sandbox, r.Metrics,
		r.Gate, r.TrackerRunID, r.ModelVersion, r.ModelFiles, em, rec.ID); err != nil {
		return err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: "system", ActorKind: "system", Action: "ml_training." + status, Target: "ml_training:" + in.TrainingID,
		Outcome: "success", Payload: map[string]any{"commit": r.Commit, "metrics": r.Metrics, "model_version": r.ModelVersion, "error": errMsg}}); err != nil {
		return err
	}
	if status == "succeeded" {
		if err := s.promote(ctx, tx, tenantID, cellID, in, r); err != nil {
			return err
		}
	}
	if err := s.Engine.FinishRun(ctx, tx, job.RunID, map[bool]string{true: "succeeded", false: "failed"}[status == "succeeded"], errMsg); err != nil {
		return err
	}
	return s.dispatch(ctx, tx, tenantID, cellID)
}

// promote opens the change that points the alias at the new version. It is an ordinary change
// request: policy decides whether it needs approval, and the gate is checked again at plan and
// apply against the version's run in MLflow.
func (s *Service) promote(ctx context.Context, tx pgx.Tx, tenantID, cellID string, in jobs.TrainingInput, r jobs.TrainingResult) error {
	var alias, actor *string
	var uid *string
	if err := tx.QueryRow(ctx, `SELECT promote_alias, requested_by, requester_user_id::text FROM ml_training_runs WHERE id=$1`, in.TrainingID).Scan(&alias, &actor, &uid); err != nil {
		return err
	}
	if alias == nil || r.ModelVersion == "" || s.Changes == nil {
		return nil
	}
	params := map[string]any{"model": in.RegisterModel, "alias": *alias, "version": r.ModelVersion}
	if in.Gate != nil {
		params["metric"] = in.Gate.Metric
		if in.Gate.Min != nil {
			params["min"] = *in.Gate.Min
		}
		if in.Gate.Max != nil {
			params["max"] = *in.Gate.Max
		}
	}
	u := ""
	if uid != nil {
		u = *uid
	}
	sp, err := tx.Begin(ctx)
	if err != nil {
		return err
	}
	c, _, err := s.Changes.Create(ctx, sp, tenantID, cellID, u, *actor, change.Request{ConnectionID: in.Tracker.ID, Operation: "mlflow.set_alias", Params: params,
		Title:          fmt.Sprintf("Promote %s version %s to %s (training run %s)", in.RegisterModel, r.ModelVersion, *alias, in.Name),
		IdempotencyKey: "ml_training:" + in.TrainingID, Origin: "mlops"}, "ml_training:"+in.TrainingID)
	if err != nil {
		_ = sp.Rollback(ctx)
		msg := "the promotion change could not be created: " + err.Error()
		_, err := tx.Exec(ctx, `UPDATE ml_training_runs SET error=$2 WHERE id=$1`, in.TrainingID, msg)
		return err
	}
	if err := sp.Commit(ctx); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE ml_training_runs SET promotion_change_id=$2 WHERE id=$1`, in.TrainingID, c.ID)
	return err
}

func (s *Service) onFailure(ctx context.Context, tx pgx.Tx, job *workflow.Job, class, msg string) error {
	var in jobs.TrainingInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE ml_training_runs SET status='failed', error=$2, finished_at=now() WHERE id=$1 AND status='running'`, in.TrainingID, msg); err != nil {
		return err
	}
	if err := s.Engine.FinishRun(ctx, tx, job.RunID, "failed", msg); err != nil {
		return err
	}
	return s.dispatch(ctx, tx, job.TenantID, job.CellID)
}
