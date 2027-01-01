// Package analysis runs read-only SQL analyses over data files with DuckDB (CAP-INT-089,
// CAP-DAT-013, CAP-DAT-014). Inputs are CSV, TSV, JSON, JSONL, Parquet, Arrow IPC, XLSX or XML
// files on a file store connection (S3-compatible object storage, SFTP, SMB, WebDAV). A worker in
// the builds pool reads them and runs DuckDB in the isolated build sandbox: no network, no
// credentials, an unprivileged user. Before the query runs, DuckDB's file and network access is
// turned off and its configuration locked, and only a single read-only statement is accepted.
// The control plane only validates the request and keeps the result.
package analysis

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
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

// Service wires analyses.
type Service struct {
	DB        *db.DB
	Engine    *workflow.Engine
	Discovery *discovery.Service
	Registry  *providers.Registry
	Evidence  *evidence.Service
}

// Register installs the job handlers.
func (s *Service) Register() {
	s.Engine.Register(jobs.KindAnalysis, workflow.Handler{OnSuccess: s.onSuccess, OnFailure: s.onFailure})
}

// Input asks for an analysis.
type Input struct {
	SourceConnectionID  string                   `json:"source_connection_id"`
	BuilderConnectionID string                   `json:"builder_connection_id"`
	Image               string                   `json:"image"`
	Inputs              []jobs.AnalysisInputFile `json:"inputs"`
	SQL                 string                   `json:"sql"`
	MaxRows             int                      `json:"max_rows"`
	MaxInputMB          int                      `json:"max_input_mb"`
	TimeoutS            int                      `json:"timeout_s"`
	MemoryMB            int                      `json:"memory_mb"`
}

// Analysis is one analysis and its result.
type Analysis struct {
	ID          string                   `json:"id"`
	Inputs      []jobs.AnalysisInputFile `json:"inputs"`
	SQL         string                   `json:"sql"`
	Image       string                   `json:"image"`
	Status      string                   `json:"status"` // running | succeeded | failed
	Result      json.RawMessage          `json:"result,omitempty"`
	InputBytes  *int64                   `json:"input_bytes,omitempty"`
	ExitCode    *int                     `json:"exit_code,omitempty"`
	ImageDigest *string                  `json:"image_digest,omitempty"`
	Sandbox     json.RawMessage          `json:"sandbox,omitempty"`
	Log         *string                  `json:"log,omitempty"`
	Error       *string                  `json:"error,omitempty"`
	EvidenceID  *string                  `json:"evidence_id,omitempty"`
	RequestedBy string                   `json:"requested_by"`
	CreatedAt   time.Time                `json:"created_at"`
	FinishedAt  *time.Time               `json:"finished_at,omitempty"`
}

var (
	nameRe  = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)
	imageRe = regexp.MustCompile(`^[a-z0-9]+([._/:@-][a-zA-Z0-9_.-]+)*$`)
	attrRe  = regexp.MustCompile(`^[A-Za-z0-9 _./:-]{0,200}$`)
)

func (s *Service) conn(ctx context.Context, tx pgx.Tx, id, field string, ok func(provider.Provider) bool, kind string) (*jobs.ConnectionRef, error) {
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
	p, found := s.Registry.Get(c.Provider)
	if !found || !ok(p) {
		return nil, bad("%s must be %s, not %s", field, kind, c.Provider)
	}
	ref := c.Ref()
	return &ref, nil
}

// Start validates and queues an analysis.
func (s *Service) Start(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in Input) (*Analysis, error) {
	if len(in.Inputs) == 0 || len(in.Inputs) > 20 {
		return nil, bad("give 1 to 20 inputs")
	}
	seen := map[string]bool{}
	for i := range in.Inputs {
		f := &in.Inputs[i]
		if !nameRe.MatchString(f.Name) || seen[f.Name] {
			return nil, bad("input %d: name must be a unique lowercase identifier (letters, digits, _)", i+1)
		}
		seen[f.Name] = true
		if !slices.Contains(jobs.AnalysisFormats, f.Format) {
			return nil, bad("input %s: format must be one of %s", f.Name, strings.Join(jobs.AnalysisFormats, ", "))
		}
		p, err := provider.CleanFilePath(f.Path)
		if err != nil {
			return nil, bad("input %s: %v", f.Name, err)
		}
		f.Path = p
		if !attrRe.MatchString(f.Sheet) || !attrRe.MatchString(f.Record) || (f.Sheet != "" && f.Format != "xlsx") || (f.Record != "" && f.Format != "xml") {
			return nil, bad("input %s: sheet is for xlsx and record for xml inputs", f.Name)
		}
	}
	in.SQL = strings.TrimSpace(in.SQL)
	if in.SQL == "" || len(in.SQL) > 20000 {
		return nil, bad("sql is required (at most 20000 characters)")
	}
	if in.Image == "" || !imageRe.MatchString(in.Image) {
		return nil, bad("image must name the analytics image (see deploy/images/analytics)")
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
	for _, c := range []error{def(&in.MaxRows, 1000, 1, 10000, "max_rows"), def(&in.MaxInputMB, 256, 1, 4096, "max_input_mb"),
		def(&in.TimeoutS, 300, 10, 3600, "timeout_s"), def(&in.MemoryMB, 1024, 256, 16384, "memory_mb")} {
		if c != nil {
			return nil, c
		}
	}
	src, err := s.conn(ctx, tx, in.SourceConnectionID, "source_connection_id", func(p provider.Provider) bool { _, ok := p.(provider.FileStore); return ok },
		"a file store (s3, sftp, smb or webdav)")
	if err != nil {
		return nil, err
	}
	builder, err := s.conn(ctx, tx, in.BuilderConnectionID, "builder_connection_id", func(p provider.Provider) bool { _, ok := p.(provider.Builder); return ok },
		"a build host (docker)")
	if err != nil {
		return nil, err
	}
	id := ids.New()
	runID, err := s.Engine.StartRun(ctx, tx, tenantID, cellID, "analysis", "analysis:"+id, id, actor)
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO analyses(id,tenant_id,cell_id,source_connection_id,builder_connection_id,image,inputs,sql,max_rows,status,run_id,requested_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,'running',$10,$11)`, id, tenantID, cellID, in.SourceConnectionID, in.BuilderConnectionID, in.Image, in.Inputs, in.SQL,
		in.MaxRows, runID, actor); err != nil {
		return nil, err
	}
	if _, err := s.Engine.Enqueue(ctx, tx, workflow.Spec{TenantID: tenantID, CellID: cellID, RunID: runID, Pool: jobs.PoolBuilds, Kind: jobs.KindAnalysis,
		Key: "analysis:" + id, MaxAttempts: 2, Input: jobs.AnalysisInput{AnalysisID: id, Source: *src, Builder: *builder, Image: in.Image, Inputs: in.Inputs,
			SQL: in.SQL, MaxRows: in.MaxRows, MaxInputBytes: int64(in.MaxInputMB) << 20, TimeoutS: in.TimeoutS, MemoryMB: in.MemoryMB}}); err != nil {
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "analysis.requested", Target: "analysis:" + id, Outcome: "success",
		Payload: map[string]any{"inputs": len(in.Inputs), "source_connection_id": in.SourceConnectionID, "image": in.Image}}); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, id)
}

const cols = `id,inputs,sql,image,status,result,input_bytes,exit_code,image_digest,sandbox,log,error,evidence_id::text,requested_by,created_at,finished_at`

func scan(r pgx.Row) (*Analysis, error) {
	a := &Analysis{}
	var res, sb []byte
	err := r.Scan(&a.ID, &a.Inputs, &a.SQL, &a.Image, &a.Status, &res, &a.InputBytes, &a.ExitCode, &a.ImageDigest, &sb, &a.Log, &a.Error, &a.EvidenceID,
		&a.RequestedBy, &a.CreatedAt, &a.FinishedAt)
	a.Result, a.Sandbox = res, sb
	return a, err
}

// Get returns one analysis.
func (s *Service) Get(ctx context.Context, tx pgx.Tx, id string) (*Analysis, error) {
	if !ids.Valid(id) {
		return nil, &Error{404, "analysis not found"}
	}
	a, err := scan(tx.QueryRow(ctx, `SELECT `+cols+` FROM analyses WHERE id=$1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, &Error{404, "analysis not found"}
	}
	return a, err
}

// List returns recent analyses without results or logs.
func (s *Service) List(ctx context.Context, tx pgx.Tx, before string) ([]Analysis, error) {
	rows, err := tx.Query(ctx, `SELECT `+cols+` FROM analyses WHERE ($1='' OR (created_at,id) < (SELECT created_at,id FROM analyses WHERE id=nullif($1,'')::uuid)) ORDER BY created_at DESC, id DESC LIMIT 100`, before)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Analysis, error) {
		a, err := scan(r)
		a.Result, a.Log = nil, nil
		return *a, err
	})
	if out == nil {
		out = []Analysis{}
	}
	return out, err
}

func (s *Service) onSuccess(ctx context.Context, tx pgx.Tx, job *workflow.Job, raw json.RawMessage) error {
	var in jobs.AnalysisInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return err
	}
	var r jobs.AnalysisResult
	if err := json.Unmarshal(raw, &r); err != nil {
		return err
	}
	var res struct {
		Error    string `json:"error"`
		RowCount int    `json:"row_count"`
	}
	_ = json.Unmarshal(r.Result, &res)
	status, msg := "succeeded", ""
	switch {
	case r.TimedOut:
		status, msg = "failed", fmt.Sprintf("the analysis ran past its %d s limit and was killed", in.TimeoutS)
	case r.OOMKilled:
		status, msg = "failed", fmt.Sprintf("the analysis ran out of its %d MB of memory", in.MemoryMB)
	case res.Error != "":
		status, msg = "failed", res.Error
	case r.ExitCode != 0 || len(r.Result) == 0:
		status, msg = "failed", fmt.Sprintf("the analysis runner exited with code %d", r.ExitCode)
	}
	sandbox, _ := json.Marshal(r.Sandbox)
	logItem, err := evidence.NewItem("analysis-log", r.Log)
	if err != nil {
		return err
	}
	queryItem, err := evidence.NewItem("query", map[string]any{"sql": in.SQL, "inputs": in.Inputs})
	if err != nil {
		return err
	}
	rec, err := s.Evidence.Save(ctx, tx, job.TenantID, job.CellID, &evidence.Bundle{Subject: "analysis:" + in.AnalysisID, Kind: "data_analysis", CreatedAt: time.Now().UTC(),
		Items: []evidence.BundleItem{queryItem, logItem}, Summary: map[string]any{"status": status, "rows": res.RowCount, "input_bytes": r.InputBytes,
			"image_digest": r.ImageDigest, "sandbox": r.Sandbox, "error": msg}})
	if err != nil {
		return err
	}
	var em *string
	if msg != "" {
		em = &msg
	}
	var result any
	if len(r.Result) > 0 {
		result = r.Result
	}
	if _, err := tx.Exec(ctx, `UPDATE analyses SET status=$2, result=$3, input_bytes=$4, exit_code=$5, image_digest=$6, sandbox=$7, log=$8, error=$9, evidence_id=$10,
		finished_at=now() WHERE id=$1 AND status='running'`, in.AnalysisID, status, result, r.InputBytes, r.ExitCode, r.ImageDigest, sandbox, r.Log, em, rec.ID); err != nil {
		return err
	}
	if _, err := audit.Append(ctx, tx, job.TenantID, job.CellID, audit.Entry{Actor: "system", ActorKind: "system", Action: "analysis." + status, Target: "analysis:" + in.AnalysisID,
		Outcome: "success", Payload: map[string]any{"rows": res.RowCount, "error": msg}}); err != nil {
		return err
	}
	return s.Engine.FinishRun(ctx, tx, job.RunID, status, msg)
}

func (s *Service) onFailure(ctx context.Context, tx pgx.Tx, job *workflow.Job, class, msg string) error {
	var in jobs.AnalysisInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE analyses SET status='failed', error=$2, finished_at=now() WHERE id=$1 AND status='running'`, in.AnalysisID, msg); err != nil {
		return err
	}
	return s.Engine.FinishRun(ctx, tx, job.RunID, "failed", msg)
}
