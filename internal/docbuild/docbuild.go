// Package docbuild runs isolated builds. It generates documentation from repositories in isolated builds (CAP-CQS-017,
// CAP-INT-082, CAP-INT-083) on the sandboxed build service (CAP-EXT-006, CAP-DEL-016). The
// control plane validates the request and keeps the result; a worker in the builds pool exports
// the commit, runs Sphinx, Doxygen, MkDocs, Graphviz or the Structurizr CLI (C4) with no network and no credentials, and
// uploads the generated site. The same service compiles and tests code with the toolchain
// profiles (CAP-DEV-008: C/C++, Java, .NET, Go, Python, JavaScript/TypeScript, Rust) on build
// hosts (CAP-DEV-011, CAP-DEL-003) and keeps the artifacts. Repository content, including Sphinx's conf.py and Doxygen
// filters, is treated as untrusted code: it only ever runs inside the sandbox.
package docbuild

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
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
	"github.com/aetherion/aetherion/internal/workflow"
)

// MaxArtifactBytes bounds one generated site (gzip-compressed tar).
const MaxArtifactBytes = jobs.MaxDocArtifactBytes

// Tools are the documentation generators.
var Tools = []string{"sphinx", "doxygen", "mkdocs", "graphviz", "c4"}

// Service wires documentation builds.
type Service struct {
	DB        *db.DB
	Engine    *workflow.Engine
	Discovery *discovery.Service
	Evidence  *evidence.Service
	Dir       string // blob directory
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
	s.Engine.Register(jobs.KindDocBuild, workflow.Handler{OnSuccess: s.onSuccess, OnFailure: s.onFailure})
}

// Input asks for a documentation build.
type Input struct {
	Tool                string `json:"tool"`
	GitConnectionID     string `json:"git_connection_id"`
	Repository          string `json:"repository"`
	Ref                 string `json:"ref"`
	Path                string `json:"path"`
	BuilderConnectionID string `json:"builder_connection_id"`
	Image               string `json:"image"`
	TimeoutS            int    `json:"timeout_s"`
	MemoryMB            int    `json:"memory_mb"`
}

// Build is one documentation build.
type Build struct {
	ID             string          `json:"id"`
	Tool           string          `json:"tool"`
	Repository     string          `json:"repository"`
	Ref            string          `json:"ref"`
	Path           string          `json:"path"`
	Image          string          `json:"image"`
	Status         string          `json:"status"` // running | succeeded | failed
	Commit         *string         `json:"commit,omitempty"`
	ExitCode       *int            `json:"exit_code,omitempty"`
	TimedOut       bool            `json:"timed_out"`
	Log            *string         `json:"log,omitempty"`
	ImageDigest    *string         `json:"image_digest,omitempty"`
	Sandbox        json.RawMessage `json:"sandbox,omitempty"`
	OutputFiles    *int            `json:"output_files,omitempty"`
	ArtifactSHA256 *string         `json:"artifact_sha256,omitempty"`
	ArtifactBytes  *int64          `json:"artifact_bytes,omitempty"`
	Error          *string         `json:"error,omitempty"`
	EvidenceID     *string         `json:"evidence_id,omitempty"`
	RequestedBy    string          `json:"requested_by"`
	CreatedAt      time.Time       `json:"created_at"`
	FinishedAt     *time.Time      `json:"finished_at,omitempty"`
}

var (
	pathRe  = regexp.MustCompile(`^[A-Za-z0-9._/\-]{1,200}$`)
	imageRe = regexp.MustCompile(`^[a-z0-9]+([._/:@-][a-zA-Z0-9_.-]+)*$`)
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

// Start validates and queues a build.
func (s *Service) Start(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in Input) (*Build, error) {
	toolchain := slices.Contains(jobs.ToolchainProfiles, in.Tool)
	if !slices.Contains(Tools, in.Tool) && !toolchain {
		return nil, bad("tool must be a documentation tool (%s) or a toolchain profile (%s)", strings.Join(Tools, ", "), strings.Join(jobs.ToolchainProfiles, ", "))
	}
	if in.Ref == "" {
		in.Ref = "main"
	}
	if in.Path == "" {
		in.Path = "."
		if in.Tool == "sphinx" {
			in.Path = "docs"
		}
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
		return nil, bad("image must name the documentation tools image (deploy/images/docs-tools) or the toolchain image (deploy/images/toolchains)")
	}
	if in.TimeoutS == 0 {
		in.TimeoutS = 900
	}
	if in.TimeoutS < 10 || in.TimeoutS > 7200 {
		return nil, bad("timeout_s must be 10-7200")
	}
	if in.MemoryMB == 0 {
		in.MemoryMB = 1024
		if toolchain {
			in.MemoryMB = 2048
		}
	}
	if in.MemoryMB < 128 || in.MemoryMB > 16384 {
		return nil, bad("memory_mb must be 128-16384")
	}
	git, err := s.conn(ctx, tx, in.GitConnectionID, "git", "git_connection_id")
	if err != nil {
		return nil, err
	}
	builder, err := s.conn(ctx, tx, in.BuilderConnectionID, "docker", "builder_connection_id")
	if err != nil {
		return nil, err
	}
	id := ids.New()
	runID, err := s.Engine.StartRun(ctx, tx, tenantID, cellID, "doc_build", "doc_build:"+id, id, actor)
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO doc_builds(id,tenant_id,cell_id,tool,git_connection_id,repository,ref,path,builder_connection_id,image,status,run_id,requested_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'running',$11,$12)`, id, tenantID, cellID, in.Tool, in.GitConnectionID, in.Repository, in.Ref, in.Path,
		in.BuilderConnectionID, in.Image, runID, actor); err != nil {
		return nil, err
	}
	if _, err := s.Engine.Enqueue(ctx, tx, workflow.Spec{TenantID: tenantID, CellID: cellID, RunID: runID, Pool: jobs.PoolBuilds, Kind: jobs.KindDocBuild,
		Key: "doc_build:" + id, MaxAttempts: 2, Input: jobs.DocBuildInput{BuildID: id, Git: *git, Repository: in.Repository, Ref: in.Ref, Builder: *builder,
			Tool: in.Tool, Path: in.Path, Image: in.Image, TimeoutS: in.TimeoutS, MemoryMB: in.MemoryMB}}); err != nil {
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "doc_build.requested", Target: "doc_build:" + id, Outcome: "success",
		Payload: map[string]any{"tool": in.Tool, "repository": in.Repository, "ref": in.Ref, "image": in.Image}}); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, id)
}

const cols = `id,tool,repository,ref,path,image,status,commit_sha,exit_code,timed_out,log,image_digest,sandbox,output_files,artifact_sha256,artifact_bytes,error,evidence_id::text,requested_by,created_at,finished_at`

func scan(r pgx.Row) (*Build, error) {
	b := &Build{}
	var sb []byte
	err := r.Scan(&b.ID, &b.Tool, &b.Repository, &b.Ref, &b.Path, &b.Image, &b.Status, &b.Commit, &b.ExitCode, &b.TimedOut, &b.Log, &b.ImageDigest, &sb,
		&b.OutputFiles, &b.ArtifactSHA256, &b.ArtifactBytes, &b.Error, &b.EvidenceID, &b.RequestedBy, &b.CreatedAt, &b.FinishedAt)
	b.Sandbox = sb
	return b, err
}

// Get returns one build.
func (s *Service) Get(ctx context.Context, tx pgx.Tx, id string) (*Build, error) {
	if !ids.Valid(id) {
		return nil, &Error{404, "build not found"}
	}
	b, err := scan(tx.QueryRow(ctx, `SELECT `+cols+` FROM doc_builds WHERE id=$1`, id))
	if err == pgx.ErrNoRows {
		return nil, &Error{404, "build not found"}
	}
	return b, err
}

// List returns recent builds, optionally of one repository; logs are left out.
func (s *Service) List(ctx context.Context, tx pgx.Tx, repo string, before string) ([]Build, error) {
	rows, err := tx.Query(ctx, `SELECT `+cols+` FROM doc_builds WHERE ($1='' OR repository=$1) AND ($2='' OR (created_at,id) < (SELECT created_at,id FROM doc_builds WHERE id=nullif($2,'')::uuid)) ORDER BY created_at DESC, id DESC LIMIT 100`, repo, before)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Build, error) {
		b, err := scan(r)
		b.Log = nil
		return *b, err
	})
	if out == nil {
		out = []Build{}
	}
	return out, err
}

func (s *Service) artifactPath(tenantID, id string) string {
	return filepath.Join(s.Dir, "doc-builds", tenantID, id+".tar.gz")
}

// BuildOfJob returns the build a leased build.docs job writes.
func BuildOfJob(job *jobs.Job) (string, error) {
	var in jobs.DocBuildInput
	if job.Kind != jobs.KindDocBuild || json.Unmarshal(job.Input, &in) != nil || !ids.Valid(in.BuildID) {
		return "", bad("job has no documentation build")
	}
	return in.BuildID, nil
}

// StoreArtifact stores the generated site of a running build and returns its SHA-256 and size.
func (s *Service) StoreArtifact(ctx context.Context, tenantID, id string, r io.Reader) (string, int64, error) {
	var status string
	if err := s.DB.InTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT status FROM doc_builds WHERE id=$1`, id).Scan(&status)
	}); err != nil {
		return "", 0, db.NotFound(err)
	}
	if status != "running" {
		return "", 0, &Error{409, "build is " + status + "; its artifact can only be stored while it runs"}
	}
	p := s.artifactPath(tenantID, id)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return "", 0, err
	}
	f, err := os.CreateTemp(filepath.Dir(p), ".upload-*")
	if err != nil {
		return "", 0, err
	}
	defer os.Remove(f.Name())
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(r, MaxArtifactBytes+1))
	if err == nil && n > MaxArtifactBytes {
		err = &Error{413, fmt.Sprintf("artifact is larger than %d bytes", MaxArtifactBytes)}
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", 0, err
	}
	if err := os.Rename(f.Name(), p); err != nil {
		return "", 0, err
	}
	sum := hex.EncodeToString(h.Sum(nil))
	err = s.DB.InTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE doc_builds SET artifact_sha256=$2, artifact_bytes=$3 WHERE id=$1 AND status='running'`, id, sum, n)
		return err
	})
	return sum, n, err
}

// OpenArtifact opens a succeeded build's site after checking it against the recorded checksum.
func (s *Service) OpenArtifact(ctx context.Context, tx pgx.Tx, tenantID, id string) (*os.File, *Build, error) {
	b, err := s.Get(ctx, tx, id)
	if err != nil {
		return nil, nil, err
	}
	if b.Status != "succeeded" || b.ArtifactSHA256 == nil {
		return nil, nil, &Error{409, "build " + b.Status + " without a site"}
	}
	f, err := os.Open(s.artifactPath(tenantID, id))
	if err != nil {
		return nil, nil, &Error{410, "the site of this build is no longer stored"}
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil || hex.EncodeToString(h.Sum(nil)) != *b.ArtifactSHA256 {
		f.Close()
		return nil, nil, &Error{500, "stored site does not match its checksum"}
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		f.Close()
		return nil, nil, err
	}
	return f, b, nil
}

func (s *Service) onSuccess(ctx context.Context, tx pgx.Tx, job *workflow.Job, result json.RawMessage) error {
	var in jobs.DocBuildInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return err
	}
	var r jobs.DocBuildResult
	if err := json.Unmarshal(result, &r); err != nil {
		return err
	}
	var storedSum *string
	var storedBytes *int64
	if err := tx.QueryRow(ctx, `SELECT artifact_sha256, artifact_bytes FROM doc_builds WHERE id=$1`, in.BuildID).Scan(&storedSum, &storedBytes); err != nil {
		return err
	}
	status, errMsg := "succeeded", ""
	switch {
	case r.TimedOut:
		status, errMsg = "failed", fmt.Sprintf("the build ran past its %d s limit and was killed", in.TimeoutS)
	case r.OOMKilled:
		status, errMsg = "failed", fmt.Sprintf("the build ran out of its %d MB of memory", in.MemoryMB)
	case r.ExitCode != 0:
		status, errMsg = "failed", fmt.Sprintf("%s exited with code %d", in.Tool, r.ExitCode)
	case r.OutputFiles == 0:
		status, errMsg = "failed", in.Tool+" produced no files"
	case storedSum == nil || *storedSum != r.ArtifactSHA256 || storedBytes == nil || *storedBytes != r.ArtifactBytes:
		status, errMsg = "failed", "the stored site does not match what the worker sent"
	}
	sandbox, _ := json.Marshal(r.Sandbox)
	tenantID, cellID := job.TenantID, job.CellID
	logItem, err := evidence.NewItem("build-log", r.Log)
	if err != nil {
		return err
	}
	rec, err := s.Evidence.Save(ctx, tx, tenantID, cellID, &evidence.Bundle{Subject: "repo:" + in.Repository + "@" + r.Commit, Kind: evidenceKind(in.Tool), CreatedAt: time.Now().UTC(),
		Items: []evidence.BundleItem{logItem}, Summary: map[string]any{"build_id": in.BuildID, "tool": in.Tool, "commit": r.Commit, "image": in.Image, "image_digest": r.ImageDigest,
			"exit_code": r.ExitCode, "timed_out": r.TimedOut, "status": status, "artifact_sha256": r.ArtifactSHA256, "output_files": r.OutputFiles, "sandbox": r.Sandbox}})
	if err != nil {
		return err
	}
	var em *string
	if errMsg != "" {
		em = &errMsg
	}
	if _, err := tx.Exec(ctx, `UPDATE doc_builds SET status=$2, commit_sha=$3, exit_code=$4, timed_out=$5, log=$6, image_digest=$7, sandbox=$8, output_files=$9,
		error=$10, evidence_id=$11, finished_at=now() WHERE id=$1 AND status='running'`, in.BuildID, status, r.Commit, r.ExitCode, r.TimedOut, r.Log, r.ImageDigest,
		sandbox, r.OutputFiles, em, rec.ID); err != nil {
		return err
	}
	if status != "succeeded" {
		_ = os.Remove(s.artifactPath(tenantID, in.BuildID))
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: "system", ActorKind: "system", Action: "doc_build." + status, Target: "doc_build:" + in.BuildID, Outcome: "success",
		Payload: map[string]any{"commit": r.Commit, "exit_code": r.ExitCode, "error": errMsg}}); err != nil {
		return err
	}
	return s.Engine.FinishRun(ctx, tx, job.RunID, status, errMsg)
}

// evidenceKind separates documentation builds from toolchain (compile and test) builds.
func evidenceKind(tool string) string {
	if slices.Contains(jobs.ToolchainProfiles, tool) {
		return "toolchain_build"
	}
	return "doc_build"
}

func (s *Service) onFailure(ctx context.Context, tx pgx.Tx, job *workflow.Job, class, msg string) error {
	var in jobs.DocBuildInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE doc_builds SET status='failed', error=$2, finished_at=now() WHERE id=$1 AND status='running'`, in.BuildID, msg); err != nil {
		return err
	}
	_ = os.Remove(s.artifactPath(job.TenantID, in.BuildID))
	return s.Engine.FinishRun(ctx, tx, job.RunID, "failed", msg)
}
