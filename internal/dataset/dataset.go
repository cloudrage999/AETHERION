// Package dataset manages datasets for AI and analytics work (CAP-AIC-010): a named table or
// file tree on a connection, with an owner, a classification, a licence and retention, and
// immutable versions that fingerprint the content at a point in time. Fingerprints are
// computed by workers; the control plane never reads the data.
package dataset

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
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

// Error is a typed failure with an HTTP-like status.
type Error struct {
	Code int
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

func bad(f string, a ...any) error { return &Error{400, fmt.Sprintf(f, a...)} }

var (
	nameRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}$`)
	identRe = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)
	pathRe  = regexp.MustCompile(`^[A-Za-z0-9._/-]{1,512}$`)
	levels  = []string{"public", "internal", "confidential", "restricted"}
)

// Service wires datasets.
type Service struct {
	Engine    *workflow.Engine
	Registry  *providers.Registry
	Discovery *discovery.Service
	Evidence  *evidence.Service
}

// Source locates the data.
type Source struct {
	Database string `json:"database,omitempty"`
	Schema   string `json:"schema,omitempty"`
	Table    string `json:"table,omitempty"`
	Path     string `json:"path,omitempty"`
}

// Dataset is one registered dataset.
type Dataset struct {
	ID             string    `json:"id"`
	Name           string    `json:"name"`
	Description    string    `json:"description"`
	Owner          string    `json:"owner"`
	ConnectionID   string    `json:"connection_id"`
	Kind           string    `json:"kind"`
	Source         Source    `json:"source"`
	Classification string    `json:"classification"`
	ContainsPII    bool      `json:"contains_pii"`
	License        string    `json:"license"`
	RetentionDays  *int      `json:"retention_days,omitempty"`
	CreatedBy      string    `json:"created_by"`
	CreatedAt      time.Time `json:"created_at"`
	Versions       []Version `json:"versions,omitempty"`
}

// Version is one fingerprint of a dataset.
type Version struct {
	ID            string          `json:"id"`
	Version       int             `json:"version"`
	Status        string          `json:"status"`
	Note          string          `json:"note"`
	Digest        *string         `json:"digest,omitempty"`
	Rows          *int64          `json:"rows,omitempty"`
	Bytes         *int64          `json:"bytes,omitempty"`
	Files         *int            `json:"files,omitempty"`
	Manifest      json.RawMessage `json:"manifest,omitempty"`
	UnchangedFrom *int            `json:"unchanged_from,omitempty"`
	EvidenceID    *string         `json:"evidence_id,omitempty"`
	Error         *string         `json:"error,omitempty"`
	CreatedBy     string          `json:"created_by"`
	CreatedAt     time.Time       `json:"created_at"`
	FinishedAt    *time.Time      `json:"finished_at,omitempty"`
	// ExpiresAt is when the dataset's retention says this version should be deleted.
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

// Input registers a dataset.
type Input struct {
	Name           string `json:"name"`
	Description    string `json:"description"`
	ConnectionID   string `json:"connection_id"`
	Kind           string `json:"kind"`
	Source         Source `json:"source"`
	Classification string `json:"classification"`
	ContainsPII    bool   `json:"contains_pii"`
	License        string `json:"license"`
	RetentionDays  *int   `json:"retention_days"`
}

func (s *Service) audit(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, action, id string, payload map[string]any) error {
	_, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: action, Target: "dataset:" + id, Outcome: "success", Payload: payload})
	return err
}

// Create registers a dataset after checking the source and the classification rules.
func (s *Service) Create(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in Input) (*Dataset, error) {
	if !nameRe.MatchString(in.Name) {
		return nil, bad("name must be 2-63 lowercase letters, digits or dashes")
	}
	if len(in.Description) > 2000 || len(in.License) > 200 {
		return nil, bad("description is limited to 2000 characters and license to 200")
	}
	if in.Classification == "" {
		in.Classification = "internal"
	}
	lvl := -1
	for i, l := range levels {
		if l == in.Classification {
			lvl = i
		}
	}
	if lvl < 0 {
		return nil, bad("classification must be public, internal, confidential or restricted")
	}
	if in.ContainsPII && lvl < 2 {
		return nil, bad("a dataset with personal data must be classified confidential or restricted")
	}
	if in.RetentionDays != nil && (*in.RetentionDays < 1 || *in.RetentionDays > 36500) {
		return nil, bad("retention_days must be 1-36500")
	}
	if !ids.Valid(in.ConnectionID) {
		return nil, bad("connection_id is required")
	}
	c, err := s.Discovery.Get(ctx, tx, in.ConnectionID)
	if err != nil {
		return nil, err
	}
	p, ok := s.Registry.Get(c.Provider)
	if !ok {
		return nil, bad("provider %s is not installed", c.Provider)
	}
	switch in.Kind {
	case "table":
		if _, ok := p.(provider.TableFingerprinter); !ok {
			return nil, bad("connection %s (%s) cannot hold table datasets", c.Name, c.Provider)
		}
		src := in.Source
		if !identRe.MatchString(src.Database) || !identRe.MatchString(src.Schema) || !identRe.MatchString(src.Table) || src.Path != "" {
			return nil, bad("a table dataset needs source.database, source.schema and source.table (lowercase identifiers)")
		}
	case "files":
		if _, ok := p.(provider.FileStore); !ok {
			return nil, bad("connection %s (%s) cannot hold file datasets", c.Name, c.Provider)
		}
		if !pathRe.MatchString(in.Source.Path) || strings.Contains(in.Source.Path, "..") || in.Source.Table != "" {
			return nil, bad("a file dataset needs source.path (a directory or prefix, no ..)")
		}
	default:
		return nil, bad("kind must be table or files")
	}
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO datasets (id,tenant_id,cell_id,name,description,owner,connection_id,source_kind,source,classification,contains_pii,license,retention_days,created_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$6)`, id, tenantID, cellID, in.Name, in.Description, actor, c.ID, in.Kind, in.Source, in.Classification,
		in.ContainsPII, in.License, in.RetentionDays); err != nil {
		if db.IsUniqueViolation(err) {
			return nil, &Error{409, "a dataset named " + in.Name + " exists"}
		}
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "dataset.created", id, map[string]any{"name": in.Name, "kind": in.Kind, "classification": in.Classification,
		"contains_pii": in.ContainsPII, "connection_id": c.ID}); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, id, actor, true)
}

const dsCols = `id::text, name, description, owner, connection_id::text, source_kind, source, classification, contains_pii, license, retention_days, created_by, created_at`

func scan(r pgx.Row) (*Dataset, error) {
	var d Dataset
	err := r.Scan(&d.ID, &d.Name, &d.Description, &d.Owner, &d.ConnectionID, &d.Kind, &d.Source, &d.Classification, &d.ContainsPII, &d.License, &d.RetentionDays, &d.CreatedBy, &d.CreatedAt)
	return &d, err
}

// visible applies the classification rule: restricted datasets are visible to their owner
// and to organization admins only.
func visible(d *Dataset, viewer string, admin bool) bool {
	return d.Classification != "restricted" || admin || d.Owner == viewer
}

// List lists the datasets the viewer may see.
func (s *Service) List(ctx context.Context, tx pgx.Tx, viewer string, admin bool) ([]Dataset, error) {
	rows, err := tx.Query(ctx, `SELECT `+dsCols+` FROM datasets ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Dataset{}
	for rows.Next() {
		d, err := scan(rows)
		if err != nil {
			return nil, err
		}
		if visible(d, viewer, admin) {
			out = append(out, *d)
		}
	}
	return out, rows.Err()
}

// Get reads a dataset with its versions.
func (s *Service) Get(ctx context.Context, tx pgx.Tx, id, viewer string, admin bool) (*Dataset, error) {
	if !ids.Valid(id) {
		return nil, &Error{404, "dataset not found"}
	}
	d, err := scan(tx.QueryRow(ctx, `SELECT `+dsCols+` FROM datasets WHERE id=$1`, id))
	if err != nil {
		return nil, db.NotFound(err)
	}
	if !visible(d, viewer, admin) {
		return nil, &Error{404, "dataset not found"}
	}
	rows, err := tx.Query(ctx, `SELECT id::text, version, status, note, digest, rows, bytes, files, manifest, unchanged_from, evidence_id::text, error, created_by, created_at, finished_at
		FROM dataset_versions WHERE dataset_id=$1 ORDER BY version DESC`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var v Version
		if err := rows.Scan(&v.ID, &v.Version, &v.Status, &v.Note, &v.Digest, &v.Rows, &v.Bytes, &v.Files, &v.Manifest, &v.UnchangedFrom, &v.EvidenceID, &v.Error,
			&v.CreatedBy, &v.CreatedAt, &v.FinishedAt); err != nil {
			return nil, err
		}
		if d.RetentionDays != nil {
			e := v.CreatedAt.AddDate(0, 0, *d.RetentionDays)
			v.ExpiresAt = &e
		}
		d.Versions = append(d.Versions, v)
	}
	return d, rows.Err()
}

// Snapshot starts a new version; one may be pending at a time.
func (s *Service) Snapshot(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id, note string, admin bool, corrID string) (*Version, error) {
	d, err := s.Get(ctx, tx, id, actor, admin)
	if err != nil {
		return nil, err
	}
	if d.Owner != actor && !admin {
		return nil, &Error{403, "only the dataset's owner or an admin can create versions"}
	}
	if len(note) > 500 {
		return nil, bad("note is limited to 500 characters")
	}
	c, err := s.Discovery.Get(ctx, tx, d.ConnectionID)
	if err != nil {
		return nil, err
	}
	vid := ids.New()
	var n int
	if err := tx.QueryRow(ctx, `SELECT coalesce(max(version),0)+1 FROM dataset_versions WHERE dataset_id=$1`, id).Scan(&n); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO dataset_versions (id,tenant_id,cell_id,dataset_id,version,note,created_by) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
		vid, tenantID, cellID, id, n, note, actor); err != nil {
		if db.IsUniqueViolation(err) {
			return nil, &Error{409, "a version of this dataset is already being taken"}
		}
		return nil, err
	}
	runID, err := s.Engine.StartRun(ctx, tx, tenantID, cellID, "dataset.snapshot", "dataset:"+id, corrID, actor)
	if err != nil {
		return nil, err
	}
	in := jobs.DatasetInput{DatasetID: id, VersionID: vid, Connection: c.Ref(), Kind: d.Kind, Database: d.Source.Database, Schema: d.Source.Schema, Table: d.Source.Table, Path: d.Source.Path}
	if _, err := s.Engine.Enqueue(ctx, tx, workflow.Spec{TenantID: tenantID, CellID: cellID, RunID: runID, Pool: jobs.PoolData, Kind: jobs.KindDatasetSnap,
		Key: "dataset:" + vid, Input: in, MaxAttempts: 3}); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "dataset.version_started", id, map[string]any{"version": n}); err != nil {
		return nil, err
	}
	return &Version{ID: vid, Version: n, Status: "pending", Note: note, CreatedBy: actor, CreatedAt: time.Now().UTC()}, nil
}

// Register installs the job handlers.
func (s *Service) Register() {
	s.Engine.Register(jobs.KindDatasetSnap, workflow.Handler{OnSuccess: s.onDone, OnFailure: s.onFailed})
}

func (s *Service) onDone(ctx context.Context, tx pgx.Tx, job *workflow.Job, result json.RawMessage) error {
	var in jobs.DatasetInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return err
	}
	var fp provider.DatasetFingerprint
	if err := json.Unmarshal(result, &fp); err != nil {
		return err
	}
	var version int
	var prev *int
	if err := tx.QueryRow(ctx, `SELECT v.version, (SELECT max(p.version) FROM dataset_versions p WHERE p.dataset_id=v.dataset_id AND p.status='ready' AND p.digest=$2 AND p.version < v.version)
		FROM dataset_versions v WHERE v.id=$1`, in.VersionID, fp.SHA256).Scan(&version, &prev); err != nil {
		return err
	}
	var files *int
	if in.Kind == "files" {
		n := len(fp.Files)
		files = &n
	}
	manifest := map[string]any{"method": fp.Method, "columns": fp.Columns, "files": fp.Files, "source": in}
	b := &evidence.Bundle{Subject: "dataset:" + in.DatasetID, Kind: "dataset_version", CreatedAt: time.Now().UTC(),
		Summary: map[string]any{"version": version, "sha256": fp.SHA256, "rows": fp.Rows, "bytes": fp.Bytes, "unchanged_from": prev}}
	it, err := evidence.NewItem("manifest", manifest)
	if err != nil {
		return err
	}
	b.Items = append(b.Items, it)
	rec, err := s.Evidence.Save(ctx, tx, job.TenantID, job.CellID, b)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE dataset_versions SET status='ready', digest=$2, rows=$3, bytes=$4, files=$5, manifest=$6, unchanged_from=$7, evidence_id=$8, finished_at=now() WHERE id=$1`,
		in.VersionID, fp.SHA256, fp.Rows, fp.Bytes, files, manifest, prev, rec.ID); err != nil {
		return err
	}
	_, err = audit.Append(ctx, tx, job.TenantID, job.CellID, audit.Entry{Actor: "system", ActorKind: "system", Action: "dataset.version_ready", Target: "dataset:" + in.DatasetID,
		Outcome: "success", Payload: map[string]any{"version": version, "sha256": fp.SHA256, "rows": fp.Rows}})
	return err
}

func (s *Service) onFailed(ctx context.Context, tx pgx.Tx, job *workflow.Job, class, msg string) error {
	var in jobs.DatasetInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `UPDATE dataset_versions SET status='failed', error=$2, finished_at=now() WHERE id=$1`, in.VersionID, class+": "+msg)
	return err
}

// Diff compares two ready versions.
type Diff struct {
	From      int               `json:"from"`
	To        int               `json:"to"`
	Identical bool              `json:"identical"`
	RowsDelta int64             `json:"rows_delta"`
	Added     []string          `json:"added,omitempty"`
	Removed   []string          `json:"removed,omitempty"`
	Changed   []string          `json:"changed,omitempty"`
	Columns   map[string]string `json:"columns,omitempty"`
	Note      string            `json:"note,omitempty"`
}

// Compare reports what changed between two versions: files by path and content hash, tables
// by column shape and content digest (rows are not compared one by one).
func (s *Service) Compare(ctx context.Context, tx pgx.Tx, id, viewer string, admin bool, from, to int) (*Diff, error) {
	d, err := s.Get(ctx, tx, id, viewer, admin)
	if err != nil {
		return nil, err
	}
	pick := func(n int) (*Version, error) {
		for i := range d.Versions {
			if d.Versions[i].Version == n {
				if d.Versions[i].Status != "ready" {
					return nil, &Error{409, fmt.Sprintf("version %d is %s", n, d.Versions[i].Status)}
				}
				return &d.Versions[i], nil
			}
		}
		return nil, &Error{404, fmt.Sprintf("version %d not found", n)}
	}
	a, err := pick(from)
	if err != nil {
		return nil, err
	}
	b, err := pick(to)
	if err != nil {
		return nil, err
	}
	out := &Diff{From: from, To: to, Identical: *a.Digest == *b.Digest, RowsDelta: *b.Rows - *a.Rows}
	var ma, mb struct {
		Columns []provider.ColumnInfo `json:"columns"`
		Files   []provider.FileDigest `json:"files"`
	}
	_ = json.Unmarshal(a.Manifest, &ma)
	_ = json.Unmarshal(b.Manifest, &mb)
	if d.Kind == "files" {
		old := map[string]string{}
		for _, f := range ma.Files {
			old[f.Path] = f.SHA256
		}
		seen := map[string]bool{}
		for _, f := range mb.Files {
			seen[f.Path] = true
			switch h, ok := old[f.Path]; {
			case !ok:
				out.Added = append(out.Added, f.Path)
			case h != f.SHA256:
				out.Changed = append(out.Changed, f.Path)
			}
		}
		for _, f := range ma.Files {
			if !seen[f.Path] {
				out.Removed = append(out.Removed, f.Path)
			}
		}
		return out, nil
	}
	out.Columns = map[string]string{}
	oc := map[string]string{}
	for _, c := range ma.Columns {
		oc[c.Name] = c.Type
	}
	for _, c := range mb.Columns {
		switch t, ok := oc[c.Name]; {
		case !ok:
			out.Columns[c.Name] = "added " + c.Type
		case t != c.Type:
			out.Columns[c.Name] = t + " -> " + c.Type
		}
		delete(oc, c.Name)
	}
	for n, t := range oc {
		out.Columns[n] = "removed " + t
	}
	if !out.Identical {
		out.Note = "table contents differ; versions record a digest, not the rows, so individual row changes are not listed"
	}
	return out, nil
}
