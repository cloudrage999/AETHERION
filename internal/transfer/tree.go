package transfer

// Tree migrations (CAP-MIG-022) move a directory tree from one file-store connection to
// another. A sync pass lists both trees, copies new and changed files in batches inside
// workers (each file streamed, hashed and verified like a transfer), and can be repeated while
// the source stays in use: later passes copy only what changed size or failed verification.
// A verification pass hashes every file on both sides. Cutover needs a clean verification and
// a second person's approval; the source is never modified or deleted.

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/change"
	"github.com/aetherion/aetherion/internal/events"
	"github.com/aetherion/aetherion/internal/evidence"
	"github.com/aetherion/aetherion/internal/jobs"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/internal/workflow"
	"github.com/aetherion/aetherion/pkg/provider"
)

// Tree migration limits.
const (
	TreeMaxFiles   = 100000
	treeBatchFiles = 100
	treeBatchBytes = 256 << 20
)

// TreeInput creates a tree migration.
type TreeInput struct {
	Name               string `json:"name"`
	SourceConnectionID string `json:"source_connection_id"`
	SourceDir          string `json:"source_dir"`
	TargetConnectionID string `json:"target_connection_id"`
	TargetDir          string `json:"target_dir"`
	Verify             string `json:"verify"` // readback (default) or size, for each copied file
	AllowUnencrypted   bool   `json:"allow_unencrypted"`
	BandwidthBPS       int64  `json:"bandwidth_bps"`
}

// TreeMigration is one tree migration.
type TreeMigration struct {
	ID                 string           `json:"id"`
	Name               string           `json:"name"`
	SourceConnectionID string           `json:"source_connection_id"`
	SourceDir          string           `json:"source_dir"`
	TargetConnectionID string           `json:"target_connection_id"`
	TargetDir          string           `json:"target_dir"`
	Verify             string           `json:"verify"`
	AllowUnencrypted   bool             `json:"allow_unencrypted"`
	BandwidthBPS       int64            `json:"bandwidth_bps"`
	Status             string           `json:"status"`
	Pass               int              `json:"pass"`
	PendingJobs        int              `json:"pending_jobs"`
	Inventory          json.RawMessage  `json:"inventory,omitempty"`
	Verification       json.RawMessage  `json:"verification,omitempty"`
	Files              map[string]int64 `json:"files"` // count per state
	Bytes              int64            `json:"bytes"`
	CutoverRequestedBy *string          `json:"cutover_requested_by,omitempty"`
	CutoverReason      *string          `json:"cutover_reason,omitempty"`
	Environment        string           `json:"environment"` // whose freezes and maintenance windows apply to the cutover
	DecidedBy          *string          `json:"decided_by,omitempty"`
	DecisionNote       *string          `json:"decision_note,omitempty"`
	EvidenceID         *string          `json:"evidence_id,omitempty"`
	Error              *string          `json:"error,omitempty"`
	CreatedBy          string           `json:"created_by"`
	CreatedAt          time.Time        `json:"created_at"`
	UpdatedAt          time.Time        `json:"updated_at"`

	runID *string
}

// TreeFile is one file's state.
type TreeFile struct {
	Path     string  `json:"path"`
	Size     int64   `json:"size"`
	State    string  `json:"state"`
	SHA256   *string `json:"sha256,omitempty"`
	Verified *string `json:"verified,omitempty"`
	Error    *string `json:"error,omitempty"`
	Pass     int     `json:"pass"`
}

func dir(p string) (string, error) {
	if p == "" || p == "." {
		return "", nil
	}
	return provider.CleanFilePath(p)
}

// CreateTree validates and records a tree migration; nothing runs until a sync.
func (s *Service) CreateTree(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in TreeInput) (*TreeMigration, error) {
	if in.Name == "" || len(in.Name) > 120 {
		return nil, bad("name is required (at most 120 characters)")
	}
	sd, err := dir(in.SourceDir)
	if err != nil {
		return nil, bad("source_dir: %v", err)
	}
	td, err := dir(in.TargetDir)
	if err != nil {
		return nil, bad("target_dir: %v", err)
	}
	if in.Verify == "" {
		in.Verify = "readback"
	}
	if in.Verify != "readback" && in.Verify != "size" {
		return nil, bad("verify must be readback or size")
	}
	if in.BandwidthBPS < 0 {
		return nil, bad("bandwidth_bps must not be negative")
	}
	src, err := s.fileConnection(ctx, tx, in.SourceConnectionID, "source")
	if err != nil {
		return nil, err
	}
	dst, err := s.fileConnection(ctx, tx, in.TargetConnectionID, "target")
	if err != nil {
		return nil, err
	}
	if src.ID == dst.ID && (sd == td || sd == "" || td == "" || len(sd) < len(td) && td[:len(sd)+1] == sd+"/" || len(td) < len(sd) && sd[:len(td)+1] == td+"/") {
		return nil, bad("source and target directories overlap on the same connection")
	}
	st, err := s.GetSettings(ctx, tx)
	if err != nil {
		return nil, err
	}
	if in.AllowUnencrypted && st.RequireEncryption {
		return nil, &Error{403, "this organization requires encrypted transports; an administrator can change the transfer settings"}
	}
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO tree_migrations(id,tenant_id,cell_id,name,source_connection_id,source_dir,target_connection_id,target_dir,verify,
		allow_unencrypted,bandwidth_bps,status,created_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,'created',$12)`,
		id, tenantID, cellID, in.Name, src.ID, sd, dst.ID, td, in.Verify, in.AllowUnencrypted, in.BandwidthBPS, actor); err != nil {
		return nil, err
	}
	if err := s.treeAudit(ctx, tx, tenantID, cellID, actor, "tree_migration.created", id, map[string]any{"source_connection_id": src.ID, "source_dir": sd,
		"target_connection_id": dst.ID, "target_dir": td, "verify": in.Verify, "allow_unencrypted": in.AllowUnencrypted}); err != nil {
		return nil, err
	}
	return s.GetTree(ctx, tx, id)
}

func (s *Service) treeAudit(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, action, id string, payload map[string]any) error {
	_, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: kindOf(actor), Action: action, Target: "tree_migration:" + id, Outcome: "success", Payload: payload})
	return err
}

const treeCols = `id,name,source_connection_id,source_dir,target_connection_id,target_dir,verify,allow_unencrypted,bandwidth_bps,status,pass,pending_jobs,
	inventory,verification,cutover_requested_by,cutover_reason,decided_by,decision_note,evidence_id::text,error,created_by,created_at,updated_at,environment`

func scanTree(r pgx.Row) (*TreeMigration, error) {
	m := &TreeMigration{}
	var inv, ver []byte
	err := r.Scan(&m.ID, &m.Name, &m.SourceConnectionID, &m.SourceDir, &m.TargetConnectionID, &m.TargetDir, &m.Verify, &m.AllowUnencrypted, &m.BandwidthBPS,
		&m.Status, &m.Pass, &m.PendingJobs, &inv, &ver, &m.CutoverRequestedBy, &m.CutoverReason, &m.DecidedBy, &m.DecisionNote, &m.EvidenceID, &m.Error,
		&m.CreatedBy, &m.CreatedAt, &m.UpdatedAt, &m.Environment)
	m.Inventory, m.Verification = inv, ver
	return m, err
}

// GetTree returns a tree migration with file counts.
func (s *Service) GetTree(ctx context.Context, tx pgx.Tx, id string) (*TreeMigration, error) {
	m, err := scanTree(tx.QueryRow(ctx, `SELECT `+treeCols+` FROM tree_migrations WHERE id=$1`, id))
	if err == pgx.ErrNoRows {
		return nil, notFound("tree migration")
	}
	if err != nil {
		return nil, err
	}
	m.Files = map[string]int64{}
	rows, err := tx.Query(ctx, `SELECT state, count(*), COALESCE(sum(size),0) FROM tree_migration_files WHERE migration_id=$1 GROUP BY state`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var st string
		var n, b int64
		if err := rows.Scan(&st, &n, &b); err != nil {
			return nil, err
		}
		m.Files[st] = n
		m.Bytes += b
	}
	return m, rows.Err()
}

// ListTrees lists tree migrations, newest first.
func (s *Service) ListTrees(ctx context.Context, tx pgx.Tx, before string) ([]TreeMigration, error) {
	rows, err := tx.Query(ctx, `SELECT id FROM tree_migrations WHERE ($1='' OR (created_at,id) < (SELECT created_at,id FROM tree_migrations WHERE id=nullif($1,'')::uuid)) ORDER BY created_at DESC, id DESC LIMIT 200`, before)
	if err != nil {
		return nil, err
	}
	idl, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	out := []TreeMigration{}
	for _, id := range idl {
		m, err := s.GetTree(ctx, tx, id)
		if err != nil {
			return nil, err
		}
		out = append(out, *m)
	}
	return out, nil
}

// TreeFiles lists a migration's files, optionally in one state.
func (s *Service) TreeFiles(ctx context.Context, tx pgx.Tx, id, state, after string, limit int) ([]TreeFile, error) {
	rows, err := tx.Query(ctx, `SELECT path,size,state,sha256,verified,error,pass FROM tree_migration_files WHERE migration_id=$1 AND ($2='' OR state=$2 OR verified=$2)
		AND path > $4 ORDER BY path LIMIT $3`, id, state, limit, after)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (TreeFile, error) {
		var f TreeFile
		err := r.Scan(&f.Path, &f.Size, &f.State, &f.SHA256, &f.Verified, &f.Error, &f.Pass)
		return f, err
	})
}

func (s *Service) lockTree(ctx context.Context, tx pgx.Tx, id string) (*TreeMigration, error) {
	m, err := scanTree(tx.QueryRow(ctx, `SELECT `+treeCols+` FROM tree_migrations WHERE id=$1 FOR UPDATE`, id))
	if err == pgx.ErrNoRows {
		return nil, notFound("tree migration")
	}
	return m, err
}

func (s *Service) treeInput(ctx context.Context, tx pgx.Tx, m *TreeMigration) (jobs.TreeInput, error) {
	src, err := s.fileConnection(ctx, tx, m.SourceConnectionID, "source")
	if err != nil {
		return jobs.TreeInput{}, err
	}
	dst, err := s.fileConnection(ctx, tx, m.TargetConnectionID, "target")
	if err != nil {
		return jobs.TreeInput{}, err
	}
	return jobs.TreeInput{MigrationID: m.ID, Pass: m.Pass, Connection: src.Ref(), Target: dst.Ref(), SourceDir: m.SourceDir, TargetDir: m.TargetDir,
		Verify: m.Verify, AllowUnencrypted: m.AllowUnencrypted, BandwidthBPS: m.BandwidthBPS, MaxFiles: TreeMaxFiles}, nil
}

func (s *Service) enqueueTree(ctx context.Context, tx pgx.Tx, tenantID, cellID string, m *TreeMigration, kind string, in jobs.TreeInput, n int) error {
	_, err := s.Engine.Enqueue(ctx, tx, workflow.Spec{TenantID: tenantID, CellID: cellID, RunID: derefOr(m.runID, ""), Pool: jobs.PoolTransfers, Kind: kind,
		Key: fmt.Sprintf("tree:%s:%s:%s:%d", m.ID, derefOr(m.runID, ""), kind, n), MaxAttempts: 4, Input: in})
	return err
}

func derefOr(p *string, d string) string {
	if p == nil {
		return d
	}
	return *p
}

// StartTreeSync starts a pass: inventory, then copy of new and changed files.
func (s *Service) StartTreeSync(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id string) (*TreeMigration, error) {
	m, err := s.lockTree(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	switch m.Status {
	case "created", "inventoried", "copied", "verified", "failed":
	default:
		return nil, conflict("tree migration is %s; a sync can start when no pass is running and before cutover", m.Status)
	}
	runID, err := s.Engine.StartRun(ctx, tx, tenantID, cellID, "tree_migration", fmt.Sprintf("tree:%s:%d", id, m.Pass+1), id, actor)
	if err != nil {
		return nil, err
	}
	m.Pass++
	m.runID = &runID
	in, err := s.treeInput(ctx, tx, m)
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE tree_migrations SET status='inventorying', pass=$2, pending_jobs=1, run_id=$3, error=NULL, updated_at=now() WHERE id=$1`, id, m.Pass, runID); err != nil {
		return nil, err
	}
	if err := s.enqueueTree(ctx, tx, tenantID, cellID, m, jobs.KindTreeInventory, in, 0); err != nil {
		return nil, err
	}
	if err := s.treeAudit(ctx, tx, tenantID, cellID, actor, "tree_migration.sync_started", id, map[string]any{"pass": m.Pass}); err != nil {
		return nil, err
	}
	return s.GetTree(ctx, tx, id)
}

// StartTreeVerify hashes every copied file on both sides.
func (s *Service) StartTreeVerify(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id string) (*TreeMigration, error) {
	m, err := s.lockTree(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if m.Status != "copied" && m.Status != "verified" {
		return nil, conflict("tree migration is %s; verify after a sync pass", m.Status)
	}
	files, err := s.batchFiles(ctx, tx, id, `state IN ('copied','same')`)
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, conflict("no copied files to verify")
	}
	runID, err := s.Engine.StartRun(ctx, tx, tenantID, cellID, "tree_migration", fmt.Sprintf("tree:%s:%d:verify:%d", id, m.Pass, time.Now().UnixNano()), id, actor)
	if err != nil {
		return nil, err
	}
	m.runID = &runID
	in, err := s.treeInput(ctx, tx, m)
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE tree_migration_files SET verified=NULL WHERE migration_id=$1`, id); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE tree_migrations SET status='verifying', pending_jobs=$2, run_id=$3, verification=NULL, updated_at=now() WHERE id=$1`, id, len(files), runID); err != nil {
		return nil, err
	}
	for i, b := range files {
		in.Files = b
		in.Pass = m.Pass
		if err := s.enqueueTree(ctx, tx, tenantID, cellID, m, jobs.KindTreeVerify, in, i); err != nil {
			return nil, err
		}
	}
	return s.GetTree(ctx, tx, id)
}

// batchFiles splits the matching files into copy or verify batches.
func (s *Service) batchFiles(ctx context.Context, tx pgx.Tx, id, where string) ([][]jobs.TreeFile, error) {
	rows, err := tx.Query(ctx, `SELECT path,size FROM tree_migration_files WHERE migration_id=$1 AND `+where+` ORDER BY path`, id)
	if err != nil {
		return nil, err
	}
	fs, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (jobs.TreeFile, error) {
		var f jobs.TreeFile
		err := r.Scan(&f.Path, &f.Size)
		return f, err
	})
	if err != nil {
		return nil, err
	}
	var out [][]jobs.TreeFile
	var cur []jobs.TreeFile
	var bytes int64
	for _, f := range fs {
		if len(cur) > 0 && (len(cur) >= treeBatchFiles || bytes+f.Size > treeBatchBytes) {
			out, cur, bytes = append(out, cur), nil, 0
		}
		cur = append(cur, f)
		bytes += f.Size
	}
	if len(cur) > 0 {
		out = append(out, cur)
	}
	return out, nil
}

// RequestTreeCutover asks for approval once the last verification is clean.
func (s *Service) RequestTreeCutover(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id, reason, environment string) (*TreeMigration, error) {
	m, err := s.lockTree(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if reason == "" || len(reason) > 500 {
		return nil, bad("reason is required (at most 500 characters)")
	}
	if environment == "" {
		environment = "production"
	}
	if _, err := change.Holds(ctx, tx, tenantID, environment); err != nil {
		return nil, holdErr(err)
	}
	if m.Status != "verified" {
		return nil, conflict("tree migration is %s; cutover needs a completed verification", m.Status)
	}
	var notMatched int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM tree_migration_files WHERE migration_id=$1 AND (verified IS DISTINCT FROM 'match' OR state NOT IN ('copied','same'))`, id).Scan(&notMatched); err != nil {
		return nil, err
	}
	if notMatched > 0 {
		return nil, conflict("%d files are not verified as identical; sync and verify again", notMatched)
	}
	if _, err := tx.Exec(ctx, `UPDATE tree_migrations SET status='cutover_pending', cutover_requested_by=$2, cutover_reason=$3, environment=$4, decided_by=NULL, decision_note=NULL, updated_at=now() WHERE id=$1`,
		id, actor, reason, environment); err != nil {
		return nil, err
	}
	if err := s.treeAudit(ctx, tx, tenantID, cellID, actor, "tree_migration.cutover_requested", id, map[string]any{"reason": reason, "environment": environment}); err != nil {
		return nil, err
	}
	return s.GetTree(ctx, tx, id)
}

// TreeCheckMaxAge is how old the verification may be when a cutover is approved.
const TreeCheckMaxAge = time.Hour

// holdErr turns a refusal of the change module into one of this module.
func holdErr(err error) error {
	switch e := err.(type) {
	case *change.ErrInvalid:
		return bad("%s", e.Msg)
	case *change.ErrForbidden:
		return &Error{403, e.Msg}
	}
	return err
}

// DecideTreeCutover approves or rejects; the requester cannot decide. During a change freeze or
// outside the maintenance windows it takes an admin or owner (roles are the caller's) and a note.
func (s *Service) DecideTreeCutover(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, roles []string, id string, approve bool, note string) (*TreeMigration, error) {
	m, err := s.lockTree(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if m.Status != "cutover_pending" {
		return nil, conflict("tree migration is %s; no cutover is waiting for a decision", m.Status)
	}
	if m.CutoverRequestedBy != nil && *m.CutoverRequestedBy == actor {
		return nil, &Error{403, "the requester cannot decide their own cutover"}
	}
	if !approve {
		if _, err := tx.Exec(ctx, `UPDATE tree_migrations SET status='verified', decided_by=$2, decision_note=$3, updated_at=now() WHERE id=$1`, id, actor, note); err != nil {
			return nil, err
		}
		return s.GetTree(ctx, tx, id)
	}
	var checked struct {
		At time.Time `json:"at"`
	}
	_ = json.Unmarshal(m.Verification, &checked)
	if time.Since(checked.At) > TreeCheckMaxAge {
		return nil, conflict("the last verification is older than %s and says nothing about what was written since; reject this request, sync and verify again", TreeCheckMaxAge)
	}
	holds, err := change.PassHolds(ctx, tx, tenantID, m.Environment, roles, note)
	if err != nil {
		return nil, holdErr(err)
	}
	files, err := s.TreeFiles(ctx, tx, id, "", "", TreeMaxFiles)
	if err != nil {
		return nil, err
	}
	manifest := make([]map[string]any, 0, len(files))
	var bytes int64
	for _, f := range files {
		manifest = append(manifest, map[string]any{"path": f.Path, "size": f.Size, "sha256": derefOr(f.SHA256, "")})
		bytes += f.Size
	}
	req, _ := evidence.NewItem("migration", map[string]any{"name": m.Name, "source_connection_id": m.SourceConnectionID, "source_dir": m.SourceDir,
		"target_connection_id": m.TargetConnectionID, "target_dir": m.TargetDir, "passes": m.Pass, "requested_by": derefOr(m.CutoverRequestedBy, ""),
		"reason": derefOr(m.CutoverReason, ""), "approved_by": actor, "note": note, "environment": m.Environment, "overridden": holds})
	ver, _ := evidence.NewItem("verification", json.RawMessage(m.Verification))
	man, _ := evidence.NewItem("manifest", manifest)
	summary := map[string]any{"tree_migration_id": id, "files": len(files), "bytes": bytes, "passes": m.Pass, "all_verified": true}
	ev, err := s.Evidence.Save(ctx, tx, tenantID, cellID, &evidence.Bundle{Subject: "tree_migration:" + id, Kind: "tree_migration", CreatedAt: time.Now().UTC(),
		Items: []evidence.BundleItem{req, ver, man}, Summary: summary})
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE tree_migrations SET status='cut_over', decided_by=$2, decision_note=$3, evidence_id=$4, updated_at=now() WHERE id=$1`, id, actor, note, ev.ID); err != nil {
		return nil, err
	}
	if err := s.treeAudit(ctx, tx, tenantID, cellID, actor, "tree_migration.cut_over", id, summary); err != nil {
		return nil, err
	}
	summary["evidence_id"] = ev.ID
	if _, err := events.Publish(ctx, tx, tenantID, cellID, "tree_migration.cut_over", id, "", summary); err != nil {
		return nil, err
	}
	return s.GetTree(ctx, tx, id)
}

// ---- job handlers ----

func (s *Service) treeDone(ctx context.Context, tx pgx.Tx, job *workflow.Job, id string) (*TreeMigration, bool, error) {
	m, err := s.lockTree(ctx, tx, id)
	if err != nil {
		return nil, false, err
	}
	if m.PendingJobs <= 0 || m.Status == "failed" {
		return m, false, nil // a failed pass: late results are ignored
	}
	if _, err := tx.Exec(ctx, `UPDATE tree_migrations SET pending_jobs=pending_jobs-1, updated_at=now() WHERE id=$1`, id); err != nil {
		return nil, false, err
	}
	m.PendingJobs--
	return m, m.PendingJobs == 0, nil
}

func (s *Service) onTreeSuccess(ctx context.Context, tx pgx.Tx, job *workflow.Job, result json.RawMessage) error {
	var in jobs.TreeInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return err
	}
	var st string
	if err := tx.QueryRow(ctx, `SELECT status FROM tree_migrations WHERE id=$1 FOR UPDATE`, in.MigrationID).Scan(&st); err != nil {
		return err
	}
	if st == "failed" {
		return nil
	}
	switch job.Kind {
	case jobs.KindTreeInventory:
		return s.onInventory(ctx, tx, job, in, result)
	case jobs.KindTreeCopy:
		var res jobs.TreeBatchResult
		if err := json.Unmarshal(result, &res); err != nil {
			return err
		}
		for _, f := range res.Files {
			if f.Error != "" {
				_, err := tx.Exec(ctx, `UPDATE tree_migration_files SET state='failed', error=$3, pass=$4, verified=NULL, updated_at=now() WHERE migration_id=$1 AND path=$2`,
					in.MigrationID, f.Path, f.Error, in.Pass)
				if err != nil {
					return err
				}
				continue
			}
			if _, err := tx.Exec(ctx, `UPDATE tree_migration_files SET state='copied', sha256=$3, error=NULL, pass=$4, verified=NULL, updated_at=now() WHERE migration_id=$1 AND path=$2`,
				in.MigrationID, f.Path, f.SHA256, in.Pass); err != nil {
				return err
			}
		}
		m, done, err := s.treeDone(ctx, tx, job, in.MigrationID)
		if err != nil || !done {
			return err
		}
		return s.finishCopy(ctx, tx, job, m)
	case jobs.KindTreeVerify:
		var res jobs.TreeBatchResult
		if err := json.Unmarshal(result, &res); err != nil {
			return err
		}
		for _, f := range res.Files {
			verdict, state := "match", ""
			switch {
			case f.Error != "":
				verdict = "error"
			case f.SHA256 != f.TargetSHA || f.Bytes != f.TargetSize:
				verdict, state = "mismatch", "pending" // copied again by the next sync
			}
			if _, err := tx.Exec(ctx, `UPDATE tree_migration_files SET verified=$3, error=NULLIF($4,''), sha256=COALESCE(NULLIF($5,''), sha256), size=CASE WHEN $6 > 0 THEN $6 ELSE size END,
				state=COALESCE(NULLIF($7,''), state), updated_at=now() WHERE migration_id=$1 AND path=$2`, in.MigrationID, f.Path, verdict, f.Error, f.SHA256, f.Bytes, state); err != nil {
				return err
			}
		}
		m, done, err := s.treeDone(ctx, tx, job, in.MigrationID)
		if err != nil || !done {
			return err
		}
		return s.finishVerify(ctx, tx, job, m)
	}
	return nil
}

func (s *Service) onInventory(ctx context.Context, tx pgx.Tx, job *workflow.Job, in jobs.TreeInput, result json.RawMessage) error {
	var inv jobs.TreeInventory
	if err := json.Unmarshal(result, &inv); err != nil {
		return err
	}
	m, _, err := s.treeDone(ctx, tx, job, in.MigrationID)
	if err != nil {
		return err
	}
	if inv.Truncated {
		return s.failTree(ctx, tx, job, m, fmt.Sprintf("the source or target holds more than %d files; split the migration by directory", TreeMaxFiles))
	}
	target := map[string]int64{}
	for _, f := range inv.Target {
		target[f.Path] = f.Size
	}
	known := map[string]struct {
		size  int64
		state string
	}{}
	rows, err := tx.Query(ctx, `SELECT path,size,state FROM tree_migration_files WHERE migration_id=$1`, in.MigrationID)
	if err != nil {
		return err
	}
	for rows.Next() {
		var p, st string
		var sz int64
		if err := rows.Scan(&p, &sz, &st); err != nil {
			rows.Close()
			return err
		}
		known[p] = struct {
			size  int64
			state string
		}{sz, st}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	source := map[string]bool{}
	counts := map[string]int{}
	var bytesToCopy int64
	for _, f := range inv.Source {
		source[f.Path] = true
		k, seen := known[f.Path]
		ts, onTarget := target[f.Path]
		state := "pending"
		switch {
		case seen && (k.state == "copied" || k.state == "same") && k.size == f.Size && onTarget && ts == f.Size:
			state = "same" // copied before and unchanged in size; verification compares content
			counts["unchanged"]++
		case !onTarget:
			counts["new"]++
		case ts != f.Size:
			counts["changed"]++
		default:
			counts["unproven"]++ // present on the target with the same size but never copied or verified by AETHERION
		}
		if state == "pending" {
			bytesToCopy += f.Size
		}
		if _, err := tx.Exec(ctx, `INSERT INTO tree_migration_files(migration_id,tenant_id,path,size,state,pass) VALUES ($1,$2,$3,$4,$5,$6)
			ON CONFLICT (migration_id,path) DO UPDATE SET size=EXCLUDED.size, state=CASE WHEN EXCLUDED.state='same' THEN tree_migration_files.state ELSE EXCLUDED.state END,
			verified=CASE WHEN EXCLUDED.state='same' THEN tree_migration_files.verified ELSE NULL END, error=NULL, updated_at=now()`,
			in.MigrationID, job.TenantID, f.Path, f.Size, state, in.Pass); err != nil {
			return err
		}
	}
	removed := 0
	for p := range known {
		if !source[p] {
			removed++
			if _, err := tx.Exec(ctx, `DELETE FROM tree_migration_files WHERE migration_id=$1 AND path=$2`, in.MigrationID, p); err != nil {
				return err
			}
		}
	}
	var extra []string
	for _, f := range inv.Target {
		if !source[f.Path] {
			extra = append(extra, f.Path)
		}
	}
	summary := map[string]any{"pass": in.Pass, "source_files": len(inv.Source), "target_files": len(inv.Target), "new": counts["new"], "changed": counts["changed"],
		"unproven": counts["unproven"], "unchanged": counts["unchanged"], "removed_from_source": removed, "only_on_target": len(extra), "bytes_to_copy": bytesToCopy,
		"at": time.Now().UTC()}
	if len(extra) > 50 {
		extra = extra[:50]
	}
	summary["only_on_target_sample"] = extra
	b, _ := json.Marshal(summary)
	if _, err := tx.Exec(ctx, `UPDATE tree_migrations SET inventory=$2, status='copying', updated_at=now() WHERE id=$1`, in.MigrationID, b); err != nil {
		return err
	}
	batches, err := s.batchFiles(ctx, tx, in.MigrationID, `state IN ('pending','failed')`)
	if err != nil {
		return err
	}
	if len(batches) == 0 {
		return s.finishCopy(ctx, tx, job, m)
	}
	if _, err := tx.Exec(ctx, `UPDATE tree_migrations SET pending_jobs=$2 WHERE id=$1`, in.MigrationID, len(batches)); err != nil {
		return err
	}
	m.runID = &job.RunID
	for i, b := range batches {
		in.Files = b
		if err := s.enqueueTree(ctx, tx, job.TenantID, job.CellID, m, jobs.KindTreeCopy, in, i); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) finishCopy(ctx context.Context, tx pgx.Tx, job *workflow.Job, m *TreeMigration) error {
	var failed, copied int
	if err := tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE state='failed'), count(*) FILTER (WHERE state='copied' AND pass=$2) FROM tree_migration_files WHERE migration_id=$1`,
		m.ID, m.Pass).Scan(&failed, &copied); err != nil {
		return err
	}
	var errText *string
	if failed > 0 {
		e := fmt.Sprintf("%d files failed to copy; the next sync retries them", failed)
		errText = &e
	}
	if _, err := tx.Exec(ctx, `UPDATE tree_migrations SET status='copied', pending_jobs=0, error=$2, updated_at=now() WHERE id=$1`, m.ID, errText); err != nil {
		return err
	}
	if err := s.Engine.FinishRun(ctx, tx, job.RunID, "succeeded", ""); err != nil {
		return err
	}
	_, err := events.Publish(ctx, tx, job.TenantID, job.CellID, "tree_migration.synced", job.RunID, job.ID, map[string]any{"tree_migration_id": m.ID, "pass": m.Pass,
		"copied": copied, "failed": failed})
	return err
}

func (s *Service) finishVerify(ctx context.Context, tx pgx.Tx, job *workflow.Job, m *TreeMigration) error {
	var match, mismatch, errs int
	if err := tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE verified='match'), count(*) FILTER (WHERE verified='mismatch'), count(*) FILTER (WHERE verified='error')
		FROM tree_migration_files WHERE migration_id=$1`, m.ID).Scan(&match, &mismatch, &errs); err != nil {
		return err
	}
	v := map[string]any{"pass": m.Pass, "checked": match + mismatch + errs, "matched": match, "mismatched": mismatch, "errors": errs, "at": time.Now().UTC(),
		"method": "sha256 of every file read from source and target"}
	b, _ := json.Marshal(v)
	if _, err := tx.Exec(ctx, `UPDATE tree_migrations SET status='verified', pending_jobs=0, verification=$2, updated_at=now() WHERE id=$1`, m.ID, b); err != nil {
		return err
	}
	if err := s.Engine.FinishRun(ctx, tx, job.RunID, "succeeded", ""); err != nil {
		return err
	}
	v["tree_migration_id"] = m.ID
	_, err := events.Publish(ctx, tx, job.TenantID, job.CellID, "tree_migration.verified", job.RunID, job.ID, v)
	return err
}

func (s *Service) failTree(ctx context.Context, tx pgx.Tx, job *workflow.Job, m *TreeMigration, msg string) error {
	if _, err := tx.Exec(ctx, `UPDATE tree_migrations SET status='failed', pending_jobs=0, error=$2, updated_at=now() WHERE id=$1`, m.ID, msg); err != nil {
		return err
	}
	if err := s.Engine.FinishRun(ctx, tx, job.RunID, "failed", msg); err != nil {
		return err
	}
	if _, err := audit.Append(ctx, tx, job.TenantID, job.CellID, audit.Entry{Actor: "worker", ActorKind: "worker", Action: "tree_migration.failed",
		Target: "tree_migration:" + m.ID, Outcome: "failure", Payload: map[string]any{"error": msg, "pass": m.Pass}}); err != nil {
		return err
	}
	_, err := events.Publish(ctx, tx, job.TenantID, job.CellID, "tree_migration.failed", job.RunID, job.ID, map[string]any{"tree_migration_id": m.ID, "pass": m.Pass, "error": msg})
	return err
}

func (s *Service) onTreeFailure(ctx context.Context, tx pgx.Tx, job *workflow.Job, class, msg string) error {
	var in jobs.TreeInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return err
	}
	m, err := s.lockTree(ctx, tx, in.MigrationID)
	if err != nil || m.Status == "failed" {
		return err
	}
	return s.failTree(ctx, tx, job, m, job.Kind+": "+msg)
}
