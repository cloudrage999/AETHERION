// Package transfer runs worker-side server-to-server file transfers between two file-store
// connections (SFTP, SMB, WebDAV, S3). Data never passes through the control plane or a
// browser: the control plane records the request, enforces quotas, bandwidth ceilings and the
// encryption requirement, and the worker streams, resumes, hashes and verifies (CAP-TRF-001..004).
package transfer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/discovery"
	"github.com/aetherion/aetherion/internal/events"
	"github.com/aetherion/aetherion/internal/evidence"
	"github.com/aetherion/aetherion/internal/jobs"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/internal/providers"
	"github.com/aetherion/aetherion/internal/workflow"
	"github.com/aetherion/aetherion/pkg/provider"
)

// Service wires transfers.
type Service struct {
	DB        *db.DB
	Engine    *workflow.Engine
	Discovery *discovery.Service
	Registry  *providers.Registry
	Evidence  *evidence.Service
}

// Error is a typed failure with an HTTP status.
type Error struct {
	Code int
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

func bad(f string, a ...any) error      { return &Error{400, fmt.Sprintf(f, a...)} }
func notFound(what string) error        { return &Error{404, what + " not found"} }
func conflict(f string, a ...any) error { return &Error{409, fmt.Sprintf(f, a...)} }

// Register installs the job handlers. Transfers advance a status machine and are not replayable.
func (s *Service) Register() {
	s.Engine.Register(jobs.KindTransferRun, workflow.Handler{OnSuccess: s.onSuccess, OnFailure: s.onFailure})
	for _, k := range []string{jobs.KindTreeInventory, jobs.KindTreeCopy, jobs.KindTreeVerify} {
		s.Engine.Register(k, workflow.Handler{OnSuccess: s.onTreeSuccess, OnFailure: s.onTreeFailure})
	}
	for _, k := range []string{jobs.KindRegistrySync, jobs.KindRegistryVerify} {
		s.Engine.Register(k, workflow.Handler{OnSuccess: s.onRegistrySuccess, OnFailure: s.onRegistryFailure})
	}
}

// Transfer is one transfer.
type Transfer struct {
	ID                 string                 `json:"id"`
	SourceConnectionID string                 `json:"source_connection_id"`
	SourcePath         string                 `json:"source_path"`
	TargetConnectionID string                 `json:"target_connection_id"`
	TargetPath         string                 `json:"target_path"`
	Status             string                 `json:"status"`
	Overwrite          bool                   `json:"overwrite"`
	Verify             string                 `json:"verify"`
	BandwidthBPS       int64                  `json:"bandwidth_bps"`
	ExpectedSHA256     string                 `json:"expected_sha256,omitempty"`
	AllowUnencrypted   bool                   `json:"allow_unencrypted"`
	Reason             string                 `json:"reason"`
	Bytes              *int64                 `json:"bytes,omitempty"`
	SHA256             *string                `json:"sha256,omitempty"`
	ResumedFrom        *int64                 `json:"resumed_from,omitempty"`
	VerifiedBy         *string                `json:"verified_by,omitempty"`
	SourceEncrypted    *bool                  `json:"source_encrypted,omitempty"`
	TargetEncrypted    *bool                  `json:"target_encrypted,omitempty"`
	DurationMS         *int64                 `json:"duration_ms,omitempty"`
	Attempts           int                    `json:"attempts"`
	Error              *string                `json:"error,omitempty"`
	RunID              *string                `json:"run_id,omitempty"`
	EvidenceID         *string                `json:"evidence_id,omitempty"`
	RequestedBy        string                 `json:"requested_by"`
	CreatedAt          time.Time              `json:"created_at"`
	CompletedAt        *time.Time             `json:"completed_at,omitempty"`
	Progress           *jobs.TransferProgress `json:"progress,omitempty"`
}

// Settings are the organization's transfer limits.
type Settings struct {
	DailyBytesLimit   int64     `json:"daily_bytes_limit"`
	MaxBandwidthBPS   int64     `json:"max_bandwidth_bps"`
	RequireEncryption bool      `json:"require_encryption"`
	UpdatedBy         string    `json:"updated_by"`
	UpdatedAt         time.Time `json:"updated_at"`
}

// Input requests a transfer.
type Input struct {
	SourceConnectionID string `json:"source_connection_id"`
	SourcePath         string `json:"source_path"`
	TargetConnectionID string `json:"target_connection_id"`
	TargetPath         string `json:"target_path"`
	Overwrite          bool   `json:"overwrite"`
	Verify             string `json:"verify"`
	BandwidthBPS       int64  `json:"bandwidth_bps"`
	ExpectedSHA256     string `json:"expected_sha256"`
	AllowUnencrypted   bool   `json:"allow_unencrypted"`
	Reason             string `json:"reason"`
}

var shaRe = regexp.MustCompile(`^[a-f0-9]{64}$`)

// GetSettings returns the organization's settings (defaults when unset).
func (s *Service) GetSettings(ctx context.Context, tx pgx.Tx) (*Settings, error) {
	st := &Settings{DailyBytesLimit: 100 << 30, RequireEncryption: true, UpdatedBy: "system"}
	err := tx.QueryRow(ctx, `SELECT daily_bytes_limit, max_bandwidth_bps, require_encryption, updated_by, updated_at FROM transfer_settings`).
		Scan(&st.DailyBytesLimit, &st.MaxBandwidthBPS, &st.RequireEncryption, &st.UpdatedBy, &st.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return st, nil
	}
	return st, err
}

// PutSettings replaces the organization's settings.
func (s *Service) PutSettings(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in Settings) (*Settings, error) {
	if in.DailyBytesLimit < 0 || in.MaxBandwidthBPS < 0 {
		return nil, bad("limits must not be negative")
	}
	if _, err := tx.Exec(ctx, `INSERT INTO transfer_settings(tenant_id,cell_id,daily_bytes_limit,max_bandwidth_bps,require_encryption,updated_by,updated_at)
		VALUES ($1,$2,$3,$4,$5,$6,now()) ON CONFLICT (tenant_id) DO UPDATE SET daily_bytes_limit=$3, max_bandwidth_bps=$4, require_encryption=$5, updated_by=$6, updated_at=now()`,
		tenantID, cellID, in.DailyBytesLimit, in.MaxBandwidthBPS, in.RequireEncryption, actor); err != nil {
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: kindOf(actor), Action: "transfer.settings_updated", Target: "transfer-settings",
		Outcome: "success", Payload: map[string]any{"daily_bytes_limit": in.DailyBytesLimit, "max_bandwidth_bps": in.MaxBandwidthBPS, "require_encryption": in.RequireEncryption}}); err != nil {
		return nil, err
	}
	return s.GetSettings(ctx, tx)
}

func kindOf(actor string) string {
	if strings.HasPrefix(actor, "service:") {
		return "service"
	}
	return "user"
}

// UsedToday sums bytes of transfers that succeeded or are running in the last 24 hours.
func (s *Service) UsedToday(ctx context.Context, tx pgx.Tx) (int64, error) {
	var n int64
	err := tx.QueryRow(ctx, `SELECT COALESCE(SUM(COALESCE(bytes, 0)),0) FROM transfers WHERE created_at > now() - interval '24 hours' AND status IN ('succeeded','running')`).Scan(&n)
	return n, err
}

func (s *Service) fileConnection(ctx context.Context, tx pgx.Tx, id, role string) (*discovery.Connection, error) {
	if id == "" {
		return nil, bad("%s_connection_id is required", role)
	}
	c, err := s.Discovery.Get(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if c.Status == "retired" {
		return nil, discovery.ErrRetired
	}
	p, ok := s.Registry.Get(c.Provider)
	if !ok {
		return nil, bad("provider %s is not installed", c.Provider)
	}
	if _, ok := p.(provider.FileStore); !ok {
		return nil, bad("connection %s (%s) is not a file store; transfers support sftp, smb, webdav and s3", c.Name, c.Provider)
	}
	return c, nil
}

// Start validates and queues a transfer.
func (s *Service) Start(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in Input) (*Transfer, error) {
	sp, err := provider.CleanFilePath(in.SourcePath)
	if err != nil {
		return nil, bad("source_path: %v", err)
	}
	tp, err := provider.CleanFilePath(in.TargetPath)
	if err != nil {
		return nil, bad("target_path: %v", err)
	}
	if in.Verify == "" {
		in.Verify = "readback"
	}
	if in.Verify != "readback" && in.Verify != "size" {
		return nil, bad("verify must be readback or size")
	}
	if in.ExpectedSHA256 != "" && !shaRe.MatchString(in.ExpectedSHA256) {
		return nil, bad("expected_sha256 must be 64 lowercase hex characters")
	}
	if in.BandwidthBPS < 0 {
		return nil, bad("bandwidth_bps must not be negative")
	}
	if len(in.Reason) > 500 {
		return nil, bad("reason is at most 500 characters")
	}
	src, err := s.fileConnection(ctx, tx, in.SourceConnectionID, "source")
	if err != nil {
		return nil, err
	}
	dst, err := s.fileConnection(ctx, tx, in.TargetConnectionID, "target")
	if err != nil {
		return nil, err
	}
	if src.ID == dst.ID && sp == tp {
		return nil, bad("source and target are the same file")
	}
	st, err := s.GetSettings(ctx, tx)
	if err != nil {
		return nil, err
	}
	if in.AllowUnencrypted && st.RequireEncryption {
		return nil, &Error{403, "this organization requires encrypted transports; an administrator can change the transfer settings"}
	}
	if st.MaxBandwidthBPS > 0 && (in.BandwidthBPS == 0 || in.BandwidthBPS > st.MaxBandwidthBPS) {
		in.BandwidthBPS = st.MaxBandwidthBPS // the organization's ceiling applies
	}
	used, err := s.UsedToday(ctx, tx)
	if err != nil {
		return nil, err
	}
	left := st.DailyBytesLimit - used
	if st.DailyBytesLimit > 0 && left <= 0 {
		return nil, &Error{429, fmt.Sprintf("the daily transfer quota (%d bytes) is used up", st.DailyBytesLimit)}
	}
	if dst.Tier == "production" && in.Reason == "" {
		return nil, bad("transfers into a production connection need a reason")
	}
	id := ids.New()
	runID, err := s.Engine.StartRun(ctx, tx, tenantID, cellID, "transfer", "transfer:"+id, id, actor)
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO transfers(id,tenant_id,cell_id,source_connection_id,source_path,target_connection_id,target_path,status,overwrite,verify,
		bandwidth_bps,expected_sha256,allow_unencrypted,reason,run_id,requested_by) VALUES ($1,$2,$3,$4,$5,$6,$7,'running',$8,$9,$10,$11,$12,$13,$14,$15)`,
		id, tenantID, cellID, src.ID, sp, dst.ID, tp, in.Overwrite, in.Verify, in.BandwidthBPS, in.ExpectedSHA256, in.AllowUnencrypted, in.Reason, runID, actor); err != nil {
		return nil, err
	}
	maxBytes := int64(0)
	if st.DailyBytesLimit > 0 {
		maxBytes = left
	}
	jobID, err := s.Engine.Enqueue(ctx, tx, workflow.Spec{TenantID: tenantID, CellID: cellID, RunID: runID, Pool: jobs.PoolTransfers, Kind: jobs.KindTransferRun,
		Key: "transfer:" + id, MaxAttempts: 5, Input: jobs.TransferInput{TransferID: id, Connection: src.Ref(), Target: dst.Ref(), SourcePath: sp, TargetPath: tp,
			BandwidthBPS: in.BandwidthBPS, ExpectedSHA256: in.ExpectedSHA256, Verify: in.Verify, Overwrite: in.Overwrite, AllowUnencrypted: in.AllowUnencrypted, MaxBytes: maxBytes}})
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE transfers SET job_id=$2 WHERE id=$1`, id, jobID); err != nil {
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: kindOf(actor), Action: "transfer.started", Target: "transfer:" + id, Outcome: "success",
		Payload: map[string]any{"source_connection_id": src.ID, "source_path": sp, "target_connection_id": dst.ID, "target_path": tp, "bandwidth_bps": in.BandwidthBPS,
			"overwrite": in.Overwrite, "allow_unencrypted": in.AllowUnencrypted, "reason": in.Reason}}); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, id)
}

const cols = `t.id,t.source_connection_id,t.source_path,t.target_connection_id,t.target_path,t.status,t.overwrite,t.verify,t.bandwidth_bps,t.expected_sha256,
	t.allow_unencrypted,t.reason,t.bytes,t.sha256,t.resumed_from,t.verified_by,t.source_encrypted,t.target_encrypted,t.duration_ms,
	COALESCE(j.attempt, t.attempts),t.error,t.run_id::text,t.evidence_id::text,t.requested_by,t.created_at,t.completed_at,j.progress`

func scan(r pgx.Row) (*Transfer, error) {
	t := &Transfer{}
	var progress []byte
	err := r.Scan(&t.ID, &t.SourceConnectionID, &t.SourcePath, &t.TargetConnectionID, &t.TargetPath, &t.Status, &t.Overwrite, &t.Verify, &t.BandwidthBPS,
		&t.ExpectedSHA256, &t.AllowUnencrypted, &t.Reason, &t.Bytes, &t.SHA256, &t.ResumedFrom, &t.VerifiedBy, &t.SourceEncrypted, &t.TargetEncrypted,
		&t.DurationMS, &t.Attempts, &t.Error, &t.RunID, &t.EvidenceID, &t.RequestedBy, &t.CreatedAt, &t.CompletedAt, &progress)
	if len(progress) > 0 {
		var p jobs.TransferProgress
		if json.Unmarshal(progress, &p) == nil {
			t.Progress = &p
		}
	}
	return t, err
}

// Get loads one transfer with live progress.
func (s *Service) Get(ctx context.Context, tx pgx.Tx, id string) (*Transfer, error) {
	t, err := scan(tx.QueryRow(ctx, `SELECT `+cols+` FROM transfers t LEFT JOIN jobs j ON j.id=t.job_id WHERE t.id=$1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, notFound("transfer")
	}
	return t, err
}

// List returns recent transfers, optionally by status.
func (s *Service) List(ctx context.Context, tx pgx.Tx, status string, before string, limit int) ([]Transfer, error) {
	rows, err := tx.Query(ctx, `SELECT `+cols+` FROM transfers t LEFT JOIN jobs j ON j.id=t.job_id WHERE ($1='' OR t.status=$1) AND ($3='' OR (t.created_at,t.id) < (SELECT created_at,id FROM transfers WHERE id=nullif($3,'')::uuid)) ORDER BY t.created_at DESC, t.id DESC LIMIT $2`, status, limit, before)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Transfer{}
	for rows.Next() {
		t, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *t)
	}
	return out, rows.Err()
}

// Cancel stops a running transfer: its job is cancelled, so no further attempt starts.
func (s *Service) Cancel(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id string) (*Transfer, error) {
	t, err := s.Get(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if t.Status != "running" {
		return nil, conflict("transfer is %s", t.Status)
	}
	if _, err := tx.Exec(ctx, `UPDATE jobs SET status='cancelled', finished_at=now() WHERE id=(SELECT job_id FROM transfers WHERE id=$1) AND status='queued'`, id); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE transfers SET status='cancelled', error='cancelled by '||$2, completed_at=now() WHERE id=$1`, id, actor); err != nil {
		return nil, err
	}
	if t.RunID != nil {
		if err := s.Engine.FinishRun(ctx, tx, *t.RunID, "cancelled", "cancelled"); err != nil {
			return nil, err
		}
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: kindOf(actor), Action: "transfer.cancelled", Target: "transfer:" + id, Outcome: "success"}); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, id)
}

func (s *Service) onSuccess(ctx context.Context, tx pgx.Tx, job *workflow.Job, result json.RawMessage) error {
	var in jobs.TransferInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return err
	}
	var res jobs.TransferResult
	if err := json.Unmarshal(result, &res); err != nil {
		return fmt.Errorf("decode transfer result: %w", err)
	}
	var status string
	if err := tx.QueryRow(ctx, `SELECT status FROM transfers WHERE id=$1 FOR UPDATE`, in.TransferID).Scan(&status); err != nil {
		return err
	}
	if status != "running" {
		return nil // cancelled meanwhile; the file was written but the request no longer stands
	}
	req, _ := evidence.NewItem("request", map[string]any{"source_connection_id": in.Connection.ID, "source_path": in.SourcePath,
		"target_connection_id": in.Target.ID, "target_path": in.TargetPath, "bandwidth_bps": in.BandwidthBPS, "verify": in.Verify})
	out, _ := evidence.NewItem("result", res)
	summary := map[string]any{"transfer_id": in.TransferID, "bytes": res.Bytes, "sha256": res.SHA256, "verified_by": res.VerifiedBy, "resumed_from": res.ResumedFrom,
		"encrypted_in_transit": res.SourceEncrypted && res.TargetEncrypted, "attempt": job.Attempt}
	ev, err := s.Evidence.Save(ctx, tx, job.TenantID, job.CellID, &evidence.Bundle{Subject: "transfer:" + in.TransferID, Kind: "transfer",
		CreatedAt: time.Now().UTC(), Items: []evidence.BundleItem{req, out}, Summary: summary})
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE transfers SET status='succeeded', bytes=$2, sha256=$3, resumed_from=$4, verified_by=$5, source_encrypted=$6, target_encrypted=$7,
		duration_ms=$8, attempts=$9, evidence_id=$10, completed_at=now() WHERE id=$1`, in.TransferID, res.Bytes, res.SHA256, res.ResumedFrom, res.VerifiedBy,
		res.SourceEncrypted, res.TargetEncrypted, res.DurationMS, job.Attempt, ev.ID); err != nil {
		return err
	}
	if err := s.Engine.FinishRun(ctx, tx, job.RunID, "succeeded", ""); err != nil {
		return err
	}
	if _, err := audit.Append(ctx, tx, job.TenantID, job.CellID, audit.Entry{Actor: "worker", ActorKind: "worker", Action: "transfer.completed",
		Target: "transfer:" + in.TransferID, Outcome: "success", Payload: summary}); err != nil {
		return err
	}
	_, err = events.Publish(ctx, tx, job.TenantID, job.CellID, "transfer.completed", job.RunID, job.ID, map[string]any{"transfer_id": in.TransferID,
		"source_connection_id": in.Connection.ID, "target_connection_id": in.Target.ID, "bytes": res.Bytes, "sha256": res.SHA256,
		"verified_by": res.VerifiedBy, "resumed_from": res.ResumedFrom, "evidence_id": ev.ID})
	return err
}

func (s *Service) onFailure(ctx context.Context, tx pgx.Tx, job *workflow.Job, class, msg string) error {
	var in jobs.TransferInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `UPDATE transfers SET status='failed', error=$2, attempts=$3, completed_at=now() WHERE id=$1 AND status='running'`, in.TransferID, msg, job.Attempt)
	if err != nil || tag.RowsAffected() == 0 {
		return err
	}
	if err := s.Engine.FinishRun(ctx, tx, job.RunID, "failed", msg); err != nil {
		return err
	}
	if _, err := audit.Append(ctx, tx, job.TenantID, job.CellID, audit.Entry{Actor: "worker", ActorKind: "worker", Action: "transfer.failed",
		Target: "transfer:" + in.TransferID, Outcome: "failure", Payload: map[string]any{"error": msg, "class": class}}); err != nil {
		return err
	}
	_, err = events.Publish(ctx, tx, job.TenantID, job.CellID, "transfer.failed", job.RunID, job.ID, map[string]any{"transfer_id": in.TransferID,
		"source_connection_id": in.Connection.ID, "target_connection_id": in.Target.ID, "error": msg})
	return err
}
