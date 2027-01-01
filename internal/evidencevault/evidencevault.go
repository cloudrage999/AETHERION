// Package evidencevault replicates every evidence bundle to an object store the customer controls
// (CAP-XPR-008). The bucket, its credentials and its retention belong to the customer; AETHERION
// writes each bundle once under object lock (compliance or governance), reads it back to prove
// the write, and can later re-read every stored version to prove nothing changed or went
// missing. AETHERION keeps only the path, version and hash.
package evidencevault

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
	"github.com/aetherion/aetherion/internal/evidence"
	"github.com/aetherion/aetherion/internal/jobs"
	"github.com/aetherion/aetherion/internal/platform/db"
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

// Service wires the vault.
type Service struct {
	DB        *db.DB
	Engine    *workflow.Engine
	Discovery *discovery.Service
	Registry  *providers.Registry
	Evidence  *evidence.Service
}

// Register installs job handlers and the evidence hook.
func (s *Service) Register() {
	s.Engine.Register(jobs.KindEvidenceVaultCopy, workflow.Handler{OnSuccess: s.onCopy, OnFailure: s.onFail})
	s.Engine.Register(jobs.KindEvidenceVaultVerify, workflow.Handler{OnSuccess: s.onVerify, OnFailure: s.onFail})
	s.Evidence.OnSaved = s.enqueue
}

// Settings configure the vault for an organization.
type Settings struct {
	ConnectionID string     `json:"connection_id"`
	Bucket       string     `json:"bucket"`
	Prefix       string     `json:"prefix"`
	LockMode     string     `json:"lock_mode"` // compliance | governance
	RetainDays   int        `json:"retain_days"`
	Enabled      *bool      `json:"enabled"`
	UpdatedBy    string     `json:"updated_by,omitempty"`
	UpdatedAt    *time.Time `json:"updated_at,omitempty"`
}

var (
	bucketRe = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	prefixRe = regexp.MustCompile(`^[A-Za-z0-9_-]+(/[A-Za-z0-9_-]+)*$`)
)

// Put validates and stores the settings. A lock is mandatory: an unlocked vault is not a vault.
func (s *Service) Put(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in Settings) (*Settings, error) {
	c, err := s.Discovery.Get(ctx, tx, in.ConnectionID)
	if err != nil {
		return nil, bad("connection not found")
	}
	p, ok := s.Registry.Get(c.Provider)
	if _, can := p.(provider.ImmutableStore); !ok || !can {
		return nil, bad("connection %s (%s) cannot hold locked objects", c.Name, c.Provider)
	}
	if !bucketRe.MatchString(in.Bucket) {
		return nil, bad("invalid bucket name")
	}
	if in.Prefix == "" {
		in.Prefix = "aetherion-evidence"
	}
	if !prefixRe.MatchString(in.Prefix) {
		return nil, bad("invalid prefix")
	}
	if in.LockMode != provider.LockCompliance && in.LockMode != provider.LockGovernance {
		return nil, bad("lock_mode must be compliance or governance")
	}
	if in.RetainDays < 1 || in.RetainDays > 36500 {
		return nil, bad("retain_days must be between 1 and 36500")
	}
	enabled := in.Enabled == nil || *in.Enabled
	if _, err := tx.Exec(ctx, `INSERT INTO evidence_vaults(tenant_id,cell_id,connection_id,bucket,prefix,lock_mode,retain_days,enabled,updated_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
		ON CONFLICT (tenant_id) DO UPDATE SET connection_id=EXCLUDED.connection_id, bucket=EXCLUDED.bucket, prefix=EXCLUDED.prefix, lock_mode=EXCLUDED.lock_mode,
		  retain_days=EXCLUDED.retain_days, enabled=EXCLUDED.enabled, updated_by=EXCLUDED.updated_by, updated_at=now()`,
		tenantID, cellID, c.ID, in.Bucket, in.Prefix, in.LockMode, in.RetainDays, enabled, actor); err != nil {
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "evidence_vault.configured", Target: "connection:" + c.ID, Outcome: "success",
		Payload: map[string]any{"bucket": in.Bucket, "prefix": in.Prefix, "lock_mode": in.LockMode, "retain_days": in.RetainDays, "enabled": enabled}}); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, tenantID)
}

// Get returns the settings of an organization. The tenant is filtered explicitly because
// evidence is also saved from system transactions, where row-level security lets every row through.
func (s *Service) Get(ctx context.Context, tx pgx.Tx, tenantID string) (*Settings, error) {
	st := &Settings{}
	var enabled bool
	err := tx.QueryRow(ctx, `SELECT connection_id::text, bucket, prefix, lock_mode, retain_days, enabled, updated_by, updated_at FROM evidence_vaults WHERE tenant_id=$1`, tenantID).
		Scan(&st.ConnectionID, &st.Bucket, &st.Prefix, &st.LockMode, &st.RetainDays, &enabled, &st.UpdatedBy, &st.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, &Error{404, "the evidence vault is not configured"}
	}
	st.Enabled = &enabled
	return st, err
}

// enqueue schedules a locked copy of a newly saved record.
func (s *Service) enqueue(ctx context.Context, tx pgx.Tx, tenantID, cellID string, r *evidence.Record) error {
	st, err := s.Get(ctx, tx, tenantID)
	if err != nil {
		var e *Error
		if errors.As(err, &e) && e.Code == 404 {
			return nil
		}
		return err
	}
	if !*st.Enabled {
		return nil
	}
	return s.copyOne(ctx, tx, tenantID, cellID, st, r.ID, r.BlobSHA256, r.CreatedAt)
}

func (s *Service) copyOne(ctx context.Context, tx pgx.Tx, tenantID, cellID string, st *Settings, evidenceID, sha string, created time.Time) error {
	c, err := s.Discovery.Get(ctx, tx, st.ConnectionID)
	if err != nil {
		return err
	}
	path := st.Bucket + "/" + st.Prefix + "/" + created.UTC().Format("2006/01/02") + "/" + evidenceID + ".json"
	until := time.Now().UTC().Add(time.Duration(st.RetainDays) * 24 * time.Hour).Truncate(time.Second)
	var copyID string
	if err := tx.QueryRow(ctx, `INSERT INTO evidence_vault_copies(evidence_id,tenant_id,cell_id,connection_id,path,sha256,lock_mode,retain_until,status)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'copying') ON CONFLICT (evidence_id) DO NOTHING RETURNING evidence_id::text`,
		evidenceID, tenantID, cellID, c.ID, path, sha, st.LockMode, until).Scan(&copyID); errors.Is(err, pgx.ErrNoRows) {
		return nil // already vaulted
	} else if err != nil {
		return err
	}
	_, err = s.Engine.Enqueue(ctx, tx, workflow.Spec{TenantID: tenantID, CellID: cellID, Pool: jobs.PoolBackups, Kind: jobs.KindEvidenceVaultCopy, Key: "evidence-vault:" + evidenceID,
		MaxAttempts: 5, Input: jobs.EvidenceVaultInput{CopyID: evidenceID, Connection: c.Ref(), Path: path, SHA256: sha, Lock: provider.ObjectLock{Mode: st.LockMode, RetainUntil: until}}})
	return err
}

// Backfill vaults evidence saved before the vault was configured (up to 500 per call).
func (s *Service) Backfill(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string) (int, error) {
	st, err := s.Get(ctx, tx, tenantID)
	if err != nil {
		return 0, err
	}
	if !*st.Enabled {
		return 0, &Error{409, "the evidence vault is disabled"}
	}
	rows, err := tx.Query(ctx, `SELECT e.id::text, e.blob_sha256, e.created_at FROM evidence e WHERE NOT EXISTS (SELECT 1 FROM evidence_vault_copies c WHERE c.evidence_id=e.id)
		ORDER BY e.created_at LIMIT 500`)
	if err != nil {
		return 0, err
	}
	type ev struct {
		id, sha string
		at      time.Time
	}
	evs, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (ev, error) {
		var x ev
		return x, r.Scan(&x.id, &x.sha, &x.at)
	})
	if err != nil {
		return 0, err
	}
	for _, x := range evs {
		if err := s.copyOne(ctx, tx, tenantID, cellID, st, x.id, x.sha, x.at); err != nil {
			return 0, err
		}
	}
	_, err = audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "evidence_vault.backfill", Target: "evidence_vault", Outcome: "success",
		Payload: map[string]any{"queued": len(evs)}})
	return len(evs), err
}

// Verify re-reads every vaulted version (up to 1000 per call) to prove it is unchanged.
func (s *Service) Verify(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string) (int, error) {
	rows, err := tx.Query(ctx, `SELECT c.evidence_id::text, c.path, c.sha256, c.version_id, c.connection_id::text FROM evidence_vault_copies c
		WHERE c.status IN ('copied','verified','mismatch') AND c.version_id IS NOT NULL ORDER BY c.verified_at NULLS FIRST LIMIT 1000`)
	if err != nil {
		return 0, err
	}
	type cp struct{ id, path, sha, version, conn string }
	cps, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (cp, error) {
		var x cp
		return x, r.Scan(&x.id, &x.path, &x.sha, &x.version, &x.conn)
	})
	if err != nil {
		return 0, err
	}
	round := time.Now().UTC().Format("20060102T150405.000")
	for _, x := range cps {
		c, err := s.Discovery.Get(ctx, tx, x.conn)
		if err != nil {
			return 0, err
		}
		if _, err := s.Engine.Enqueue(ctx, tx, workflow.Spec{TenantID: tenantID, CellID: cellID, Pool: jobs.PoolBackups, Kind: jobs.KindEvidenceVaultVerify,
			Key: "evidence-vault-verify:" + x.id + ":" + round, MaxAttempts: 3,
			Input: jobs.EvidenceVaultInput{CopyID: x.id, Connection: c.Ref(), Path: x.path, SHA256: x.sha, VersionID: x.version}}); err != nil {
			return 0, err
		}
	}
	_, err = audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "evidence_vault.verify", Target: "evidence_vault", Outcome: "success",
		Payload: map[string]any{"queued": len(cps)}})
	return len(cps), err
}

// BlobFor returns the evidence blob a copy job may fetch.
func (s *Service) BlobFor(ctx context.Context, job *workflow.Job) ([]byte, error) {
	if job.Kind != jobs.KindEvidenceVaultCopy {
		return nil, errors.New("not an evidence vault copy job")
	}
	var in jobs.EvidenceVaultInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return nil, err
	}
	var sha string
	if err := s.DB.InTenant(ctx, job.TenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT e.blob_sha256 FROM evidence e JOIN evidence_vault_copies c ON c.evidence_id=e.id WHERE e.id=$1 AND c.status='copying'`, in.CopyID).Scan(&sha)
	}); err != nil {
		return nil, err
	}
	return s.Evidence.Store.Get(ctx, job.TenantID, sha)
}

func (s *Service) onCopy(ctx context.Context, tx pgx.Tx, job *workflow.Job, raw json.RawMessage) error {
	var in jobs.EvidenceVaultInput
	_ = json.Unmarshal(job.Input, &in)
	var res jobs.EvidenceVaultResult
	_ = json.Unmarshal(raw, &res)
	status, detail := "copied", ""
	switch {
	case res.ReadBackSHA256 != in.SHA256:
		status, detail = "mismatch", "the read-back copy does not match the bundle"
	case strings.ToLower(res.Object.Mode) != in.Lock.Mode:
		status, detail = "failed", "the store reports lock mode "+res.Object.Mode+", not "+in.Lock.Mode
	}
	_, err := tx.Exec(ctx, `UPDATE evidence_vault_copies SET status=$2, version_id=$3, store_retain_until=$4, bytes=$5, detail=NULLIF($6,''), copied_at=now() WHERE evidence_id=$1`,
		in.CopyID, status, res.Object.VersionID, nullTime(res.Object.RetainUntil), res.Bytes, detail)
	return err
}

func (s *Service) onVerify(ctx context.Context, tx pgx.Tx, job *workflow.Job, raw json.RawMessage) error {
	var in jobs.EvidenceVaultInput
	_ = json.Unmarshal(job.Input, &in)
	var res jobs.EvidenceVaultResult
	_ = json.Unmarshal(raw, &res)
	status, detail := "verified", ""
	if res.ReadBackSHA256 != in.SHA256 {
		status, detail = "mismatch", "the stored version no longer matches the bundle hash"
	}
	if _, err := tx.Exec(ctx, `UPDATE evidence_vault_copies SET status=$2, detail=NULLIF($3,''), verified_at=now(), store_retain_until=COALESCE($4, store_retain_until) WHERE evidence_id=$1`,
		in.CopyID, status, detail, nullTime(res.Object.RetainUntil)); err != nil {
		return err
	}
	if status == "mismatch" {
		_, err := audit.Append(ctx, tx, job.TenantID, job.CellID, audit.Entry{Actor: "system:evidence-vault", ActorKind: "system", Action: "evidence_vault.mismatch",
			Target: "evidence:" + in.CopyID, Outcome: "failure", Payload: map[string]any{"path": in.Path, "version_id": in.VersionID}})
		return err
	}
	return nil
}

func (s *Service) onFail(ctx context.Context, tx pgx.Tx, job *workflow.Job, class, msg string) error {
	var in jobs.EvidenceVaultInput
	_ = json.Unmarshal(job.Input, &in)
	status := "failed"
	if job.Kind == jobs.KindEvidenceVaultVerify {
		status = "missing" // the version could not be read back
	}
	_, err := tx.Exec(ctx, `UPDATE evidence_vault_copies SET status=$2, detail=$3, verified_at=CASE WHEN $2='missing' THEN now() ELSE verified_at END WHERE evidence_id=$1`,
		in.CopyID, status, class+": "+msg)
	return err
}

func nullTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

// Status summarizes the vault.
type Status struct {
	Settings *Settings      `json:"settings"`
	Counts   map[string]int `json:"counts"`
	NotYet   int            `json:"evidence_not_vaulted"`
	Problems []Copy         `json:"problems"`
}

// Copy is one vaulted bundle.
type Copy struct {
	EvidenceID  string     `json:"evidence_id"`
	Path        string     `json:"path"`
	VersionID   *string    `json:"version_id"`
	SHA256      string     `json:"sha256"`
	Status      string     `json:"status"`
	LockMode    string     `json:"lock_mode"`
	RetainUntil *time.Time `json:"retain_until"`
	Detail      *string    `json:"detail,omitempty"`
	VerifiedAt  *time.Time `json:"verified_at,omitempty"`
}

// Summary returns counts by status and the copies that need attention.
func (s *Service) Summary(ctx context.Context, tx pgx.Tx, tenantID string) (*Status, error) {
	st, err := s.Get(ctx, tx, tenantID)
	if err != nil {
		return nil, err
	}
	out := &Status{Settings: st, Counts: map[string]int{}, Problems: []Copy{}}
	rows, err := tx.Query(ctx, `SELECT status, count(*) FROM evidence_vault_copies GROUP BY 1`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var k string
		var n int
		if err := rows.Scan(&k, &n); err != nil {
			rows.Close()
			return nil, err
		}
		out.Counts[k] = n
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM evidence e WHERE NOT EXISTS (SELECT 1 FROM evidence_vault_copies c WHERE c.evidence_id=e.id)`).Scan(&out.NotYet); err != nil {
		return nil, err
	}
	out.Problems, err = s.copies(ctx, tx, `WHERE status IN ('failed','mismatch','missing') ORDER BY evidence_id LIMIT 100`)
	return out, err
}

// GetCopy returns the vault record of one evidence bundle.
func (s *Service) GetCopy(ctx context.Context, tx pgx.Tx, evidenceID string) (*Copy, error) {
	cs, err := s.copies(ctx, tx, `WHERE evidence_id::text=$1`, evidenceID)
	if err != nil {
		return nil, err
	}
	if len(cs) == 0 {
		return nil, &Error{404, "this evidence is not vaulted"}
	}
	return &cs[0], nil
}

func (s *Service) copies(ctx context.Context, tx pgx.Tx, where string, args ...any) ([]Copy, error) {
	rows, err := tx.Query(ctx, `SELECT evidence_id::text, path, version_id, sha256, status, lock_mode, COALESCE(store_retain_until, retain_until), detail, verified_at
		FROM evidence_vault_copies `+where, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Copy, error) {
		var c Copy
		return c, r.Scan(&c.EvidenceID, &c.Path, &c.VersionID, &c.SHA256, &c.Status, &c.LockMode, &c.RetainUntil, &c.Detail, &c.VerifiedAt)
	})
}
