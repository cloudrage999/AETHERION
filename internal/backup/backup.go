// Package backup runs database-aware backups, encrypted artifact storage, automated restore
// tests and RPO/RTO reporting (CAP-BDR-001/005/006/008/009/010/011/012/016, CAP-DAT-006).
//
// The execution plane takes and restores backups; the control plane schedules them, encrypts
// and stores artifacts per tenant, and decides status. A backup is "completed" when its
// artifact is stored and "verified" only after an isolated restore matched its manifest.
package backup

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/aetherion/aetherion/internal/quota"
	"io"
	"log/slog"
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
	"github.com/aetherion/aetherion/internal/providers"
	"github.com/aetherion/aetherion/internal/workflow"
	"github.com/aetherion/aetherion/pkg/provider"
)

// Statuses.
const (
	StatusRunning            = "running"
	StatusCompleted          = "completed"
	StatusVerified           = "verified"
	StatusVerificationFailed = "verification_failed"
	StatusFailed             = "failed"
	StatusExpired            = "expired"
)

// MaxArtifactBytes bounds one uploaded artifact (plaintext).
const MaxArtifactBytes = 64 << 30

// Error is a typed failure with an HTTP-like status.
type Error struct {
	Code int
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

func bad(f string, a ...any) error      { return &Error{400, fmt.Sprintf(f, a...)} }
func conflict(f string, a ...any) error { return &Error{409, fmt.Sprintf(f, a...)} }

var (
	nameRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}$`)
	identRe = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)
)

// Service wires backups.
type Service struct {
	DB        *db.DB
	Engine    *workflow.Engine
	Registry  *providers.Registry
	Evidence  *evidence.Service
	Discovery *discovery.Service
	Dir       string // blob directory; artifacts live under <Dir>/backups/<tenant>/<id>.aeb
	Master    []byte // platform master key; per-tenant keys are derived from it
	Log       *slog.Logger
}

// Policy schedules backups of a connection.
type Policy struct {
	ID            string     `json:"id"`
	Name          string     `json:"name"`
	ConnectionID  string     `json:"connection_id"`
	Connection    string     `json:"connection"`
	Schemas       []string   `json:"schemas"`
	IntervalHours int        `json:"interval_hours"`
	RetentionDays int        `json:"retention_days"`
	KeepLast      int        `json:"keep_last"`
	Verify        bool       `json:"verify"`
	RPOMinutes    *int       `json:"rpo_minutes,omitempty"`
	RTOMinutes    *int       `json:"rto_minutes,omitempty"`
	Enabled       bool       `json:"enabled"`
	Offsite       *Offsite   `json:"offsite,omitempty"`
	CreatedBy     string     `json:"created_by"`
	OwnerID       *string    `json:"owner_id,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
	LastRunAt     *time.Time `json:"last_run_at,omitempty"`
	NextRunAt     time.Time  `json:"next_run_at"`
}

// PolicyInput creates or patches a policy. Nil fields are left unchanged on patch.
type PolicyInput struct {
	Name          string   `json:"name"`
	ConnectionID  string   `json:"connection_id"`
	Schemas       []string `json:"schemas"`
	IntervalHours *int     `json:"interval_hours"`
	RetentionDays *int     `json:"retention_days"`
	KeepLast      *int     `json:"keep_last"`
	Verify        *bool    `json:"verify"`
	RPOMinutes    *int     `json:"rpo_minutes"`
	RTOMinutes    *int     `json:"rto_minutes"`
	Enabled       *bool    `json:"enabled"`
	// Offsite sets where each completed backup is copied (CAP-BDR-004); an empty
	// connection_id removes it.
	Offsite *Offsite `json:"offsite"`
}

// Backup is one backup and its artifact.
type Backup struct {
	ID            string          `json:"id"`
	PolicyID      *string         `json:"policy_id,omitempty"`
	Policy        *string         `json:"policy,omitempty"`
	ConnectionID  string          `json:"connection_id"`
	Connection    string          `json:"connection"`
	Schemas       []string        `json:"schemas"`
	Trigger       string          `json:"trigger"`
	RetentionDays int             `json:"retention_days"`
	Verify        bool            `json:"verify"`
	Status        string          `json:"status"`
	Consistency   *string         `json:"consistency,omitempty"`
	Manifest      json.RawMessage `json:"manifest,omitempty"`
	SizeBytes     *int64          `json:"size_bytes,omitempty"`
	SHA256        *string         `json:"sha256,omitempty"`
	Encryption    string          `json:"encryption"`
	KeyID         string          `json:"key_id"`
	RunID         *string         `json:"run_id,omitempty"`
	Error         *string         `json:"error,omitempty"`
	RequestedBy   string          `json:"requested_by"`
	StartedAt     time.Time       `json:"started_at"`
	CompletedAt   *time.Time      `json:"completed_at,omitempty"`
	VerifiedAt    *time.Time      `json:"verified_at,omitempty"`
	ExpiresAt     *time.Time      `json:"expires_at,omitempty"`
	EvidenceID    *string         `json:"evidence_id,omitempty"`
	Restores      []RestoreRun    `json:"restores,omitempty"`
	Copies        []Copy          `json:"copies,omitempty"`
}

// RestoreRun is a restore test or a real restore.
type RestoreRun struct {
	ID           string            `json:"id"`
	BackupID     string            `json:"backup_id"`
	ConnectionID string            `json:"connection_id"`
	Purpose      string            `json:"purpose"`
	SchemaMap    map[string]string `json:"schema_map"`
	Status       string            `json:"status"`
	Comparison   json.RawMessage   `json:"comparison,omitempty"`
	DurationMS   *int64            `json:"duration_ms,omitempty"`
	Reason       string            `json:"reason"`
	RequestedBy  string            `json:"requested_by"`
	RunID        *string           `json:"run_id,omitempty"`
	Error        *string           `json:"error,omitempty"`
	StartedAt    time.Time         `json:"started_at"`
	FinishedAt   *time.Time        `json:"finished_at,omitempty"`
	EvidenceID   *string           `json:"evidence_id,omitempty"`
}

// ---- policies (CAP-BDR-001) ----

func intOr(p *int, d int) int {
	if p == nil {
		return d
	}
	return *p
}

func validSchemas(schemas []string) error {
	if len(schemas) == 0 || len(schemas) > 20 {
		return bad("1-20 schemas required")
	}
	seen := map[string]bool{}
	for _, s := range schemas {
		if !identRe.MatchString(s) || strings.HasPrefix(s, "pg_") || s == "information_schema" || strings.HasPrefix(s, provider.ScratchPrefix) {
			return bad("invalid schema name %q", s)
		}
		if seen[s] {
			return bad("schema %q listed twice", s)
		}
		seen[s] = true
	}
	return nil
}

// validFileScopes checks the scopes of a file-store backup: relative directory paths (for
// object stores, bucket/prefix), never inside a scratch area (CAP-BDR-007).
func validFileScopes(scopes []string) error {
	if len(scopes) == 0 || len(scopes) > 20 {
		return bad("1-20 paths required")
	}
	seen := map[string]bool{}
	for _, s := range scopes {
		c, err := provider.CleanFilePath(strings.TrimSuffix(s, "/"))
		if err != nil || c != strings.TrimSuffix(s, "/") {
			return bad("invalid path %q: relative, slash-separated, no '..'", s)
		}
		for _, seg := range strings.Split(c, "/") {
			if strings.HasPrefix(seg, provider.ScratchPrefix) {
				return bad("invalid path %q", s)
			}
		}
		for o := range seen {
			if o == c || strings.HasPrefix(c, o+"/") || strings.HasPrefix(o, c+"/") {
				return bad("paths %q and %q overlap", o, c)
			}
		}
		seen[c] = true
	}
	return nil
}

// scopesFor returns the scope validator of a provider: schemas for databases, paths for
// file and object stores.
func (s *Service) scopesFor(providerName string) func([]string) error {
	if caps, ok := s.Registry.Describe(providerName); ok && caps.Backup != nil && caps.Backup.Method == provider.BackupMethodFiles {
		return validFileScopes
	}
	return validSchemas
}

// backupConnection loads a connection and checks that its provider takes backups.
func (s *Service) backupConnection(ctx context.Context, tx pgx.Tx, id string) (*discovery.Connection, error) {
	if id == "" {
		return nil, bad("connection_id required")
	}
	c, err := s.Discovery.Get(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if c.Status == "retired" {
		return nil, discovery.ErrRetired
	}
	caps, _ := s.Registry.Describe(c.Provider)
	if caps.Backup == nil || caps.Backup.Support != provider.Supported {
		return nil, bad("provider %s does not support backups; see GET /backup-coverage", c.Provider)
	}
	return c, nil
}

func checkPolicy(p *Policy, scopes func([]string) error) error {
	switch {
	case p.IntervalHours < 1 || p.IntervalHours > 8760:
		return bad("interval_hours must be 1-8760")
	case p.RetentionDays < 1 || p.RetentionDays > 3650:
		return bad("retention_days must be 1-3650")
	case p.KeepLast < 1 || p.KeepLast > 1000:
		return bad("keep_last must be 1-1000")
	case p.RPOMinutes != nil && *p.RPOMinutes <= 0, p.RTOMinutes != nil && *p.RTOMinutes <= 0:
		return bad("rpo_minutes and rto_minutes must be positive")
	case p.RetentionDays*24 < p.IntervalHours:
		return bad("retention_days must cover at least one interval, or no backup would be retained until the next one")
	}
	return scopes(p.Schemas)
}

const policyCols = `p.id,p.name,p.connection_id,c.name,p.schemas,p.interval_hours,p.retention_days,p.keep_last,p.verify,p.rpo_minutes,p.rto_minutes,
	p.enabled,p.created_by,p.owner_id::text,p.created_at,p.last_run_at,p.next_run_at,
	p.offsite_connection_id::text,p.offsite_bucket,p.offsite_prefix,p.lock_mode,p.lock_days`

func scanPolicy(r pgx.Row) (*Policy, error) {
	p := &Policy{}
	var oc, ob *string
	o := Offsite{}
	err := r.Scan(&p.ID, &p.Name, &p.ConnectionID, &p.Connection, &p.Schemas, &p.IntervalHours, &p.RetentionDays, &p.KeepLast, &p.Verify,
		&p.RPOMinutes, &p.RTOMinutes, &p.Enabled, &p.CreatedBy, &p.OwnerID, &p.CreatedAt, &p.LastRunAt, &p.NextRunAt,
		&oc, &ob, &o.Prefix, &o.LockMode, &o.LockDays)
	if oc != nil && ob != nil {
		o.ConnectionID, o.Bucket = *oc, *ob
		p.Offsite = &o
	}
	return p, err
}

// CreatePolicy stores a policy; its first backup is due immediately.
func (s *Service) CreatePolicy(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, ownerID *string, in PolicyInput) (*Policy, error) {
	if !nameRe.MatchString(in.Name) {
		return nil, bad("name must be 2-63 lowercase letters, digits or dashes")
	}
	pc, err := s.backupConnection(ctx, tx, in.ConnectionID)
	if err != nil {
		return nil, err
	}
	p := &Policy{Name: in.Name, ConnectionID: in.ConnectionID, Schemas: in.Schemas, IntervalHours: intOr(in.IntervalHours, 24),
		RetentionDays: intOr(in.RetentionDays, 14), KeepLast: intOr(in.KeepLast, 3), Verify: in.Verify == nil || *in.Verify,
		RPOMinutes: in.RPOMinutes, RTOMinutes: in.RTOMinutes, Enabled: in.Enabled == nil || *in.Enabled}
	if err := checkPolicy(p, s.scopesFor(pc.Provider)); err != nil {
		return nil, err
	}
	off, err := s.checkOffsite(ctx, tx, in.Offsite)
	if err != nil {
		return nil, err
	}
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO backup_policies(id,tenant_id,cell_id,name,connection_id,schemas,interval_hours,retention_days,keep_last,
		verify,rpo_minutes,rto_minutes,enabled,created_by,owner_id) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)`,
		id, tenantID, cellID, p.Name, p.ConnectionID, p.Schemas, p.IntervalHours, p.RetentionDays, p.KeepLast, p.Verify,
		p.RPOMinutes, p.RTOMinutes, p.Enabled, actor, ownerID); err != nil {
		return nil, err
	}
	if err := setOffsite(ctx, tx, id, off); err != nil {
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: kindOf(actor), Action: "backup_policy.created",
		Target: "backup_policy:" + id, Outcome: "success", Payload: map[string]any{"name": p.Name, "connection_id": p.ConnectionID,
			"schemas": p.Schemas, "interval_hours": p.IntervalHours, "retention_days": p.RetentionDays}}); err != nil {
		return nil, err
	}
	return s.GetPolicy(ctx, tx, id)
}

// UpdatePolicy patches schedule, retention, verification, objectives and enablement.
func (s *Service) UpdatePolicy(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id string, in PolicyInput) (*Policy, error) {
	p, err := s.GetPolicy(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if in.Name != "" || in.ConnectionID != "" {
		return nil, bad("name and connection cannot change; create a new policy")
	}
	if in.Schemas != nil {
		p.Schemas = in.Schemas
	}
	p.IntervalHours, p.RetentionDays, p.KeepLast = intOr(in.IntervalHours, p.IntervalHours), intOr(in.RetentionDays, p.RetentionDays), intOr(in.KeepLast, p.KeepLast)
	if in.Verify != nil {
		p.Verify = *in.Verify
	}
	if in.RPOMinutes != nil {
		p.RPOMinutes = in.RPOMinutes
	}
	if in.RTOMinutes != nil {
		p.RTOMinutes = in.RTOMinutes
	}
	if in.Enabled != nil {
		p.Enabled = *in.Enabled
	}
	pc, err := s.Discovery.Get(ctx, tx, p.ConnectionID)
	if err != nil {
		return nil, err
	}
	if err := checkPolicy(p, s.scopesFor(pc.Provider)); err != nil {
		return nil, err
	}
	if in.Offsite != nil {
		off, err := s.checkOffsite(ctx, tx, in.Offsite)
		if err != nil {
			return nil, err
		}
		if err := setOffsite(ctx, tx, id, off); err != nil {
			return nil, err
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE backup_policies SET schemas=$2,interval_hours=$3,retention_days=$4,keep_last=$5,verify=$6,rpo_minutes=$7,
		rto_minutes=$8,enabled=$9, next_run_at=CASE WHEN $9 AND NOT enabled THEN now() ELSE COALESCE(last_run_at,now()) + make_interval(hours => $3) END
		WHERE id=$1`, id, p.Schemas, p.IntervalHours, p.RetentionDays, p.KeepLast, p.Verify, p.RPOMinutes, p.RTOMinutes, p.Enabled); err != nil {
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: kindOf(actor), Action: "backup_policy.updated",
		Target: "backup_policy:" + id, Outcome: "success", Payload: map[string]any{"enabled": p.Enabled, "interval_hours": p.IntervalHours,
			"retention_days": p.RetentionDays, "keep_last": p.KeepLast, "verify": p.Verify, "offsite_changed": in.Offsite != nil}}); err != nil {
		return nil, err
	}
	return s.GetPolicy(ctx, tx, id)
}

// GetPolicy loads one policy.
func (s *Service) GetPolicy(ctx context.Context, tx pgx.Tx, id string) (*Policy, error) {
	p, err := scanPolicy(tx.QueryRow(ctx, `SELECT `+policyCols+` FROM backup_policies p JOIN connections c ON c.id=p.connection_id WHERE p.id=$1`, id))
	return p, db.NotFound(err)
}

// Policies lists policies.
func (s *Service) Policies(ctx context.Context, tx pgx.Tx) ([]Policy, error) {
	rows, err := tx.Query(ctx, `SELECT `+policyCols+` FROM backup_policies p JOIN connections c ON c.id=p.connection_id ORDER BY p.name`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Policy, error) { p, err := scanPolicy(r); return *p, err })
}

func kindOf(actor string) string {
	if strings.HasPrefix(actor, "system") {
		return "system"
	}
	if strings.HasPrefix(actor, "token:") {
		return "token"
	}
	return "user"
}

// ---- backups (CAP-BDR-006, DAT-006) ----

// StartInput requests a manual backup, either of a policy or of a connection.
type StartInput struct {
	PolicyID      string   `json:"policy_id"`
	ConnectionID  string   `json:"connection_id"`
	Schemas       []string `json:"schemas"`
	RetentionDays *int     `json:"retention_days"`
	Verify        *bool    `json:"verify"`
}

// Start schedules a backup. A policy with a backup already running returns that backup.
func (s *Service) Start(ctx context.Context, tx pgx.Tx, tenantID, cellID, trigger, actor string, in StartInput) (*Backup, error) {
	var policyID *string
	retention, verify := intOr(in.RetentionDays, 30), in.Verify == nil || *in.Verify
	if in.PolicyID != "" {
		p, err := s.GetPolicy(ctx, tx, in.PolicyID)
		if err != nil {
			return nil, err
		}
		var running string
		if err := tx.QueryRow(ctx, `SELECT id FROM backups WHERE policy_id=$1 AND status='running' LIMIT 1`, p.ID).Scan(&running); err == nil {
			return s.Get(ctx, tx, running)
		}
		policyID, in.ConnectionID, in.Schemas, retention, verify = &p.ID, p.ConnectionID, p.Schemas, p.RetentionDays, p.Verify
	}
	if retention < 1 || retention > 3650 {
		return nil, bad("retention_days must be 1-3650")
	}
	c, err := s.backupConnection(ctx, tx, in.ConnectionID)
	if err != nil {
		return nil, err
	}
	if err := s.scopesFor(c.Provider)(in.Schemas); err != nil {
		return nil, err
	}
	id := ids.New()
	runID, err := s.Engine.StartRun(ctx, tx, tenantID, cellID, "backup", "backup:"+id, id, actor)
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO backups(id,tenant_id,cell_id,policy_id,connection_id,schemas,trigger,retention_days,verify,status,requested_by,run_id)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,'running',$10,$11)`, id, tenantID, cellID, policyID, c.ID, in.Schemas, trigger, retention, verify, actor, runID); err != nil {
		return nil, err
	}
	if _, err := s.Engine.Enqueue(ctx, tx, workflow.Spec{TenantID: tenantID, CellID: cellID, RunID: runID, Pool: jobs.PoolBackups, Kind: jobs.KindBackupRun,
		Key: "backup:" + id, Input: jobs.BackupInput{BackupID: id, Connection: c.Ref(), Request: provider.BackupRequest{Schemas: in.Schemas}}, MaxAttempts: 3}); err != nil {
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: kindOf(actor), Action: "backup.started",
		Target: "backup:" + id, Outcome: "success", Payload: map[string]any{"connection_id": c.ID, "schemas": in.Schemas, "trigger": trigger, "policy_id": policyID}}); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, id)
}

const backupCols = `b.id,b.policy_id,p.name,b.connection_id,c.name,b.schemas,b.trigger,b.retention_days,b.verify,b.status,b.consistency,b.manifest,
	b.size_bytes,b.sha256,b.encryption,b.key_id,b.run_id::text,b.error,b.requested_by,b.started_at,b.completed_at,b.verified_at,b.expires_at,b.evidence_id::text`

const backupFrom = ` FROM backups b JOIN connections c ON c.id=b.connection_id LEFT JOIN backup_policies p ON p.id=b.policy_id`

func scanBackup(r pgx.Row) (*Backup, error) {
	b := &Backup{}
	var manifest []byte
	err := r.Scan(&b.ID, &b.PolicyID, &b.Policy, &b.ConnectionID, &b.Connection, &b.Schemas, &b.Trigger, &b.RetentionDays, &b.Verify, &b.Status,
		&b.Consistency, &manifest, &b.SizeBytes, &b.SHA256, &b.Encryption, &b.KeyID, &b.RunID, &b.Error, &b.RequestedBy, &b.StartedAt,
		&b.CompletedAt, &b.VerifiedAt, &b.ExpiresAt, &b.EvidenceID)
	if len(manifest) > 0 {
		b.Manifest = manifest
	}
	return b, err
}

// Get loads a backup with its restore runs.
func (s *Service) Get(ctx context.Context, tx pgx.Tx, id string) (*Backup, error) {
	b, err := scanBackup(tx.QueryRow(ctx, `SELECT `+backupCols+backupFrom+` WHERE b.id=$1`, id))
	if err != nil {
		return nil, db.NotFound(err)
	}
	if b.Restores, err = s.Restores(ctx, tx, id, "", 50); err != nil {
		return nil, err
	}
	b.Copies, err = s.Copies(ctx, tx, id, "")
	return b, err
}

// Filter narrows List.
type Filter struct {
	Before                         string // id of the last entry of the previous page
	PolicyID, ConnectionID, Status string
	Limit                          int
}

// List lists backups, newest first, without manifests.
func (s *Service) List(ctx context.Context, tx pgx.Tx, f Filter) ([]Backup, error) {
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 100
	}
	rows, err := tx.Query(ctx, `SELECT `+strings.Replace(backupCols, "b.manifest", "NULL::jsonb", 1)+backupFrom+`
		WHERE ($1='' OR b.policy_id::text=$1) AND ($2='' OR b.connection_id::text=$2) AND ($3='' OR b.status=$3) AND ($5='' OR (b.started_at,b.id) < (SELECT started_at,id FROM backups WHERE id=nullif($5,'')::uuid))
		ORDER BY b.started_at DESC, b.id DESC LIMIT $4`, f.PolicyID, f.ConnectionID, f.Status, f.Limit, f.Before)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Backup, error) { b, err := scanBackup(r); return *b, err })
}

// Restores lists restore runs of a backup ("" = all).
func (s *Service) Restores(ctx context.Context, tx pgx.Tx, backupID string, before string, limit int) ([]RestoreRun, error) {
	rows, err := tx.Query(ctx, `SELECT id,backup_id,connection_id,purpose,schema_map,status,comparison,duration_ms,reason,requested_by,run_id::text,
		error,started_at,finished_at,evidence_id::text FROM restore_runs WHERE ($1='' OR backup_id::text=$1) AND ($3='' OR (started_at,id) < (SELECT started_at,id FROM restore_runs WHERE id=nullif($3,'')::uuid)) ORDER BY started_at DESC, id DESC LIMIT $2`, backupID, limit, before)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (RestoreRun, error) {
		var x RestoreRun
		var cmp []byte
		err := r.Scan(&x.ID, &x.BackupID, &x.ConnectionID, &x.Purpose, &x.SchemaMap, &x.Status, &cmp, &x.DurationMS, &x.Reason, &x.RequestedBy,
			&x.RunID, &x.Error, &x.StartedAt, &x.FinishedAt, &x.EvidenceID)
		if len(cmp) > 0 {
			x.Comparison = cmp
		}
		return x, err
	})
}

// ---- artifacts (CAP-BDR-008) ----

func (s *Service) artifactPath(tenantID, backupID string) string {
	return filepath.Join(s.Dir, "backups", tenantID, backupID+".aeb")
}

// StoreArtifact encrypts and stores the artifact of a running backup. It returns the
// plaintext checksum and size, which the worker compares with what it sent.
func (s *Service) StoreArtifact(ctx context.Context, tenantID, backupID string, r io.Reader) (string, int64, error) {
	var status string
	room, qLimit, qUsed := int64(-1), int64(0), int64(0)
	if err := s.DB.InTenant(ctx, tenantID, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT status FROM backups WHERE id=$1`, backupID).Scan(&status); err != nil {
			return err
		}
		l, err := quota.Limit(ctx, tx, tenantID, "backup_storage_bytes")
		if err != nil || l < 0 {
			return err
		}
		if qUsed, err = quota.Usage(ctx, tx, tenantID, "backup_storage_bytes"); err != nil {
			return err
		}
		qLimit, room = l, max(0, l-qUsed)
		return nil
	}); err != nil {
		return "", 0, db.NotFound(err)
	}
	if status != StatusRunning {
		return "", 0, conflict("backup is %s; artifacts can only be stored while it runs", status)
	}
	limit := int64(MaxArtifactBytes)
	if room >= 0 && room < limit {
		limit = room // backup storage quota (CAP-FIN-005)
	}
	path := s.artifactPath(tenantID, backupID)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", 0, err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".upload-*")
	if err != nil {
		return "", 0, err
	}
	defer os.Remove(f.Name())
	ch := sha256.New()
	sum, n, err := Encrypt(TenantKey(s.Master, tenantID), backupID, io.MultiWriter(f, ch), io.LimitReader(r, limit+1))
	if err == nil && n > limit {
		if limit < MaxArtifactBytes {
			err = &quota.Exceeded{Kind: "backup_storage_bytes", Limit: qLimit, Usage: qUsed}
		} else {
			err = bad("artifact exceeds %d bytes", int64(MaxArtifactBytes))
		}
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", 0, err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return "", 0, err
	}
	hexSum := fmt.Sprintf("%x", sum)
	err = s.DB.InTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE backups SET size_bytes=$2, sha256=$3, artifact_sha256=$4 WHERE id=$1 AND status='running'`,
			backupID, n, hexSum, fmt.Sprintf("%x", ch.Sum(nil)))
		return err
	})
	return hexSum, n, err
}

// OpenArtifact decrypts a stored artifact into w. Tampering or a checksum that differs from
// the recorded one is an error; callers streaming to a client must abort the response.
func (s *Service) OpenArtifact(ctx context.Context, tenantID, backupID string, w io.Writer) error {
	var status string
	var want *string
	if err := s.DB.InTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT status, sha256 FROM backups WHERE id=$1`, backupID).Scan(&status, &want)
	}); err != nil {
		return db.NotFound(err)
	}
	if !slices.Contains([]string{StatusCompleted, StatusVerified, StatusVerificationFailed}, status) || want == nil {
		return conflict("backup is %s; only completed backups can be restored", status)
	}
	f, err := os.Open(s.artifactPath(tenantID, backupID))
	if err != nil {
		return fmt.Errorf("artifact unavailable: %w", err)
	}
	defer f.Close()
	sum, err := Decrypt(TenantKey(s.Master, tenantID), backupID, w, f)
	if err != nil {
		return err
	}
	if fmt.Sprintf("%x", sum) != *want {
		return ErrTampered
	}
	return nil
}

// ArtifactJob resolves which backup a leased job may read or write, refusing any other.
func ArtifactJob(job *jobs.Job, write bool) (string, error) {
	switch {
	case write && job.Kind == jobs.KindBackupRun:
		var in jobs.BackupInput
		if err := json.Unmarshal(job.Input, &in); err != nil || in.BackupID == "" {
			return "", bad("job has no backup")
		}
		return in.BackupID, nil
	case write && job.Kind == jobs.KindBackupRecover, !write && job.Kind == jobs.KindBackupCopy:
		var in jobs.BackupCopyInput
		if err := json.Unmarshal(job.Input, &in); err != nil || in.BackupID == "" {
			return "", bad("job has no backup")
		}
		return in.BackupID, nil
	case !write && job.Kind == jobs.KindRestoreRun:
		var in jobs.RestoreInput
		if err := json.Unmarshal(job.Input, &in); err != nil || in.BackupID == "" {
			return "", bad("job has no backup")
		}
		return in.BackupID, nil
	}
	return "", &Error{403, "this job may not access backup artifacts"}
}

// ---- restores (CAP-BDR-010/011, DAT-006) ----

// RestoreInput requests a real restore into new schemas.
type RestoreInput struct {
	Schemas            map[string]string `json:"schemas"`
	TargetConnectionID string            `json:"target_connection_id"`
	Reason             string            `json:"reason"`
	AllowUnverified    bool              `json:"allow_unverified"`
}

func (s *Service) restorable(ctx context.Context, tx pgx.Tx, id string) (*Backup, error) {
	b, err := s.Get(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if !slices.Contains([]string{StatusCompleted, StatusVerified, StatusVerificationFailed}, b.Status) {
		return nil, conflict("backup is %s; only completed backups can be restored", b.Status)
	}
	return b, nil
}

// Verify starts an isolated restore test into scratch schemas, which the worker drops.
func (s *Service) Verify(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, backupID string) (*RestoreRun, error) {
	b, err := s.restorable(ctx, tx, backupID)
	if err != nil {
		return nil, err
	}
	var running string
	if err := tx.QueryRow(ctx, `SELECT id FROM restore_runs WHERE backup_id=$1 AND purpose='test' AND status='running' LIMIT 1`, b.ID).Scan(&running); err == nil {
		return s.restoreRun(ctx, tx, running)
	}
	return s.startRestore(ctx, tx, tenantID, cellID, actor, b, "test", b.ConnectionID, nil, "automated restore test")
}

// Restore starts a restore into new schemas. Existing schemas are never written to.
func (s *Service) Restore(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, backupID string, in RestoreInput) (*RestoreRun, error) {
	b, err := s.restorable(ctx, tx, backupID)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(in.Reason) == "" {
		return nil, bad("reason required")
	}
	if b.Status != StatusVerified && !in.AllowUnverified {
		return nil, conflict("backup is %s, not verified; run a restore test first or set allow_unverified", b.Status)
	}
	if len(in.Schemas) == 0 {
		return nil, bad("schemas must map at least one backed-up schema to a new schema name")
	}
	srcConn, err := s.Discovery.Get(ctx, tx, b.ConnectionID)
	if err != nil {
		return nil, err
	}
	scopes := s.scopesFor(srcConn.Provider)
	targets := map[string]bool{}
	for src, dst := range in.Schemas {
		if !slices.Contains(b.Schemas, src) {
			return nil, bad("schema %q is not in this backup", src)
		}
		if err := scopes([]string{dst}); err != nil {
			return nil, err
		}
		if targets[dst] {
			return nil, bad("two schemas cannot restore into %q", dst)
		}
		targets[dst] = true
	}
	target := b.ConnectionID
	if in.TargetConnectionID != "" {
		c, err := s.backupConnection(ctx, tx, in.TargetConnectionID)
		if err != nil {
			return nil, err
		}
		src, err := s.Discovery.Get(ctx, tx, b.ConnectionID)
		if err != nil {
			return nil, err
		}
		if c.Provider != src.Provider {
			return nil, bad("target connection must use provider %s", src.Provider)
		}
		target = c.ID
	}
	return s.startRestore(ctx, tx, tenantID, cellID, actor, b, "restore", target, in.Schemas, in.Reason)
}

func (s *Service) startRestore(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, b *Backup, purpose, connID string, schemas map[string]string, reason string) (*RestoreRun, error) {
	c, err := s.Discovery.Get(ctx, tx, connID)
	if err != nil {
		return nil, err
	}
	id := ids.New()
	if purpose == "test" {
		tag := strings.ReplaceAll(id, "-", "")[:12]
		schemas = map[string]string{}
		for i, src := range b.Schemas {
			// A file scope's scratch copy sits next to it (for object stores, in the same bucket).
			dir := path.Dir(src)
			if dir == "." || !strings.Contains(src, "/") {
				dir = ""
			}
			schemas[src] = path.Join(dir, fmt.Sprintf("%s%s_%d", provider.ScratchPrefix, tag, i))
		}
	}
	runID, err := s.Engine.StartRun(ctx, tx, tenantID, cellID, "backup.restore", "backup:"+b.ID, id, actor)
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO restore_runs(id,tenant_id,cell_id,backup_id,connection_id,purpose,schema_map,status,reason,requested_by,run_id)
		VALUES ($1,$2,$3,$4,$5,$6,$7,'running',$8,$9,$10)`, id, tenantID, cellID, b.ID, c.ID, purpose, schemas, reason, actor, runID); err != nil {
		return nil, err
	}
	attempts := 3
	if purpose == "restore" {
		attempts = 1 // a retried real restore after an unreported commit would only conflict
	}
	if _, err := s.Engine.Enqueue(ctx, tx, workflow.Spec{TenantID: tenantID, CellID: cellID, RunID: runID, Pool: jobs.PoolBackups, Kind: jobs.KindRestoreRun,
		Key: "restore:" + id, Input: jobs.RestoreInput{RestoreID: id, BackupID: b.ID, Connection: c.Ref(), Request: provider.RestoreRequest{Schemas: schemas},
			Scratch: purpose == "test"}, MaxAttempts: attempts}); err != nil {
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: kindOf(actor), Action: "backup.restore_started",
		Target: "backup:" + b.ID, Outcome: "success", Payload: map[string]any{"restore_id": id, "purpose": purpose, "connection_id": c.ID,
			"schemas": schemas, "reason": reason}}); err != nil {
		return nil, err
	}
	return s.restoreRun(ctx, tx, id)
}

func (s *Service) restoreRun(ctx context.Context, tx pgx.Tx, id string) (*RestoreRun, error) {
	var x RestoreRun
	var cmp []byte
	err := tx.QueryRow(ctx, `SELECT id,backup_id,connection_id,purpose,schema_map,status,comparison,duration_ms,reason,requested_by,run_id::text,
		error,started_at,finished_at,evidence_id::text FROM restore_runs WHERE id=$1`, id).Scan(&x.ID, &x.BackupID, &x.ConnectionID, &x.Purpose,
		&x.SchemaMap, &x.Status, &cmp, &x.DurationMS, &x.Reason, &x.RequestedBy, &x.RunID, &x.Error, &x.StartedAt, &x.FinishedAt, &x.EvidenceID)
	if len(cmp) > 0 {
		x.Comparison = cmp
	}
	return &x, db.NotFound(err)
}

// GetRestore loads a restore run.
func (s *Service) GetRestore(ctx context.Context, tx pgx.Tx, id string) (*RestoreRun, error) {
	return s.restoreRun(ctx, tx, id)
}

// ErrUnavailable means artifact storage is not configured.
var ErrUnavailable = errors.New("backup artifact storage is not configured")
