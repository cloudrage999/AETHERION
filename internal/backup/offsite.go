package backup

// Offsite and immutable copies (CAP-BDR-003/004).
//
// A copy is the encrypted artifact byte for byte: the offsite store never sees plaintext and
// cannot read the data without the platform master key. The execution plane writes it to an
// object-storage connection, under S3 object lock when the policy asks for it, then reads the
// version back and reports what the store says about its lock. The control plane records a
// copy as "copied" only when the read-back checksum matches the artifact it sent.
//
// A recovery reads a copy back and returns it to the control plane, which accepts it only if
// its checksum matches the copy and it decrypts to the backup's recorded plaintext checksum.
// A recovered backup is restore-tested again before it counts as verified.

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/events"
	"github.com/aetherion/aetherion/internal/evidence"
	"github.com/aetherion/aetherion/internal/jobs"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/internal/workflow"
	"github.com/aetherion/aetherion/pkg/provider"
)

var (
	bucketRe = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	prefixRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._/-]{0,199}$`)
)

// Offsite is where copies go and how long the store must keep them immutable.
type Offsite struct {
	ConnectionID string `json:"connection_id"`
	Bucket       string `json:"bucket"`
	Prefix       string `json:"prefix"`
	LockMode     string `json:"lock_mode"` // none | governance | compliance
	LockDays     *int   `json:"lock_days,omitempty"`
}

// Copy is one offsite copy or one recovery from a copy.
type Copy struct {
	ID           string          `json:"id"`
	BackupID     string          `json:"backup_id"`
	ConnectionID string          `json:"connection_id"`
	Connection   string          `json:"connection"`
	Path         string          `json:"path"`
	Kind         string          `json:"kind"`   // copy | recover
	Status       string          `json:"status"` // running | copied | recovered | failed
	LockMode     string          `json:"lock_mode"`
	RetainUntil  *time.Time      `json:"retain_until,omitempty"`
	VersionID    *string         `json:"version_id,omitempty"`
	SizeBytes    *int64          `json:"size_bytes,omitempty"`
	SHA256       *string         `json:"sha256,omitempty"`
	SourceCopyID *string         `json:"source_copy_id,omitempty"`
	Reported     json.RawMessage `json:"reported,omitempty"`
	RequestedBy  string          `json:"requested_by"`
	RunID        *string         `json:"run_id,omitempty"`
	Error        *string         `json:"error,omitempty"`
	StartedAt    time.Time       `json:"started_at"`
	FinishedAt   *time.Time      `json:"finished_at,omitempty"`
	EvidenceID   *string         `json:"evidence_id,omitempty"`
}

// checkOffsite validates an offsite target; nil or an empty connection clears it.
func (s *Service) checkOffsite(ctx context.Context, tx pgx.Tx, o *Offsite) (*Offsite, error) {
	if o == nil || o.ConnectionID == "" {
		return nil, nil
	}
	out := *o
	if out.Prefix == "" {
		out.Prefix = "aetherion-backups"
	}
	if out.LockMode == "" {
		out.LockMode = provider.LockNone
	}
	switch {
	case !bucketRe.MatchString(out.Bucket) || strings.Contains(out.Bucket, ".."):
		return nil, bad("offsite bucket must be 3-63 lowercase letters, digits, '.' and '-'")
	case !prefixRe.MatchString(out.Prefix) || strings.Contains(out.Prefix, ".."):
		return nil, bad("offsite prefix must be 1-200 letters, digits, '.', '_', '-' or '/'")
	case !slices.Contains([]string{provider.LockNone, provider.LockGovernance, provider.LockCompliance}, out.LockMode):
		return nil, bad("lock_mode must be none, governance or compliance")
	case out.LockMode != provider.LockNone && (out.LockDays == nil || *out.LockDays < 1 || *out.LockDays > 3650):
		return nil, bad("lock_days (1-3650) is required with an object lock")
	case out.LockMode == provider.LockNone && out.LockDays != nil:
		return nil, bad("lock_days needs lock_mode governance or compliance")
	}
	out.Prefix = strings.Trim(out.Prefix, "/")
	c, err := s.Discovery.Get(ctx, tx, out.ConnectionID)
	if err != nil {
		return nil, err
	}
	if c.Status == "retired" {
		return nil, bad("offsite connection is retired")
	}
	p, ok := s.Registry.Get(c.Provider)
	if !ok {
		return nil, bad("provider %s is not installed", c.Provider)
	}
	if _, ok := p.(provider.ImmutableStore); !ok {
		return nil, bad("provider %s cannot hold offsite copies (it is not a versioned object store)", c.Provider)
	}
	return &out, nil
}

func setOffsite(ctx context.Context, tx pgx.Tx, policyID string, o *Offsite) error {
	if o == nil {
		_, err := tx.Exec(ctx, `UPDATE backup_policies SET offsite_connection_id=NULL, offsite_bucket=NULL, lock_mode='none', lock_days=NULL WHERE id=$1`, policyID)
		return err
	}
	_, err := tx.Exec(ctx, `UPDATE backup_policies SET offsite_connection_id=$2, offsite_bucket=$3, offsite_prefix=$4, lock_mode=$5, lock_days=$6 WHERE id=$1`,
		policyID, o.ConnectionID, o.Bucket, o.Prefix, o.LockMode, o.LockDays)
	return err
}

const copyCols = `x.id,x.backup_id,x.connection_id,c.name,x.path,x.kind,x.status,x.lock_mode,x.retain_until,x.version_id,x.size_bytes,x.sha256,
	x.source_copy_id::text,x.reported,x.requested_by,x.run_id::text,x.error,x.started_at,x.finished_at,x.evidence_id::text`

func scanCopy(r pgx.Row) (*Copy, error) {
	x := &Copy{}
	var rep []byte
	err := r.Scan(&x.ID, &x.BackupID, &x.ConnectionID, &x.Connection, &x.Path, &x.Kind, &x.Status, &x.LockMode, &x.RetainUntil, &x.VersionID,
		&x.SizeBytes, &x.SHA256, &x.SourceCopyID, &rep, &x.RequestedBy, &x.RunID, &x.Error, &x.StartedAt, &x.FinishedAt, &x.EvidenceID)
	if len(rep) > 0 {
		x.Reported = rep
	}
	return x, err
}

// Copies lists a backup's copies and recoveries, newest first.
func (s *Service) Copies(ctx context.Context, tx pgx.Tx, backupID string, before string) ([]Copy, error) {
	rows, err := tx.Query(ctx, `SELECT `+copyCols+` FROM backup_copies x JOIN connections c ON c.id=x.connection_id
		WHERE x.backup_id=$1 AND ($2='' OR (x.started_at,x.id) < (SELECT started_at,id FROM backup_copies WHERE id=nullif($2,'')::uuid)) ORDER BY x.started_at DESC, x.id DESC LIMIT 100`, backupID, before)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Copy, error) { x, err := scanCopy(r); return *x, err })
}

// GetCopy loads one copy.
func (s *Service) GetCopy(ctx context.Context, tx pgx.Tx, id string) (*Copy, error) {
	x, err := scanCopy(tx.QueryRow(ctx, `SELECT `+copyCols+` FROM backup_copies x JOIN connections c ON c.id=x.connection_id WHERE x.id=$1`, id))
	return x, db.NotFound(err)
}

// StartCopy copies a completed backup offsite. Without o, the backup's policy target is used.
func (s *Service) StartCopy(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, backupID string, o *Offsite) (*Copy, error) {
	b, err := s.Get(ctx, tx, backupID)
	if err != nil {
		return nil, err
	}
	if !slices.Contains([]string{StatusCompleted, StatusVerified, StatusVerificationFailed}, b.Status) || b.SHA256 == nil {
		return nil, conflict("backup is %s; only completed backups can be copied", b.Status)
	}
	if o == nil && b.PolicyID != nil {
		p, err := s.GetPolicy(ctx, tx, *b.PolicyID)
		if err != nil {
			return nil, err
		}
		o = p.Offsite
	}
	off, err := s.checkOffsite(ctx, tx, o)
	if err != nil {
		return nil, err
	}
	if off == nil {
		return nil, bad("no offsite target: pass connection_id and bucket, or set one on the backup's policy")
	}
	var running string
	if err := tx.QueryRow(ctx, `SELECT id FROM backup_copies WHERE backup_id=$1 AND connection_id=$2 AND status='running' LIMIT 1`,
		backupID, off.ConnectionID).Scan(&running); err == nil {
		return s.GetCopy(ctx, tx, running)
	}
	c, err := s.Discovery.Get(ctx, tx, off.ConnectionID)
	if err != nil {
		return nil, err
	}
	lock := provider.ObjectLock{Mode: off.LockMode}
	var until *time.Time
	if off.LockDays != nil {
		u := time.Now().UTC().Add(time.Duration(*off.LockDays) * 24 * time.Hour).Truncate(time.Second)
		lock.RetainUntil, until = u, &u
	}
	path := off.Bucket + "/" + off.Prefix + "/" + backupID + ".aeb"
	id := ids.New()
	runID, err := s.Engine.StartRun(ctx, tx, tenantID, cellID, "backup_copy", "backup:"+backupID, id, actor)
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO backup_copies(id,tenant_id,cell_id,backup_id,connection_id,path,kind,status,lock_mode,retain_until,requested_by,run_id)
		VALUES ($1,$2,$3,$4,$5,$6,'copy','running',$7,$8,$9,$10)`, id, tenantID, cellID, backupID, c.ID, path, off.LockMode, until, actor, runID); err != nil {
		return nil, err
	}
	if _, err := s.Engine.Enqueue(ctx, tx, workflow.Spec{TenantID: tenantID, CellID: cellID, RunID: runID, Pool: jobs.PoolBackups, Kind: jobs.KindBackupCopy,
		Key: "backup-copy:" + id, Input: jobs.BackupCopyInput{CopyID: id, BackupID: backupID, Connection: c.Ref(), Path: path, Lock: lock}, MaxAttempts: 3}); err != nil {
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: kindOf(actor), Action: "backup.copy_started",
		Target: "backup:" + backupID, Outcome: "success", Payload: map[string]any{"copy_id": id, "connection_id": c.ID, "path": path,
			"lock_mode": off.LockMode, "retain_until": until}}); err != nil {
		return nil, err
	}
	return s.GetCopy(ctx, tx, id)
}

// StartRecover brings a copy back into the control plane's artifact store, for example after
// the local artifact was lost or expired while the offsite copy is still retained.
func (s *Service) StartRecover(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, backupID, copyID string) (*Copy, error) {
	src, err := s.GetCopy(ctx, tx, copyID)
	if err != nil {
		return nil, err
	}
	if src.BackupID != backupID || src.Kind != "copy" {
		return nil, notFound()
	}
	if src.Status != "copied" || src.VersionID == nil || src.SHA256 == nil {
		return nil, conflict("copy is %s; only completed copies can be recovered", src.Status)
	}
	b, err := s.Get(ctx, tx, backupID)
	if err != nil {
		return nil, err
	}
	if b.Status == StatusRunning || b.Status == StatusFailed || b.SHA256 == nil {
		return nil, conflict("backup is %s; nothing to recover into", b.Status)
	}
	var running string
	if err := tx.QueryRow(ctx, `SELECT id FROM backup_copies WHERE backup_id=$1 AND kind='recover' AND status='running' LIMIT 1`, backupID).Scan(&running); err == nil {
		return s.GetCopy(ctx, tx, running)
	}
	c, err := s.Discovery.Get(ctx, tx, src.ConnectionID)
	if err != nil {
		return nil, err
	}
	if c.Status == "retired" {
		return nil, bad("offsite connection is retired")
	}
	id := ids.New()
	runID, err := s.Engine.StartRun(ctx, tx, tenantID, cellID, "backup_recover", "backup:"+backupID, id, actor)
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO backup_copies(id,tenant_id,cell_id,backup_id,connection_id,path,kind,status,lock_mode,retain_until,version_id,
		source_copy_id,requested_by,run_id) VALUES ($1,$2,$3,$4,$5,$6,'recover','running',$7,$8,$9,$10,$11,$12)`,
		id, tenantID, cellID, backupID, c.ID, src.Path, src.LockMode, src.RetainUntil, *src.VersionID, src.ID, actor, runID); err != nil {
		return nil, err
	}
	if _, err := s.Engine.Enqueue(ctx, tx, workflow.Spec{TenantID: tenantID, CellID: cellID, RunID: runID, Pool: jobs.PoolBackups, Kind: jobs.KindBackupRecover,
		Key: "backup-recover:" + id, Input: jobs.BackupCopyInput{CopyID: id, BackupID: backupID, Connection: c.Ref(), Path: src.Path,
			VersionID: *src.VersionID, SHA256: *src.SHA256}, MaxAttempts: 3}); err != nil {
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: kindOf(actor), Action: "backup.recover_started",
		Target: "backup:" + backupID, Outcome: "success", Payload: map[string]any{"copy_id": id, "source_copy_id": src.ID, "path": src.Path}}); err != nil {
		return nil, err
	}
	return s.GetCopy(ctx, tx, id)
}

func notFound() error { return &Error{404, "not found"} }

// RawArtifact streams the encrypted artifact of a completed backup for an offsite copy. It
// first decrypts the file to check it still matches the recorded plaintext checksum, so a
// damaged artifact is never shipped, then streams the ciphertext and returns its SHA-256,
// recording it the first time. A ciphertext that changed since it was recorded is an error.
func (s *Service) RawArtifact(ctx context.Context, tenantID, backupID string, w io.Writer) (string, error) {
	if err := s.OpenArtifact(ctx, tenantID, backupID, io.Discard); err != nil {
		return "", err
	}
	var known *string
	if err := s.DB.InTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT artifact_sha256 FROM backups WHERE id=$1`, backupID).Scan(&known)
	}); err != nil {
		return "", db.NotFound(err)
	}
	f, err := os.Open(s.artifactPath(tenantID, backupID))
	if err != nil {
		return "", fmt.Errorf("artifact unavailable: %w", err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(w, h), f); err != nil {
		return "", err
	}
	sum := fmt.Sprintf("%x", h.Sum(nil))
	if known != nil && *known != sum {
		return "", ErrTampered
	}
	if known == nil {
		err = s.DB.InTenant(ctx, tenantID, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `UPDATE backups SET artifact_sha256=$2 WHERE id=$1 AND artifact_sha256 IS NULL`, backupID, sum)
			return err
		})
	}
	return sum, err
}

// RecoverArtifact accepts the encrypted artifact a recovery job read back from a copy. It is
// stored only if its checksum is the copy's and it decrypts to the backup's plaintext
// checksum; then it atomically replaces whatever is (or is not) on disk.
func (s *Service) RecoverArtifact(ctx context.Context, tenantID, backupID, copyID string, r io.Reader) (string, int64, error) {
	var want, plain *string
	var status, kind string
	if err := s.DB.InTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT x.status, x.kind, src.sha256, b.sha256 FROM backup_copies x JOIN backup_copies src ON src.id=x.source_copy_id
			JOIN backups b ON b.id=x.backup_id WHERE x.id=$1 AND x.backup_id=$2`, copyID, backupID).Scan(&status, &kind, &want, &plain)
	}); err != nil {
		return "", 0, db.NotFound(err)
	}
	if status != "running" || kind != "recover" || want == nil || plain == nil {
		return "", 0, conflict("recovery is %s", status)
	}
	path := s.artifactPath(tenantID, backupID)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", 0, err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".recover-*")
	if err != nil {
		return "", 0, err
	}
	defer os.Remove(f.Name())
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(r, MaxArtifactBytes+1<<20))
	if err == nil {
		err = f.Sync()
	}
	if err != nil {
		f.Close()
		return "", 0, err
	}
	sum := fmt.Sprintf("%x", h.Sum(nil))
	if sum != *want {
		f.Close()
		return "", 0, bad("recovered artifact does not match the copy's checksum")
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		f.Close()
		return "", 0, err
	}
	psum, err := Decrypt(TenantKey(s.Master, tenantID), backupID, io.Discard, f)
	f.Close()
	if err != nil {
		return "", 0, err
	}
	if fmt.Sprintf("%x", psum) != *plain {
		return "", 0, ErrTampered
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return "", 0, err
	}
	err = s.DB.InTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE backups SET artifact_sha256=$2 WHERE id=$1`, backupID, sum)
		return err
	})
	return sum, n, err
}

func (s *Service) failCopy(ctx context.Context, tx pgx.Tx, job *workflow.Job, in jobs.BackupCopyInput, kind, msg string) error {
	if _, err := tx.Exec(ctx, `UPDATE backup_copies SET status='failed', error=$2, finished_at=now() WHERE id=$1 AND status='running'`, in.CopyID, msg); err != nil {
		return err
	}
	if err := s.Engine.FinishRun(ctx, tx, job.RunID, "failed", msg); err != nil {
		return err
	}
	if _, err := audit.Append(ctx, tx, job.TenantID, job.CellID, audit.Entry{Actor: "worker", ActorKind: "worker", Action: "backup." + kind + "_failed",
		Target: "backup:" + in.BackupID, Outcome: "failure", Payload: map[string]any{"copy_id": in.CopyID, "error": msg}}); err != nil {
		return err
	}
	_, err := events.Publish(ctx, tx, job.TenantID, job.CellID, "backup."+kind+"_failed", job.RunID, job.ID,
		map[string]any{"backup_id": in.BackupID, "copy_id": in.CopyID, "error": msg})
	return err
}

func (s *Service) onCopySuccess(ctx context.Context, tx pgx.Tx, job *workflow.Job, result json.RawMessage) error {
	var in jobs.BackupCopyInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return err
	}
	var res jobs.BackupCopyResult
	if err := json.Unmarshal(result, &res); err != nil {
		return fmt.Errorf("decode copy result: %w", err)
	}
	var status string
	var artifact *string
	if err := tx.QueryRow(ctx, `SELECT x.status, b.artifact_sha256 FROM backup_copies x JOIN backups b ON b.id=x.backup_id WHERE x.id=$1 FOR UPDATE OF x`,
		in.CopyID).Scan(&status, &artifact); err != nil {
		return err
	}
	if status != "running" {
		return nil
	}
	o := res.Object
	switch {
	case artifact == nil || res.SHA256 != *artifact:
		return s.failCopy(ctx, tx, job, in, "copy", "the copy's checksum does not match the stored artifact")
	case res.ReadBackSHA256 != res.SHA256:
		return s.failCopy(ctx, tx, job, in, "copy", "the version read back from the store differs from what was written")
	case o.VersionID == "" || o.Size != res.Bytes:
		return s.failCopy(ctx, tx, job, in, "copy", "the store did not report the written version")
	case in.Lock.Mode != provider.LockNone && in.Lock.Mode != "" && (o.Mode != in.Lock.Mode || o.RetainUntil.Before(in.Lock.RetainUntil)):
		return s.failCopy(ctx, tx, job, in, "copy", fmt.Sprintf("the store reports lock %q until %s, not %q until %s",
			o.Mode, o.RetainUntil.Format(time.RFC3339), in.Lock.Mode, in.Lock.RetainUntil.Format(time.RFC3339)))
	}
	rep, _ := json.Marshal(o)
	item, _ := evidence.NewItem("offsite_copy", map[string]any{"path": in.Path, "connection_id": in.Connection.ID, "store_reported": o,
		"requested_lock": in.Lock, "encrypted_sha256": res.SHA256, "read_back_sha256": res.ReadBackSHA256, "bytes": res.Bytes})
	summary := map[string]any{"backup_id": in.BackupID, "copy_id": in.CopyID, "path": in.Path, "version_id": o.VersionID, "lock_mode": o.Mode,
		"retain_until": o.RetainUntil, "note": "the copy is the tenant-encrypted artifact; the lock is what the store reported after the write"}
	ev, err := s.Evidence.Save(ctx, tx, job.TenantID, job.CellID, &evidence.Bundle{Subject: "backup:" + in.BackupID, Kind: "backup_copy",
		CreatedAt: time.Now().UTC(), Items: []evidence.BundleItem{item}, Summary: summary})
	if err != nil {
		return err
	}
	var until *time.Time
	if !o.RetainUntil.IsZero() {
		until = &o.RetainUntil
	}
	if _, err := tx.Exec(ctx, `UPDATE backup_copies SET status='copied', version_id=$2, size_bytes=$3, sha256=$4, reported=$5, retain_until=$6,
		lock_mode=$7, finished_at=now(), evidence_id=$8 WHERE id=$1`, in.CopyID, o.VersionID, res.Bytes, res.SHA256, rep, until, o.Mode, ev.ID); err != nil {
		return err
	}
	if err := s.Engine.FinishRun(ctx, tx, job.RunID, "succeeded", ""); err != nil {
		return err
	}
	if _, err := audit.Append(ctx, tx, job.TenantID, job.CellID, audit.Entry{Actor: "worker", ActorKind: "worker", Action: "backup.copied",
		Target: "backup:" + in.BackupID, Outcome: "success", Payload: summary}); err != nil {
		return err
	}
	_, err = events.Publish(ctx, tx, job.TenantID, job.CellID, "backup.copied", job.RunID, job.ID, summary)
	return err
}

func (s *Service) onCopyFailure(ctx context.Context, tx pgx.Tx, job *workflow.Job, class, msg string) error {
	var in jobs.BackupCopyInput
	_ = json.Unmarshal(job.Input, &in)
	return s.failCopy(ctx, tx, job, in, "copy", class+": "+msg)
}

func (s *Service) onRecoverSuccess(ctx context.Context, tx pgx.Tx, job *workflow.Job, result json.RawMessage) error {
	var in jobs.BackupCopyInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return err
	}
	var res jobs.BackupCopyResult
	if err := json.Unmarshal(result, &res); err != nil {
		return fmt.Errorf("decode recover result: %w", err)
	}
	var status string
	var artifact *string
	if err := tx.QueryRow(ctx, `SELECT x.status, b.artifact_sha256 FROM backup_copies x JOIN backups b ON b.id=x.backup_id WHERE x.id=$1 FOR UPDATE OF x`,
		in.CopyID).Scan(&status, &artifact); err != nil {
		return err
	}
	if status != "running" {
		return nil
	}
	if artifact == nil || *artifact != in.SHA256 || res.SHA256 != in.SHA256 {
		return s.failCopy(ctx, tx, job, in, "recover", "the recovered artifact was not accepted by the control plane")
	}
	// The artifact is back; an expired backup becomes completed again and is re-tested.
	if _, err := tx.Exec(ctx, `UPDATE backups SET status=CASE WHEN status='expired' THEN 'completed' ELSE status END,
		expires_at=GREATEST(expires_at, now() + make_interval(days => retention_days)) WHERE id=$1`, in.BackupID); err != nil {
		return err
	}
	item, _ := evidence.NewItem("recovery", map[string]any{"path": in.Path, "version_id": in.VersionID, "encrypted_sha256": res.SHA256, "bytes": res.Bytes})
	summary := map[string]any{"backup_id": in.BackupID, "copy_id": in.CopyID, "path": in.Path, "version_id": in.VersionID,
		"note": "the recovered artifact matched the copy and decrypted to the recorded checksum; a restore test was started"}
	ev, err := s.Evidence.Save(ctx, tx, job.TenantID, job.CellID, &evidence.Bundle{Subject: "backup:" + in.BackupID, Kind: "backup_recovery",
		CreatedAt: time.Now().UTC(), Items: []evidence.BundleItem{item}, Summary: summary})
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE backup_copies SET status='recovered', size_bytes=$2, sha256=$3, finished_at=now(), evidence_id=$4 WHERE id=$1`,
		in.CopyID, res.Bytes, res.SHA256, ev.ID); err != nil {
		return err
	}
	if err := s.Engine.FinishRun(ctx, tx, job.RunID, "succeeded", ""); err != nil {
		return err
	}
	if _, err := audit.Append(ctx, tx, job.TenantID, job.CellID, audit.Entry{Actor: "worker", ActorKind: "worker", Action: "backup.recovered",
		Target: "backup:" + in.BackupID, Outcome: "success", Payload: summary}); err != nil {
		return err
	}
	if _, err := events.Publish(ctx, tx, job.TenantID, job.CellID, "backup.recovered", job.RunID, job.ID, summary); err != nil {
		return err
	}
	b, err := s.Get(ctx, tx, in.BackupID)
	if err != nil {
		return err
	}
	_, err = s.startRestore(ctx, tx, job.TenantID, job.CellID, "system:backup-verifier", b, "test", b.ConnectionID, nil, "restore test after offsite recovery")
	return err
}

func (s *Service) onRecoverFailure(ctx context.Context, tx pgx.Tx, job *workflow.Job, class, msg string) error {
	var in jobs.BackupCopyInput
	_ = json.Unmarshal(job.Input, &in)
	return s.failCopy(ctx, tx, job, in, "recover", class+": "+msg)
}
