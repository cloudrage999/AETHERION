package backup

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/events"
	"github.com/aetherion/aetherion/internal/evidence"
	"github.com/aetherion/aetherion/internal/jobs"
	"github.com/aetherion/aetherion/internal/workflow"
	"github.com/aetherion/aetherion/pkg/provider"
)

// Register installs the job handlers. Neither kind is replayable: both advance a status
// machine whose terminal states must not be re-entered.
func (s *Service) Register() {
	s.Engine.Register(jobs.KindBackupRun, workflow.Handler{OnSuccess: s.onBackupSuccess, OnFailure: s.onBackupFailure})
	s.Engine.Register(jobs.KindRestoreRun, workflow.Handler{OnSuccess: s.onRestoreSuccess, OnFailure: s.onRestoreFailure})
	s.Engine.Register(jobs.KindBackupCopy, workflow.Handler{OnSuccess: s.onCopySuccess, OnFailure: s.onCopyFailure})
	s.Engine.Register(jobs.KindBackupRecover, workflow.Handler{OnSuccess: s.onRecoverSuccess, OnFailure: s.onRecoverFailure})
}

func withPolicy(p map[string]any, policyID *string) map[string]any {
	if policyID != nil {
		p["policy_id"] = *policyID
	}
	return p
}

func (s *Service) failBackup(ctx context.Context, tx pgx.Tx, job *workflow.Job, backupID, connID string, policyID *string, msg string) error {
	if _, err := tx.Exec(ctx, `UPDATE backups SET status='failed', error=$2, completed_at=now(), expires_at=now() + make_interval(days => retention_days)
		WHERE id=$1 AND status='running'`, backupID, msg); err != nil {
		return err
	}
	if err := s.Engine.FinishRun(ctx, tx, job.RunID, "failed", msg); err != nil {
		return err
	}
	if _, err := audit.Append(ctx, tx, job.TenantID, job.CellID, audit.Entry{Actor: "worker", ActorKind: "worker", Action: "backup.failed",
		Target: "backup:" + backupID, Outcome: "failure", Payload: map[string]any{"error": msg}}); err != nil {
		return err
	}
	_, err := events.Publish(ctx, tx, job.TenantID, job.CellID, "backup.failed", job.RunID, job.ID,
		withPolicy(map[string]any{"backup_id": backupID, "connection_id": connID, "error": msg}, policyID))
	return err
}

func (s *Service) onBackupSuccess(ctx context.Context, tx pgx.Tx, job *workflow.Job, result json.RawMessage) error {
	var in jobs.BackupInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return err
	}
	var res jobs.BackupResult
	if err := json.Unmarshal(result, &res); err != nil {
		return fmt.Errorf("decode backup result: %w", err)
	}
	var status string
	var sum *string
	var size *int64
	var policyID *string
	var verify bool
	if err := tx.QueryRow(ctx, `SELECT status, sha256, size_bytes, policy_id::text, verify FROM backups WHERE id=$1 FOR UPDATE`, in.BackupID).
		Scan(&status, &sum, &size, &policyID, &verify); err != nil {
		return err
	}
	if status != StatusRunning {
		return nil // already decided
	}
	if sum == nil || *sum != res.ArtifactSHA256 || size == nil || *size != res.ArtifactBytes {
		return s.failBackup(ctx, tx, job, in.BackupID, in.Connection.ID, policyID, "stored artifact does not match what the worker produced")
	}
	m := res.Manifest
	if m.FormatVersion < 1 || m.FormatVersion > provider.BackupFormatVersion {
		return s.failBackup(ctx, tx, job, in.BackupID, in.Connection.ID, policyID, fmt.Sprintf("unsupported manifest format version %d", m.FormatVersion))
	}
	manifest, _ := json.Marshal(m)
	mItem, _ := evidence.NewItem("manifest", m)
	aItem, _ := evidence.NewItem("artifact", map[string]any{"sha256": *sum, "bytes": *size, "encryption": "aes-256-gcm", "key_id": "tenant-derived:v1"})
	summary := map[string]any{"backup_id": in.BackupID, "connection_id": in.Connection.ID, "schemas": in.Request.Schemas, "consistency": m.Consistency,
		"consistency_note": m.ConsistencyNote, "tables": len(m.Tables), "size_bytes": *size, "verified": false,
		"note": "completed is not verified: a backup counts as verified only after an isolated restore matched this manifest"}
	ev, err := s.Evidence.Save(ctx, tx, job.TenantID, job.CellID, &evidence.Bundle{Subject: "backup:" + in.BackupID, Kind: "backup",
		CreatedAt: m.SnapshotAt, Items: []evidence.BundleItem{mItem, aItem}, Summary: summary})
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE backups SET status='completed', consistency=$2, manifest=$3, completed_at=now(),
		expires_at=now() + make_interval(days => retention_days), evidence_id=$4 WHERE id=$1`, in.BackupID, m.Consistency, manifest, ev.ID); err != nil {
		return err
	}
	if policyID != nil {
		if _, err := tx.Exec(ctx, `UPDATE backup_policies SET last_run_at=now() WHERE id=$1`, *policyID); err != nil {
			return err
		}
	}
	if err := s.Engine.FinishRun(ctx, tx, job.RunID, "succeeded", ""); err != nil {
		return err
	}
	if _, err := audit.Append(ctx, tx, job.TenantID, job.CellID, audit.Entry{Actor: "worker", ActorKind: "worker", Action: "backup.completed",
		Target: "backup:" + in.BackupID, Outcome: "success", Payload: summary}); err != nil {
		return err
	}
	if _, err := events.Publish(ctx, tx, job.TenantID, job.CellID, "backup.completed", job.RunID, job.ID, withPolicy(map[string]any{
		"backup_id": in.BackupID, "connection_id": in.Connection.ID, "schemas": in.Request.Schemas, "consistency": m.Consistency,
		"size_bytes": *size, "tables": len(m.Tables), "evidence_id": ev.ID}, policyID)); err != nil {
		return err
	}
	if policyID != nil {
		var offsite bool
		if err := tx.QueryRow(ctx, `SELECT offsite_connection_id IS NOT NULL FROM backup_policies WHERE id=$1`, *policyID).Scan(&offsite); err != nil {
			return err
		}
		if offsite {
			if _, err := s.StartCopy(ctx, tx, job.TenantID, job.CellID, "system:backup-offsite", in.BackupID, nil); err != nil {
				// The backup itself succeeded; a target that became invalid is reported, not fatal.
				if _, aerr := audit.Append(ctx, tx, job.TenantID, job.CellID, audit.Entry{Actor: "system:backup-offsite", ActorKind: "system",
					Action: "backup.copy_failed", Target: "backup:" + in.BackupID, Outcome: "failure", Payload: map[string]any{"error": err.Error()}}); aerr != nil {
					return aerr
				}
			}
		}
	}
	if !verify {
		return nil
	}
	b, err := s.Get(ctx, tx, in.BackupID)
	if err != nil {
		return err
	}
	_, err = s.startRestore(ctx, tx, job.TenantID, job.CellID, "system:backup-verifier", b, "test", b.ConnectionID, nil, "automated restore test")
	return err
}

func (s *Service) onBackupFailure(ctx context.Context, tx pgx.Tx, job *workflow.Job, class, msg string) error {
	var in jobs.BackupInput
	_ = json.Unmarshal(job.Input, &in)
	var policyID *string
	_ = tx.QueryRow(ctx, `SELECT policy_id::text FROM backups WHERE id=$1`, in.BackupID).Scan(&policyID)
	return s.failBackup(ctx, tx, job, in.BackupID, in.Connection.ID, policyID, class+": "+msg)
}

// TableCheck compares one restored table with the manifest.
type TableCheck struct {
	Schema       string `json:"schema"`
	Table        string `json:"table"`
	RestoredAs   string `json:"restored_as"`
	ExpectedRows int64  `json:"expected_rows"`
	ActualRows   int64  `json:"actual_rows"`
	ExpectedSHA  string `json:"expected_sha256"`
	ActualSHA    string `json:"actual_sha256"`
	Match        bool   `json:"match"`
	Problem      string `json:"problem,omitempty"`
}

// Comparison is the restore-versus-manifest result (CAP-BDR-011).
type Comparison struct {
	OK         bool         `json:"ok"`
	Matched    int          `json:"matched"`
	Mismatched int          `json:"mismatched"`
	Tables     []TableCheck `json:"tables"`
}

// Compare checks every restored table's row count and canonical checksum against the
// manifest; missing and unexpected tables are mismatches.
func Compare(m provider.BackupManifest, schemas map[string]string, got []provider.TableManifest) Comparison {
	type key struct{ s, t string }
	actual := map[key]provider.TableManifest{}
	for _, t := range got {
		actual[key{t.Schema, t.Name}] = t
	}
	c := Comparison{}
	for _, want := range m.Tables {
		dst, ok := schemas[want.Schema]
		if !ok {
			continue // schema not part of this restore
		}
		chk := TableCheck{Schema: want.Schema, Table: want.Name, RestoredAs: dst + "." + want.Name, ExpectedRows: want.Rows, ExpectedSHA: want.SHA256}
		a, ok := actual[key{dst, want.Name}]
		delete(actual, key{dst, want.Name})
		switch {
		case !ok:
			chk.Problem = "table missing after restore"
		default:
			chk.ActualRows, chk.ActualSHA = a.Rows, a.SHA256
			chk.Match = a.Rows == want.Rows && a.SHA256 == want.SHA256
			if !chk.Match {
				chk.Problem = "row count or checksum differs"
			}
		}
		c.Tables = append(c.Tables, chk)
	}
	for k, a := range actual {
		c.Tables = append(c.Tables, TableCheck{Schema: k.s, Table: k.t, RestoredAs: k.s + "." + k.t, ActualRows: a.Rows, ActualSHA: a.SHA256, Problem: "table not in manifest"})
	}
	sort.Slice(c.Tables, func(i, j int) bool { return c.Tables[i].RestoredAs < c.Tables[j].RestoredAs })
	for _, t := range c.Tables {
		if t.Match {
			c.Matched++
		} else {
			c.Mismatched++
		}
	}
	c.OK = c.Mismatched == 0 && c.Matched > 0
	return c
}

func (s *Service) onRestoreSuccess(ctx context.Context, tx pgx.Tx, job *workflow.Job, result json.RawMessage) error {
	var in jobs.RestoreInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return err
	}
	var res jobs.RestoreResult
	if err := json.Unmarshal(result, &res); err != nil {
		return fmt.Errorf("decode restore result: %w", err)
	}
	var status string
	if err := tx.QueryRow(ctx, `SELECT status FROM restore_runs WHERE id=$1 FOR UPDATE`, in.RestoreID).Scan(&status); err != nil {
		return err
	}
	if status != "running" {
		return nil
	}
	var manifest []byte
	var policyID *string
	if err := tx.QueryRow(ctx, `SELECT manifest, policy_id::text FROM backups WHERE id=$1`, in.BackupID).Scan(&manifest, &policyID); err != nil {
		return err
	}
	var m provider.BackupManifest
	if err := json.Unmarshal(manifest, &m); err != nil {
		return err
	}
	cmp := Compare(m, in.Request.Schemas, res.Result.Tables)
	durMS := res.Result.Duration.Milliseconds()
	outcome := "succeeded"
	if !cmp.OK {
		outcome = "mismatch"
	}
	cItem, _ := evidence.NewItem("comparison", cmp)
	rItem, _ := evidence.NewItem("restore", map[string]any{"schemas": in.Request.Schemas, "duration_ms": durMS, "scratch": in.Scratch,
		"scratch_cleanup": res.ScratchDrop, "connection_id": in.Connection.ID})
	purpose := "restore"
	if in.Scratch {
		purpose = "test"
	}
	summary := map[string]any{"restore_id": in.RestoreID, "backup_id": in.BackupID, "purpose": purpose, "status": outcome, "matched": cmp.Matched,
		"mismatched": cmp.Mismatched, "duration_ms": durMS}
	ev, err := s.Evidence.Save(ctx, tx, job.TenantID, job.CellID, &evidence.Bundle{Subject: "backup:" + in.BackupID, Kind: "restore_" + purpose,
		CreatedAt: job.CreatedAt, Items: []evidence.BundleItem{cItem, rItem}, Summary: summary})
	if err != nil {
		return err
	}
	cj, _ := json.Marshal(cmp)
	if _, err := tx.Exec(ctx, `UPDATE restore_runs SET status=$2, comparison=$3, duration_ms=$4, finished_at=now(), evidence_id=$5 WHERE id=$1`,
		in.RestoreID, outcome, cj, durMS, ev.ID); err != nil {
		return err
	}
	if err := s.Engine.FinishRun(ctx, tx, job.RunID, map[bool]string{true: "succeeded", false: "failed"}[cmp.OK], ""); err != nil {
		return err
	}
	auditOutcome := map[bool]string{true: "success", false: "failure"}[cmp.OK]
	if in.Scratch {
		bstatus := StatusVerified
		if !cmp.OK {
			bstatus = StatusVerificationFailed
		}
		if _, err := tx.Exec(ctx, `UPDATE backups SET status=$2, verified_at=now() WHERE id=$1 AND status IN ('completed','verified','verification_failed')`,
			in.BackupID, bstatus); err != nil {
			return err
		}
		if _, err := audit.Append(ctx, tx, job.TenantID, job.CellID, audit.Entry{Actor: "worker", ActorKind: "worker", Action: "backup." + bstatus,
			Target: "backup:" + in.BackupID, Outcome: auditOutcome, Payload: summary}); err != nil {
			return err
		}
		_, err = events.Publish(ctx, tx, job.TenantID, job.CellID, "backup.verified", job.RunID, job.ID, withPolicy(map[string]any{
			"backup_id": in.BackupID, "restore_id": in.RestoreID, "ok": cmp.OK, "status": bstatus, "duration_ms": durMS,
			"mismatched": cmp.Mismatched, "evidence_id": ev.ID}, policyID))
		return err
	}
	if _, err := audit.Append(ctx, tx, job.TenantID, job.CellID, audit.Entry{Actor: "worker", ActorKind: "worker", Action: "backup.restored",
		Target: "backup:" + in.BackupID, Outcome: auditOutcome, Payload: summary}); err != nil {
		return err
	}
	_, err = events.Publish(ctx, tx, job.TenantID, job.CellID, "restore.finished", job.RunID, job.ID, map[string]any{"restore_id": in.RestoreID,
		"backup_id": in.BackupID, "connection_id": in.Connection.ID, "status": outcome, "schemas": in.Request.Schemas, "duration_ms": durMS, "evidence_id": ev.ID})
	return err
}

func (s *Service) onRestoreFailure(ctx context.Context, tx pgx.Tx, job *workflow.Job, class, msg string) error {
	var in jobs.RestoreInput
	_ = json.Unmarshal(job.Input, &in)
	msg = class + ": " + msg
	tag, err := tx.Exec(ctx, `UPDATE restore_runs SET status='failed', error=$2, finished_at=now() WHERE id=$1 AND status='running'`, in.RestoreID, msg)
	if err != nil || tag.RowsAffected() == 0 {
		return err
	}
	if err := s.Engine.FinishRun(ctx, tx, job.RunID, "failed", msg); err != nil {
		return err
	}
	var policyID *string
	_ = tx.QueryRow(ctx, `SELECT policy_id::text FROM backups WHERE id=$1`, in.BackupID).Scan(&policyID)
	if in.Scratch {
		if _, err := tx.Exec(ctx, `UPDATE backups SET status='verification_failed', verified_at=now() WHERE id=$1 AND status IN ('completed','verified','verification_failed')`,
			in.BackupID); err != nil {
			return err
		}
		if _, err := audit.Append(ctx, tx, job.TenantID, job.CellID, audit.Entry{Actor: "worker", ActorKind: "worker", Action: "backup.verification_failed",
			Target: "backup:" + in.BackupID, Outcome: "failure", Payload: map[string]any{"restore_id": in.RestoreID, "error": msg}}); err != nil {
			return err
		}
		_, err = events.Publish(ctx, tx, job.TenantID, job.CellID, "backup.verified", job.RunID, job.ID, withPolicy(map[string]any{
			"backup_id": in.BackupID, "restore_id": in.RestoreID, "ok": false, "status": StatusVerificationFailed, "error": msg}, policyID))
		return err
	}
	if _, err := audit.Append(ctx, tx, job.TenantID, job.CellID, audit.Entry{Actor: "worker", ActorKind: "worker", Action: "backup.restore_failed",
		Target: "backup:" + in.BackupID, Outcome: "failure", Payload: map[string]any{"restore_id": in.RestoreID, "error": msg}}); err != nil {
		return err
	}
	_, err = events.Publish(ctx, tx, job.TenantID, job.CellID, "restore.finished", job.RunID, job.ID, map[string]any{"restore_id": in.RestoreID,
		"backup_id": in.BackupID, "connection_id": in.Connection.ID, "status": "failed", "schemas": in.Request.Schemas, "error": msg})
	return err
}
