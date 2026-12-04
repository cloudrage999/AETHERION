// Package jobs defines the job payload contracts shared by the control plane and the
// execution plane. Inputs carry secret references, never secret values.
package jobs

import "github.com/aetherion/aetherion/pkg/provider"

// Job kinds and pools.
const (
	KindDiscovery    = "discovery.run"
	KindChangePlan   = "change.plan"
	KindChangeApply  = "change.apply"
	KindChangeVerify = "change.verify"
	KindBackupRun    = "backup.run"
	KindRestoreRun   = "backup.restore"

	PoolDiscovery = "discovery"
	PoolChanges   = "changes"
	PoolBackups   = "backups"
)

// ConnectionRef identifies a connection for the worker.
type ConnectionRef struct {
	ID        string         `json:"id"`
	Provider  string         `json:"provider"`
	Config    map[string]any `json:"config"`
	SecretRef string         `json:"secret_ref,omitempty"`
}

// DiscoveryInput is the input of discovery.run.
type DiscoveryInput struct {
	Connection ConnectionRef `json:"connection"`
}

// ChangeInput is the input of change.plan / change.apply / change.verify.
type ChangeInput struct {
	ChangeID   string                 `json:"change_id"`
	Connection ConnectionRef          `json:"connection"`
	Request    provider.ChangeRequest `json:"request"`
}

// BackupInput is the input of backup.run. The artifact is streamed to the control plane,
// which encrypts and stores it; the worker never keeps it after the job.
type BackupInput struct {
	BackupID   string                 `json:"backup_id"`
	Connection ConnectionRef          `json:"connection"`
	Request    provider.BackupRequest `json:"request"`
}

// BackupResult is the result of backup.run.
type BackupResult struct {
	Manifest       provider.BackupManifest `json:"manifest"`
	ArtifactSHA256 string                  `json:"artifact_sha256"`
	ArtifactBytes  int64                   `json:"artifact_bytes"`
}

// RestoreInput is the input of backup.restore. Scratch restores (restore tests) are always
// dropped by the worker after the restored data has been read back.
type RestoreInput struct {
	RestoreID  string                  `json:"restore_id"`
	BackupID   string                  `json:"backup_id"`
	Connection ConnectionRef           `json:"connection"`
	Request    provider.RestoreRequest `json:"request"`
	Scratch    bool                    `json:"scratch"`
}

// RestoreResult is the result of backup.restore.
type RestoreResult struct {
	Result      provider.RestoreResult `json:"result"`
	ScratchDrop string                 `json:"scratch_drop,omitempty"` // "dropped" or the error
}
