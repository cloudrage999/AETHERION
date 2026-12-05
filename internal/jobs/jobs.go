// Package jobs defines the job payload contracts shared by the control plane and the
// execution plane. Inputs carry secret references, never secret values.
package jobs

import (
	"encoding/json"

	"github.com/aetherion/aetherion/pkg/provider"
)

// Job kinds and pools.
const (
	KindDiscovery    = "discovery.run"
	KindChangePlan   = "change.plan"
	KindChangeApply  = "change.apply"
	KindChangeVerify = "change.verify"
	KindBackupRun    = "backup.run"
	KindRestoreRun   = "backup.restore"
	KindMigAssess    = "migration.assess"
	KindMigRanges    = "migration.ranges"
	KindMigChunk     = "migration.chunk"
	KindMigValidate  = "migration.validate"
	KindMigClear     = "migration.clear"
	KindDataSchema   = "data.schema"
	KindDataQuery    = "data.query"
	KindDataHealth   = "data.health"
	KindExtInvoke    = "extension.invoke"

	PoolDiscovery = "discovery"
	PoolChanges   = "changes"
	PoolBackups   = "backups"
	PoolMigration = "migrations"
	PoolData      = "data"
	PoolExtension = "extensions"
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

// MigrationInput is the input of every migration.* job. Connection is the source and Target
// the target; the credential broker issues each one's secret separately.
type MigrationInput struct {
	MigrationID  string                   `json:"migration_id"`
	RunID        string                   `json:"run_id,omitempty"`
	ChunkID      string                   `json:"chunk_id,omitempty"`
	Connection   ConnectionRef            `json:"connection"`
	Target       ConnectionRef            `json:"target"`
	SourceSchema string                   `json:"source_schema"`
	TargetSchema string                   `json:"target_schema"`
	Ranges       []provider.RangeRequest  `json:"ranges,omitempty"`
	Chunk        *provider.ChunkRequest   `json:"chunk,omitempty"`
	Validate     []provider.ValidateTable `json:"validate,omitempty"`
	Clear        []ClearTable             `json:"clear,omitempty"`
}

// ClearTable names a target table to clear on rollback.
type ClearTable struct {
	Table string `json:"table"`
	Key   string `json:"key,omitempty"`
}

// AssessResult is the result of migration.assess.
type AssessResult struct {
	Source provider.SchemaSnapshot `json:"source"`
	Target provider.SchemaSnapshot `json:"target"`
}

// DataInput is the input of every data.* job. Mask lists the columns whose values the
// worker must mask before the result leaves the target, so raw sensitive values never
// reach the control plane.
type DataInput struct {
	QueryID    string                  `json:"query_id,omitempty"`
	Connection ConnectionRef           `json:"connection"`
	Schema     *provider.SchemaRequest `json:"schema,omitempty"`
	Query      *provider.QueryRequest  `json:"query,omitempty"`
	Database   string                  `json:"database,omitempty"`
}

// ExtensionInput is the input of extension.invoke. The module itself is fetched from the
// worker API by the job (and checked against ModuleSHA256); secret configuration values are
// brokered there too, so neither is stored in the job row.
type ExtensionInput struct {
	InvocationID   string          `json:"invocation_id"`
	InstallID      string          `json:"install_id"`
	Package        string          `json:"package"`
	Version        string          `json:"version"`
	ModuleSHA256   string          `json:"module_sha256"`
	MemoryMB       int             `json:"memory_mb"`
	TimeoutSeconds int             `json:"timeout_seconds"`
	OutputKB       int             `json:"output_kb"`
	Trigger        string          `json:"trigger"`
	TriggerRef     string          `json:"trigger_ref,omitempty"`
	Payload        json.RawMessage `json:"payload"`
	Config         map[string]any  `json:"config"` // non-secret values only
}

// ExtensionResult is what the sandbox returns.
type ExtensionResult struct {
	Output     json.RawMessage `json:"output"`
	Stderr     string          `json:"stderr,omitempty"`
	DurationMS float64         `json:"duration_ms"`
	ExitCode   uint32          `json:"exit_code"`
}
