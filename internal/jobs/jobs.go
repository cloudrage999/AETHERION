// Package jobs defines the job payload contracts shared by the control plane and the
// execution plane. Inputs carry secret references, never secret values.
package jobs

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/bench"
)

// Job kinds and pools.
const (
	KindDiscovery      = "discovery.run"
	KindConnectionTest = "connection.test"
	KindChangePlan     = "change.plan"
	KindChangeApply    = "change.apply"
	KindChangeVerify   = "change.verify"
	KindBackupRun      = "backup.run"
	KindRestoreRun     = "backup.restore"
	KindBackupCopy     = "backup.copy"
	KindBackupRecover  = "backup.recover"
	KindMigAssess      = "migration.assess"
	KindMigRanges      = "migration.ranges"
	KindMigChunk       = "migration.chunk"
	KindMigValidate    = "migration.validate"
	KindMigClear       = "migration.clear"
	KindMigProvision   = "migration.provision"
	KindDataSchema     = "data.schema"
	KindDataQuery      = "data.query"
	KindDataHealth     = "data.health"
	KindMsgOverview    = "messaging.overview"
	KindMsgPeek        = "messaging.peek"
	KindBenchRun       = "bench.run"
	KindWorkspace      = "workspace.op"
	KindDatasetSnap    = "dataset.snapshot"
	KindExtInvoke      = "extension.invoke"
	KindWorkImport     = "work.import"
	KindZoneExport     = "dns.zone_export"
	KindPipelineExport = "ci.pipeline_export"
	KindCoexist        = "migration.coexist"
	KindDataModel      = "product.data_model"
	KindAgentRun       = "ai.agent_run"

	PoolDiscovery = "discovery"
	PoolChanges   = "changes"
	PoolBackups   = "backups"
	PoolMigration = "migrations"
	PoolData      = "data"
	PoolExtension = "extensions"
)

// AttemptHeader names the attempt a worker speaks for when it calls the control plane about a job.
const AttemptHeader = "X-Aether-Job-Attempt"

// ProtocolHeader carries the version of the worker protocol a worker speaks. Workers from before
// it exists do not send it and speak version 1.
const ProtocolHeader = "X-Aether-Worker-Protocol"

// WorkerProtocol is the version this build speaks, and MinWorkerProtocol the oldest it still
// serves. Raise the first when jobs or calls change, and the second when an old worker would do
// harm. A control plane serves workers as new as itself, so it is upgraded before its workers.
//
//	1  calls name the worker
//	2  calls about a job also name the attempt (AttemptHeader)
const (
	WorkerProtocol    = 2
	MinWorkerProtocol = 1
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
	// PlanDigest, on change.apply, is the digest of the approved plan. The worker plans again
	// immediately before it applies and applies only if the digest is the same.
	PlanDigest string `json:"plan_digest,omitempty"`
	// Recheck, on change.verify, marks the second look after an apply step whose outcome is unknown.
	Recheck bool `json:"recheck,omitempty"`
	// Waits counts how often an environment teardown was planned again to wait for discovery.
	Waits int `json:"waits,omitempty"`
}

// ChangeApplyResult is the result of change.apply: what the provider reported or, when the approved
// plan no longer matches the target, the plan that would be needed now. With StalePlan set nothing
// was run.
type ChangeApplyResult struct {
	provider.ApplyResult
	StalePlan *provider.Plan `json:"stale_plan,omitempty"`
}

// CodeNotExecuted is the error code of a change.apply job that failed before the provider was
// asked to change anything, so the target is certainly untouched.
const CodeNotExecuted = "not_executed"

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

// BackupCopyInput is the input of backup.copy and backup.recover (CAP-BDR-003/004). A copy
// streams the encrypted artifact from the control plane to Path ("bucket/key") on the
// object-storage connection under Lock; a recovery reads VersionID back and returns it to the
// control plane, which accepts it only if it decrypts to the recorded checksum.
type BackupCopyInput struct {
	CopyID     string              `json:"copy_id"`
	BackupID   string              `json:"backup_id"`
	Connection ConnectionRef       `json:"connection"`
	Path       string              `json:"path"`
	Lock       provider.ObjectLock `json:"lock"`
	VersionID  string              `json:"version_id,omitempty"` // recover only
	SHA256     string              `json:"sha256,omitempty"`     // recover only: of the stored copy
}

// BackupCopyResult is the result of backup.copy and backup.recover.
type BackupCopyResult struct {
	Object         provider.ImmutableObject `json:"object"`
	Bytes          int64                    `json:"bytes"`
	SHA256         string                   `json:"sha256"`           // of the encrypted artifact sent or received
	ReadBackSHA256 string                   `json:"read_back_sha256"` // copy: of the version read back from the store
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
	Tables       []string                 `json:"tables,omitempty"` // migration.provision: limit to these source tables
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

// MsgInput is the input of messaging.overview and messaging.peek.
type MsgInput struct {
	RequestID  string                `json:"request_id"`
	Connection ConnectionRef         `json:"connection"`
	Peek       *provider.PeekRequest `json:"peek,omitempty"`
}

// BenchInput is the input of bench.run. Without a connection the worker benchmarks itself.
type BenchInput struct {
	RunID      string         `json:"run_id"`
	Connection *ConnectionRef `json:"connection,omitempty"`
	Request    bench.Request  `json:"request"`
}

// WorkspaceInput is the input of workspace.op. The access token is not in it: the worker asks
// the credential broker (role "workspace") when an action needs it.
type WorkspaceInput struct {
	WorkspaceID string                    `json:"workspace_id"`
	SnapshotID  string                    `json:"snapshot_id,omitempty"`
	Reason      string                    `json:"reason,omitempty"`
	Connection  ConnectionRef             `json:"connection"`
	Request     provider.WorkspaceRequest `json:"request"`
}

// AgentRunInput is the input of ai.agent_run (CAP-AIF-009). The run token and the granted
// secret values are brokered to the worker at run time and are never in the job.
type AgentRunInput struct {
	AgentRunID string                   `json:"agent_run_id"`
	Connection ConnectionRef            `json:"connection"`
	Request    provider.AgentRunRequest `json:"request"`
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

// KindTransferRun copies one file or object from a source connection to a target connection
// inside the worker (CAP-TRF-001..004).
const KindTransferRun = "transfer.run"

// PoolTransfers is the worker pool for transfers.
const PoolTransfers = "transfers"

// TransferInput is the input of transfer.run.
type TransferInput struct {
	TransferID       string        `json:"transfer_id"`
	Connection       ConnectionRef `json:"connection"` // source
	Target           ConnectionRef `json:"target"`
	SourcePath       string        `json:"source_path"`
	TargetPath       string        `json:"target_path"`
	BandwidthBPS     int64         `json:"bandwidth_bps,omitempty"` // 0 = unlimited
	ExpectedSHA256   string        `json:"expected_sha256,omitempty"`
	Verify           string        `json:"verify"` // readback | size
	Overwrite        bool          `json:"overwrite"`
	AllowUnencrypted bool          `json:"allow_unencrypted"`
	MaxBytes         int64         `json:"max_bytes,omitempty"` // quota left for this transfer; 0 = no limit
}

// TransferResult is the result of transfer.run.
type TransferResult struct {
	Bytes           int64  `json:"bytes"`
	SHA256          string `json:"sha256"`
	ResumedFrom     int64  `json:"resumed_from"`
	VerifiedBy      string `json:"verified_by"`
	SourceEncrypted bool   `json:"source_encrypted"`
	TargetEncrypted bool   `json:"target_encrypted"`
	DurationMS      int64  `json:"duration_ms"`
	AvgBPS          int64  `json:"avg_bps"`
}

// TransferProgress is reported with heartbeats while a transfer runs.
type TransferProgress struct {
	Bytes       int64 `json:"bytes"`
	Total       int64 `json:"total"`
	ResumedFrom int64 `json:"resumed_from"`
	BPS         int64 `json:"bps"`
}

// KindDeliveryProbe runs a deployment's verification probes from a worker, outside the
// cluster the release runs in (CAP-DEL-012). The control plane never makes the requests.
const KindDeliveryProbe = "delivery.probe"

// PoolDelivery is the worker pool for deployment verification probes.
const PoolDelivery = "delivery"

// Probe is one HTTP check of a deployed service, as a user of it would see it.
type Probe struct {
	Name         string `json:"name"`
	URL          string `json:"url"`
	Method       string `json:"method,omitempty"`        // GET (default) or HEAD
	ExpectStatus []int  `json:"expect_status,omitempty"` // default: any 2xx
	BodyContains string `json:"body_contains,omitempty"`
	MaxLatencyMS int    `json:"max_latency_ms,omitempty"` // 0 = no latency limit
	Samples      int    `json:"samples,omitempty"`        // requests per probe, default 3
	MinTLSDays   int    `json:"min_tls_days,omitempty"`   // https only: the certificate must last this long
}

// ProbeInput is the input of delivery.probe.
type ProbeInput struct {
	VerificationID string  `json:"verification_id"`
	Probes         []Probe `json:"probes"`
	TimeoutMS      int     `json:"timeout_ms"`
}

// ProbeOutcome is what one probe observed.
type ProbeOutcome struct {
	Name        string   `json:"name"`
	URL         string   `json:"url"`
	Passed      bool     `json:"passed"`
	Samples     int      `json:"samples"`
	Failures    int      `json:"failures"`
	Statuses    []int    `json:"statuses"`
	P50MS       float64  `json:"p50_ms"`
	MaxMS       float64  `json:"max_ms"`
	TLSVersion  string   `json:"tls_version,omitempty"`
	TLSDaysLeft *int     `json:"tls_days_left,omitempty"`
	Errors      []string `json:"errors,omitempty"`
}

// ProbeResult is the result of delivery.probe.
type ProbeResult struct {
	Passed bool           `json:"passed"`
	Probes []ProbeOutcome `json:"probes"`
}

// Tree migrations (CAP-MIG-022): a directory tree moves between two file stores in passes.
const (
	KindTreeInventory = "transfer.tree_inventory"
	KindTreeCopy      = "transfer.tree_copy"
	KindTreeVerify    = "transfer.tree_verify"
)

// Registry migrations (CAP-MIG-026): OCI repositories move between registries by content.
const (
	KindRegistrySync   = "transfer.registry_sync"
	KindRegistryVerify = "transfer.registry_verify"
)

// RegistryInput is the input of the registry migration jobs.
type RegistryInput struct {
	MigrationID  string        `json:"migration_id"`
	Pass         int           `json:"pass"`
	Connection   ConnectionRef `json:"connection"` // source registry
	Target       ConnectionRef `json:"target"`
	Repositories []string      `json:"repositories,omitempty"` // empty: every repository in the source catalog
	TargetPrefix string        `json:"target_prefix,omitempty"`
	MaxTags      int           `json:"max_tags"`
}

// RegistryTag is the outcome for one tag.
type RegistryTag struct {
	Repository       string `json:"repository"`
	Tag              string `json:"tag"`
	TargetRepository string `json:"target_repository"`
	Digest           string `json:"digest,omitempty"`
	TargetDigest     string `json:"target_digest,omitempty"`
	Status           string `json:"status"` // copied | unchanged | failed | match | mismatch | missing_blobs
	Blobs            int    `json:"blobs,omitempty"`
	BlobsCopied      int    `json:"blobs_copied,omitempty"`
	BytesCopied      int64  `json:"bytes_copied,omitempty"`
	Error            string `json:"error,omitempty"`
}

// RegistryResult is the result of a registry sync or verify pass.
type RegistryResult struct {
	Repositories int            `json:"repositories"`
	Tags         []RegistryTag  `json:"tags"`
	Counts       map[string]int `json:"counts"`
	BytesCopied  int64          `json:"bytes_copied"`
	Truncated    bool           `json:"truncated"`
	OK           bool           `json:"ok"`
}

// TreeFile is one file of a tree migration, relative to the migrated directories.
type TreeFile struct {
	Path string `json:"path"`
	Size int64  `json:"size"`
}

// TreeInput is the input of the tree jobs.
type TreeInput struct {
	MigrationID      string        `json:"migration_id"`
	Pass             int           `json:"pass"`
	Connection       ConnectionRef `json:"connection"` // source
	Target           ConnectionRef `json:"target"`
	SourceDir        string        `json:"source_dir"`
	TargetDir        string        `json:"target_dir"`
	Files            []TreeFile    `json:"files,omitempty"` // copy and verify batches
	MaxFiles         int           `json:"max_files,omitempty"`
	Verify           string        `json:"verify,omitempty"`
	AllowUnencrypted bool          `json:"allow_unencrypted"`
	BandwidthBPS     int64         `json:"bandwidth_bps,omitempty"`
}

// TreeInventory is the result of transfer.tree_inventory.
type TreeInventory struct {
	Source    []TreeFile `json:"source"`
	Target    []TreeFile `json:"target"`
	Truncated bool       `json:"truncated"`
}

// TreeFileResult is the outcome for one file of a copy or verify batch.
type TreeFileResult struct {
	Path       string `json:"path"`
	Bytes      int64  `json:"bytes,omitempty"`
	SHA256     string `json:"sha256,omitempty"`
	TargetSHA  string `json:"target_sha256,omitempty"`
	TargetSize int64  `json:"target_size,omitempty"`
	Error      string `json:"error,omitempty"`
}

// TreeBatchResult is the result of transfer.tree_copy and transfer.tree_verify.
type TreeBatchResult struct {
	Files []TreeFileResult `json:"files"`
}

// KindObsCorrelate joins one request's metrics, traces and logs (CAP-OBS-002): exemplars from
// Prometheus lead to trace ids, Tempo gives the spans and services, Loki the log lines that
// carry the trace id, and Prometheus the services' metrics over the trace's window.
const KindObsCorrelate = "obs.correlate"

// CorrelateInput is the input of obs.correlate.
type CorrelateInput struct {
	CorrelationID string         `json:"correlation_id"`
	TraceID       string         `json:"trace_id,omitempty"`
	ExemplarQuery string         `json:"exemplar_query,omitempty"`
	Start         time.Time      `json:"start"`
	End           time.Time      `json:"end"`
	Tempo         ConnectionRef  `json:"connection"` // the Tempo connection
	Loki          *ConnectionRef `json:"loki,omitempty"`
	Prometheus    *ConnectionRef `json:"prometheus,omitempty"`
	ServiceLabel  string         `json:"service_label"`
	MetricQueries []string       `json:"metric_queries,omitempty"` // $service is replaced
}

// CorrelateSpan is one span of the correlated trace.
type CorrelateSpan struct {
	Service    string    `json:"service"`
	Name       string    `json:"name"`
	SpanID     string    `json:"span_id,omitempty"`
	ParentID   string    `json:"parent_id,omitempty"`
	Start      time.Time `json:"start"`
	DurationMS float64   `json:"duration_ms"`
	Error      bool      `json:"error"`
}

// CorrelateLog is one log line that carries the trace id.
type CorrelateLog struct {
	At      time.Time `json:"at"`
	Service string    `json:"service"`
	Text    string    `json:"text"`
}

// CorrelateSeries is one metric series over the trace's window.
type CorrelateSeries struct {
	Query   string            `json:"query"`
	Service string            `json:"service"`
	Labels  map[string]string `json:"labels"`
	Points  [][2]float64      `json:"points"`
}

// CorrelateExemplar is a metric sample that pointed at a trace.
type CorrelateExemplar struct {
	TraceID string            `json:"trace_id"`
	Value   float64           `json:"value"`
	At      time.Time         `json:"at"`
	Series  map[string]string `json:"series"`
}

// CorrelateResult is the result of obs.correlate.
type CorrelateResult struct {
	TraceID     string              `json:"trace_id"`
	Exemplars   []CorrelateExemplar `json:"exemplars,omitempty"`
	OtherTraces []string            `json:"other_traces,omitempty"`
	Services    []string            `json:"services"`
	Errors      int                 `json:"error_spans"`
	WindowStart time.Time           `json:"window_start"`
	WindowEnd   time.Time           `json:"window_end"`
	Spans       []CorrelateSpan     `json:"spans"`
	Logs        []CorrelateLog      `json:"logs"`
	Metrics     []CorrelateSeries   `json:"metrics"`
	Notes       []string            `json:"notes"`
}

// KindDocBuild builds documentation from a repository in an isolated sandbox (CAP-CQS-017,
// CAP-EXT-006): the worker exports the commit, runs the tool with no network and no
// credentials, and uploads the output archive to the control plane.
const KindDocBuild = "build.docs"

// PoolBuilds is the worker pool for sandboxed builds; run it only on build hosts.
const PoolBuilds = "builds"

// DocBuildInput is the input of build.docs.
type DocBuildInput struct {
	BuildID    string        `json:"build_id"`
	Git        ConnectionRef `json:"connection"`
	Repository string        `json:"repository"`
	Ref        string        `json:"ref"`
	Builder    ConnectionRef `json:"builder"`
	Tool       string        `json:"tool"`
	Path       string        `json:"path"`
	Image      string        `json:"image"`
	TimeoutS   int           `json:"timeout_s"`
	MemoryMB   int           `json:"memory_mb"`
}

// DocBuildResult is the result of build.docs.
type DocBuildResult struct {
	Commit         string         `json:"commit"`
	SourceFiles    int            `json:"source_files"`
	SourceSkipped  int            `json:"source_skipped"`
	ExitCode       int            `json:"exit_code"`
	TimedOut       bool           `json:"timed_out"`
	OOMKilled      bool           `json:"oom_killed"`
	Log            string         `json:"log"`
	LogTruncated   bool           `json:"log_truncated"`
	ImageDigest    string         `json:"image_digest"`
	DurationMS     int64          `json:"duration_ms"`
	Sandbox        map[string]any `json:"sandbox"`
	OutputFiles    int            `json:"output_files"`
	ArtifactSHA256 string         `json:"artifact_sha256,omitempty"`
	ArtifactBytes  int64          `json:"artifact_bytes,omitempty"`
}

// MaxDocArtifactBytes bounds one generated documentation site (gzip-compressed tar).
const MaxDocArtifactBytes = 512 << 20

// KindAnalysis runs a read-only SQL analysis over files in DuckDB in the build sandbox
// (CAP-INT-089, CAP-DAT-013, CAP-DAT-014). The worker reads the inputs from a file store
// connection (S3, SFTP, SMB, WebDAV), so the data never passes through the control plane.
const KindAnalysis = "data.analyze"

// AnalysisFormats are the input formats an analysis can load.
var AnalysisFormats = []string{"csv", "tsv", "json", "jsonl", "parquet", "arrow", "xlsx", "xml"}

// AnalysisInputFile is one input of an analysis, loaded as a table named Name.
type AnalysisInputFile struct {
	Name   string `json:"name"`
	Path   string `json:"path"`
	Format string `json:"format"`
	Sheet  string `json:"sheet,omitempty"`  // xlsx: worksheet (default the first)
	Record string `json:"record,omitempty"` // xml: element path of a record (default the root's children)
}

// AnalysisInput is the input of data.analyze.
type AnalysisInput struct {
	AnalysisID    string              `json:"analysis_id"`
	Source        ConnectionRef       `json:"connection"`
	Builder       ConnectionRef       `json:"builder"`
	Image         string              `json:"image"`
	Inputs        []AnalysisInputFile `json:"inputs"`
	SQL           string              `json:"sql"`
	MaxRows       int                 `json:"max_rows"`
	MaxInputBytes int64               `json:"max_input_bytes"`
	TimeoutS      int                 `json:"timeout_s"`
	MemoryMB      int                 `json:"memory_mb"`
}

// AnalysisResult is the result of data.analyze. Result is the runner's result.json: columns,
// rows, input profiles, or an error.
type AnalysisResult struct {
	ExitCode    int             `json:"exit_code"`
	TimedOut    bool            `json:"timed_out"`
	OOMKilled   bool            `json:"oom_killed"`
	Log         string          `json:"log"`
	ImageDigest string          `json:"image_digest"`
	DurationMS  int64           `json:"duration_ms"`
	Sandbox     map[string]any  `json:"sandbox"`
	InputBytes  int64           `json:"input_bytes"`
	Result      json.RawMessage `json:"result,omitempty"`
}

// MaxAnalysisResultBytes bounds the runner's result.json.
const MaxAnalysisResultBytes = 16 << 20

// KindFaultExperiment runs one approved, bounded fault-injection experiment (CAP-NEX-029): a
// steady-state probe, the fault, probes while it lasts with an automatic abort, the revert and
// a recovery check.
const KindFaultExperiment = "chaos.run"

// FaultInput is the input of chaos.run.
type FaultInput struct {
	ExperimentID     string         `json:"experiment_id"`
	Target           ConnectionRef  `json:"connection"`
	Fault            provider.Fault `json:"fault"`
	DurationS        int            `json:"duration_s"`
	Probe            Probe          `json:"probe"`
	IntervalMS       int            `json:"interval_ms"`
	AbortAfter       int            `json:"abort_after_failures"`
	RecoveryTimeoutS int            `json:"recovery_timeout_s"`
}

// FaultSample is one probe during an experiment.
type FaultSample struct {
	AtMS   int64  `json:"at_ms"` // since the fault was injected (negative: steady-state check)
	Phase  string `json:"phase"` // steady | fault | recovery
	Passed bool   `json:"passed"`
	Status int    `json:"status,omitempty"`
	Error  string `json:"error,omitempty"`
}

// FaultResult is the result of chaos.run.
type FaultResult struct {
	Injected          bool          `json:"injected"`
	Aborted           bool          `json:"aborted"`
	AbortReason       string        `json:"abort_reason,omitempty"`
	FaultMS           int64         `json:"fault_ms"`
	Reverted          bool          `json:"reverted"`
	RevertError       string        `json:"revert_error,omitempty"`
	Recovered         bool          `json:"recovered"`
	RecoveryMS        int64         `json:"recovery_ms"`
	FailedDuringFault int           `json:"failed_during_fault"`
	Samples           []FaultSample `json:"samples"`
}

// ToolchainProfiles are the language toolchains of the isolated build service (CAP-DEV-008).
var ToolchainProfiles = []string{"c-cpp", "java", "dotnet", "go", "python", "node", "rust"}

// ToolchainCommand returns the fixed build-and-test command of a toolchain profile. It runs in
// the sandbox with no network, so it never fetches dependencies; the path is passed as an
// argument. Every profile fails the build when compilation or the project's tests fail, and
// leaves its artifacts in /work/out.
func ToolchainCommand(profile, p string) []string {
	var script string
	switch profile {
	case "go":
		script = `export GOCACHE=/work/tmp/gocache GOPATH=/work/tmp/go GOPROXY=off GOTOOLCHAIN=local GOFLAGS=-mod=mod GOTELEMETRY=off && ` +
			`go vet ./... && go test ./... && mkdir -p /work/out/bin && go build -trimpath -o /work/out/bin/ ./...`
	case "rust":
		script = `export CARGO_HOME=/work/tmp/cargo CARGO_TARGET_DIR=/work/tmp/target && cargo test --offline --release && cargo build --offline --release && ` +
			`mkdir -p /work/out/bin && find /work/tmp/target/release -maxdepth 1 -type f -perm -u+x -exec cp {} /work/out/bin/ \;`
	case "c-cpp":
		script = `[ -f CMakeLists.txt ] || { echo "the c-cpp profile builds CMake projects; no CMakeLists.txt in $PWD" >&2; exit 2; } && ` +
			`cmake -S . -B /work/tmp/build -DCMAKE_BUILD_TYPE=Release && cmake --build /work/tmp/build -j2 && (cd /work/tmp/build && ctest --output-on-failure) && ` +
			`cmake --install /work/tmp/build --prefix /work/out && if [ -z "$(ls -A /work/out 2>/dev/null)" ]; then mkdir -p /work/out/bin && ` +
			`find /work/tmp/build -maxdepth 1 -type f -perm -u+x -exec cp {} /work/out/bin/ \; ; fi`
	case "java":
		script = `src=src/main/java; [ -d "$src" ] || src=.; find "$src" -name '*.java' > /work/tmp/sources && [ -s /work/tmp/sources ] || { echo "no .java files" >&2; exit 2; }; ` +
			`javac -encoding UTF-8 -d /work/tmp/classes @/work/tmp/sources && mkdir -p /work/out && ` +
			`jar --create --file /work/out/app.jar -C /work/tmp/classes . && ` +
			`if [ -d src/test/java ]; then find src/test/java -name '*.java' > /work/tmp/tests && javac -encoding UTF-8 -cp /work/tmp/classes -d /work/tmp/test-classes @/work/tmp/tests && ` +
			`for t in $(cd /work/tmp/test-classes && find . -name '*Test.class' | sed 's|^./||; s|\.class$||; s|/|.|g'); do java -ea -cp /work/tmp/classes:/work/tmp/test-classes "$t" || exit 1; done; fi`
	case "dotnet":
		// NuGet sources are cleared: restore uses the SDK's own packs and, when present, a
		// vendored local feed in ./packages.
		script = `export HOME=/work/tmp DOTNET_CLI_HOME=/work/tmp NUGET_PACKAGES=/work/tmp/nuget && ` +
			`{ printf '<configuration><packageSources><clear />'; [ -d packages ] && printf '<add key="vendored" value="%s/packages" />' "$PWD"; ` +
			`printf '</packageSources></configuration>'; } > /work/tmp/nuget.config && ` +
			`if find . -name '*Tests.csproj' | grep -q .; then dotnet test -c Release --configfile /work/tmp/nuget.config; fi && ` +
			`dotnet publish -c Release --configfile /work/tmp/nuget.config -o /work/out/bin`
	case "python":
		script = `export HOME=/work/tmp PYTHONPYCACHEPREFIX=/work/tmp/pycache && python3 -m compileall -q . && ` +
			`if [ -d tests ] || ls test_*.py >/dev/null 2>&1; then python3 -m pytest -q -p no:cacheprovider; fi && ` +
			`if [ -f pyproject.toml ] || [ -f setup.py ]; then python3 -m pip wheel --no-deps --no-build-isolation --no-index -w /work/out . ; ` +
			`else mkdir -p /work/out && tar -czf /work/out/source.tar.gz --exclude=__pycache__ .; fi`
	case "node":
		script = `export HOME=/work/tmp npm_config_cache=/work/tmp/npm npm_config_offline=true npm_config_update_notifier=false && ` +
			`if [ -f tsconfig.json ]; then tsc -p . ; fi && npm test --if-present && mkdir -p /work/out && npm pack --pack-destination /work/out`
	default:
		return nil
	}
	// /tmp is a small noexec tmpfs, so compilers, test binaries and caches use /work/tmp.
	return []string{"sh", "-c", `mkdir -p /work/tmp && export TMPDIR=/work/tmp && cd "$1" && ` + script, "sh", p}
}

// DocCommand returns the fixed command a tool runs in the sandbox. The path is passed as an
// argument, never interpolated into a shell script.
func DocCommand(tool, p string) []string {
	switch tool {
	case "sphinx":
		return []string{"sphinx-build", "-b", "html", "-q", "-E", p, "/work/out/html"}
	case "mkdocs":
		return []string{"mkdocs", "build", "-q", "-f", strings.TrimSuffix(p, "/") + "/mkdocs.yml", "-d", "/work/out/html"}
	case "doxygen":
		return []string{"sh", "-c", `cd "$1" && { if [ -f Doxyfile ]; then cat Doxyfile; else printf 'INPUT=.\nRECURSIVE=YES\nEXTRACT_ALL=YES\n'; fi; ` +
			`printf 'OUTPUT_DIRECTORY=/work/out\nHTML_OUTPUT=html\nGENERATE_LATEX=NO\nHAVE_DOT=YES\nDOT_PATH=/usr/bin\nQUIET=YES\nWARN_LOGFILE=/work/out/doxygen-warnings.log\n'; } | doxygen -`, "sh", p}
	case "c4":
		return []string{"sh", "-c", `structurizr export -w "$1/workspace.dsl" -f dot -o /tmp/c4 && mkdir -p /work/out/html && n=0 && for f in /tmp/c4/*.dot; do ` +
			`dot -Tsvg "$f" -o "/work/out/html/$(basename "${f%.dot}").svg" || exit 1; n=$((n+1)); done; [ "$n" -gt 0 ] || { echo "the workspace has no views" >&2; exit 1; }`, "sh", p}
	case "graphviz":
		return []string{"sh", "-c", `cd "$1" && n=0 && for f in $(find . -name '*.dot' -o -name '*.gv'); do ` +
			`mkdir -p "/work/out/html/$(dirname "$f")" && dot -Tsvg "$f" -o "/work/out/html/${f%.*}.svg" || exit 1; n=$((n+1)); done; ` +
			`[ "$n" -gt 0 ] || { echo "no .dot or .gv files under $1" >&2; exit 1; }`, "sh", p}
	}
	return nil
}

// KindSecretReissue re-issues one connection's credential at its issuer (CAP-MIG-030). The worker
// authenticates with the current credential and receives the new one from the credential broker
// (role "reissue"); neither ever appears in the job input or result.
const KindSecretReissue = "secret.reissue"

// SecretReissueInput is the input of secret.reissue.
type SecretReissueInput struct {
	ItemID     string        `json:"item_id"`
	Connection ConnectionRef `json:"connection"`
}

// Evidence vault (CAP-XPR-008): copies of evidence bundles in a customer-controlled object store.
const (
	KindEvidenceVaultCopy   = "evidence.vault_copy"
	KindEvidenceVaultVerify = "evidence.vault_verify"
)

// EvidenceVaultInput is the input of evidence.vault_copy and evidence.vault_verify.
type EvidenceVaultInput struct {
	CopyID     string              `json:"copy_id"`
	Connection ConnectionRef       `json:"connection"`
	Path       string              `json:"path"`
	Lock       provider.ObjectLock `json:"lock"`
	SHA256     string              `json:"sha256"`               // of the evidence blob
	VersionID  string              `json:"version_id,omitempty"` // verify only
}

// EvidenceVaultResult is the result of both kinds.
type EvidenceVaultResult struct {
	Object         provider.ImmutableObject `json:"object"`
	Bytes          int64                    `json:"bytes"`
	ReadBackSHA256 string                   `json:"read_back_sha256"`
}

// Repository initialization (CAP-S2P-006, CAP-S2P-011).
const KindRepoInit = "git.init_repository"

// RepoInitInput is the input of git.init_repository: the generated files to commit.
type RepoInitInput struct {
	InitID     string            `json:"init_id"`
	Connection ConnectionRef     `json:"connection"`
	Repository string            `json:"repository"`
	Branch     string            `json:"branch"`
	Message    string            `json:"message"`
	Files      map[string]string `json:"files"`
}

// RepoInitResult reports the pushed commit.
type RepoInitResult struct {
	Commit string `json:"commit"`
	Files  int    `json:"files"`
}

// DatasetInput is the input of dataset.snapshot (CAP-AIC-010).
type DatasetInput struct {
	DatasetID  string        `json:"dataset_id"`
	VersionID  string        `json:"version_id"`
	Connection ConnectionRef `json:"connection"`
	Kind       string        `json:"kind"` // table | files
	Database   string        `json:"database,omitempty"`
	Schema     string        `json:"schema,omitempty"`
	Table      string        `json:"table,omitempty"`
	Path       string        `json:"path,omitempty"`
	MaxFiles   int           `json:"max_files,omitempty"`
}

// WorkImportInput is the input of work.import (CAP-MIG-031).
type WorkImportInput struct {
	ImportID   string              `json:"import_id"`
	Connection ConnectionRef       `json:"connection"`
	Repository string              `json:"repository"`
	Limits     provider.WorkLimits `json:"limits"`
}

// ZoneExportInput is the input of dns.zone_export (CAP-MIG-033).
type ZoneExportInput struct {
	MigrationID string        `json:"migration_id"`
	Connection  ConnectionRef `json:"connection"`
	Zone        string        `json:"zone"`
}

// CoexistInput is the input of migration.coexist (CAP-MIG-018). Action is assess, start,
// status, cutover or rollback.
type CoexistInput struct {
	CoexistenceID string                  `json:"coexistence_id"`
	Action        string                  `json:"action"`
	Source        ConnectionRef           `json:"connection"` // the broker's default role
	Target        ConnectionRef           `json:"target"`
	Request       provider.CoexistRequest `json:"request"`
}

// CoexistResult is the result of migration.coexist.
type CoexistResult struct {
	Assessment *provider.CoexistAssessment `json:"assessment,omitempty"`
	Status     *provider.CoexistStatus     `json:"status,omitempty"`
}

// DataModelInput is the input of product.data_model (CAP-S2P-008): the product's tables, as a
// schema snapshot derived from its data model, are created in Schema on the connection.
type DataModelInput struct {
	ModelID    string                  `json:"model_id"`
	Connection ConnectionRef           `json:"connection"`
	Schema     string                  `json:"schema"`
	Model      provider.SchemaSnapshot `json:"model"`
}

// DataModelResult is the result of product.data_model: what was created, then what the
// database reports for the schema afterwards.
type DataModelResult struct {
	Provision *provider.ProvisionResult `json:"provision"`
	Observed  *provider.SchemaSnapshot  `json:"observed"`
}

// PipelineExportInput is the input of ci.pipeline_export (CAP-MIG-027).
type PipelineExportInput struct {
	MigrationID string        `json:"migration_id"`
	Connection  ConnectionRef `json:"connection"`
	Job         string        `json:"job"`
}

// KindTraining runs model training code from a repository in the build sandbox and records
// the run in an experiment tracker (CAP-AIC-011, CAP-AIC-012). The sandbox has no network and
// no credentials; only the worker talks to the tracker.
const KindTraining = "ml.train"

// TrainingGate is a bound on one metric that a run must meet before its model is registered.
type TrainingGate struct {
	Metric string   `json:"metric"`
	Min    *float64 `json:"min,omitempty"`
	Max    *float64 `json:"max,omitempty"`
}

// TrainingInput is the input of ml.train.
type TrainingInput struct {
	TrainingID    string            `json:"training_id"`
	Name          string            `json:"name"`
	Git           ConnectionRef     `json:"connection"`
	Repository    string            `json:"repository"`
	Ref           string            `json:"ref"`
	Path          string            `json:"path"`
	Builder       ConnectionRef     `json:"builder"`
	Image         string            `json:"image"`
	Command       []string          `json:"command"`
	Params        map[string]string `json:"params"`
	TimeoutS      int               `json:"timeout_s"`
	MemoryMB      int               `json:"memory_mb"`
	CPUs          float64           `json:"cpus"`
	Tracker       ConnectionRef     `json:"tracker"`
	Experiment    string            `json:"experiment"`
	RegisterModel string            `json:"register_model,omitempty"`
	Gate          *TrainingGate     `json:"gate,omitempty"`
}

// TrainingGateResult is how the gate was decided.
type TrainingGateResult struct {
	Passed bool     `json:"passed"`
	Value  *float64 `json:"value,omitempty"`
	Reason string   `json:"reason"`
}

// TrainingResult is the result of ml.train.
type TrainingResult struct {
	Commit       string              `json:"commit"`
	ExitCode     int                 `json:"exit_code"`
	TimedOut     bool                `json:"timed_out"`
	OOMKilled    bool                `json:"oom_killed"`
	Log          string              `json:"log"`
	ImageDigest  string              `json:"image_digest"`
	DurationMS   int64               `json:"duration_ms"`
	Sandbox      map[string]any      `json:"sandbox"`
	Metrics      map[string]float64  `json:"metrics"`
	OutputError  string              `json:"output_error,omitempty"`
	ModelFiles   int                 `json:"model_files"`
	ModelBytes   int64               `json:"model_bytes"`
	Gate         *TrainingGateResult `json:"gate,omitempty"`
	ExperimentID string              `json:"experiment_id,omitempty"`
	TrackerRunID string              `json:"tracker_run_id,omitempty"`
	ArtifactURI  string              `json:"artifact_uri,omitempty"`
	ModelVersion string              `json:"model_version,omitempty"`
	VersionState string              `json:"version_status,omitempty"`
}

// MaxTrainingOutputBytes bounds what a training run may hand back (metrics and model files).
const MaxTrainingOutputBytes = 256 << 20

// EvaluateGate decides a gate over a run's metrics.
func EvaluateGate(g *TrainingGate, metrics map[string]float64) *TrainingGateResult {
	if g == nil {
		return &TrainingGateResult{Passed: true, Reason: "no gate"}
	}
	v, ok := metrics[g.Metric]
	if !ok {
		return &TrainingGateResult{Reason: "the run reported no " + g.Metric + " metric"}
	}
	r := &TrainingGateResult{Value: &v, Passed: true, Reason: fmt.Sprintf("%s = %g is within the gate", g.Metric, v)}
	if g.Min != nil && v < *g.Min {
		r.Passed, r.Reason = false, fmt.Sprintf("%s = %g is below the minimum %g", g.Metric, v, *g.Min)
	}
	if g.Max != nil && v > *g.Max {
		r.Passed, r.Reason = false, fmt.Sprintf("%s = %g is above the maximum %g", g.Metric, v, *g.Max)
	}
	return r
}
