package provider

import (
	"context"
	"io"
	"time"
)

// Backup consistency labels (CAP-BDR-005).
const (
	ConsistencyApplication = "application_consistent" // one transactional snapshot of the whole backup set
	ConsistencyCrash       = "crash_consistent"       // point-in-time copy without transactional guarantees
)

// BackupFormatVersion is the artifact format written by providers today.
const BackupFormatVersion = 1

// BackupRequest selects what to back up.
type BackupRequest struct {
	Schemas []string `json:"schemas"`
}

// TableManifest describes one table in a backup, with a checksum of its canonical data.
type TableManifest struct {
	Schema  string   `json:"schema"`
	Name    string   `json:"name"`
	Rows    int64    `json:"rows"`
	SHA256  string   `json:"sha256"`
	Columns []string `json:"columns"`
}

// BackupDependencies lists what a restore target must provide.
type BackupDependencies struct {
	Extensions       []string `json:"extensions"`
	ExternalSchemas  []string `json:"external_schemas"` // referenced by foreign keys, views or defaults but not included
	MinServerVersion string   `json:"min_server_version"`
}

// BackupManifest is the versioned manifest stored with every backup (CAP-BDR-009).
type BackupManifest struct {
	FormatVersion   int                `json:"format_version"`
	Engine          string             `json:"engine"`
	ServerVersion   string             `json:"server_version"`
	Database        string             `json:"database"`
	Consistency     string             `json:"consistency"`
	ConsistencyNote string             `json:"consistency_note"`
	SnapshotAt      time.Time          `json:"snapshot_at"`
	Schemas         []string           `json:"schemas"`
	Tables          []TableManifest    `json:"tables"`
	Objects         map[string]int     `json:"objects"` // sequences, views, indexes, constraints, enums
	Dependencies    BackupDependencies `json:"dependencies"`
	Limitations     []string           `json:"limitations"`
}

// RestoreRequest maps backed-up schemas to the (new) schemas they are restored into.
type RestoreRequest struct {
	Schemas map[string]string `json:"schemas"`
}

// RestoreResult reports what was restored, re-read from the target after loading.
type RestoreResult struct {
	Tables   []TableManifest `json:"tables"`
	Duration time.Duration   `json:"duration_ns"`
}

// Backuper is implemented by providers that take database-aware backups (CAP-BDR-006).
// Backups are logical, written to w as a self-describing archive; restores never write
// into an existing schema.
type Backuper interface {
	Backup(ctx context.Context, c Connection, req BackupRequest, w io.Writer) (*BackupManifest, error)
	Restore(ctx context.Context, c Connection, req RestoreRequest, r io.Reader) (*RestoreResult, error)
	// DropScratch removes a restore-test schema; implementations refuse other names.
	DropScratch(ctx context.Context, c Connection, schema string) error
}

// BackupMethodFiles is the BackupSupport.Method of file and object stores: a backup scope is
// a directory (or bucket/prefix) instead of a schema, and every file is a manifest entry
// (TableManifest.Schema = scope, Name = relative path, Rows = bytes) (CAP-BDR-007).
const BackupMethodFiles = "files"

// ScratchPrefix marks schemas created by automated restore tests.
const ScratchPrefix = "aeth_rt_"

// BackupSupport documents a provider's backup coverage and limitations (CAP-BDR-016).
type BackupSupport struct {
	Support     Support  `json:"support"`
	Method      string   `json:"method"`
	Consistency string   `json:"consistency"`
	Scope       string   `json:"scope"`
	Encryption  string   `json:"encryption"`
	Limitations []string `json:"limitations"`
	Docs        string   `json:"docs"`
}
