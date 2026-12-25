package provider

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Data migration contract (CAP-MIG-*, CAP-DAT-007). Providers that implement Migrator can
// be the source and target of table-data migrations. The control plane plans; the provider
// reads, transforms, writes and checksums one deterministic key range at a time.

// ColumnShape describes one column.
type ColumnShape struct {
	Name      string `json:"name"`
	Type      string `json:"type"`
	Nullable  bool   `json:"nullable"`
	Default   string `json:"default,omitempty"`
	Generated bool   `json:"generated,omitempty"`
	Identity  string `json:"identity,omitempty"` // "", "always" or "by_default"
}

// ForeignKeyShape describes a foreign key.
type ForeignKeyShape struct {
	Name       string   `json:"name"`
	Columns    []string `json:"columns"`
	RefTable   string   `json:"ref_table"` // schema.table
	RefColumns []string `json:"ref_columns,omitempty"`
}

// TableShape describes one table.
type TableShape struct {
	Name        string            `json:"name"`
	Columns     []ColumnShape     `json:"columns"`
	PrimaryKey  []string          `json:"primary_key"`
	RowEstimate int64             `json:"row_estimate"`
	Rows        int64             `json:"rows"` // exact count (bounded by the snapshot timeout)
	SizeBytes   int64             `json:"size_bytes"`
	ForeignKeys []ForeignKeyShape `json:"foreign_keys"`
	Indexes     []string          `json:"indexes"`
	Checks      []string          `json:"checks"`
	Triggers    int               `json:"triggers"`
}

// Column returns a column by name.
func (t TableShape) Column(name string) (ColumnShape, bool) {
	for _, c := range t.Columns {
		if c.Name == name {
			return c, true
		}
	}
	return ColumnShape{}, false
}

// SchemaSnapshot is the structure of one schema at a point in time.
type SchemaSnapshot struct {
	Schema        string `json:"schema"`
	Exists        bool   `json:"exists"`
	ServerVersion string `json:"server_version"`
	// VersionNum is the numeric server version (for example 170002); 0 when unknown.
	VersionNum int `json:"server_version_num,omitempty"`
	// Encoding, Collation and CType describe the database; LocaleProvider is libc, icu or builtin.
	Encoding       string `json:"encoding,omitempty"`
	Collation      string `json:"collation,omitempty"`
	CType          string `json:"ctype,omitempty"`
	LocaleProvider string `json:"locale_provider,omitempty"`
	// AvailableExtensions are the extensions the server can install.
	AvailableExtensions []string     `json:"available_extensions,omitempty"`
	Tables              []TableShape `json:"tables"`
	Extensions          []string     `json:"extensions"`
	Unsupported         []string     `json:"unsupported"` // objects present but not migratable
	// Transport is the encryption of the connection the snapshot was taken over, as the server
	// reports it (nil when the provider cannot tell).
	Transport *Transport `json:"transport,omitempty"`
	// Engine names the database engine ("postgresql", "mysql"). A RowSource reports its
	// column types already translated to the sink's (PostgreSQL) types.
	Engine string `json:"engine,omitempty"`
	// Translations lists source columns whose type changed meaning in translation.
	Translations []string `json:"translations,omitempty"`
}

// Table returns a table by name.
func (s SchemaSnapshot) Table(name string) (TableShape, bool) {
	for _, t := range s.Tables {
		if t.Name == name {
			return t, true
		}
	}
	return TableShape{}, false
}

// ColumnMap maps one source column (or constant) to a target column with a transform.
type ColumnMap struct {
	Source    string `json:"source,omitempty"`
	Target    string `json:"target"`
	Transform string `json:"transform,omitempty"`
}

// RangeRequest asks for the key bounds of a table.
type RangeRequest struct {
	Table string `json:"table"`
	Key   string `json:"key,omitempty"` // integer single-column key; empty means unchunked
}

// TableRange is the key bounds and exact row count of a table.
type TableRange struct {
	Table string `json:"table"`
	Key   string `json:"key,omitempty"`
	Min   *int64 `json:"min,omitempty"`
	Max   *int64 `json:"max,omitempty"`
	Rows  int64  `json:"rows"`
}

// ChunkRequest copies one key range [Lo, Hi) of a table. Nil bounds copy the whole table.
type ChunkRequest struct {
	SourceSchema  string      `json:"source_schema"`
	SourceTable   string      `json:"source_table"`
	TargetSchema  string      `json:"target_schema"`
	TargetTable   string      `json:"target_table"`
	Key           string      `json:"key,omitempty"`
	TargetKey     string      `json:"target_key,omitempty"`
	Lo            *int64      `json:"lo,omitempty"`
	Hi            *int64      `json:"hi,omitempty"`
	Columns       []ColumnMap `json:"columns"`
	DryRun        bool        `json:"dry_run,omitempty"` // write in a transaction that is rolled back
	Limit         int         `json:"limit,omitempty"`   // sample size; 0 = whole range
	RowsPerSecond int         `json:"rows_per_second,omitempty"`
}

// RejectedRow is a source row the target refused.
type RejectedRow struct {
	Key    string `json:"key"`
	Reason string `json:"reason"`
	Row    string `json:"row"` // transformed row in COPY text form, truncated
}

// ChunkResult reports one chunk. AcceptedSHA covers the transformed rows that were written;
// TargetSHA is re-read from the target range afterwards and must equal it.
type ChunkResult struct {
	Rows        int64         `json:"rows"`
	Rejected    int64         `json:"rejected"`
	Rejects     []RejectedRow `json:"rejects"`
	SourceSHA   string        `json:"source_sha256"`
	AcceptedSHA string        `json:"accepted_sha256"`
	TargetSHA   string        `json:"target_sha256"`
	SourceMS    int64         `json:"source_ms"`
	TargetMS    int64         `json:"target_ms"`
	ThrottledMS int64         `json:"throttled_ms"`
	DryRun      bool          `json:"dry_run"`
}

// ValidateTable asks for validation of one migrated table.
type ValidateTable struct {
	SourceSchema string      `json:"source_schema"`
	SourceTable  string      `json:"source_table"`
	TargetSchema string      `json:"target_schema"`
	TargetTable  string      `json:"target_table"`
	Key          string      `json:"key,omitempty"`
	TargetKey    string      `json:"target_key,omitempty"`
	Columns      []ColumnMap `json:"columns"`
	Sample       int         `json:"sample"`
	Rejected     []string    `json:"rejected_keys,omitempty"` // keys known to be in the dead-letter store
}

// AggregateCheck compares one aggregate across source and target.
type AggregateCheck struct {
	Column string `json:"column"`
	Fn     string `json:"fn"`
	Source string `json:"source"`
	Target string `json:"target"`
	Match  bool   `json:"match"`
}

// TableValidation is the validation of one table (CAP-MIG-012).
type TableValidation struct {
	Table            string           `json:"table"`
	SourceRows       int64            `json:"source_rows"`
	TargetRows       int64            `json:"target_rows"`
	ExpectedRows     int64            `json:"expected_rows"` // source minus known rejects
	Aggregates       []AggregateCheck `json:"aggregates"`
	Sampled          int              `json:"sampled"`
	SampleMismatches []string         `json:"sample_mismatches"`
	OK               bool             `json:"ok"`
	Notes            []string         `json:"notes"`
}

// RowRead asks a RowSource for one range of a table, in key order.
type RowRead struct {
	Schema  string   `json:"schema"`
	Table   string   `json:"table"`
	Columns []string `json:"columns"`
	Key     string   `json:"key,omitempty"`
	Lo      *int64   `json:"lo,omitempty"`
	Hi      *int64   `json:"hi,omitempty"`
	Limit   int      `json:"limit,omitempty"`
}

// RowBatch is rows from another engine as PostgreSQL COPY text (tab-separated, \N for
// NULL), with the translated type of each column.
type RowBatch struct {
	Columns []string `json:"columns"`
	Types   []string `json:"types"`
	Copy    []byte   `json:"-"`
	Rows    int64    `json:"rows"`
}

// RowSource is implemented by providers whose tables can be migrated into another engine
// (CAP-MIG-020). The control plane never reads the rows; a worker hands them to a RowSink.
type RowSource interface {
	Snapshot(ctx context.Context, c Connection, schema string) (*SchemaSnapshot, error)
	Ranges(ctx context.Context, c Connection, schema string, tables []RangeRequest) ([]TableRange, error)
	ReadRows(ctx context.Context, c Connection, req RowRead) (*RowBatch, error)
}

// RowSink loads rows read from another engine: they are staged in a temporary table on the
// target, mapped with the same transforms as a same-engine migration, and checksummed.
type RowSink interface {
	CopyChunkFrom(ctx context.Context, dst Connection, req ChunkRequest, rows *RowBatch) (*ChunkResult, error)
	ValidateFrom(ctx context.Context, dst Connection, t ValidateTable, rows *RowBatch) (*TableValidation, error)
}

// Migrator is implemented by providers that migrate table data.
type Migrator interface {
	Snapshot(ctx context.Context, c Connection, schema string) (*SchemaSnapshot, error)
	Ranges(ctx context.Context, c Connection, schema string, tables []RangeRequest) ([]TableRange, error)
	CopyChunk(ctx context.Context, src, dst Connection, req ChunkRequest) (*ChunkResult, error)
	Validate(ctx context.Context, src, dst Connection, tables []ValidateTable) ([]TableValidation, error)
	// ClearRange deletes target rows in [lo, hi) (all rows when unbounded); used by rollback.
	ClearRange(ctx context.Context, dst Connection, schema, table, key string, lo, hi *int64) (int64, error)
}

// ProvisionResult reports what ProvisionSchema created.
type ProvisionResult struct {
	Schema        string   `json:"schema"`
	SchemaCreated bool     `json:"schema_created"`
	Created       []string `json:"created"` // tables
	Skipped       []string `json:"skipped"` // tables that already existed, left untouched
	ForeignKeys   int      `json:"foreign_keys"`
	Indexes       int      `json:"indexes"`
	Statements    []string `json:"statements"`
	Notes         []string `json:"notes"`
}

// SchemaProvisioner is implemented by migrators that can create a target schema from a
// source snapshot (CAP-MIG-021). It only creates missing objects: existing tables are never
// altered or dropped, and everything happens in one transaction.
type SchemaProvisioner interface {
	ProvisionSchema(ctx context.Context, dst Connection, schema string, src SchemaSnapshot, tables []string) (*ProvisionResult, error)
}

// Transforms are versioned with the mapping that uses them. Each has a fixed meaning.
var transformNames = []string{"identity", "lower", "upper", "trim", "null_if_empty", "hash", "cast", "constant", "coalesce"}

// CastTypes are the types a cast transform may target.
var CastTypes = []string{"text", "integer", "bigint", "numeric", "boolean", "date", "timestamptz", "uuid", "jsonb"}

var literalRe = regexp.MustCompile(`^[A-Za-z0-9 _.:@+-]{0,128}$`)

// ParseTransform validates a transform such as "lower", "cast:bigint" or "constant:EU".
func ParseTransform(t string) (name, arg string, err error) {
	if t == "" {
		return "identity", "", nil
	}
	name, arg, _ = strings.Cut(t, ":")
	if !slices.Contains(transformNames, name) {
		return "", "", fmt.Errorf("unknown transform %q (known: %s)", name, strings.Join(transformNames, ", "))
	}
	switch name {
	case "cast":
		if !slices.Contains(CastTypes, arg) {
			return "", "", fmt.Errorf("cast target must be one of %s", strings.Join(CastTypes, ", "))
		}
	case "constant", "coalesce":
		if !literalRe.MatchString(arg) {
			return "", "", fmt.Errorf("%s value may use letters, digits, space and _.:@+- (max 128)", name)
		}
	default:
		if arg != "" {
			return "", "", fmt.Errorf("transform %s takes no argument", name)
		}
	}
	return name, arg, nil
}

// MigrationModes are the consistency modes a migration can declare (CAP-MIG-013), with
// whether this release supports them and why not.
var MigrationModes = []struct {
	Mode      string  `json:"mode"`
	Support   Support `json:"support"`
	Guarantee string  `json:"guarantee"`
}{
	{"offline", Supported, "Source writes are stopped for the run. Each chunk is copied, checksummed and re-read from the target; validation re-reads the source and reports any drift as a failure."},
	{"snapshot", Unsupported, "A single source snapshot across parallel, resumable chunks needs a long-lived exported snapshot; not implemented."},
	{"full_load_cdc", Unsupported, "Change data capture after the full load needs logical decoding; not implemented."},
	{"replication", Unsupported, "Migration runs do not replicate. For PostgreSQL, run the target in parallel with the source by logical replication through coexistence (CAP-MIG-018), then cut over."},
	{"dual_write", Unsupported, "Application-supported dual read/write is coordinated by the application, not by AETHERION."},
}

// Transport describes encryption in transit of a database session, as measured on the server.
type Transport struct {
	Encrypted bool   `json:"encrypted"`
	Protocol  string `json:"protocol,omitempty"`
	Cipher    string `json:"cipher,omitempty"`
}
