package provider

import (
	"context"
	"encoding/json"
)

// DataExplorer is implemented by providers whose systems can be browsed and queried
// (CAP-DAT-*). Reads run in read-only transactions; writes only when the request says so.
type DataExplorer interface {
	DataSchema(ctx context.Context, c Connection, req SchemaRequest) (*DataSchema, error)
	DataQuery(ctx context.Context, c Connection, req QueryRequest) (*QueryResult, error)
	DataHealth(ctx context.Context, c Connection, database string) (*DataHealth, error)
}

// SchemaRequest selects what to introspect. An empty Schema means every user schema.
type SchemaRequest struct {
	Database string `json:"database"`
	Schema   string `json:"schema,omitempty"`
}

// DataSchema is a structural snapshot of one database.
type DataSchema struct {
	Database      string       `json:"database"`
	ServerVersion string       `json:"server_version"`
	Schemas       []SchemaInfo `json:"schemas"`
	Truncated     bool         `json:"truncated"`
}

// SchemaInfo is one schema's tables and views.
type SchemaInfo struct {
	Name   string      `json:"name"`
	Tables []TableInfo `json:"tables"`
}

// TableInfo describes a table, view or materialized view.
type TableInfo struct {
	Name        string       `json:"name"`
	Kind        string       `json:"kind"` // table | view | materialized_view | foreign_table | partitioned_table
	RowEstimate int64        `json:"row_estimate"`
	SizeBytes   int64        `json:"size_bytes"`
	PrimaryKey  []string     `json:"primary_key"`
	Columns     []ColumnInfo `json:"columns"`
	Indexes     []IndexInfo  `json:"indexes"`
	ForeignKeys []ForeignKey `json:"foreign_keys"`
	Comment     string       `json:"comment,omitempty"`
}

// ColumnInfo describes a column.
type ColumnInfo struct {
	Name     string  `json:"name"`
	Type     string  `json:"type"`
	Nullable bool    `json:"nullable"`
	Default  *string `json:"default,omitempty"`
}

// IndexInfo describes an index.
type IndexInfo struct {
	Name       string `json:"name"`
	Definition string `json:"definition"`
	Unique     bool   `json:"unique"`
}

// ForeignKey is a reference to another table.
type ForeignKey struct {
	Name       string   `json:"name"`
	Columns    []string `json:"columns"`
	References string   `json:"references"` // schema.table(cols)
}

// MaskColumn names a source column whose values must not leave the execution plane.
type MaskColumn struct {
	Schema string `json:"schema"`
	Table  string `json:"table"`
	Column string `json:"column"`
}

// QueryRequest is one statement to run.
type QueryRequest struct {
	Database       string       `json:"database"`
	SQL            string       `json:"sql"`
	Write          bool         `json:"write"`
	MaxRows        int          `json:"max_rows"`
	TimeoutSeconds int          `json:"timeout_seconds"`
	Explain        bool         `json:"explain"`
	Analyze        bool         `json:"analyze"` // EXPLAIN ANALYZE; only honoured for reads
	Mask           []MaskColumn `json:"mask,omitempty"`
	// MaskComputed masks every result column that does not come straight from a table
	// column (expressions, casts, aggregates), so a masked value cannot be read back
	// through `email || ''` and similar.
	MaskComputed bool `json:"mask_computed,omitempty"`
}

// QueryColumn is a result column, with its source table column when it comes straight from one.
type QueryColumn struct {
	Name   string `json:"name"`
	Type   string `json:"type"`
	Source string `json:"source,omitempty"` // schema.table.column
	Masked bool   `json:"masked,omitempty"`
}

// QueryResult carries rows as text (NULL is null), as PostgreSQL renders them.
type QueryResult struct {
	Columns    []QueryColumn   `json:"columns"`
	Rows       [][]*string     `json:"rows"`
	RowCount   int64           `json:"row_count"`
	Truncated  bool            `json:"truncated"`
	CommandTag string          `json:"command_tag"`
	DurationMS float64         `json:"duration_ms"`
	Plan       json.RawMessage `json:"plan,omitempty"`
}

// DataHealth is a database server's replication and load picture.
type DataHealth struct {
	ServerVersion  string        `json:"server_version"`
	InRecovery     bool          `json:"in_recovery"`
	ReceiverLagSec *float64      `json:"receiver_lag_seconds,omitempty"`
	Replicas       []Replica     `json:"replicas"`
	Slots          []ReplSlot    `json:"slots"`
	Connections    int           `json:"connections"`
	MaxConnections int           `json:"max_connections"`
	Databases      []DBSize      `json:"databases"`
	LongRunning    []LongRunning `json:"long_running"`
	Findings       []string      `json:"findings"`
}

// Replica is a connected standby or logical subscriber.
type Replica struct {
	Application string   `json:"application"`
	ClientAddr  string   `json:"client_addr"`
	State       string   `json:"state"`
	SyncState   string   `json:"sync_state"`
	LagBytes    int64    `json:"lag_bytes"`
	ReplayLag   *float64 `json:"replay_lag_seconds,omitempty"`
}

// ReplSlot is a replication slot.
type ReplSlot struct {
	Name          string `json:"name"`
	Type          string `json:"type"`
	Active        bool   `json:"active"`
	RetainedBytes int64  `json:"retained_bytes"`
}

// DBSize is a database and its size.
type DBSize struct {
	Name      string `json:"name"`
	SizeBytes int64  `json:"size_bytes"`
}

// LongRunning is a session running longer than a minute (no query text is returned).
type LongRunning struct {
	PID      int     `json:"pid"`
	User     string  `json:"user"`
	App      string  `json:"application"`
	State    string  `json:"state"`
	Seconds  float64 `json:"seconds"`
	WaitType string  `json:"wait_event_type,omitempty"`
}
