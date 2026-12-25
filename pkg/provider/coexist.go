package provider

import "context"

// Coexistence keeps a target database in step with a source while both run, so a migration
// can run in parallel and cut over late or roll back (CAP-MIG-018).

// CoexistRequest names one coexistence. ID is stable for its lifetime: providers derive the
// names of everything they create from it.
type CoexistRequest struct {
	ID             string   `json:"id"`
	SourceDatabase string   `json:"source_database"`
	TargetDatabase string   `json:"target_database"`
	Tables         []string `json:"tables"` // schema.table
	// SourceAddress is host:port of the source as the target server reaches it, when that
	// differs from the source connection's own address.
	SourceAddress string `json:"source_address,omitempty"`
}

// CoexistTable is one table's assessment or state.
type CoexistTable struct {
	Name       string `json:"name"`
	Key        string `json:"key,omitempty"`   // primary key, replica identity full, or empty
	State      string `json:"state,omitempty"` // initializing | copying | synchronized | ready
	SourceRows *int64 `json:"source_rows,omitempty"`
	TargetRows *int64 `json:"target_rows,omitempty"`
	Match      *bool  `json:"match,omitempty"`
}

// CoexistAssessment says whether coexistence is technically safe, and why not.
type CoexistAssessment struct {
	Safe      bool           `json:"safe"`
	Blockers  []string       `json:"blockers"`
	Warnings  []string       `json:"warnings"`
	Tables    []CoexistTable `json:"tables"`
	Sequences []string       `json:"sequences"` // synchronized at cutover, not continuously
}

// CoexistStatus is the replication state.
type CoexistStatus struct {
	State      string         `json:"state"` // replicating | stopped
	LagBytes   *int64         `json:"lag_bytes,omitempty"`
	SourceLSN  string         `json:"source_lsn,omitempty"`
	ConfirmLSN string         `json:"confirmed_lsn,omitempty"`
	Tables     []CoexistTable `json:"tables"`
	InSync     bool           `json:"in_sync"` // every table ready, no lag, row counts equal
	Notes      []string       `json:"notes,omitempty"`
}

// Coexister is implemented by providers that can keep two databases in step.
type Coexister interface {
	CoexistAssess(ctx context.Context, src, dst Connection, req CoexistRequest) (*CoexistAssessment, error)
	CoexistStart(ctx context.Context, src, dst Connection, req CoexistRequest) (*CoexistStatus, error)
	CoexistStatus(ctx context.Context, src, dst Connection, req CoexistRequest) (*CoexistStatus, error)
	// CoexistStop ends replication. With cutover, it first requires the target in sync and
	// carries sequence positions over; either way it removes what CoexistStart created.
	CoexistStop(ctx context.Context, src, dst Connection, req CoexistRequest, cutover bool) (*CoexistStatus, error)
}
