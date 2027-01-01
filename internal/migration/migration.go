// Package migration plans and runs table-data migrations between database connections
// (CAP-MIG-001..008/010/012..017/019, CAP-DAT-007).
//
// The lifecycle is: create -> assess (snapshots of both schemas, compatibility and schema
// comparison) -> versioned mapping, reviewed by a second person -> waves with owners,
// windows and acceptance criteria -> dry runs and copy runs of deterministic, checksummed,
// resumable chunks -> validation and acceptance -> cutover approval -> optional rollback ->
// decommission approval. The control plane never touches either database itself.
package migration

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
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

// Error is a typed failure with an HTTP-like status.
type Error struct {
	Code    int
	Msg     string
	Details map[string]any
}

func (e *Error) Error() string { return e.Msg }

func bad(f string, a ...any) error      { return &Error{Code: 400, Msg: fmt.Sprintf(f, a...)} }
func conflict(f string, a ...any) error { return &Error{Code: 409, Msg: fmt.Sprintf(f, a...)} }
func forbidden(f string, a ...any) error {
	return &Error{Code: 403, Msg: fmt.Sprintf(f, a...)}
}

var (
	nameRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}$`)
	identRe  = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)
	intTypes = []string{"smallint", "integer", "bigint"}
)

// Service wires migrations.
type Service struct {
	DB        *db.DB
	Engine    *workflow.Engine
	Registry  *providers.Registry
	Evidence  *evidence.Service
	Discovery *discovery.Service
	Log       *slog.Logger
}

// Migration is one migration plan.
type Migration struct {
	ID                 string      `json:"id"`
	Name               string      `json:"name"`
	SourceConnectionID string      `json:"source_connection_id"`
	SourceConnection   string      `json:"source_connection"`
	TargetConnectionID string      `json:"target_connection_id"`
	TargetConnection   string      `json:"target_connection"`
	SourceSchema       string      `json:"source_schema"`
	TargetSchema       string      `json:"target_schema"`
	Mode               string      `json:"mode"`
	Status             string      `json:"status"`
	ChunkRows          int         `json:"chunk_rows"`
	MaxParallel        int         `json:"max_parallel"`
	RowsPerSecond      int         `json:"rows_per_second"`
	TargetChunkMS      int         `json:"target_chunk_ms"`
	Assessment         *Assessment `json:"assessment,omitempty"`
	AssessedAt         *time.Time  `json:"assessed_at,omitempty"`
	AssessError        *string     `json:"assess_error,omitempty"`
	OwnerID            *string     `json:"owner_id,omitempty"`
	CreatedBy          string      `json:"created_by"`
	CreatedAt          time.Time   `json:"created_at"`
	CutoverAt          *time.Time  `json:"cutover_at,omitempty"`
	RolledBackAt       *time.Time  `json:"rolled_back_at,omitempty"`
	DecommissionedAt   *time.Time  `json:"decommissioned_at,omitempty"`
	EvidenceID         *string     `json:"evidence_id,omitempty"`
	// Provision is the result of creating the target schema from the source (CAP-MIG-021).
	Provision      *provider.ProvisionResult `json:"provision,omitempty"`
	ProvisionError *string                   `json:"provision_error,omitempty"`
}

// CreateInput creates a migration.
type CreateInput struct {
	Name               string `json:"name"`
	SourceConnectionID string `json:"source_connection_id"`
	TargetConnectionID string `json:"target_connection_id"`
	SourceSchema       string `json:"source_schema"`
	TargetSchema       string `json:"target_schema"`
	Mode               string `json:"mode"`
	ChunkRows          int    `json:"chunk_rows"`
	MaxParallel        int    `json:"max_parallel"`
	RowsPerSecond      int    `json:"rows_per_second"`
	TargetChunkMS      int    `json:"target_chunk_ms"`
}

func kindOf(actor string) string {
	switch {
	case strings.HasPrefix(actor, "system"):
		return "system"
	case strings.HasPrefix(actor, "token:"):
		return "token"
	}
	return "user"
}

func or(v, d int) int {
	if v == 0 {
		return d
	}
	return v
}

func (s *Service) migratorConnection(ctx context.Context, tx pgx.Tx, id, role string) (*discovery.Connection, error) {
	if id == "" {
		return nil, bad("%s_connection_id required", role)
	}
	c, err := s.Discovery.Get(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if c.Status == "retired" {
		return nil, discovery.ErrRetired
	}
	p, ok := s.Registry.Get(c.Provider)
	if !ok {
		return nil, bad("provider %s is not installed", c.Provider)
	}
	_, mig := p.(provider.Migrator)
	_, rs := p.(provider.RowSource)
	if !mig && !(role == "source" && rs) {
		return nil, bad("provider %s does not support data migration", c.Provider)
	}
	return c, nil
}

// Create stores a migration in draft.
func (s *Service) Create(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, ownerID *string, in CreateInput) (*Migration, error) {
	if !nameRe.MatchString(in.Name) {
		return nil, bad("name must be 2-63 lowercase letters, digits or dashes")
	}
	for _, sc := range []string{in.SourceSchema, in.TargetSchema} {
		if !identRe.MatchString(sc) || strings.HasPrefix(sc, "pg_") || sc == "information_schema" {
			return nil, bad("invalid schema name %q", sc)
		}
	}
	src, err := s.migratorConnection(ctx, tx, in.SourceConnectionID, "source")
	if err != nil {
		return nil, err
	}
	dst, err := s.migratorConnection(ctx, tx, in.TargetConnectionID, "target")
	if err != nil {
		return nil, err
	}
	if src.Provider != dst.Provider {
		// Between engines (CAP-MIG-020) the source reads rows and the target stages them.
		sp, _ := s.Registry.Get(src.Provider)
		tp, _ := s.Registry.Get(dst.Provider)
		_, rs := sp.(provider.RowSource)
		_, sink := tp.(provider.RowSink)
		if !rs || !sink {
			return nil, bad("migrations from %s to %s are not supported: the source must read rows for another engine and the target must receive them", src.Provider, dst.Provider)
		}
	}
	if src.ID == dst.ID && in.SourceSchema == in.TargetSchema {
		return nil, bad("source and target are the same schema")
	}
	if in.Mode == "" {
		in.Mode = "offline"
	}
	supported := false
	for _, m := range provider.MigrationModes {
		if m.Mode == in.Mode {
			if m.Support != provider.Supported {
				return nil, bad("consistency mode %s is not supported: %s", m.Mode, m.Guarantee)
			}
			supported = true
		}
	}
	if !supported {
		return nil, bad("unknown consistency mode %q; see GET /migration-modes", in.Mode)
	}
	in.ChunkRows, in.MaxParallel, in.TargetChunkMS = or(in.ChunkRows, 10000), or(in.MaxParallel, 4), or(in.TargetChunkMS, 5000)
	if in.ChunkRows < 10 || in.ChunkRows > 1_000_000 || in.MaxParallel < 1 || in.MaxParallel > 32 || in.RowsPerSecond < 0 || in.TargetChunkMS < 1 {
		return nil, bad("chunk_rows 10-1000000, max_parallel 1-32, rows_per_second >= 0, target_chunk_ms > 0")
	}
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO migrations(id,tenant_id,cell_id,name,source_connection_id,target_connection_id,source_schema,target_schema,mode,status,
		chunk_rows,max_parallel,rows_per_second,target_chunk_ms,owner_id,created_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,'draft',$10,$11,$12,$13,$14,$15)`,
		id, tenantID, cellID, in.Name, src.ID, dst.ID, in.SourceSchema, in.TargetSchema, in.Mode, in.ChunkRows, in.MaxParallel, in.RowsPerSecond, in.TargetChunkMS, ownerID, actor); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "migration.created", id, map[string]any{"name": in.Name, "source": src.ID + "/" + in.SourceSchema,
		"target": dst.ID + "/" + in.TargetSchema, "mode": in.Mode}); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, id)
}

func (s *Service) audit(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, action, id string, payload map[string]any) error {
	_, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: kindOf(actor), Action: action, Target: "migration:" + id,
		Outcome: "success", Payload: payload})
	return err
}

const migCols = `m.id,m.name,m.source_connection_id,sc.name,m.target_connection_id,tc.name,m.source_schema,m.target_schema,m.mode,m.status,m.chunk_rows,
	m.max_parallel,m.rows_per_second,m.target_chunk_ms,m.assessment,m.assessed_at,m.assess_error,m.owner_id::text,m.created_by,m.created_at,m.cutover_at,
	m.rolled_back_at,m.decommissioned_at,m.evidence_id::text,m.provision,m.provision_error`
const migFrom = ` FROM migrations m JOIN connections sc ON sc.id=m.source_connection_id JOIN connections tc ON tc.id=m.target_connection_id`

func scanMig(r pgx.Row) (*Migration, error) {
	m := &Migration{}
	var assess, prov []byte
	err := r.Scan(&m.ID, &m.Name, &m.SourceConnectionID, &m.SourceConnection, &m.TargetConnectionID, &m.TargetConnection, &m.SourceSchema, &m.TargetSchema,
		&m.Mode, &m.Status, &m.ChunkRows, &m.MaxParallel, &m.RowsPerSecond, &m.TargetChunkMS, &assess, &m.AssessedAt, &m.AssessError, &m.OwnerID,
		&m.CreatedBy, &m.CreatedAt, &m.CutoverAt, &m.RolledBackAt, &m.DecommissionedAt, &m.EvidenceID, &prov, &m.ProvisionError)
	if err == nil && len(prov) > 0 {
		m.Provision = &provider.ProvisionResult{}
		err = json.Unmarshal(prov, m.Provision)
	}
	if err == nil && len(assess) > 0 {
		m.Assessment = &Assessment{}
		err = json.Unmarshal(assess, m.Assessment)
	}
	return m, err
}

// Get loads a migration.
func (s *Service) Get(ctx context.Context, tx pgx.Tx, id string) (*Migration, error) {
	m, err := scanMig(tx.QueryRow(ctx, `SELECT `+migCols+migFrom+` WHERE m.id=$1`, id))
	return m, db.NotFound(err)
}

// lock returns a migration that no other request can start, decide or roll back meanwhile.
func (s *Service) lock(ctx context.Context, tx pgx.Tx, id string) (*Migration, error) {
	if _, err := tx.Exec(ctx, `SELECT 1 FROM migrations WHERE id=$1 FOR UPDATE`, id); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, id)
}

// List lists migrations without assessments.
func (s *Service) List(ctx context.Context, tx pgx.Tx, before string) ([]Migration, error) {
	rows, err := tx.Query(ctx, `SELECT `+strings.Replace(migCols, "m.assessment", "NULL::jsonb", 1)+migFrom+` WHERE ($1='' OR (m.created_at,m.id) < (SELECT created_at,id FROM migrations WHERE id=nullif($1,'')::uuid)) ORDER BY m.created_at DESC, m.id DESC LIMIT 200`, before)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Migration, error) { m, err := scanMig(r); return *m, err })
}

func (s *Service) refs(ctx context.Context, tx pgx.Tx, m *Migration) (jobs.ConnectionRef, jobs.ConnectionRef, error) {
	src, err := s.Discovery.Get(ctx, tx, m.SourceConnectionID)
	if err != nil {
		return jobs.ConnectionRef{}, jobs.ConnectionRef{}, err
	}
	dst, err := s.Discovery.Get(ctx, tx, m.TargetConnectionID)
	if err != nil {
		return jobs.ConnectionRef{}, jobs.ConnectionRef{}, err
	}
	if src.Status == "retired" || dst.Status == "retired" {
		return jobs.ConnectionRef{}, jobs.ConnectionRef{}, discovery.ErrRetired
	}
	return src.Ref(), dst.Ref(), nil
}

// Assess snapshots both schemas on the execution plane (CAP-MIG-001).
func (s *Service) Assess(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id string) (*Migration, error) {
	m, err := s.Get(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if !slices.Contains([]string{"draft", "assessed", "rolled_back", "failed"}, m.Status) {
		return nil, conflict("migration is %s; assessment is only possible before cutover", m.Status)
	}
	src, dst, err := s.refs(ctx, tx, m)
	if err != nil {
		return nil, err
	}
	runID, err := s.Engine.StartRun(ctx, tx, tenantID, cellID, "migration.assess", "migration:"+id, id, actor)
	if err != nil {
		return nil, err
	}
	if _, err := s.Engine.Enqueue(ctx, tx, workflow.Spec{TenantID: tenantID, CellID: cellID, RunID: runID, Pool: jobs.PoolMigration, Kind: jobs.KindMigAssess,
		Key: "migration-assess:" + runID, Input: jobs.MigrationInput{MigrationID: id, Connection: src, Target: dst, SourceSchema: m.SourceSchema,
			TargetSchema: m.TargetSchema}, MaxAttempts: 3}); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE migrations SET status='assessing', assess_error=NULL WHERE id=$1`, id); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, id)
}
