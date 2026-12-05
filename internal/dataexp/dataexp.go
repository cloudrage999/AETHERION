// Package dataexp is the data explorer: connection profiles over provider connections, schema
// snapshots with automatic data classification, a permission-aware query editor whose writes
// need a second person's approval, query history with explain plans and CSV export, CSV import
// as an approved write, and replication and health views.
//
// User SQL never runs in the control plane. Every statement is classified here, then run by the
// worker in a read-only transaction (reads) or a committed one (approved writes), with the
// profile's timeout and row cap, and with sensitive columns masked before results leave it.
package dataexp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/jobs"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/internal/providers"
	"github.com/aetherion/aetherion/internal/workflow"
	"github.com/aetherion/aetherion/pkg/provider"
)

// Error is a typed failure with an HTTP-like status.
type Error struct {
	Code int
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

func bad(f string, a ...any) error { return &Error{400, fmt.Sprintf(f, a...)} }
func notFound(what string) error   { return &Error{404, what + " not found"} }
func conflict(f string, a ...any) error {
	return &Error{409, fmt.Sprintf(f, a...)}
}
func forbidden(f string, a ...any) error { return &Error{403, fmt.Sprintf(f, a...)} }

// Service wires the data explorer.
type Service struct {
	DB       *db.DB
	Engine   *workflow.Engine
	Registry *providers.Registry
}

func kindOf(actor string) string {
	switch {
	case strings.HasPrefix(actor, "system"):
		return "system"
	case strings.HasPrefix(actor, "token:"):
		return "api_token"
	case actor == "worker":
		return "worker"
	}
	return "user"
}

func (s *Service) audit(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, action, target, outcome string, payload map[string]any) error {
	_, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: kindOf(actor), Action: action, Target: target, Outcome: outcome, Payload: payload})
	return err
}

// ---- Connection profiles (CAP-DAT-001) ----

// Profile is a data explorer profile over a provider connection. The connection's secret stays a
// reference; the worker gets it from the credential broker for each job.
type Profile struct {
	ID             string    `json:"id"`
	ConnectionID   string    `json:"connection_id"`
	Connection     string    `json:"connection"`
	Provider       string    `json:"provider"`
	Tier           string    `json:"tier"`
	Name           string    `json:"name"`
	Database       string    `json:"database"`
	AllowWrite     bool      `json:"allow_write"`
	MaxRows        int       `json:"max_rows"`
	TimeoutSeconds int       `json:"timeout_seconds"`
	Description    string    `json:"description"`
	CreatedBy      string    `json:"created_by"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
	Simulated      bool      `json:"simulated"`
	HasSecret      bool      `json:"has_secret"`
	config         map[string]any
	secretRef      string
}

// ProfileInput creates or updates a profile.
type ProfileInput struct {
	ConnectionID   string  `json:"connection_id"`
	Name           string  `json:"name"`
	Database       *string `json:"database"`
	AllowWrite     *bool   `json:"allow_write"`
	MaxRows        *int    `json:"max_rows"`
	TimeoutSeconds *int    `json:"timeout_seconds"`
	Description    *string `json:"description"`
}

const profileSelect = `SELECT p.id::text, p.connection_id::text, c.name, c.provider, c.tier, p.name, p.database, p.allow_write, p.max_rows,
	p.timeout_seconds, p.description, p.created_by, p.created_at, p.updated_at, c.config, COALESCE(c.secret_ref,'')
	FROM dx_profiles p JOIN connections c ON c.id=p.connection_id`

func (s *Service) scanProfile(r pgx.Row) (*Profile, error) {
	var p Profile
	if err := r.Scan(&p.ID, &p.ConnectionID, &p.Connection, &p.Provider, &p.Tier, &p.Name, &p.Database, &p.AllowWrite, &p.MaxRows,
		&p.TimeoutSeconds, &p.Description, &p.CreatedBy, &p.CreatedAt, &p.UpdatedAt, &p.config, &p.secretRef); err != nil {
		return nil, err
	}
	p.HasSecret = p.secretRef != ""
	if caps, ok := s.Registry.Describe(p.Provider); ok {
		p.Simulated = caps.Simulated
	}
	return &p, nil
}

func (p *Profile) ref() jobs.ConnectionRef {
	return jobs.ConnectionRef{ID: p.ConnectionID, Provider: p.Provider, Config: p.config, SecretRef: p.secretRef}
}

// Supports reports whether a provider can be explored.
func (s *Service) Supports(providerName string) bool {
	p, ok := s.Registry.Get(providerName)
	if !ok {
		return false
	}
	_, ok = p.(provider.DataExplorer)
	return ok
}

// Profiles lists profiles.
func (s *Service) Profiles(ctx context.Context, tx pgx.Tx) ([]Profile, error) {
	rows, err := tx.Query(ctx, profileSelect+` ORDER BY p.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Profile
	for rows.Next() {
		p, err := s.scanProfile(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *p)
	}
	return out, rows.Err()
}

// Profile loads one profile.
func (s *Service) Profile(ctx context.Context, tx pgx.Tx, id string) (*Profile, error) {
	if !ids.Valid(id) {
		return nil, notFound("profile")
	}
	p, err := s.scanProfile(tx.QueryRow(ctx, profileSelect+` WHERE p.id=$1`, id))
	if err == pgx.ErrNoRows {
		return nil, notFound("profile")
	}
	return p, err
}

func validateLimits(in ProfileInput) error {
	if in.MaxRows != nil && (*in.MaxRows < 1 || *in.MaxRows > 10000) {
		return bad("max_rows must be between 1 and 10000")
	}
	if in.TimeoutSeconds != nil && (*in.TimeoutSeconds < 1 || *in.TimeoutSeconds > 300) {
		return bad("timeout_seconds must be between 1 and 300")
	}
	if in.Database != nil && strings.ContainsAny(*in.Database, "\x00'\"") {
		return bad("invalid database name")
	}
	return nil
}

// CreateProfile registers a profile over an existing connection.
func (s *Service) CreateProfile(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in ProfileInput) (*Profile, error) {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len(in.Name) > 100 {
		return nil, bad("name is required (at most 100 characters)")
	}
	if !ids.Valid(in.ConnectionID) {
		return nil, bad("connection_id is required")
	}
	if err := validateLimits(in); err != nil {
		return nil, err
	}
	var prov, status string
	if err := tx.QueryRow(ctx, `SELECT provider, status FROM connections WHERE id=$1`, in.ConnectionID).Scan(&prov, &status); err != nil {
		return nil, notFound("connection")
	}
	if status == "retired" {
		return nil, conflict("the connection is retired")
	}
	if !s.Supports(prov) {
		return nil, bad("provider %s does not support data exploration", prov)
	}
	id := ids.New()
	maxRows, timeout, dbName, desc, write := 1000, 30, "", "", false
	if in.MaxRows != nil {
		maxRows = *in.MaxRows
	}
	if in.TimeoutSeconds != nil {
		timeout = *in.TimeoutSeconds
	}
	if in.Database != nil {
		dbName = *in.Database
	}
	if in.Description != nil {
		desc = *in.Description
	}
	if in.AllowWrite != nil {
		write = *in.AllowWrite
	}
	if _, err := tx.Exec(ctx, `INSERT INTO dx_profiles (id, tenant_id, cell_id, connection_id, name, database, allow_write, max_rows, timeout_seconds, description, created_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, id, tenantID, cellID, in.ConnectionID, in.Name, dbName, write, maxRows, timeout, desc, actor); err != nil {
		if strings.Contains(err.Error(), "dx_profiles_tenant_id_name_key") {
			return nil, conflict("a profile with this name exists")
		}
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "data.profile.created", "data_profile:"+id, "success",
		map[string]any{"connection_id": in.ConnectionID, "allow_write": write, "max_rows": maxRows, "timeout_seconds": timeout}); err != nil {
		return nil, err
	}
	return s.Profile(ctx, tx, id)
}

// UpdateProfile changes a profile's limits and write policy.
func (s *Service) UpdateProfile(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id string, in ProfileInput) (*Profile, error) {
	p, err := s.Profile(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if err := validateLimits(in); err != nil {
		return nil, err
	}
	changes := map[string]any{}
	if in.Name != "" && in.Name != p.Name {
		p.Name, changes["name"] = strings.TrimSpace(in.Name), in.Name
	}
	if in.Database != nil {
		p.Database, changes["database"] = *in.Database, *in.Database
	}
	if in.AllowWrite != nil {
		p.AllowWrite, changes["allow_write"] = *in.AllowWrite, *in.AllowWrite
	}
	if in.MaxRows != nil {
		p.MaxRows, changes["max_rows"] = *in.MaxRows, *in.MaxRows
	}
	if in.TimeoutSeconds != nil {
		p.TimeoutSeconds, changes["timeout_seconds"] = *in.TimeoutSeconds, *in.TimeoutSeconds
	}
	if in.Description != nil {
		p.Description = *in.Description
	}
	if _, err := tx.Exec(ctx, `UPDATE dx_profiles SET name=$2, database=$3, allow_write=$4, max_rows=$5, timeout_seconds=$6, description=$7, updated_at=now() WHERE id=$1`,
		id, p.Name, p.Database, p.AllowWrite, p.MaxRows, p.TimeoutSeconds, p.Description); err != nil {
		if strings.Contains(err.Error(), "dx_profiles_tenant_id_name_key") {
			return nil, conflict("a profile with this name exists")
		}
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "data.profile.updated", "data_profile:"+id, "success", changes); err != nil {
		return nil, err
	}
	return s.Profile(ctx, tx, id)
}

// ---- Schema and health snapshots (CAP-DAT-002, CAP-DAT-005) ----

// Snapshot is a schema or health report produced by the worker.
type Snapshot struct {
	ID              string           `json:"id"`
	ProfileID       string           `json:"profile_id"`
	Kind            string           `json:"kind"`
	Status          string           `json:"status"`
	Report          json.RawMessage  `json:"report,omitempty"`
	Error           *string          `json:"error,omitempty"`
	RequestedBy     string           `json:"requested_by"`
	CreatedAt       time.Time        `json:"created_at"`
	FinishedAt      *time.Time       `json:"finished_at,omitempty"`
	Classifications []Classification `json:"classifications,omitempty"`
}

// Refresh queues a schema or health snapshot.
func (s *Service) Refresh(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, profileID, kind, corrID string) (*Snapshot, error) {
	p, err := s.Profile(ctx, tx, profileID)
	if err != nil {
		return nil, err
	}
	in := jobs.DataInput{Connection: p.ref(), Database: p.Database}
	jobKind := jobs.KindDataHealth
	if kind == "schema" {
		jobKind = jobs.KindDataSchema
		in.Schema = &provider.SchemaRequest{Database: p.Database}
	} else if kind != "health" {
		return nil, bad("kind must be schema or health")
	}
	id := ids.New()
	in.QueryID = id
	runID, err := s.Engine.StartRun(ctx, tx, tenantID, cellID, "data."+kind, "data_profile:"+p.ID, corrID, actor)
	if err != nil {
		return nil, err
	}
	jobID, err := s.Engine.Enqueue(ctx, tx, workflow.Spec{TenantID: tenantID, CellID: cellID, RunID: runID, Pool: jobs.PoolData, Kind: jobKind,
		Key: "data:" + id, Input: in, MaxAttempts: 3})
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO dx_snapshots (id, tenant_id, cell_id, profile_id, kind, job_id, requested_by) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
		id, tenantID, cellID, p.ID, kind, jobID, actor); err != nil {
		return nil, err
	}
	return s.snapshot(ctx, tx, id)
}

func (s *Service) snapshot(ctx context.Context, tx pgx.Tx, id string) (*Snapshot, error) {
	var x Snapshot
	err := tx.QueryRow(ctx, `SELECT id::text, profile_id::text, kind, status, report, error, requested_by, created_at, finished_at FROM dx_snapshots WHERE id=$1`, id).
		Scan(&x.ID, &x.ProfileID, &x.Kind, &x.Status, &x.Report, &x.Error, &x.RequestedBy, &x.CreatedAt, &x.FinishedAt)
	if err == pgx.ErrNoRows {
		return nil, notFound("snapshot")
	}
	return &x, err
}

// Latest returns the newest snapshot of a kind: the newest successful one, or the newest attempt
// when none succeeded. Schema snapshots carry the profile's classifications.
func (s *Service) Latest(ctx context.Context, tx pgx.Tx, profileID, kind string) (*Snapshot, error) {
	if _, err := s.Profile(ctx, tx, profileID); err != nil {
		return nil, err
	}
	var id string
	err := tx.QueryRow(ctx, `SELECT id::text FROM dx_snapshots WHERE profile_id=$1 AND kind=$2 ORDER BY (status='succeeded') DESC, created_at DESC LIMIT 1`, profileID, kind).Scan(&id)
	if err == pgx.ErrNoRows {
		return nil, notFound(kind + " snapshot")
	}
	if err != nil {
		return nil, err
	}
	x, err := s.snapshot(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	// The pending attempt, if any, so the UI can show "refreshing".
	if kind == "schema" {
		x.Classifications, err = s.Classifications(ctx, tx, profileID)
	}
	return x, err
}

// Snapshot returns one snapshot by id.
func (s *Service) Snapshot(ctx context.Context, tx pgx.Tx, id string) (*Snapshot, error) {
	if !ids.Valid(id) {
		return nil, notFound("snapshot")
	}
	return s.snapshot(ctx, tx, id)
}

// ---- Query hashing ----

func sha(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}
