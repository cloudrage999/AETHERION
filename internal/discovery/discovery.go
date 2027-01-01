// Package discovery orchestrates discovery workflows: control plane schedules, the execution
// plane observes, the control plane ingests into the resource graph, audits and records evidence.
package discovery

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/aetherion/aetherion/internal/quota"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/events"
	"github.com/aetherion/aetherion/internal/evidence"
	"github.com/aetherion/aetherion/internal/inventory"
	"github.com/aetherion/aetherion/internal/jobs"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/internal/providers"
	"github.com/aetherion/aetherion/internal/workflow"
	"github.com/aetherion/aetherion/pkg/provider"
)

// Service wires discovery.
type Service struct {
	DB       *db.DB
	Engine   *workflow.Engine
	Registry *providers.Registry
	Evidence *evidence.Service
}

// Connection is a stored provider connection (never includes secret values).
type Connection struct {
	ID              string         `json:"id"`
	ProjectID       *string        `json:"project_id,omitempty"`
	Provider        string         `json:"provider"`
	Name            string         `json:"name"`
	Config          map[string]any `json:"config"`
	HasSecret       bool           `json:"has_secret"`
	SecretRef       string         `json:"-"`
	ManagementMode  string         `json:"management_mode"`
	Tier            string         `json:"tier"` // unspecified | production | non_production
	Status          string         `json:"status"`
	LastDiscoveryAt *string        `json:"last_discovery_at,omitempty"`
	LastError       *string        `json:"last_error,omitempty"`
	CreatedBy       string         `json:"created_by"`
	CreatedAt       string         `json:"created_at"`
	Simulated       bool           `json:"simulated"`
	EntityCount     int            `json:"entity_count"`
	// Site pins the connection's jobs to the edge agents of that site (CAP-KRN-003).
	Site *string `json:"site,omitempty"`
	// DiscoverEveryMinutes is how often the connection is read again after its first discovery;
	// 0 turns the schedule off.
	DiscoverEveryMinutes int        `json:"discover_every_minutes"`
	NextDiscoveryAt      *time.Time `json:"next_discovery_at,omitempty"`
	// Warnings of the last discovery, mostly parts it could not read.
	Warnings []string `json:"warnings"`
}

const connCols = `c.id,c.project_id,c.provider,c.name,c.config,c.secret_ref,c.management_mode,c.tier,c.status,
	to_char(c.last_discovery_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS"Z"'),c.last_error,c.created_by,
	to_char(c.created_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS"Z"'),
	(SELECT count(*) FROM entities e WHERE e.connection_id=c.id AND e.lifecycle_state<>'missing'),c.site,
	c.discover_every_minutes,CASE WHEN c.discover_every_minutes>0 THEN c.next_discovery_at END,c.last_warnings`

func (s *Service) scan(r pgx.Row) (*Connection, error) {
	c := &Connection{}
	err := r.Scan(&c.ID, &c.ProjectID, &c.Provider, &c.Name, &c.Config, &c.SecretRef, &c.ManagementMode, &c.Tier, &c.Status, &c.LastDiscoveryAt,
		&c.LastError, &c.CreatedBy, &c.CreatedAt, &c.EntityCount, &c.Site,
		&c.DiscoverEveryMinutes, &c.NextDiscoveryAt, &c.Warnings)
	if err != nil {
		return nil, err
	}
	c.HasSecret = c.SecretRef != ""
	if caps, ok := s.Registry.Describe(c.Provider); ok {
		c.Simulated = caps.Simulated
	}
	return c, nil
}

// Get loads a connection in a tenant transaction.
func (s *Service) Get(ctx context.Context, tx pgx.Tx, id string) (*Connection, error) {
	c, err := s.scan(tx.QueryRow(ctx, `SELECT `+connCols+` FROM connections c WHERE c.id=$1`, id))
	return c, db.NotFound(err)
}

// List lists connections.
func (s *Service) List(ctx context.Context, tx pgx.Tx) ([]Connection, error) {
	rows, err := tx.Query(ctx, `SELECT `+connCols+` FROM connections c ORDER BY c.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Connection
	for rows.Next() {
		c, err := s.scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *c)
	}
	return out, rows.Err()
}

// Create stores a new connection.
func (s *Service) Create(ctx context.Context, tx pgx.Tx, tenantID, cellID string, c *Connection, createdBy string) error {
	c.ID = ids.New()
	c.Status = "new"
	c.CreatedBy = createdBy
	if c.ManagementMode == "" {
		c.ManagementMode = "observed"
	}
	if c.Tier == "" {
		c.Tier = "unspecified"
	}
	if err := quota.Check(ctx, tx, tenantID, "connections", 1); err != nil {
		return err
	}
	err := tx.QueryRow(ctx, `INSERT INTO connections(id,tenant_id,cell_id,project_id,provider,name,config,secret_ref,management_mode,tier,created_by,site)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) RETURNING to_char(created_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS"Z"')`,
		c.ID, tenantID, cellID, c.ProjectID, c.Provider, c.Name, c.Config, c.SecretRef, c.ManagementMode, c.Tier, createdBy, c.Site).Scan(&c.CreatedAt)
	if db.IsUniqueViolation(err) {
		return &AdminError{"conflict", "a connection with that name already exists"}
	}
	return err
}

// Ref builds the worker-facing connection reference.
func (c *Connection) Ref() jobs.ConnectionRef {
	return jobs.ConnectionRef{ID: c.ID, Provider: c.Provider, Config: c.Config, SecretRef: c.SecretRef}
}

// Start schedules a discovery run. Idempotent per connection while a run is pending.
func (s *Service) Start(ctx context.Context, tx pgx.Tx, tenantID, cellID string, c *Connection, actor, correlationID string) (string, error) {
	if c.Status == "retired" {
		return "", ErrRetired
	}
	// Join a run that has not started reading. One that is already reading may have missed what the
	// caller wants to see (usually a change that just finished), so it does not count.
	var pending string
	err := tx.QueryRow(ctx, `SELECT run_id::text FROM jobs WHERE kind=$1 AND status='queued' AND input->'connection'->>'id'=$2 LIMIT 1`,
		jobs.KindDiscovery, c.ID).Scan(&pending)
	if err == nil {
		return pending, nil
	}
	runID, err := s.Engine.StartRun(ctx, tx, tenantID, cellID, "discovery", "connection:"+c.ID, correlationID, actor)
	if err != nil {
		return "", err
	}
	_, err = s.Engine.Enqueue(ctx, tx, workflow.Spec{TenantID: tenantID, CellID: cellID, RunID: runID, Pool: jobs.PoolDiscovery,
		Kind: jobs.KindDiscovery, Key: "discovery:" + runID, Input: jobs.DiscoveryInput{Connection: c.Ref()}, MaxAttempts: 4})
	if err != nil {
		return "", err
	}
	_, err = tx.Exec(ctx, `UPDATE connections SET status='discovering',
		next_discovery_at=now() + discover_every_minutes * (0.9 + 0.2*random()) * interval '1 minute' WHERE id=$1`, c.ID)
	return runID, err
}

// Test asks a worker to reach the system behind c and sign in to it. Nothing is read into the
// inventory and the connection's own status stays as it is. The run carries the result.
func (s *Service) Test(ctx context.Context, tx pgx.Tx, tenantID, cellID string, c *Connection, actor, correlationID string) (string, error) {
	if c.Status == "retired" {
		return "", ErrRetired
	}
	runID, err := s.Engine.StartRun(ctx, tx, tenantID, cellID, "connection_test", "connection:"+c.ID, correlationID, actor)
	if err != nil {
		return "", err
	}
	spec := workflow.Spec{TenantID: tenantID, CellID: cellID, RunID: runID, Pool: jobs.PoolDiscovery,
		Kind: jobs.KindConnectionTest, Key: "connection-test:" + runID, Input: jobs.DiscoveryInput{Connection: c.Ref()}, MaxAttempts: 1}
	if c.Site != nil {
		spec.Site = *c.Site
	}
	_, err = s.Engine.Enqueue(ctx, tx, spec)
	return runID, err
}

// Register installs the discovery job handlers on the engine.
func (s *Service) Register() {
	s.Engine.Register(jobs.KindDiscovery, workflow.Handler{OnSuccess: s.onSuccess, OnFailure: s.onFailure, Replayable: true})
	s.Engine.Register(jobs.KindConnectionTest, workflow.Handler{
		OnSuccess: func(ctx context.Context, tx pgx.Tx, job *workflow.Job, _ json.RawMessage) error {
			return s.Engine.FinishRun(ctx, tx, job.RunID, "succeeded", "")
		},
		OnFailure: func(ctx context.Context, tx pgx.Tx, job *workflow.Job, _, msg string) error {
			return s.Engine.FinishRun(ctx, tx, job.RunID, "failed", msg)
		}})
}

func (s *Service) onSuccess(ctx context.Context, tx pgx.Tx, job *workflow.Job, result json.RawMessage) error {
	var in jobs.DiscoveryInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return err
	}
	var obs provider.Observation
	if err := json.Unmarshal(result, &obs); err != nil {
		return fmt.Errorf("decode observation: %w", err)
	}
	var mode, project string
	if err := tx.QueryRow(ctx, `SELECT management_mode, COALESCE(project_id::text,'') FROM connections WHERE id=$1 AND tenant_id=$2`, in.Connection.ID, job.TenantID).Scan(&mode, &project); err != nil {
		return db.NotFound(err)
	}
	caps, _ := s.Registry.Describe(in.Connection.Provider)
	stats, err := inventory.Ingest(ctx, tx, inventory.IngestOptions{TenantID: job.TenantID, CellID: job.CellID, ConnectionID: in.Connection.ID,
		ProjectID: project, Provider: in.Connection.Provider, ManagementMode: mode, Source: "connection:" + in.Connection.ID, Simulated: caps.Simulated}, &obs)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE connections SET status='connected', last_discovery_at=now(), last_error=NULL, last_warnings=$2 WHERE id=$1`, in.Connection.ID, append([]string{}, obs.Warnings[:min(len(obs.Warnings), 50)]...)); err != nil {
		return err
	}
	summary := map[string]any{"connection_id": in.Connection.ID, "provider": in.Connection.Provider, "simulated": caps.Simulated,
		"entities_observed": len(obs.Entities), "relationships_observed": len(obs.Relationships), "stats": stats, "coverage": obs.Coverage, "warnings": obs.Warnings}
	statsItem, _ := evidence.NewItem("ingest_stats", stats)
	covItem, _ := evidence.NewItem("coverage", obs.Coverage)
	obsItem, _ := evidence.NewItem("observation_digest", map[string]any{"observed_at": obs.ObservedAt, "entities": len(obs.Entities), "relationships": len(obs.Relationships)})
	ev, err := s.Evidence.Save(ctx, tx, job.TenantID, job.CellID, &evidence.Bundle{Subject: "workflow:" + job.RunID, Kind: "discovery",
		CreatedAt: obs.ObservedAt, Items: []evidence.BundleItem{statsItem, covItem, obsItem}, Summary: summary})
	if err != nil {
		return err
	}
	summary["evidence_id"] = ev.ID
	if err := s.Engine.FinishRun(ctx, tx, job.RunID, "succeeded", ""); err != nil {
		return err
	}
	if _, err := audit.Append(ctx, tx, job.TenantID, job.CellID, audit.Entry{Actor: "worker", ActorKind: "worker", Action: "discovery.completed",
		Target: "connection:" + in.Connection.ID, Outcome: "success", Payload: summary}); err != nil {
		return err
	}
	_, err = events.Publish(ctx, tx, job.TenantID, job.CellID, "discovery.completed", job.RunID, job.ID, summary)
	return err
}

func (s *Service) onFailure(ctx context.Context, tx pgx.Tx, job *workflow.Job, class, msg string) error {
	var in jobs.DiscoveryInput
	_ = json.Unmarshal(job.Input, &in)
	if _, err := tx.Exec(ctx, `UPDATE connections SET status='error', last_error=$2 WHERE id=$1`, in.Connection.ID, msg); err != nil {
		return err
	}
	if err := s.Engine.FinishRun(ctx, tx, job.RunID, "failed", msg); err != nil {
		return err
	}
	if _, err := audit.Append(ctx, tx, job.TenantID, job.CellID, audit.Entry{Actor: "worker", ActorKind: "worker", Action: "discovery.failed",
		Target: "connection:" + in.Connection.ID, Outcome: "failure", Payload: map[string]any{"class": class, "error": msg}}); err != nil {
		return err
	}
	_, err := events.Publish(ctx, tx, job.TenantID, job.CellID, "discovery.failed", job.RunID, job.ID, map[string]any{"connection_id": in.Connection.ID, "error": msg})
	return err
}
