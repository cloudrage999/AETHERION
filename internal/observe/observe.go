// Package observe correlates metrics, logs and traces for one request (CAP-OBS-002). The
// control plane validates the request and records the result; a worker does every query, so
// telemetry backends are reached only from the execution plane.
package observe

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/discovery"
	"github.com/aetherion/aetherion/internal/jobs"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/internal/workflow"
)

// Service wires correlations.
type Service struct {
	Engine    *workflow.Engine
	Discovery *discovery.Service
}

// Error is a typed failure with an HTTP status.
type Error struct {
	Code int
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

func bad(f string, a ...any) error { return &Error{400, fmt.Sprintf(f, a...)} }

// Register installs the job handlers.
func (s *Service) Register() {
	s.Engine.Register(jobs.KindObsCorrelate, workflow.Handler{OnSuccess: s.onSuccess, OnFailure: s.onFailure})
}

// Input asks for a correlation.
type Input struct {
	TraceID                string    `json:"trace_id"`
	ExemplarQuery          string    `json:"exemplar_query"`
	Start                  time.Time `json:"start"`
	End                    time.Time `json:"end"`
	TempoConnectionID      string    `json:"tempo_connection_id"`
	LokiConnectionID       string    `json:"loki_connection_id"`
	PrometheusConnectionID string    `json:"prometheus_connection_id"`
	ServiceLabel           string    `json:"service_label"`
	MetricQueries          []string  `json:"metric_queries"`
	IncidentID             string    `json:"incident_id"`
}

// Correlation is one correlation request and its result.
type Correlation struct {
	ID          string          `json:"id"`
	Input       json.RawMessage `json:"input"`
	Status      string          `json:"status"`
	Result      json.RawMessage `json:"result,omitempty"`
	Error       *string         `json:"error,omitempty"`
	IncidentID  *string         `json:"incident_id,omitempty"`
	RequestedBy string          `json:"requested_by"`
	CreatedAt   time.Time       `json:"created_at"`
	FinishedAt  *time.Time      `json:"finished_at,omitempty"`
}

var (
	traceRe = regexp.MustCompile(`^[0-9a-f]{32}$`)
	labelRe = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]{0,63}$`)
)

func (s *Service) conn(ctx context.Context, tx pgx.Tx, id, want, field string) (*jobs.ConnectionRef, error) {
	if id == "" {
		return nil, nil
	}
	c, err := s.Discovery.Get(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if c.Status == "retired" {
		return nil, discovery.ErrRetired
	}
	if c.Provider != want {
		return nil, bad("%s must be a %s connection, not %s", field, want, c.Provider)
	}
	ref := c.Ref()
	return &ref, nil
}

// Start validates and queues a correlation.
func (s *Service) Start(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in Input) (*Correlation, error) {
	in.TraceID = strings.ToLower(strings.TrimSpace(in.TraceID))
	if in.TraceID != "" && !traceRe.MatchString(in.TraceID) {
		return nil, bad("trace_id must be 32 hex characters")
	}
	if in.TraceID == "" && (in.ExemplarQuery == "" || in.PrometheusConnectionID == "") {
		return nil, bad("give a trace_id, or an exemplar_query with a prometheus_connection_id")
	}
	if len(in.ExemplarQuery) > 2000 || len(in.MetricQueries) > 5 {
		return nil, bad("exemplar_query is at most 2000 characters and metric_queries at most 5")
	}
	for _, q := range in.MetricQueries {
		if q == "" || len(q) > 2000 {
			return nil, bad("each metric query is 1-2000 characters")
		}
	}
	if in.ServiceLabel == "" {
		in.ServiceLabel = "service_name"
	}
	if !labelRe.MatchString(in.ServiceLabel) {
		return nil, bad("service_label must be a label name")
	}
	if in.End.IsZero() {
		in.End = time.Now().UTC()
	}
	if in.Start.IsZero() {
		in.Start = in.End.Add(-time.Hour)
	}
	if !in.End.After(in.Start) || in.End.Sub(in.Start) > 24*time.Hour {
		return nil, bad("the exemplar search range must be positive and at most 24 hours")
	}
	if in.TempoConnectionID == "" {
		return nil, bad("tempo_connection_id is required")
	}
	tempo, err := s.conn(ctx, tx, in.TempoConnectionID, "tempo", "tempo_connection_id")
	if err != nil {
		return nil, err
	}
	loki, err := s.conn(ctx, tx, in.LokiConnectionID, "loki", "loki_connection_id")
	if err != nil {
		return nil, err
	}
	prom, err := s.conn(ctx, tx, in.PrometheusConnectionID, "prometheus", "prometheus_connection_id")
	if err != nil {
		return nil, err
	}
	var incident *string
	if in.IncidentID != "" {
		var ok bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM incidents WHERE id::text=$1)`, in.IncidentID).Scan(&ok); err != nil || !ok {
			return nil, bad("incident_id does not name an incident")
		}
		incident = &in.IncidentID
	}
	id := ids.New()
	runID, err := s.Engine.StartRun(ctx, tx, tenantID, cellID, "correlation", "correlation:"+id, id, actor)
	if err != nil {
		return nil, err
	}
	raw, _ := json.Marshal(in)
	if _, err := tx.Exec(ctx, `INSERT INTO obs_correlations(id,tenant_id,cell_id,input,status,incident_id,run_id,requested_by) VALUES ($1,$2,$3,$4,'running',$5,$6,$7)`,
		id, tenantID, cellID, raw, incident, runID, actor); err != nil {
		return nil, err
	}
	if _, err := s.Engine.Enqueue(ctx, tx, workflow.Spec{TenantID: tenantID, CellID: cellID, RunID: runID, Pool: jobs.PoolData, Kind: jobs.KindObsCorrelate,
		Key: "correlation:" + id, MaxAttempts: 3, Input: jobs.CorrelateInput{CorrelationID: id, TraceID: in.TraceID, ExemplarQuery: in.ExemplarQuery,
			Start: in.Start, End: in.End, Tempo: *tempo, Loki: loki, Prometheus: prom, ServiceLabel: in.ServiceLabel, MetricQueries: in.MetricQueries}}); err != nil {
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "correlation.requested", Target: "correlation:" + id, Outcome: "success",
		Payload: map[string]any{"trace_id": in.TraceID, "exemplar_query": in.ExemplarQuery, "incident_id": in.IncidentID}}); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, id)
}

const cols = `id,input,status,result,error,incident_id::text,requested_by,created_at,finished_at`

func scan(r pgx.Row) (*Correlation, error) {
	c := &Correlation{}
	var in, res []byte
	err := r.Scan(&c.ID, &in, &c.Status, &res, &c.Error, &c.IncidentID, &c.RequestedBy, &c.CreatedAt, &c.FinishedAt)
	c.Input, c.Result = in, res
	return c, err
}

// Get returns one correlation.
func (s *Service) Get(ctx context.Context, tx pgx.Tx, id string) (*Correlation, error) {
	c, err := scan(tx.QueryRow(ctx, `SELECT `+cols+` FROM obs_correlations WHERE id=$1`, id))
	if err == pgx.ErrNoRows {
		return nil, &Error{404, "correlation not found"}
	}
	return c, err
}

// List returns recent correlations, optionally for one incident.
func (s *Service) List(ctx context.Context, tx pgx.Tx, incidentID string, before string) ([]Correlation, error) {
	rows, err := tx.Query(ctx, `SELECT `+cols+` FROM obs_correlations WHERE ($1='' OR incident_id::text=$1) AND ($2='' OR (created_at,id) < (SELECT created_at,id FROM obs_correlations WHERE id=nullif($2,'')::uuid)) ORDER BY created_at DESC, id DESC LIMIT 100`, incidentID, before)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Correlation, error) {
		c, err := scan(r)
		return *c, err
	})
}

func (s *Service) onSuccess(ctx context.Context, tx pgx.Tx, job *workflow.Job, result json.RawMessage) error {
	var in jobs.CorrelateInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE obs_correlations SET status='succeeded', result=$2, finished_at=now() WHERE id=$1 AND status='running'`, in.CorrelationID, result); err != nil {
		return err
	}
	return s.Engine.FinishRun(ctx, tx, job.RunID, "succeeded", "")
}

func (s *Service) onFailure(ctx context.Context, tx pgx.Tx, job *workflow.Job, class, msg string) error {
	var in jobs.CorrelateInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE obs_correlations SET status='failed', error=$2, finished_at=now() WHERE id=$1 AND status='running'`, in.CorrelationID, msg); err != nil {
		return err
	}
	return s.Engine.FinishRun(ctx, tx, job.RunID, "failed", msg)
}
