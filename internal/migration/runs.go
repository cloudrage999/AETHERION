package migration

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/events"
	"github.com/aetherion/aetherion/internal/evidence"
	"github.com/aetherion/aetherion/internal/jobs"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/internal/workflow"
	"github.com/aetherion/aetherion/pkg/provider"
)

// ---- waves (CAP-MIG-003) ----

// Acceptance is what a wave must meet to be accepted.
type Acceptance struct {
	MaxRejected int `json:"max_rejected"`
	MaxMinutes  int `json:"max_minutes,omitempty"`
}

// Wave is a unit of migration work with an owner, a window and acceptance criteria.
type Wave struct {
	ID          string     `json:"id"`
	Position    int        `json:"position"`
	Name        string     `json:"name"`
	Tables      []string   `json:"tables"`
	OwnerID     *string    `json:"owner_id,omitempty"`
	WindowStart *time.Time `json:"window_start,omitempty"`
	WindowEnd   *time.Time `json:"window_end,omitempty"`
	Acceptance  Acceptance `json:"acceptance"`
	Status      string     `json:"status"`
	CreatedAt   time.Time  `json:"created_at"`
	Warnings    []string   `json:"warnings,omitempty"`
}

// WaveInput creates a wave.
type WaveInput struct {
	Name        string     `json:"name"`
	Tables      []string   `json:"tables"`
	OwnerID     string     `json:"owner_id"`
	WindowStart *time.Time `json:"window_start"`
	WindowEnd   *time.Time `json:"window_end"`
	Acceptance  Acceptance `json:"acceptance"`
}

// CreateWave adds a wave. Every table may belong to one wave; tables whose parents are in a
// later wave get a warning, because their rows would be rejected by foreign keys.
func (s *Service) CreateWave(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, migID string, in WaveInput) (*Wave, error) {
	m, err := s.Get(ctx, tx, migID)
	if err != nil {
		return nil, err
	}
	mp, err := s.Latest(ctx, tx, migID)
	if err != nil {
		return nil, err
	}
	if mp == nil || m.Assessment == nil {
		return nil, conflict("assess and map the migration before planning waves")
	}
	if !nameRe.MatchString(in.Name) {
		return nil, bad("wave name must be 2-63 lowercase letters, digits or dashes")
	}
	if len(in.Tables) == 0 {
		return nil, bad("a wave needs at least one table")
	}
	if in.WindowStart != nil && in.WindowEnd != nil && !in.WindowEnd.After(*in.WindowStart) {
		return nil, bad("window_end must be after window_start")
	}
	if in.Acceptance.MaxRejected < 0 || in.Acceptance.MaxMinutes < 0 {
		return nil, bad("acceptance limits must not be negative")
	}
	existing, err := s.Waves(ctx, tx, migID)
	if err != nil {
		return nil, err
	}
	earlier := map[string]bool{}
	for _, w := range existing {
		for _, t := range w.Tables {
			earlier[t] = true
		}
	}
	w := &Wave{Name: in.Name, Tables: in.Tables, Acceptance: in.Acceptance, Warnings: []string{}}
	for _, t := range in.Tables {
		if _, ok := mp.Spec.Table(t); !ok {
			return nil, bad("table %s is not in mapping version %d", t, mp.Version)
		}
		if earlier[t] {
			return nil, conflict("table %s already belongs to another wave", t)
		}
		for _, ta := range m.Assessment.Tables {
			if ta.Table != t {
				continue
			}
			for _, d := range ta.DependsOn {
				if !earlier[d] && !slices.Contains(in.Tables, d) {
					w.Warnings = append(w.Warnings, t+" references "+d+", which is not in this or an earlier wave; its rows may be rejected by foreign keys")
				}
			}
		}
	}
	var owner *string
	if in.OwnerID != "" {
		owner = &in.OwnerID
	}
	w.ID = ids.New()
	if err := tx.QueryRow(ctx, `INSERT INTO migration_waves(id,tenant_id,cell_id,migration_id,position,name,tables,owner_id,window_start,window_end,acceptance,status)
		VALUES ($1,$2,$3,$4,(SELECT COALESCE(max(position),0)+1 FROM migration_waves WHERE migration_id=$4),$5,$6,$7,$8,$9,$10,'planned')
		RETURNING position, created_at, status`, w.ID, tenantID, cellID, migID, w.Name, w.Tables, owner, in.WindowStart, in.WindowEnd, in.Acceptance).
		Scan(&w.Position, &w.CreatedAt, &w.Status); err != nil {
		return nil, err
	}
	w.OwnerID, w.WindowStart, w.WindowEnd = owner, in.WindowStart, in.WindowEnd
	return w, s.audit(ctx, tx, tenantID, cellID, actor, "migration.wave_planned", migID, map[string]any{"wave": w.Name, "tables": w.Tables,
		"window_start": w.WindowStart, "window_end": w.WindowEnd, "acceptance": w.Acceptance, "warnings": w.Warnings})
}

const waveCols = `id,position,name,tables,owner_id::text,window_start,window_end,acceptance,status,created_at`

func scanWave(r pgx.Row) (*Wave, error) {
	w := &Wave{}
	return w, r.Scan(&w.ID, &w.Position, &w.Name, &w.Tables, &w.OwnerID, &w.WindowStart, &w.WindowEnd, &w.Acceptance, &w.Status, &w.CreatedAt)
}

// Waves lists the waves of a migration in order.
func (s *Service) Waves(ctx context.Context, tx pgx.Tx, migID string) ([]Wave, error) {
	rows, err := tx.Query(ctx, `SELECT `+waveCols+` FROM migration_waves WHERE migration_id=$1 ORDER BY position`, migID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Wave, error) { w, err := scanWave(r); return *w, err })
}

func (s *Service) wave(ctx context.Context, tx pgx.Tx, migID, id string) (*Wave, error) {
	w, err := scanWave(tx.QueryRow(ctx, `SELECT `+waveCols+` FROM migration_waves WHERE migration_id=$1 AND id=$2`, migID, id))
	return w, db.NotFound(err)
}

// ---- runs and chunks (CAP-MIG-004/005/006/007/008/009) ----

// Chunk is one deterministic key range of a run.
type Chunk struct {
	ID          string          `json:"id"`
	Table       string          `json:"table"`
	Seq         int             `json:"seq"`
	Level       int             `json:"level"`
	Lo          *int64          `json:"lo,omitempty"`
	Hi          *int64          `json:"hi,omitempty"`
	Status      string          `json:"status"`
	Attempts    int             `json:"attempts"`
	Rows        *int64          `json:"rows,omitempty"`
	Rejected    *int64          `json:"rejected,omitempty"`
	SourceSHA   *string         `json:"source_sha256,omitempty"`
	AcceptedSHA *string         `json:"accepted_sha256,omitempty"`
	TargetSHA   *string         `json:"target_sha256,omitempty"`
	SourceMS    *int64          `json:"source_ms,omitempty"`
	TargetMS    *int64          `json:"target_ms,omitempty"`
	ThrottledMS *int64          `json:"throttled_ms,omitempty"`
	Error       *string         `json:"error,omitempty"`
	Sample      json.RawMessage `json:"rejects_sample,omitempty"`
}

// Run is a dry run, copy, re-drive, final check or rollback.
type Run struct {
	ID             string          `json:"id"`
	MigrationID    string          `json:"migration_id"`
	WaveID         *string         `json:"wave_id,omitempty"`
	Kind           string          `json:"kind"`
	MappingVersion int             `json:"mapping_version"`
	Status         string          `json:"status"`
	Parallel       int             `json:"parallel"`
	Sample         int             `json:"sample"`
	Quiesced       bool            `json:"source_quiesced_confirmed"`
	Adjustments    json.RawMessage `json:"adjustments"`
	Validation     json.RawMessage `json:"validation,omitempty"`
	Accepted       *bool           `json:"accepted,omitempty"`
	Summary        json.RawMessage `json:"summary,omitempty"`
	Error          *string         `json:"error,omitempty"`
	StartedBy      string          `json:"started_by"`
	StartedAt      time.Time       `json:"started_at"`
	FinishedAt     *time.Time      `json:"finished_at,omitempty"`
	EvidenceID     *string         `json:"evidence_id,omitempty"`
	WorkflowRunID  *string         `json:"workflow_run_id,omitempty"`
	Chunks         []Chunk         `json:"chunks,omitempty"`
}

// RunInput starts a run.
type RunInput struct {
	Kind                  string `json:"kind"` // copy | dry_run
	Sample                int    `json:"sample"`
	ConfirmSourceQuiesced bool   `json:"confirm_source_quiesced"`
}

const runCols = `id,migration_id,wave_id::text,kind,mapping_version,status,parallel,sample,quiesced,adjustments,validation,accepted,summary,error,started_by,
	started_at,finished_at,evidence_id::text,workflow_run_id::text`

func scanRun(r pgx.Row) (*Run, error) {
	x := &Run{}
	var val, sum []byte
	err := r.Scan(&x.ID, &x.MigrationID, &x.WaveID, &x.Kind, &x.MappingVersion, &x.Status, &x.Parallel, &x.Sample, &x.Quiesced, &x.Adjustments,
		&val, &x.Accepted, &sum, &x.Error, &x.StartedBy, &x.StartedAt, &x.FinishedAt, &x.EvidenceID, &x.WorkflowRunID)
	if len(val) > 0 {
		x.Validation = val
	}
	if len(sum) > 0 {
		x.Summary = sum
	}
	return x, err
}

// GetRun loads a run with its chunks.
func (s *Service) GetRun(ctx context.Context, tx pgx.Tx, migID, id string) (*Run, error) {
	r, err := scanRun(tx.QueryRow(ctx, `SELECT `+runCols+` FROM migration_runs WHERE migration_id=$1 AND id=$2`, migID, id))
	if err != nil {
		return nil, db.NotFound(err)
	}
	r.Chunks, err = s.chunks(ctx, tx, id)
	return r, err
}

// Runs lists runs of a migration, newest first.
func (s *Service) Runs(ctx context.Context, tx pgx.Tx, migID string, before string) ([]Run, error) {
	rows, err := tx.Query(ctx, `SELECT `+runCols+` FROM migration_runs WHERE migration_id=$1 AND ($2='' OR (started_at,id) < (SELECT started_at,id FROM migration_runs WHERE id=nullif($2,'')::uuid)) ORDER BY started_at DESC, id DESC LIMIT 200`, migID, before)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Run, error) { x, err := scanRun(r); return *x, err })
}

func (s *Service) chunks(ctx context.Context, tx pgx.Tx, runID string) ([]Chunk, error) {
	rows, err := tx.Query(ctx, `SELECT id,table_name,seq,level,lo,hi,status,attempts,rows,rejected,source_sha,accepted_sha,target_sha,source_ms,target_ms,throttled_ms,
		error,rejects_sample FROM migration_chunks WHERE run_id=$1 ORDER BY level, table_name, seq`, runID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Chunk, error) {
		var c Chunk
		var sample []byte
		err := r.Scan(&c.ID, &c.Table, &c.Seq, &c.Level, &c.Lo, &c.Hi, &c.Status, &c.Attempts, &c.Rows, &c.Rejected, &c.SourceSHA, &c.AcceptedSHA, &c.TargetSHA,
			&c.SourceMS, &c.TargetMS, &c.ThrottledMS, &c.Error, &sample)
		if len(sample) > 0 {
			c.Sample = sample
		}
		return c, err
	})
}

func (s *Service) activeRun(ctx context.Context, tx pgx.Tx, migID string) (string, error) {
	var id string
	err := tx.QueryRow(ctx, `SELECT id FROM migration_runs WHERE migration_id=$1 AND status IN ('planning','running','paused','validating') LIMIT 1`, migID).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return id, err
}

func (s *Service) newRun(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, m *Migration, waveID *string, kind string, version, sample int, quiesced bool, status string) (*Run, error) {
	if active, err := s.activeRun(ctx, tx, m.ID); err != nil {
		return nil, err
	} else if active != "" {
		return nil, conflict("run %s is still active; wait for it or pause it", active)
	}
	id := ids.New()
	wf, err := s.Engine.StartRun(ctx, tx, tenantID, cellID, "migration."+kind, "migration:"+m.ID, id, actor)
	if err != nil {
		return nil, err
	}
	parallel := min(2, m.MaxParallel)
	if _, err := tx.Exec(ctx, `INSERT INTO migration_runs(id,tenant_id,cell_id,migration_id,wave_id,kind,mapping_version,status,parallel,sample,quiesced,workflow_run_id,started_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`, id, tenantID, cellID, m.ID, waveID, kind, version, status, parallel, sample, quiesced, wf, actor); err != nil {
		return nil, err
	}
	return scanRun(tx.QueryRow(ctx, `SELECT `+runCols+` FROM migration_runs WHERE id=$1`, id))
}

// StartRun starts a dry run or a copy of a wave.
func (s *Service) StartRun(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, migID, waveID string, in RunInput, now time.Time) (*Run, error) {
	m, err := s.lock(ctx, tx, migID)
	if err != nil {
		return nil, err
	}
	if m.Status != "assessed" && m.Status != "rolled_back" {
		return nil, conflict("migration is %s; runs need an assessed migration that has not been cut over", m.Status)
	}
	w, err := s.wave(ctx, tx, migID, waveID)
	if err != nil {
		return nil, err
	}
	mp, err := s.Latest(ctx, tx, migID)
	if err != nil || mp == nil {
		return nil, conflict("the migration has no mapping")
	}
	switch in.Kind {
	case "dry_run":
		if in.Sample <= 0 {
			in.Sample = 100
		}
		if in.Sample > 10000 {
			return nil, bad("sample must be at most 10000 rows per table")
		}
	case "copy", "":
		in.Kind, in.Sample = "copy", 0
		if mp.ApprovedBy == nil {
			return nil, conflict("mapping version %d has not been reviewed and approved", mp.Version)
		}
		if w.Status == "accepted" {
			return nil, conflict("wave %s is already accepted", w.Name)
		}
		if w.WindowStart != nil && now.Before(*w.WindowStart) || w.WindowEnd != nil && now.After(*w.WindowEnd) {
			return nil, &Error{Code: 409, Msg: "outside the wave's window", Details: map[string]any{"window_start": w.WindowStart, "window_end": w.WindowEnd}}
		}
		if m.Mode == "offline" && !in.ConfirmSourceQuiesced {
			return nil, bad("offline mode: confirm that writes to the source tables are stopped (confirm_source_quiesced)")
		}
	default:
		return nil, bad("kind must be copy or dry_run")
	}
	src, dst, err := s.refs(ctx, tx, m)
	if err != nil {
		return nil, err
	}
	run, err := s.newRun(ctx, tx, tenantID, cellID, actor, m, &w.ID, in.Kind, mp.Version, in.Sample, in.ConfirmSourceQuiesced, "planning")
	if err != nil {
		return nil, err
	}
	var ranges []provider.RangeRequest
	for _, t := range w.Tables {
		tm, _ := mp.Spec.Table(t)
		ranges = append(ranges, provider.RangeRequest{Table: tm.Source, Key: tm.Key})
	}
	if _, err := s.Engine.Enqueue(ctx, tx, workflow.Spec{TenantID: tenantID, CellID: cellID, RunID: *run.WorkflowRunID, Pool: jobs.PoolMigration, Kind: jobs.KindMigRanges,
		Key: "migration-ranges:" + run.ID, Input: jobs.MigrationInput{MigrationID: m.ID, RunID: run.ID, Connection: src, Target: dst, SourceSchema: m.SourceSchema,
			TargetSchema: m.TargetSchema, Ranges: ranges}, MaxAttempts: 4}); err != nil {
		return nil, err
	}
	if in.Kind == "copy" {
		if _, err := tx.Exec(ctx, `UPDATE migration_waves SET status='running' WHERE id=$1`, w.ID); err != nil {
			return nil, err
		}
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "migration.run_started", m.ID, map[string]any{"run_id": run.ID, "kind": in.Kind, "wave": w.Name,
		"mapping_version": mp.Version, "source_quiesced_confirmed": in.ConfirmSourceQuiesced}); err != nil {
		return nil, err
	}
	return s.GetRun(ctx, tx, m.ID, run.ID)
}

// SetPaused pauses or resumes a run. Chunks already handed to workers finish; no new ones start.
func (s *Service) SetPaused(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, migID, runID string, pause bool) (*Run, error) {
	r, err := s.GetRun(ctx, tx, migID, runID)
	if err != nil {
		return nil, err
	}
	from, to := "running", "paused"
	if !pause {
		from, to = "paused", "running"
	}
	if r.Status != from {
		return nil, conflict("run is %s", r.Status)
	}
	if _, err := tx.Exec(ctx, `UPDATE migration_runs SET status=$2 WHERE id=$1`, runID, to); err != nil {
		return nil, err
	}
	if r.WaveID != nil && r.Kind == "copy" {
		if _, err := tx.Exec(ctx, `UPDATE migration_waves SET status=$2 WHERE id=$1`, *r.WaveID, map[bool]string{true: "paused", false: "running"}[pause]); err != nil {
			return nil, err
		}
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "migration.run_"+to, migID, map[string]any{"run_id": runID}); err != nil {
		return nil, err
	}
	if !pause {
		if err := s.dispatch(ctx, tx, tenantID, cellID, runID); err != nil {
			return nil, err
		}
		if err := s.finishIfDone(ctx, tx, tenantID, cellID, runID); err != nil {
			return nil, err
		}
	}
	return s.GetRun(ctx, tx, migID, runID)
}

// Redrive re-runs the chunks that produced open rejects in a wave (CAP-MIG-010).
func (s *Service) Redrive(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, migID, waveID string) (*Run, error) {
	m, err := s.Get(ctx, tx, migID)
	if err != nil {
		return nil, err
	}
	if m.Status != "assessed" {
		return nil, conflict("migration is %s", m.Status)
	}
	w, err := s.wave(ctx, tx, migID, waveID)
	if err != nil {
		return nil, err
	}
	mp, err := s.Latest(ctx, tx, migID)
	if err != nil || mp == nil || mp.ApprovedBy == nil {
		return nil, conflict("the latest mapping must be approved before re-driving")
	}
	rows, err := tx.Query(ctx, `SELECT DISTINCT c.table_name, c.level, c.lo, c.hi FROM migration_rejects r JOIN migration_chunks c ON c.id=r.chunk_id
		WHERE r.migration_id=$1 AND r.status='open' AND r.table_name = ANY($2) ORDER BY 1, 3 NULLS FIRST`, migID, w.Tables)
	if err != nil {
		return nil, err
	}
	type rng struct {
		table  string
		level  int
		lo, hi *int64
	}
	ranges, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (rng, error) { var x rng; return x, r.Scan(&x.table, &x.level, &x.lo, &x.hi) })
	if err != nil {
		return nil, err
	}
	if len(ranges) == 0 {
		return nil, conflict("wave %s has no open rejected records", w.Name)
	}
	run, err := s.newRun(ctx, tx, tenantID, cellID, actor, m, &w.ID, "redrive", mp.Version, 0, true, "running")
	if err != nil {
		return nil, err
	}
	for i, x := range ranges {
		if _, err := tx.Exec(ctx, `INSERT INTO migration_chunks(id,tenant_id,run_id,table_name,seq,level,lo,hi,status) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'pending')`,
			ids.New(), tenantID, run.ID, x.table, i, x.level, x.lo, x.hi); err != nil {
			return nil, err
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE migration_waves SET status='running' WHERE id=$1`, w.ID); err != nil {
		return nil, err
	}
	if err := s.dispatch(ctx, tx, tenantID, cellID, run.ID); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "migration.redrive_started", migID, map[string]any{"run_id": run.ID, "wave": w.Name, "chunks": len(ranges)}); err != nil {
		return nil, err
	}
	return s.GetRun(ctx, tx, migID, run.ID)
}

// Reject is one dead-lettered record.
type Reject struct {
	ID         string     `json:"id"`
	RunID      string     `json:"run_id"`
	ChunkID    string     `json:"chunk_id"`
	Table      string     `json:"table"`
	Key        string     `json:"key"`
	Reason     string     `json:"reason"`
	Row        string     `json:"row"`
	Status     string     `json:"status"`
	CreatedAt  time.Time  `json:"created_at"`
	ResolvedAt *time.Time `json:"resolved_at,omitempty"`
}

// Rejects lists dead-lettered records ("" = all statuses).
func (s *Service) Rejects(ctx context.Context, tx pgx.Tx, migID, status, before string, limit int) ([]Reject, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	rows, err := tx.Query(ctx, `SELECT id,run_id,chunk_id,table_name,row_key,reason,row_data,status,created_at,resolved_at FROM migration_rejects
		WHERE migration_id=$1 AND ($2='' OR status=$2) AND ($4='' OR (created_at,id) < (SELECT created_at,id FROM migration_rejects WHERE id=nullif($4,'')::uuid))
		ORDER BY created_at DESC, id DESC LIMIT $3`, migID, status, limit, before)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Reject, error) {
		var x Reject
		return x, r.Scan(&x.ID, &x.RunID, &x.ChunkID, &x.Table, &x.Key, &x.Reason, &x.Row, &x.Status, &x.CreatedAt, &x.ResolvedAt)
	})
}

// ---- engine handlers ----

// Register installs the job handlers. None are replayable: they advance run state.
func (s *Service) Register() {
	s.Engine.Register(jobs.KindMigAssess, workflow.Handler{OnSuccess: s.onAssess, OnFailure: s.onAssessFailure})
	s.Engine.Register(jobs.KindMigRanges, workflow.Handler{OnSuccess: s.onRanges, OnFailure: s.onRunJobFailure})
	s.Engine.Register(jobs.KindMigChunk, workflow.Handler{OnSuccess: s.onChunk, OnFailure: s.onChunkFailure})
	s.Engine.Register(jobs.KindMigValidate, workflow.Handler{OnSuccess: s.onValidate, OnFailure: s.onRunJobFailure})
	s.Engine.Register(jobs.KindMigClear, workflow.Handler{OnSuccess: s.onClear, OnFailure: s.onRunJobFailure})
	s.Engine.Register(jobs.KindMigProvision, workflow.Handler{OnSuccess: s.onProvision, OnFailure: s.onProvisionFailure})
}

func (s *Service) onAssess(ctx context.Context, tx pgx.Tx, job *workflow.Job, result json.RawMessage) error {
	var in jobs.MigrationInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return err
	}
	var res jobs.AssessResult
	if err := json.Unmarshal(result, &res); err != nil {
		return fmt.Errorf("decode assessment: %w", err)
	}
	a := assess(res.Source, res.Target)
	if _, err := tx.Exec(ctx, `UPDATE migrations SET status='assessed', assessment=$2, assessed_at=now(), assess_error=NULL WHERE id=$1 AND status='assessing'`,
		in.MigrationID, a); err != nil {
		return err
	}
	if mp, err := s.Latest(ctx, tx, in.MigrationID); err != nil {
		return err
	} else if mp == nil {
		spec := defaultMapping(a)
		if problems, warnings := validateMapping(a, spec); len(problems) == 0 {
			if _, err := s.storeMapping(ctx, tx, job.TenantID, in.MigrationID, "system:migration-assessor", spec, warnings); err != nil {
				return err
			}
		}
	}
	if err := s.Engine.FinishRun(ctx, tx, job.RunID, "succeeded", ""); err != nil {
		return err
	}
	if err := s.audit(ctx, tx, job.TenantID, job.CellID, "worker", "migration.assessed", in.MigrationID, map[string]any{"blockers": a.Blockers,
		"warnings": len(a.Warnings), "tables": len(a.Tables), "rows": a.TotalRows}); err != nil {
		return err
	}
	_, err := events.Publish(ctx, tx, job.TenantID, job.CellID, "migration.assessed", job.RunID, job.ID, map[string]any{"migration_id": in.MigrationID,
		"tables": len(a.Tables), "blockers": len(a.Blockers), "warnings": len(a.Warnings), "total_rows": a.TotalRows})
	return err
}

func (s *Service) onAssessFailure(ctx context.Context, tx pgx.Tx, job *workflow.Job, class, msg string) error {
	var in jobs.MigrationInput
	_ = json.Unmarshal(job.Input, &in)
	if _, err := tx.Exec(ctx, `UPDATE migrations SET status=CASE WHEN assessment IS NULL THEN 'draft' ELSE 'assessed' END, assess_error=$2 WHERE id=$1 AND status='assessing'`,
		in.MigrationID, class+": "+msg); err != nil {
		return err
	}
	return s.Engine.FinishRun(ctx, tx, job.RunID, "failed", msg)
}

func (s *Service) lockRun(ctx context.Context, tx pgx.Tx, runID string) (*Run, error) {
	return scanRun(tx.QueryRow(ctx, `SELECT `+runCols+` FROM migration_runs WHERE id=$1 FOR UPDATE`, runID))
}

func tableLevels(m *Migration) map[string]int {
	out := map[string]int{}
	if m.Assessment != nil {
		for i, lvl := range m.Assessment.Levels {
			for _, t := range lvl {
				out[t] = i
			}
		}
	}
	return out
}

// plan splits each table into deterministic key ranges. The first and last ranges are open
// so that together they cover every possible key.
func plan(r provider.TableRange, chunkRows int) [][2]*int64 {
	if r.Key == "" || r.Rows == 0 || r.Min == nil || r.Max == nil {
		return [][2]*int64{{nil, nil}}
	}
	n := (r.Rows + int64(chunkRows) - 1) / int64(chunkRows)
	span := *r.Max - *r.Min + 1
	n = min(n, span)
	if n <= 1 {
		return [][2]*int64{{nil, nil}}
	}
	width := (span + n - 1) / n
	out := [][2]*int64{}
	var lo *int64
	for i := int64(1); i < n; i++ {
		b := *r.Min + i*width
		if b > *r.Max {
			break
		}
		hi := b
		out = append(out, [2]*int64{lo, &hi})
		lo = &hi
	}
	return append(out, [2]*int64{lo, nil})
}

func (s *Service) onRanges(ctx context.Context, tx pgx.Tx, job *workflow.Job, result json.RawMessage) error {
	var in jobs.MigrationInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return err
	}
	var ranges []provider.TableRange
	if err := json.Unmarshal(result, &ranges); err != nil {
		return fmt.Errorf("decode ranges: %w", err)
	}
	run, err := s.lockRun(ctx, tx, in.RunID)
	if err != nil || run.Status != "planning" {
		return err
	}
	m, err := s.Get(ctx, tx, in.MigrationID)
	if err != nil {
		return err
	}
	lv := tableLevels(m)
	planned := map[string]any{}
	for _, r := range ranges {
		parts := plan(r, m.ChunkRows)
		if run.Kind == "dry_run" {
			parts = [][2]*int64{{nil, nil}}
		}
		planned[r.Table] = map[string]any{"rows": r.Rows, "min": r.Min, "max": r.Max, "chunks": len(parts), "key": r.Key}
		for i, p := range parts {
			if _, err := tx.Exec(ctx, `INSERT INTO migration_chunks(id,tenant_id,run_id,table_name,seq,level,lo,hi,status) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'pending')
				ON CONFLICT (run_id,table_name,seq) DO NOTHING`, ids.New(), job.TenantID, run.ID, r.Table, i, lv[r.Table], p[0], p[1]); err != nil {
				return err
			}
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE migration_runs SET status='running', summary=jsonb_build_object('planned', $2::jsonb) WHERE id=$1`, run.ID, planned); err != nil {
		return err
	}
	if err := s.dispatch(ctx, tx, job.TenantID, job.CellID, run.ID); err != nil {
		return err
	}
	return s.finishIfDone(ctx, tx, job.TenantID, job.CellID, run.ID)
}

// dispatch hands pending chunks to workers, up to the run's current parallelism, and only
// once every chunk of tables they depend on (lower levels) has finished.
func (s *Service) dispatch(ctx context.Context, tx pgx.Tx, tenantID, cellID, runID string) error {
	run, err := s.lockRun(ctx, tx, runID)
	if err != nil || run.Status != "running" {
		return err
	}
	var queued int
	var level *int
	if err := tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE status='queued'), min(level) FILTER (WHERE status IN ('pending','queued'))
		FROM migration_chunks WHERE run_id=$1`, runID).Scan(&queued, &level); err != nil {
		return err
	}
	free := run.Parallel - queued
	if free <= 0 || level == nil {
		return nil
	}
	rows, err := tx.Query(ctx, `SELECT id FROM migration_chunks WHERE run_id=$1 AND status='pending' AND level=$2 ORDER BY table_name, seq LIMIT $3`, runID, *level, free)
	if err != nil {
		return err
	}
	pending, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(pending) == 0 {
		return err
	}
	m, err := s.Get(ctx, tx, run.MigrationID)
	if err != nil {
		return err
	}
	mp, err := s.mapping(ctx, tx, m.ID, run.MappingVersion)
	if err != nil {
		return err
	}
	src, dst, err := s.refs(ctx, tx, m)
	if err != nil {
		return err
	}
	rps := 0
	if m.RowsPerSecond > 0 {
		rps = max(1, m.RowsPerSecond/run.Parallel)
	}
	for _, id := range pending {
		var table string
		var lo, hi *int64
		if err := tx.QueryRow(ctx, `SELECT table_name, lo, hi FROM migration_chunks WHERE id=$1`, id).Scan(&table, &lo, &hi); err != nil {
			return err
		}
		tm, ok := mp.Spec.Table(table)
		if !ok {
			return fmt.Errorf("table %s missing from mapping %d", table, run.MappingVersion)
		}
		req := provider.ChunkRequest{SourceSchema: m.SourceSchema, SourceTable: tm.Source, TargetSchema: m.TargetSchema, TargetTable: tm.Target,
			Key: tm.Key, TargetKey: tm.TargetKey(), Lo: lo, Hi: hi, Columns: tm.Columns, DryRun: run.Kind == "dry_run", Limit: run.Sample, RowsPerSecond: rps}
		jobID, err := s.Engine.Enqueue(ctx, tx, workflow.Spec{TenantID: tenantID, CellID: cellID, RunID: *run.WorkflowRunID, Pool: jobs.PoolMigration,
			Kind: jobs.KindMigChunk, Key: "migration-chunk:" + id, Input: jobs.MigrationInput{MigrationID: m.ID, RunID: run.ID, ChunkID: id, Connection: src,
				Target: dst, SourceSchema: m.SourceSchema, TargetSchema: m.TargetSchema, Chunk: &req}, MaxAttempts: 5})
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE migration_chunks SET status='queued', job_id=$2 WHERE id=$1`, id, jobID); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) onChunk(ctx context.Context, tx pgx.Tx, job *workflow.Job, result json.RawMessage) error {
	var in jobs.MigrationInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return err
	}
	var res provider.ChunkResult
	if err := json.Unmarshal(result, &res); err != nil {
		return fmt.Errorf("decode chunk result: %w", err)
	}
	run, err := s.lockRun(ctx, tx, in.RunID)
	if err != nil {
		return err
	}
	var status, table string
	var lo, hi *int64
	if err := tx.QueryRow(ctx, `SELECT status, table_name, lo, hi FROM migration_chunks WHERE id=$1 FOR UPDATE`, in.ChunkID).Scan(&status, &table, &lo, &hi); err != nil {
		return err
	}
	if status != "queued" {
		return nil
	}
	cstatus, cerr := "succeeded", (*string)(nil)
	if !res.DryRun && res.AcceptedSHA != res.TargetSHA {
		cstatus = "failed"
		e := "reconciliation failed: target checksum differs from the accepted rows"
		cerr = &e
	}
	var sample any
	if res.DryRun && len(res.Rejects) > 0 {
		sample = res.Rejects[:min(len(res.Rejects), 20)]
	}
	if _, err := tx.Exec(ctx, `UPDATE migration_chunks SET status=$2, attempts=$3, rows=$4, rejected=$5, source_sha=$6, accepted_sha=$7, target_sha=$8,
		source_ms=$9, target_ms=$10, throttled_ms=$11, error=$12, rejects_sample=$13, finished_at=now() WHERE id=$1`, in.ChunkID, cstatus, job.Attempt,
		res.Rows, res.Rejected, res.SourceSHA, res.AcceptedSHA, res.TargetSHA, res.SourceMS, res.TargetMS, res.ThrottledMS, cerr, sample); err != nil {
		return err
	}
	if !res.DryRun {
		// The range was rewritten: earlier open rejects inside it are superseded (re-drive).
		if _, err := tx.Exec(ctx, `UPDATE migration_rejects SET status='resolved', resolved_at=now(), resolved_by_run=$4
			WHERE migration_id=$1 AND table_name=$2 AND status='open' AND run_id<>$4 AND chunk_id<>$3
			AND ($5::bigint IS NULL OR (row_key ~ '^-?[0-9]+$' AND row_key::bigint >= $5)) AND ($6::bigint IS NULL OR (row_key ~ '^-?[0-9]+$' AND row_key::bigint < $6))`,
			in.MigrationID, table, in.ChunkID, run.ID, lo, hi); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM migration_rejects WHERE chunk_id=$1`, in.ChunkID); err != nil {
			return err
		}
		for _, r := range res.Rejects {
			if _, err := tx.Exec(ctx, `INSERT INTO migration_rejects(id,tenant_id,migration_id,run_id,chunk_id,table_name,row_key,reason,row_data,status)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,'open')`, ids.New(), job.TenantID, in.MigrationID, run.ID, in.ChunkID, table, r.Key, r.Reason, r.Row); err != nil {
				return err
			}
		}
	}
	// Adaptive load protection (CAP-MIG-009): slow chunks lower parallelism, fast ones raise it.
	var maxPar, target int
	if err := tx.QueryRow(ctx, `SELECT max_parallel, target_chunk_ms FROM migrations WHERE id=$1`, in.MigrationID).Scan(&maxPar, &target); err != nil {
		return err
	}
	took := res.SourceMS + res.TargetMS
	next := run.Parallel
	switch {
	case took > int64(2*target) && run.Parallel > 1:
		next = run.Parallel - 1
	case took < int64(target/2) && run.Parallel < maxPar:
		next = run.Parallel + 1
	}
	if next != run.Parallel {
		adj := map[string]any{"at": time.Now().UTC(), "from": run.Parallel, "to": next, "chunk_ms": took, "target_chunk_ms": target}
		if _, err := tx.Exec(ctx, `UPDATE migration_runs SET parallel=$2, adjustments = adjustments || jsonb_build_array($3::jsonb) WHERE id=$1`, run.ID, next, adj); err != nil {
			return err
		}
	}
	if err := s.dispatch(ctx, tx, job.TenantID, job.CellID, run.ID); err != nil {
		return err
	}
	return s.finishIfDone(ctx, tx, job.TenantID, job.CellID, run.ID)
}

func (s *Service) onChunkFailure(ctx context.Context, tx pgx.Tx, job *workflow.Job, class, msg string) error {
	var in jobs.MigrationInput
	_ = json.Unmarshal(job.Input, &in)
	if _, err := s.lockRun(ctx, tx, in.RunID); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `UPDATE migration_chunks SET status='failed', attempts=$2, error=$3, finished_at=now() WHERE id=$1 AND status='queued'`,
		in.ChunkID, job.Attempt, class+": "+msg)
	if err != nil || tag.RowsAffected() == 0 {
		return err
	}
	if err := s.dispatch(ctx, tx, job.TenantID, job.CellID, in.RunID); err != nil {
		return err
	}
	return s.finishIfDone(ctx, tx, job.TenantID, job.CellID, in.RunID)
}

type runTotals struct {
	Chunks      int   `json:"chunks"`
	Succeeded   int   `json:"succeeded"`
	Failed      int   `json:"failed"`
	Rows        int64 `json:"rows"`
	Rejected    int64 `json:"rejected"`
	Retries     int   `json:"retries"`
	ThrottledMS int64 `json:"throttled_ms"`
	DurationMS  int64 `json:"duration_ms"`
	RowsPerSec  int64 `json:"rows_per_second"`
}

func (s *Service) totals(ctx context.Context, tx pgx.Tx, runID string) (runTotals, map[string][2]int64, error) {
	var t runTotals
	var started time.Time
	if err := tx.QueryRow(ctx, `SELECT count(c.id), count(*) FILTER (WHERE c.status='succeeded'), count(*) FILTER (WHERE c.status='failed'),
		COALESCE(sum(c.rows),0), COALESCE(sum(c.rejected),0), COALESCE(sum(GREATEST(c.attempts-1,0)),0), COALESCE(sum(c.throttled_ms),0), r.started_at
		FROM migration_runs r LEFT JOIN migration_chunks c ON c.run_id=r.id WHERE r.id=$1 GROUP BY r.started_at`, runID).
		Scan(&t.Chunks, &t.Succeeded, &t.Failed, &t.Rows, &t.Rejected, &t.Retries, &t.ThrottledMS, &started); err != nil {
		return t, nil, err
	}
	t.DurationMS = time.Since(started).Milliseconds()
	if t.DurationMS > 0 {
		t.RowsPerSec = t.Rows * 1000 / t.DurationMS
	}
	rows, err := tx.Query(ctx, `SELECT table_name, COALESCE(sum(rows),0), COALESCE(sum(rejected),0) FROM migration_chunks WHERE run_id=$1 GROUP BY 1`, runID)
	if err != nil {
		return t, nil, err
	}
	defer rows.Close()
	per := map[string][2]int64{}
	for rows.Next() {
		var name string
		var r, j int64
		if err := rows.Scan(&name, &r, &j); err != nil {
			return t, nil, err
		}
		per[name] = [2]int64{r, j}
	}
	return t, per, rows.Err()
}

// finishIfDone closes a run whose chunks have all finished: dry runs end with a summary,
// copies and re-drives continue with validation.
func (s *Service) finishIfDone(ctx context.Context, tx pgx.Tx, tenantID, cellID, runID string) error {
	run, err := s.lockRun(ctx, tx, runID)
	if err != nil || run.Status != "running" {
		return err
	}
	var open int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM migration_chunks WHERE run_id=$1 AND status IN ('pending','queued')`, runID).Scan(&open); err != nil || open > 0 {
		return err
	}
	t, per, err := s.totals(ctx, tx, runID)
	if err != nil {
		return err
	}
	if t.Failed > 0 {
		return s.failRun(ctx, tx, tenantID, cellID, run, fmt.Sprintf("%d of %d chunks failed", t.Failed, t.Chunks), t)
	}
	if run.Kind == "dry_run" {
		if _, err := tx.Exec(ctx, `UPDATE migration_runs SET status='succeeded', finished_at=now(), summary = COALESCE(summary,'{}'::jsonb) || jsonb_build_object('totals',$2::jsonb,'tables',$3::jsonb)
			WHERE id=$1`, runID, t, per); err != nil {
			return err
		}
		if err := s.Engine.FinishRun(ctx, tx, *run.WorkflowRunID, "succeeded", ""); err != nil {
			return err
		}
		return s.publishRun(ctx, tx, tenantID, cellID, run, "succeeded", nil, t)
	}
	m, err := s.Get(ctx, tx, run.MigrationID)
	if err != nil {
		return err
	}
	mp, err := s.mapping(ctx, tx, m.ID, run.MappingVersion)
	if err != nil {
		return err
	}
	var tables []string
	for name := range per {
		tables = append(tables, name)
	}
	slices.Sort(tables)
	if _, err := tx.Exec(ctx, `UPDATE migration_runs SET status='validating', summary = COALESCE(summary,'{}'::jsonb) || jsonb_build_object('totals',$2::jsonb,'tables',$3::jsonb)
		WHERE id=$1`, runID, t, per); err != nil {
		return err
	}
	if run.WaveID != nil {
		if _, err := tx.Exec(ctx, `UPDATE migration_waves SET status='validating' WHERE id=$1`, *run.WaveID); err != nil {
			return err
		}
	}
	return s.enqueueValidate(ctx, tx, tenantID, cellID, m, mp, run, tables)
}

func (s *Service) enqueueValidate(ctx context.Context, tx pgx.Tx, tenantID, cellID string, m *Migration, mp *Mapping, run *Run, tables []string) error {
	src, dst, err := s.refs(ctx, tx, m)
	if err != nil {
		return err
	}
	var vt []provider.ValidateTable
	for _, name := range tables {
		tm, ok := mp.Spec.Table(name)
		if !ok {
			continue
		}
		rows, err := tx.Query(ctx, `SELECT row_key FROM migration_rejects WHERE migration_id=$1 AND table_name=$2 AND status='open' ORDER BY row_key`, m.ID, name)
		if err != nil {
			return err
		}
		keys, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		vt = append(vt, provider.ValidateTable{SourceSchema: m.SourceSchema, SourceTable: tm.Source, TargetSchema: m.TargetSchema, TargetTable: tm.Target,
			Key: tm.Key, TargetKey: tm.TargetKey(), Columns: tm.Columns, Sample: 100, Rejected: keys})
	}
	_, err = s.Engine.Enqueue(ctx, tx, workflow.Spec{TenantID: tenantID, CellID: cellID, RunID: *run.WorkflowRunID, Pool: jobs.PoolMigration, Kind: jobs.KindMigValidate,
		Key: "migration-validate:" + run.ID, Input: jobs.MigrationInput{MigrationID: m.ID, RunID: run.ID, Connection: src, Target: dst, SourceSchema: m.SourceSchema,
			TargetSchema: m.TargetSchema, Validate: vt}, MaxAttempts: 4})
	return err
}

func (s *Service) failRun(ctx context.Context, tx pgx.Tx, tenantID, cellID string, run *Run, msg string, t runTotals) error {
	if _, err := tx.Exec(ctx, `UPDATE migration_runs SET status='failed', error=$2, finished_at=now(),
		summary = COALESCE(summary,'{}'::jsonb) || jsonb_build_object('totals',$3::jsonb) WHERE id=$1`, run.ID, msg, t); err != nil {
		return err
	}
	if run.WaveID != nil && (run.Kind == "copy" || run.Kind == "redrive") {
		if _, err := tx.Exec(ctx, `UPDATE migration_waves SET status='failed' WHERE id=$1`, *run.WaveID); err != nil {
			return err
		}
	}
	if err := s.Engine.FinishRun(ctx, tx, *run.WorkflowRunID, "failed", msg); err != nil {
		return err
	}
	f := false
	return s.publishRun(ctx, tx, tenantID, cellID, run, "failed", &f, t)
}

func (s *Service) publishRun(ctx context.Context, tx pgx.Tx, tenantID, cellID string, run *Run, status string, accepted *bool, t runTotals) error {
	p := map[string]any{"migration_id": run.MigrationID, "run_id": run.ID, "kind": run.Kind, "status": status, "rows": t.Rows, "rejected": t.Rejected}
	if accepted != nil {
		p["accepted"] = *accepted
	}
	if run.WaveID != nil {
		p["wave_id"] = *run.WaveID
	}
	if err := s.audit(ctx, tx, tenantID, cellID, "worker", "migration.run_"+status, run.MigrationID, p); err != nil {
		return err
	}
	_, err := events.Publish(ctx, tx, tenantID, cellID, "migration.run_finished", run.ID, "", p)
	return err
}

func (s *Service) onRunJobFailure(ctx context.Context, tx pgx.Tx, job *workflow.Job, class, msg string) error {
	var in jobs.MigrationInput
	_ = json.Unmarshal(job.Input, &in)
	run, err := s.lockRun(ctx, tx, in.RunID)
	if err != nil {
		return err
	}
	if slices.Contains([]string{"succeeded", "failed"}, run.Status) {
		return nil
	}
	t, _, _ := s.totals(ctx, tx, run.ID)
	return s.failRun(ctx, tx, job.TenantID, job.CellID, run, job.Kind+" failed: "+class+": "+msg, t)
}

// onValidate decides acceptance (CAP-MIG-012/003) and records evidence (CAP-MIG-017).
func (s *Service) onValidate(ctx context.Context, tx pgx.Tx, job *workflow.Job, result json.RawMessage) error {
	var in jobs.MigrationInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return err
	}
	var vals []provider.TableValidation
	if err := json.Unmarshal(result, &vals); err != nil {
		return fmt.Errorf("decode validation: %w", err)
	}
	run, err := s.lockRun(ctx, tx, in.RunID)
	if err != nil || (run.Status != "validating" && !(run.Kind == "final_check" && run.Status == "running")) {
		return err
	}
	t, per, err := s.totals(ctx, tx, run.ID)
	if err != nil {
		return err
	}
	reasons := []string{}
	ok := true
	for i := range vals {
		v := &vals[i]
		if !v.OK {
			ok = false
			reasons = append(reasons, v.Table+": validation failed")
		}
		// Drift (offline mode): the source must still hold what the run copied.
		if c, seen := per[v.Table]; seen && run.Kind == "copy" && c[0]+c[1] != v.SourceRows {
			ok, v.OK = false, false
			note := fmt.Sprintf("source changed during the run: copied %d+%d rejected rows, source now has %d", c[0], c[1], v.SourceRows)
			v.Notes = append(v.Notes, note)
			reasons = append(reasons, v.Table+": "+note)
		}
	}
	accepted := ok
	var w *Wave
	var openRejects int64
	if run.WaveID != nil {
		if w, err = s.wave(ctx, tx, run.MigrationID, *run.WaveID); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM migration_rejects WHERE migration_id=$1 AND status='open' AND table_name = ANY($2)`,
			run.MigrationID, w.Tables).Scan(&openRejects); err != nil {
			return err
		}
		if openRejects > int64(w.Acceptance.MaxRejected) {
			accepted = false
			reasons = append(reasons, fmt.Sprintf("%d open rejected records exceed the limit of %d", openRejects, w.Acceptance.MaxRejected))
		}
		if w.Acceptance.MaxMinutes > 0 && t.DurationMS > int64(w.Acceptance.MaxMinutes)*60_000 {
			accepted = false
			reasons = append(reasons, fmt.Sprintf("run took %d ms, more than %d minutes", t.DurationMS, w.Acceptance.MaxMinutes))
		}
	}
	chunks, err := s.chunks(ctx, tx, run.ID)
	if err != nil {
		return err
	}
	ledger := make([]map[string]any, 0, len(chunks))
	for _, c := range chunks {
		ledger = append(ledger, map[string]any{"table": c.Table, "seq": c.Seq, "lo": c.Lo, "hi": c.Hi, "rows": c.Rows, "rejected": c.Rejected,
			"source_sha256": c.SourceSHA, "accepted_sha256": c.AcceptedSHA, "target_sha256": c.TargetSHA, "attempts": c.Attempts})
	}
	mp, err := s.mapping(ctx, tx, run.MigrationID, run.MappingVersion)
	if err != nil {
		return err
	}
	vItem, _ := evidence.NewItem("validation", vals)
	cItem, _ := evidence.NewItem("chunk_ledger", ledger)
	mItem, _ := evidence.NewItem("mapping", map[string]any{"version": mp.Version, "digest": mp.Digest, "approved_by": mp.ApprovedBy, "spec": mp.Spec})
	summary := map[string]any{"migration_id": run.MigrationID, "run_id": run.ID, "kind": run.Kind, "accepted": accepted, "reasons": reasons,
		"rows": t.Rows, "rejected": t.Rejected, "open_rejects": openRejects, "chunks": t.Chunks, "retries": t.Retries, "duration_ms": t.DurationMS}
	if w != nil {
		summary["wave"] = w.Name
		summary["acceptance"] = w.Acceptance
	}
	ev, err := s.Evidence.Save(ctx, tx, job.TenantID, job.CellID, &evidence.Bundle{Subject: "migration:" + run.MigrationID, Kind: "migration_" + run.Kind,
		CreatedAt: time.Now().UTC(), Items: []evidence.BundleItem{vItem, cItem, mItem}, Summary: summary})
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE migration_runs SET status='succeeded', validation=$2, accepted=$3, finished_at=now(), evidence_id=$4,
		summary = COALESCE(summary,'{}'::jsonb) || jsonb_build_object('totals',$5::jsonb,'reasons',$6::jsonb) WHERE id=$1`,
		run.ID, vals, accepted, ev.ID, t, reasons); err != nil {
		return err
	}
	if w != nil {
		if _, err := tx.Exec(ctx, `UPDATE migration_waves SET status=$2 WHERE id=$1`, w.ID, map[bool]string{true: "accepted", false: "rejected"}[accepted]); err != nil {
			return err
		}
	}
	if err := s.Engine.FinishRun(ctx, tx, *run.WorkflowRunID, "succeeded", ""); err != nil {
		return err
	}
	return s.publishRun(ctx, tx, job.TenantID, job.CellID, run, "succeeded", &accepted, t)
}
