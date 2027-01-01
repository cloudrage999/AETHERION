package migration

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/change"
	"github.com/aetherion/aetherion/internal/events"
	"github.com/aetherion/aetherion/internal/evidence"
	"github.com/aetherion/aetherion/internal/jobs"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/internal/workflow"
)

// FinalCheckMaxAge is how old the final validation may be when a cutover is approved.
const FinalCheckMaxAge = time.Hour

// Approval is a cutover or decommission decision (CAP-MIG-014/016).
type Approval struct {
	ID          string     `json:"id"`
	Kind        string     `json:"kind"`
	RunID       *string    `json:"run_id,omitempty"`
	Status      string     `json:"status"`
	Reason      string     `json:"reason"`
	RequestedBy string     `json:"requested_by"`
	DecidedBy   *string    `json:"decided_by,omitempty"`
	DecidedAt   *time.Time `json:"decided_at,omitempty"`
	Note        *string    `json:"note,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	// Environment decides which change freezes and maintenance windows apply to a cutover.
	Environment string `json:"environment,omitempty"`
	// NoBackupReason is why the cutover goes on without a recent backup of the source.
	NoBackupReason string `json:"no_backup_reason,omitempty"`
	// Readiness is the report as it was when the cutover was asked for or, once decided, at the decision.
	Readiness json.RawMessage `json:"readiness,omitempty"`
}

// Approvals lists the approvals of a migration.
func (s *Service) Approvals(ctx context.Context, tx pgx.Tx, migID string) ([]Approval, error) {
	rows, err := tx.Query(ctx, `SELECT id,kind,run_id::text,status,reason,requested_by,decided_by,decided_at,note,created_at,environment,no_backup_reason,readiness FROM migration_approvals
		WHERE migration_id=$1 ORDER BY created_at`, migID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Approval, error) {
		var a Approval
		return a, r.Scan(&a.ID, &a.Kind, &a.RunID, &a.Status, &a.Reason, &a.RequestedBy, &a.DecidedBy, &a.DecidedAt, &a.Note, &a.CreatedAt, &a.Environment, &a.NoBackupReason, &a.Readiness)
	})
}

// CutoverInput asks for a cutover.
type CutoverInput struct {
	Reason         string `json:"reason"`
	Environment    string `json:"environment"` // default production
	NoBackupReason string `json:"no_backup_reason"`
}

// RequestCutover checks that every mapped table was migrated in an accepted wave, starts a
// final validation of all tables and opens a cutover approval.
func (s *Service) RequestCutover(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, migID string, in CutoverInput) (*Approval, error) {
	reason := in.Reason
	in.NoBackupReason = strings.TrimSpace(in.NoBackupReason)
	if len(in.NoBackupReason) > 1000 {
		return nil, bad("no_backup_reason must be at most 1000 characters")
	}
	if strings.TrimSpace(reason) == "" {
		return nil, bad("reason required")
	}
	m, err := s.lock(ctx, tx, migID)
	if err != nil {
		return nil, err
	}
	if m.Status != "assessed" {
		return nil, conflict("migration is %s; cutover needs an assessed migration", m.Status)
	}
	mp, err := s.Latest(ctx, tx, migID)
	if err != nil || mp == nil || mp.ApprovedBy == nil {
		return nil, conflict("the latest mapping must be approved")
	}
	waves, err := s.Waves(ctx, tx, migID)
	if err != nil {
		return nil, err
	}
	covered := map[string]bool{}
	for _, w := range waves {
		if w.Status != "accepted" {
			return nil, conflict("wave %s is %s; every wave must be accepted before cutover", w.Name, w.Status)
		}
		for _, t := range w.Tables {
			covered[t] = true
		}
	}
	var tables, missing []string
	for _, t := range mp.Spec.Tables {
		tables = append(tables, t.Source)
		if !covered[t.Source] {
			missing = append(missing, t.Source)
		}
	}
	if len(waves) == 0 || len(missing) > 0 {
		return nil, conflict("tables not migrated in any wave: %s", strings.Join(missing, ", "))
	}
	ready, err := s.readiness(ctx, tx, tenantID, m, in.Environment, in.NoBackupReason, nil)
	if err != nil {
		return nil, err
	}
	if err := ready.refuse(); err != nil {
		return nil, err
	}
	run, err := s.newRun(ctx, tx, tenantID, cellID, actor, m, nil, "final_check", mp.Version, 0, true, "running")
	if err != nil {
		return nil, err
	}
	if err := s.enqueueValidate(ctx, tx, tenantID, cellID, m, mp, run, tables); err != nil {
		return nil, err
	}
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO migration_approvals(id,tenant_id,migration_id,kind,run_id,status,reason,requested_by,environment,no_backup_reason,readiness) VALUES ($1,$2,$3,'cutover',$4,'pending',$5,$6,$7,$8,$9)`,
		id, tenantID, migID, run.ID, reason, actor, ready.Environment, in.NoBackupReason, ready); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE migrations SET status='cutover_pending' WHERE id=$1`, migID); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "migration.cutover_requested", migID, map[string]any{"approval_id": id, "final_check_run": run.ID, "reason": reason, "environment": ready.Environment, "no_backup_reason": in.NoBackupReason}); err != nil {
		return nil, err
	}
	return s.approval(ctx, tx, migID, id)
}

func (s *Service) approval(ctx context.Context, tx pgx.Tx, migID, id string) (*Approval, error) {
	as, err := s.Approvals(ctx, tx, migID)
	if err != nil {
		return nil, err
	}
	for _, a := range as {
		if a.ID == id {
			return &a, nil
		}
	}
	return nil, db.ErrNotFound
}

// RequestDecommission opens a separate approval to retire the source after cutover.
func (s *Service) RequestDecommission(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, migID, reason string) (*Approval, error) {
	if strings.TrimSpace(reason) == "" {
		return nil, bad("reason required")
	}
	m, err := s.lock(ctx, tx, migID)
	if err != nil {
		return nil, err
	}
	if m.Status != "cut_over" {
		return nil, conflict("migration is %s; decommissioning needs a completed cutover", m.Status)
	}
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO migration_approvals(id,tenant_id,migration_id,kind,status,reason,requested_by) VALUES ($1,$2,$3,'decommission','pending',$4,$5)`,
		id, tenantID, migID, reason, actor); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE migrations SET status='decommission_pending' WHERE id=$1`, migID); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "migration.decommission_requested", migID, map[string]any{"approval_id": id, "reason": reason}); err != nil {
		return nil, err
	}
	return s.approval(ctx, tx, migID, id)
}

// Decide approves or rejects a pending approval. The requester can never decide their own
// request; a cutover also needs a passing final validation, and during a change freeze or outside the
// maintenance windows an admin or owner (roles are the caller's) who says why it cannot wait.
func (s *Service) Decide(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, roles []string, migID, approvalID string, approve bool, note string) (*Approval, error) {
	m, err := s.lock(ctx, tx, migID)
	if err != nil {
		return nil, err
	}
	a, err := s.approval(ctx, tx, migID, approvalID)
	if err != nil {
		return nil, err
	}
	if a.Status != "pending" {
		return nil, conflict("approval is already %s", a.Status)
	}
	if a.RequestedBy == actor {
		return nil, forbidden("the requester cannot decide their own %s request", a.Kind)
	}
	status := "rejected"
	var ready *Readiness
	if approve {
		status = "approved"
	}
	if approve && a.Kind == "cutover" {
		var runStatus string
		var accepted *bool
		var finished *time.Time
		if err := tx.QueryRow(ctx, `SELECT status, accepted, finished_at FROM migration_runs WHERE id=$1`, a.RunID).Scan(&runStatus, &accepted, &finished); err != nil {
			return nil, err
		}
		if runStatus != "succeeded" || accepted == nil || !*accepted {
			return nil, &Error{Code: 409, Msg: "the final validation has not passed", Details: map[string]any{"run_id": a.RunID, "run_status": runStatus}}
		}
		if finished == nil || time.Since(*finished) > FinalCheckMaxAge {
			return nil, &Error{Code: 409, Msg: fmt.Sprintf("the final validation is older than %s and says nothing about what was written since; reject this request and ask for the cutover again, which compares the tables again", FinalCheckMaxAge),
				Details: map[string]any{"run_id": a.RunID, "finished_at": finished}}
		}
		if ready, err = s.readiness(ctx, tx, tenantID, m, a.Environment, a.NoBackupReason, a); err != nil {
			return nil, err
		}
		if err := ready.refuse(); err != nil {
			return nil, err
		}
		if _, err := change.PassHolds(ctx, tx, tenantID, a.Environment, roles, note); err != nil {
			return nil, holdErr(err)
		}
		if _, err := tx.Exec(ctx, `UPDATE migration_approvals SET readiness=$2 WHERE id=$1`, approvalID, ready); err != nil {
			return nil, err
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE migration_approvals SET status=$2, decided_by=$3, decided_at=now(), note=$4 WHERE id=$1`, approvalID, status, actor, note); err != nil {
		return nil, err
	}
	next := map[string]map[bool]string{"cutover": {true: "cut_over", false: "assessed"}, "decommission": {true: "decommissioned", false: "cut_over"}}[a.Kind][approve]
	stamp := map[string]string{"cut_over": ", cutover_at=now()", "decommissioned": ", decommissioned_at=now()"}[next]
	if _, err := tx.Exec(ctx, `UPDATE migrations SET status=$2`+stamp+` WHERE id=$1`, migID, next); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "migration."+a.Kind+"_"+status, migID, map[string]any{"approval_id": approvalID, "note": note}); err != nil {
		return nil, err
	}
	if approve {
		payload := map[string]any{"migration_id": migID, "kind": a.Kind, "approved_by": actor}
		if a.Kind == "cutover" {
			rep, err := s.Report(ctx, tx, migID)
			if err != nil {
				return nil, err
			}
			item, _ := evidence.NewItem("migration_report", rep)
			checks, err := evidence.NewItem("readiness", ready)
			if err != nil {
				return nil, err
			}
			ev, err := s.Evidence.Save(ctx, tx, tenantID, cellID, &evidence.Bundle{Subject: "migration:" + migID, Kind: "migration_cutover", CreatedAt: time.Now().UTC(),
				Items: []evidence.BundleItem{item, checks}, Summary: map[string]any{"migration": m.Name, "approved_by": actor, "requested_by": a.RequestedBy, "reason": a.Reason}})
			if err != nil {
				return nil, err
			}
			if _, err := tx.Exec(ctx, `UPDATE migrations SET evidence_id=$2 WHERE id=$1`, migID, ev.ID); err != nil {
				return nil, err
			}
			payload["evidence_id"] = ev.ID
		}
		if _, err := events.Publish(ctx, tx, tenantID, cellID, "migration.approved", migID, "", payload); err != nil {
			return nil, err
		}
	}
	return s.approval(ctx, tx, migID, approvalID)
}

// RollbackPlan states honestly what a rollback can and cannot undo (CAP-MIG-015).
type RollbackPlan struct {
	Feasibility string   `json:"feasibility"` // full | partial | none
	Steps       []string `json:"steps"`
	Caveats     []string `json:"caveats"`
	Tables      []string `json:"tables"`
	NeedsAck    bool     `json:"requires_acknowledgement"`
}

// Rollback computes the rollback plan for the migration's current state.
func (s *Service) Rollback(ctx context.Context, tx pgx.Tx, migID string) (*RollbackPlan, error) {
	m, err := s.Get(ctx, tx, migID)
	if err != nil {
		return nil, err
	}
	p := &RollbackPlan{Feasibility: "full", Steps: []string{}, Caveats: []string{}, Tables: []string{}}
	mp, err := s.Latest(ctx, tx, migID)
	if err != nil {
		return nil, err
	}
	if mp != nil {
		for _, t := range mp.Spec.Tables {
			p.Tables = append(p.Tables, t.Target)
		}
	}
	switch m.Status {
	case "decommissioned", "decommission_pending":
		p.Feasibility = "none"
		p.Caveats = append(p.Caveats, "the source has been (or is being) decommissioned; recover it from a backup instead")
		return p, nil
	case "draft", "assessing":
		p.Feasibility = "none"
		p.Caveats = append(p.Caveats, "nothing has been copied yet")
		return p, nil
	case "rolled_back":
		p.Feasibility = "none"
		p.Caveats = append(p.Caveats, "already rolled back")
		return p, nil
	}
	p.Steps = append(p.Steps, "delete the migrated rows from every target table ("+strings.Join(p.Tables, ", ")+")",
		"leave the source untouched: it was only ever read", "mark the migration rolled back so it can be planned again")
	if m.Assessment != nil {
		for _, t := range m.Assessment.Tables {
			if t.TargetRows > 0 {
				p.Feasibility = "partial"
				p.Caveats = append(p.Caveats, fmt.Sprintf("%s had %d rows in the target before the migration; migrated ranges replaced them and rollback deletes them too. Restore them from a backup.", t.Table, t.TargetRows))
			}
		}
	}
	if m.Status == "cut_over" {
		p.Feasibility, p.NeedsAck = "partial", true
		p.Caveats = append(p.Caveats, "writes made to the target after cutover are deleted and are not copied back to the source (there is no reverse replication)")
	}
	return p, nil
}

// StartRollback clears the migrated target tables on the execution plane.
func (s *Service) StartRollback(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, migID, reason string, ack bool) (*Run, error) {
	if strings.TrimSpace(reason) == "" {
		return nil, bad("reason required")
	}
	plan, err := s.Rollback(ctx, tx, migID)
	if err != nil {
		return nil, err
	}
	if plan.Feasibility == "none" {
		return nil, &Error{Code: 409, Msg: "rollback is not possible", Details: map[string]any{"caveats": plan.Caveats}}
	}
	if plan.NeedsAck && !ack {
		return nil, &Error{Code: 409, Msg: "this rollback is partial; acknowledge its caveats", Details: map[string]any{"caveats": plan.Caveats}}
	}
	m, err := s.lock(ctx, tx, migID)
	if err != nil {
		return nil, err
	}
	mp, err := s.Latest(ctx, tx, migID)
	if err != nil || mp == nil {
		return nil, conflict("the migration has no mapping")
	}
	src, dst, err := s.refs(ctx, tx, m)
	if err != nil {
		return nil, err
	}
	run, err := s.newRun(ctx, tx, tenantID, cellID, actor, m, nil, "rollback", mp.Version, 0, false, "running")
	if err != nil {
		return nil, err
	}
	var clear []jobs.ClearTable
	for _, t := range mp.Spec.Tables {
		clear = append(clear, jobs.ClearTable{Table: t.Target, Key: t.TargetKey()})
	}
	slices.Reverse(clear) // children before parents
	if _, err := s.Engine.Enqueue(ctx, tx, workflow.Spec{TenantID: tenantID, CellID: cellID, RunID: *run.WorkflowRunID, Pool: jobs.PoolMigration, Kind: jobs.KindMigClear,
		Key: "migration-clear:" + run.ID, Input: jobs.MigrationInput{MigrationID: m.ID, RunID: run.ID, Connection: src, Target: dst, SourceSchema: m.SourceSchema,
			TargetSchema: m.TargetSchema, Clear: clear}, MaxAttempts: 3}); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "migration.rollback_started", migID, map[string]any{"run_id": run.ID, "reason": reason,
		"feasibility": plan.Feasibility, "caveats": plan.Caveats}); err != nil {
		return nil, err
	}
	return s.GetRun(ctx, tx, migID, run.ID)
}

func (s *Service) onClear(ctx context.Context, tx pgx.Tx, job *workflow.Job, result json.RawMessage) error {
	var in jobs.MigrationInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return err
	}
	run, err := s.lockRun(ctx, tx, in.RunID)
	if err != nil || run.Status != "running" {
		return err
	}
	var cleared map[string]int64
	_ = json.Unmarshal(result, &cleared)
	if _, err := tx.Exec(ctx, `UPDATE migration_runs SET status='succeeded', finished_at=now(), summary=jsonb_build_object('cleared',$2::jsonb) WHERE id=$1`, run.ID, cleared); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE migrations SET status='rolled_back', rolled_back_at=now() WHERE id=$1`, in.MigrationID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE migration_waves SET status='planned' WHERE migration_id=$1`, in.MigrationID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE migration_rejects SET status='resolved', resolved_at=now(), resolved_by_run=$2 WHERE migration_id=$1 AND status='open'`, in.MigrationID, run.ID); err != nil {
		return err
	}
	if err := s.Engine.FinishRun(ctx, tx, *run.WorkflowRunID, "succeeded", ""); err != nil {
		return err
	}
	var total int64
	for _, n := range cleared {
		total += n
	}
	return s.publishRun(ctx, tx, job.TenantID, job.CellID, run, "succeeded", nil, runTotals{Rows: total})
}

// Report is the migration report (CAP-MIG-017).
type Report struct {
	Migration   *Migration     `json:"migration"`
	Mapping     *Mapping       `json:"mapping,omitempty"`
	Waves       []WaveReport   `json:"waves"`
	OpenRejects int            `json:"open_rejects"`
	Approvals   []Approval     `json:"approvals"`
	Totals      map[string]any `json:"totals"`
	Evidence    []string       `json:"evidence_ids"`
}

// WaveReport summarises a wave and its runs.
type WaveReport struct {
	Wave Wave  `json:"wave"`
	Runs []Run `json:"runs"`
}

// Report assembles the report from stored runs; every number links to a run.
func (s *Service) Report(ctx context.Context, tx pgx.Tx, migID string) (*Report, error) {
	m, err := s.Get(ctx, tx, migID)
	if err != nil {
		return nil, err
	}
	r := &Report{Migration: m, Waves: []WaveReport{}, Evidence: []string{}, Totals: map[string]any{}}
	m.Assessment = nil // the report links to it rather than repeating it
	if r.Mapping, err = s.Latest(ctx, tx, migID); err != nil {
		return nil, err
	}
	waves, err := s.Waves(ctx, tx, migID)
	if err != nil {
		return nil, err
	}
	runs, err := s.Runs(ctx, tx, migID, "")
	if err != nil {
		return nil, err
	}
	var rows, rejected int64
	for _, w := range waves {
		wr := WaveReport{Wave: w, Runs: []Run{}}
		for _, run := range runs {
			if run.WaveID != nil && *run.WaveID == w.ID {
				wr.Runs = append(wr.Runs, run)
			}
		}
		r.Waves = append(r.Waves, wr)
	}
	for _, run := range runs {
		if run.EvidenceID != nil {
			r.Evidence = append(r.Evidence, *run.EvidenceID)
		}
		if (run.Kind == "copy" || run.Kind == "redrive") && run.Summary != nil {
			var sm struct {
				Totals runTotals `json:"totals"`
			}
			_ = json.Unmarshal(run.Summary, &sm)
			rows += sm.Totals.Rows
			rejected += sm.Totals.Rejected
		}
	}
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM migration_rejects WHERE migration_id=$1 AND status='open'`, migID).Scan(&r.OpenRejects); err != nil {
		return nil, err
	}
	if r.Approvals, err = s.Approvals(ctx, tx, migID); err != nil {
		return nil, err
	}
	r.Totals["rows_copied"] = rows
	r.Totals["rows_rejected"] = rejected
	r.Totals["runs"] = len(runs)
	return r, nil
}
