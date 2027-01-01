// Package dr provides disaster recovery plans and drills (CAP-BDR-013) and recovery runbooks
// with drill evidence (CAP-BDR-015).
//
// A drill restores the newest restorable backup of every policy in a plan into isolated
// scratch schemas (the same path as an automated restore test), then measures the recovery
// point actually achieved (age of the backup when the drill started) and the recovery time
// actually achieved (restore duration) against the plan's RPO/RTO targets. Nothing is
// restored over live data. A drill only passes when every restore succeeded and verified and
// both targets were met; a policy with no restorable backup fails the drill.
package dr

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/backup"
	"github.com/aetherion/aetherion/internal/evidence"
	"github.com/aetherion/aetherion/internal/ops"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
)

// Error is a typed failure with an HTTP-like status.
type Error struct {
	Code int
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

func bad(f string, a ...any) error      { return &Error{400, fmt.Sprintf(f, a...)} }
func conflict(f string, a ...any) error { return &Error{409, fmt.Sprintf(f, a...)} }

// Service wires DR.
type Service struct {
	DB       *db.DB
	Evidence *evidence.Service
	Backups  *backup.Service
	Ops      *ops.Service
	Log      *slog.Logger
	Now      func() time.Time
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func kindOf(actor string) string {
	switch {
	case strings.HasPrefix(actor, "system"):
		return "system"
	case strings.HasPrefix(actor, "token:"):
		return "api_token"
	}
	return "user"
}

func (s *Service) audit(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, action, target string, payload map[string]any) error {
	_, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: kindOf(actor), Action: action, Target: target, Outcome: "success", Payload: payload})
	return err
}

// Plan is a DR plan: which backup policies make up a recoverable system and the targets.
type Plan struct {
	ID                string     `json:"id"`
	Name              string     `json:"name"`
	Description       string     `json:"description"`
	PolicyIDs         []string   `json:"policy_ids"`
	RPOMinutes        int        `json:"rpo_minutes"`
	RTOMinutes        int        `json:"rto_minutes"`
	RunbookID         *string    `json:"runbook_id,omitempty"`
	DrillIntervalDays int        `json:"drill_interval_days"`
	OwnerID           *string    `json:"owner_id,omitempty"`
	CreatedBy         string     `json:"created_by"`
	CreatedAt         time.Time  `json:"created_at"`
	LastDrill         *Drill     `json:"last_drill,omitempty"`
	LastPassedAt      *time.Time `json:"last_passed_at,omitempty"`
	NextDrillDue      time.Time  `json:"next_drill_due"`
	DrillOverdue      bool       `json:"drill_overdue"`
}

// PlanInput creates a plan.
type PlanInput struct {
	Name              string   `json:"name"`
	Description       string   `json:"description"`
	PolicyIDs         []string `json:"policy_ids"`
	RPOMinutes        int      `json:"rpo_minutes"`
	RTOMinutes        int      `json:"rto_minutes"`
	RunbookID         *string  `json:"runbook_id"`
	DrillIntervalDays int      `json:"drill_interval_days"`
}

// Drill is one execution of a plan.
type Drill struct {
	ID              string          `json:"id"`
	PlanID          string          `json:"plan_id"`
	Status          string          `json:"status"`
	RunbookSnapshot json.RawMessage `json:"runbook_snapshot,omitempty"`
	Results         json.RawMessage `json:"results,omitempty"`
	EvidenceID      *string         `json:"evidence_id,omitempty"`
	StartedBy       string          `json:"started_by"`
	StartedAt       time.Time       `json:"started_at"`
	FinishedAt      *time.Time      `json:"finished_at,omitempty"`
	Items           []Item          `json:"items,omitempty"`
}

// Item is the per-policy part of a drill.
type Item struct {
	ID                 string   `json:"id"`
	PolicyID           string   `json:"policy_id"`
	Policy             string   `json:"policy"`
	BackupID           *string  `json:"backup_id,omitempty"`
	RestoreID          *string  `json:"restore_id,omitempty"`
	Status             string   `json:"status"`
	RPOAchievedMinutes *float64 `json:"rpo_achieved_minutes,omitempty"`
	RTOAchievedSeconds *float64 `json:"rto_achieved_seconds,omitempty"`
	RPOMet             *bool    `json:"rpo_met,omitempty"`
	RTOMet             *bool    `json:"rto_met,omitempty"`
	Detail             string   `json:"detail"`
}

const planCols = `id::text, name, description, policy_ids::text[], rpo_minutes, rto_minutes, runbook_id::text, drill_interval_days, owner_id::text, created_by, created_at`

func scanPlan(r pgx.Row) (*Plan, error) {
	var p Plan
	err := r.Scan(&p.ID, &p.Name, &p.Description, &p.PolicyIDs, &p.RPOMinutes, &p.RTOMinutes, &p.RunbookID, &p.DrillIntervalDays, &p.OwnerID, &p.CreatedBy, &p.CreatedAt)
	return &p, err
}

// CreatePlan validates and stores a plan.
func (s *Service) CreatePlan(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, ownerID *string, in PlanInput) (*Plan, error) {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len(in.Name) > 100 {
		return nil, bad("name is required (at most 100 characters)")
	}
	if len(in.Description) > 2000 {
		return nil, bad("description is at most 2000 characters")
	}
	if len(in.PolicyIDs) == 0 || len(in.PolicyIDs) > 50 {
		return nil, bad("policy_ids needs 1 to 50 backup policies")
	}
	seen := map[string]bool{}
	for _, id := range in.PolicyIDs {
		if seen[id] {
			return nil, bad("policy %s is listed twice", id)
		}
		seen[id] = true
		if _, err := s.Backups.GetPolicy(ctx, tx, id); err != nil {
			if err == db.ErrNotFound {
				return nil, bad("backup policy %s not found", id)
			}
			return nil, err
		}
	}
	if in.RPOMinutes < 1 || in.RPOMinutes > 525600 {
		return nil, bad("rpo_minutes must be between 1 and 525600")
	}
	if in.RTOMinutes < 1 || in.RTOMinutes > 43200 {
		return nil, bad("rto_minutes must be between 1 and 43200")
	}
	if in.DrillIntervalDays == 0 {
		in.DrillIntervalDays = 90
	}
	if in.DrillIntervalDays < 1 || in.DrillIntervalDays > 366 {
		return nil, bad("drill_interval_days must be between 1 and 366")
	}
	if in.RunbookID != nil {
		if _, err := s.Ops.GetRunbook(ctx, tx, *in.RunbookID); err != nil {
			if err == db.ErrNotFound {
				return nil, bad("runbook %s not found", *in.RunbookID)
			}
			return nil, err
		}
	}
	id := ids.New()
	_, err := tx.Exec(ctx, `INSERT INTO dr_plans (id, tenant_id, cell_id, name, description, policy_ids, rpo_minutes, rto_minutes, runbook_id, drill_interval_days, owner_id, created_by)
		VALUES ($1,$2,$3,$4,$5,$6::uuid[],$7,$8,$9,$10,$11,$12)`,
		id, tenantID, cellID, in.Name, in.Description, in.PolicyIDs, in.RPOMinutes, in.RTOMinutes, in.RunbookID, in.DrillIntervalDays, ownerID, actor)
	if err != nil {
		if db.IsUniqueViolation(err) {
			return nil, conflict("a DR plan named %q already exists", in.Name)
		}
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "dr.plan_created", "dr_plan:"+id,
		map[string]any{"name": in.Name, "policies": len(in.PolicyIDs), "rpo_minutes": in.RPOMinutes, "rto_minutes": in.RTOMinutes}); err != nil {
		return nil, err
	}
	return s.GetPlan(ctx, tx, id)
}

func (s *Service) decorate(ctx context.Context, tx pgx.Tx, p *Plan) error {
	var d Drill
	err := tx.QueryRow(ctx, `SELECT id::text, plan_id::text, status, evidence_id::text, started_by, started_at, finished_at FROM dr_drills WHERE plan_id=$1 ORDER BY started_at DESC LIMIT 1`, p.ID).
		Scan(&d.ID, &d.PlanID, &d.Status, &d.EvidenceID, &d.StartedBy, &d.StartedAt, &d.FinishedAt)
	switch {
	case err == nil:
		p.LastDrill = &d
	case err != pgx.ErrNoRows:
		return err
	}
	if err := tx.QueryRow(ctx, `SELECT max(finished_at) FROM dr_drills WHERE plan_id=$1 AND status='passed'`, p.ID).Scan(&p.LastPassedAt); err != nil {
		return err
	}
	base := p.CreatedAt
	if p.LastPassedAt != nil {
		base = *p.LastPassedAt
	}
	p.NextDrillDue = base.Add(time.Duration(p.DrillIntervalDays) * 24 * time.Hour)
	p.DrillOverdue = s.now().After(p.NextDrillDue)
	return nil
}

// GetPlan returns a plan with its last drill and when the next one is due.
func (s *Service) GetPlan(ctx context.Context, tx pgx.Tx, id string) (*Plan, error) {
	if !ids.Valid(id) {
		return nil, db.ErrNotFound
	}
	p, err := scanPlan(tx.QueryRow(ctx, `SELECT `+planCols+` FROM dr_plans WHERE id=$1`, id))
	if err != nil {
		return nil, db.NotFound(err)
	}
	return p, s.decorate(ctx, tx, p)
}

// Plans lists plans.
func (s *Service) Plans(ctx context.Context, tx pgx.Tx) ([]Plan, error) {
	rows, err := tx.Query(ctx, `SELECT `+planCols+` FROM dr_plans ORDER BY name`)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Plan, error) { p, err := scanPlan(r); return *p, err })
	if err != nil {
		return nil, err
	}
	for i := range out {
		if err := s.decorate(ctx, tx, &out[i]); err != nil {
			return nil, err
		}
	}
	if out == nil {
		out = []Plan{}
	}
	return out, nil
}

// StartDrill starts a drill: one isolated restore test per policy, from its newest
// restorable backup. The drill finishes when every restore has finished (Refresh/Tick).
func (s *Service) StartDrill(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, planID string) (*Drill, error) {
	p, err := s.GetPlan(ctx, tx, planID)
	if err != nil {
		return nil, err
	}
	if p.LastDrill != nil && p.LastDrill.Status == "running" {
		return nil, conflict("a drill of this plan is already running (%s)", p.LastDrill.ID)
	}
	var snapshot any
	if p.RunbookID != nil {
		if rb, err := s.Ops.GetRunbook(ctx, tx, *p.RunbookID); err == nil {
			snapshot = rb
		} else if err != db.ErrNotFound {
			return nil, err
		}
	}
	id := ids.New()
	start := s.now()
	if _, err := tx.Exec(ctx, `INSERT INTO dr_drills (id, tenant_id, cell_id, plan_id, status, runbook_snapshot, started_by, started_at) VALUES ($1,$2,$3,$4,'running',$5,$6,$7)`,
		id, tenantID, cellID, p.ID, snapshot, actor, start); err != nil {
		return nil, err
	}
	for _, pid := range p.PolicyIDs {
		it := Item{ID: ids.New(), PolicyID: pid, Status: "running"}
		pol, err := s.Backups.GetPolicy(ctx, tx, pid)
		switch {
		case err == db.ErrNotFound:
			it.Policy, it.Status, it.Detail = "(deleted)", "failed", "backup policy no longer exists"
		case err != nil:
			return nil, err
		default:
			it.Policy = pol.Name
			if err := s.startItem(ctx, tx, tenantID, cellID, actor, p, start, &it); err != nil {
				return nil, err
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO dr_drill_items (id, tenant_id, cell_id, drill_id, policy_id, policy, backup_id, restore_id, status, rpo_achieved_minutes, rpo_met, detail)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
			it.ID, tenantID, cellID, id, it.PolicyID, it.Policy, it.BackupID, it.RestoreID, it.Status, it.RPOAchievedMinutes, it.RPOMet, it.Detail); err != nil {
			return nil, err
		}
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "dr.drill_started", "dr_drill:"+id, map[string]any{"plan_id": p.ID, "plan": p.Name}); err != nil {
		return nil, err
	}
	// Policies without a restorable backup may already have decided the drill.
	return s.Refresh(ctx, tx, tenantID, cellID, id)
}

func (s *Service) startItem(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, p *Plan, start time.Time, it *Item) error {
	var chosen *backup.Backup
	bs, err := s.Backups.List(ctx, tx, backup.Filter{PolicyID: it.PolicyID, Limit: 50})
	if err != nil {
		return err
	}
	for i := range bs {
		b := &bs[i]
		if (b.Status == backup.StatusCompleted || b.Status == backup.StatusVerified) && b.CompletedAt != nil {
			chosen = b
			break
		}
	}
	if chosen == nil {
		it.Status, it.Detail = "failed", "no restorable backup (completed or verified) exists for this policy"
		return nil
	}
	it.BackupID = &chosen.ID
	age := start.Sub(*chosen.CompletedAt).Minutes()
	met := age <= float64(p.RPOMinutes)
	it.RPOAchievedMinutes, it.RPOMet = &age, &met
	rr, err := s.Backups.Verify(ctx, tx, tenantID, cellID, actor, chosen.ID)
	if err != nil {
		var be *backup.Error
		if ok := asBackupErr(err, &be); ok {
			it.Status, it.Detail = "failed", "restore test could not start: "+be.Msg
			return nil
		}
		return err
	}
	it.RestoreID = &rr.ID
	return nil
}

func asBackupErr(err error, out **backup.Error) bool {
	be, ok := err.(*backup.Error)
	if ok {
		*out = be
	}
	return ok
}

const drillCols = `id::text, plan_id::text, status, runbook_snapshot, results, evidence_id::text, started_by, started_at, finished_at`

func scanDrill(r pgx.Row) (*Drill, error) {
	var d Drill
	err := r.Scan(&d.ID, &d.PlanID, &d.Status, &d.RunbookSnapshot, &d.Results, &d.EvidenceID, &d.StartedBy, &d.StartedAt, &d.FinishedAt)
	return &d, err
}

func (s *Service) items(ctx context.Context, tx pgx.Tx, drillID string) ([]Item, error) {
	rows, err := tx.Query(ctx, `SELECT id::text, policy_id::text, policy, backup_id::text, restore_id::text, status, rpo_achieved_minutes, rto_achieved_seconds, rpo_met, rto_met, detail
		FROM dr_drill_items WHERE drill_id=$1 ORDER BY policy`, drillID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Item, error) {
		var it Item
		return it, r.Scan(&it.ID, &it.PolicyID, &it.Policy, &it.BackupID, &it.RestoreID, &it.Status, &it.RPOAchievedMinutes, &it.RTOAchievedSeconds, &it.RPOMet, &it.RTOMet, &it.Detail)
	})
}

// GetDrill returns a drill with its items.
func (s *Service) GetDrill(ctx context.Context, tx pgx.Tx, id string) (*Drill, error) {
	if !ids.Valid(id) {
		return nil, db.ErrNotFound
	}
	d, err := scanDrill(tx.QueryRow(ctx, `SELECT `+drillCols+` FROM dr_drills WHERE id=$1`, id))
	if err != nil {
		return nil, db.NotFound(err)
	}
	d.Items, err = s.items(ctx, tx, id)
	return d, err
}

// Drills lists the drills of a plan, newest first.
func (s *Service) Drills(ctx context.Context, tx pgx.Tx, planID string, before string, limit int) ([]Drill, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := tx.Query(ctx, `SELECT `+drillCols+` FROM dr_drills WHERE plan_id::text=$1 AND ($3='' OR (started_at,id) < (SELECT started_at,id FROM dr_drills WHERE id=nullif($3,'')::uuid)) ORDER BY started_at DESC, id DESC LIMIT $2`, planID, limit, before)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Drill, error) { d, err := scanDrill(r); return *d, err })
	if out == nil {
		out = []Drill{}
	}
	return out, err
}

// Refresh folds finished restore runs into a running drill and finalizes it once every item
// is decided. It is idempotent and safe to call from reads and from the scheduler.
func (s *Service) Refresh(ctx context.Context, tx pgx.Tx, tenantID, cellID, id string) (*Drill, error) {
	d, err := s.GetDrill(ctx, tx, id)
	if err != nil || d.Status != "running" {
		return d, err
	}
	var plan *Plan
	if plan, err = s.GetPlan(ctx, tx, d.PlanID); err != nil {
		return nil, err
	}
	pending := 0
	for i := range d.Items {
		it := &d.Items[i]
		if it.Status != "running" || it.RestoreID == nil {
			continue
		}
		rr, err := s.Backups.GetRestore(ctx, tx, *it.RestoreID)
		if err == db.ErrNotFound {
			it.Status, it.Detail = "failed", "restore run disappeared"
		} else if err != nil {
			return nil, err
		} else {
			switch rr.Status {
			case "running":
				pending++
				continue
			case "succeeded":
				it.Status, it.Detail = "succeeded", "restored into isolated schemas and verified against the backup manifest"
			case "mismatch":
				it.Status, it.Detail = "failed", "restored data did not match the backup manifest"
			default:
				msg := "restore failed"
				if rr.Error != nil {
					msg += ": " + *rr.Error
				}
				it.Status, it.Detail = "failed", msg
			}
			if rr.DurationMS != nil {
				sec := float64(*rr.DurationMS) / 1000
				met := sec <= float64(plan.RTOMinutes*60)
				it.RTOAchievedSeconds, it.RTOMet = &sec, &met
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE dr_drill_items SET status=$2, detail=$3, rto_achieved_seconds=$4, rto_met=$5 WHERE id=$1`,
			it.ID, it.Status, it.Detail, it.RTOAchievedSeconds, it.RTOMet); err != nil {
			return nil, err
		}
	}
	if pending > 0 {
		return d, nil
	}
	return s.finalize(ctx, tx, tenantID, cellID, plan, d)
}

// Result summarizes a finished drill.
type Result struct {
	Passed             bool     `json:"passed"`
	Items              int      `json:"items"`
	Succeeded          int      `json:"succeeded"`
	Failed             int      `json:"failed"`
	RPOTargetMinutes   int      `json:"rpo_target_minutes"`
	RTOTargetMinutes   int      `json:"rto_target_minutes"`
	WorstRPOMinutes    *float64 `json:"worst_rpo_minutes,omitempty"`
	WorstRTOSeconds    *float64 `json:"worst_rto_seconds,omitempty"`
	RPOMet             bool     `json:"rpo_met"`
	RTOMet             bool     `json:"rto_met"`
	Failures           []string `json:"failures"`
	RestoresIntoLive   bool     `json:"restores_into_live"`
	RunbookVersionUsed *int     `json:"runbook_version_used,omitempty"`
}

func summarize(plan *Plan, d *Drill) Result {
	r := Result{Items: len(d.Items), RPOTargetMinutes: plan.RPOMinutes, RTOTargetMinutes: plan.RTOMinutes, RPOMet: true, RTOMet: true, Failures: []string{}}
	for _, it := range d.Items {
		if it.Status == "succeeded" {
			r.Succeeded++
		} else {
			r.Failed++
			r.Failures = append(r.Failures, it.Policy+": "+it.Detail)
		}
		if it.RPOAchievedMinutes != nil && (r.WorstRPOMinutes == nil || *it.RPOAchievedMinutes > *r.WorstRPOMinutes) {
			v := *it.RPOAchievedMinutes
			r.WorstRPOMinutes = &v
		}
		if it.RTOAchievedSeconds != nil && (r.WorstRTOSeconds == nil || *it.RTOAchievedSeconds > *r.WorstRTOSeconds) {
			v := *it.RTOAchievedSeconds
			r.WorstRTOSeconds = &v
		}
		if it.RPOMet == nil || !*it.RPOMet {
			r.RPOMet = false
			if it.RPOMet != nil {
				r.Failures = append(r.Failures, fmt.Sprintf("%s: recovery point %.1f min exceeds the %d min target", it.Policy, *it.RPOAchievedMinutes, plan.RPOMinutes))
			}
		}
		if it.RTOMet == nil || !*it.RTOMet {
			r.RTOMet = false
			if it.RTOMet != nil {
				r.Failures = append(r.Failures, fmt.Sprintf("%s: recovery time %.1f s exceeds the %d min target", it.Policy, *it.RTOAchievedSeconds, plan.RTOMinutes))
			}
		}
	}
	r.Passed = r.Failed == 0 && r.RPOMet && r.RTOMet && r.Items > 0
	return r
}

func (s *Service) finalize(ctx context.Context, tx pgx.Tx, tenantID, cellID string, plan *Plan, d *Drill) (*Drill, error) {
	res := summarize(plan, d)
	var rb *ops.Runbook
	if len(d.RunbookSnapshot) > 0 && string(d.RunbookSnapshot) != "null" {
		rb = &ops.Runbook{}
		if err := json.Unmarshal(d.RunbookSnapshot, rb); err == nil {
			res.RunbookVersionUsed = &rb.Version
		}
	}
	status := "failed"
	if res.Passed {
		status = "passed"
	}
	end := s.now()
	b := &evidence.Bundle{Subject: "dr_drill:" + d.ID, Kind: "dr_drill", CreatedAt: end, Summary: map[string]any{
		"plan": plan.Name, "status": status, "items": res.Items, "failed": res.Failed, "rpo_met": res.RPOMet, "rto_met": res.RTOMet,
	}}
	add := func(name string, v any) error {
		it, err := evidence.NewItem(name, v)
		if err != nil {
			return err
		}
		b.Items = append(b.Items, it)
		return nil
	}
	planCopy := *plan
	planCopy.LastDrill = nil
	for _, part := range []struct {
		name string
		v    any
	}{{"plan", planCopy}, {"drill_items", d.Items}, {"result", res}} {
		if err := add(part.name, part.v); err != nil {
			return nil, err
		}
	}
	if rb != nil {
		if err := add("recovery_runbook", rb); err != nil {
			return nil, err
		}
	}
	rec, err := s.Evidence.Save(ctx, tx, tenantID, cellID, b)
	if err != nil {
		return nil, err
	}
	raw, _ := json.Marshal(res)
	tag, err := tx.Exec(ctx, `UPDATE dr_drills SET status=$2, results=$3, evidence_id=$4, finished_at=$5 WHERE id=$1 AND status='running'`, d.ID, status, raw, rec.ID, end)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return s.GetDrill(ctx, tx, d.ID)
	}
	if err := s.audit(ctx, tx, tenantID, cellID, "system:dr", "dr.drill_"+status, "dr_drill:"+d.ID,
		map[string]any{"plan_id": plan.ID, "failed": res.Failed, "rpo_met": res.RPOMet, "rto_met": res.RTOMet, "evidence_id": rec.ID}); err != nil {
		return nil, err
	}
	if s.Ops != nil {
		in := ops.AlertInput{Fingerprint: "dr:" + plan.ID, Source: "dr", Title: "DR drill failed: " + plan.Name,
			Summary: strings.Join(res.Failures, "; "), Severity: "high", Labels: map[string]string{"plan": plan.Name, "drill_id": d.ID}}
		if res.Passed {
			in.Status, in.Title, in.Summary = "resolved", "DR drill passed: "+plan.Name, "latest drill met its targets"
		}
		if !res.Passed || s.hasOpenAlert(ctx, tx, in.Fingerprint) {
			if _, err := s.Ops.Ingest(ctx, tx, tenantID, cellID, "system:dr", in); err != nil {
				return nil, err
			}
		}
	}
	return s.GetDrill(ctx, tx, d.ID)
}

func (s *Service) hasOpenAlert(ctx context.Context, tx pgx.Tx, fp string) bool {
	var n int
	_ = tx.QueryRow(ctx, `SELECT count(*) FROM alerts WHERE fingerprint=$1 AND status<>'resolved'`, fp).Scan(&n)
	return n > 0
}

// Tick finalizes running drills and raises an alert for plans whose drill is overdue
// (CAP-BDR-013). It returns the number of drills finalized.
func (s *Service) Tick(ctx context.Context) (int, error) {
	type row struct{ id, tenant, cell string }
	var running []row
	if err := s.DB.System(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id::text, tenant_id::text, cell_id FROM dr_drills WHERE status='running' ORDER BY started_at LIMIT 200`)
		if err != nil {
			return err
		}
		running, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (row, error) { var x row; return x, r.Scan(&x.id, &x.tenant, &x.cell) })
		return err
	}); err != nil {
		return 0, err
	}
	n := 0
	for _, r := range running {
		if err := s.DB.InTenant(ctx, r.tenant, func(tx pgx.Tx) error {
			d, err := s.Refresh(ctx, tx, r.tenant, r.cell, r.id)
			if err == nil && d.Status != "running" {
				n++
			}
			return err
		}); err != nil {
			s.Log.Warn("dr drill refresh failed", "drill", r.id, "err", err)
		}
	}
	return n, s.overdue(ctx)
}

func (s *Service) overdue(ctx context.Context) error {
	if s.Ops == nil {
		return nil
	}
	type row struct{ tenant, cell string }
	var orgs []row
	if err := s.DB.System(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT DISTINCT tenant_id::text, cell_id FROM dr_plans LIMIT 500`)
		if err != nil {
			return err
		}
		orgs, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (row, error) { var x row; return x, r.Scan(&x.tenant, &x.cell) })
		return err
	}); err != nil {
		return err
	}
	for _, o := range orgs {
		if err := s.DB.InTenant(ctx, o.tenant, func(tx pgx.Tx) error {
			plans, err := s.Plans(ctx, tx)
			if err != nil {
				return err
			}
			for _, p := range plans {
				if !p.DrillOverdue {
					continue
				}
				if _, err := s.Ops.Ingest(ctx, tx, o.tenant, o.cell, "system:dr", ops.AlertInput{Fingerprint: "dr-overdue:" + p.ID, Source: "dr",
					Title: "DR drill overdue: " + p.Name, Summary: fmt.Sprintf("no passing drill since %s (interval %d days)", p.NextDrillDue.AddDate(0, 0, -p.DrillIntervalDays).Format(time.RFC3339), p.DrillIntervalDays),
					Severity: "warning", Labels: map[string]string{"plan": p.Name}}); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			s.Log.Warn("dr overdue check failed", "org", o.tenant, "err", err)
		}
	}
	return nil
}

// RunScheduler runs Tick every interval until ctx ends.
func (s *Service) RunScheduler(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = time.Minute
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if n, err := s.Tick(ctx); err != nil {
				s.Log.Warn("dr tick failed", "err", err)
			} else if n > 0 {
				s.Log.Info("dr drills finalized", "drills", n)
			}
		}
	}
}
