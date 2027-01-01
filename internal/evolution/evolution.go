// Package evolution runs staged architecture evolution paths (CAP-NEX-038, CAP-XPR-004): a
// move from one state to another (often answering an evolution finding) as ordered stages of
// preparation, pilot, coexistence, cutover and decommissioning. Each stage names how it is
// validated and how it is rolled back; a stage passes only when every criterion is met by a
// real record (a succeeded change, no open major incidents, a ready readiness evaluation) or
// attested by someone other than the path's owner. Cutover is only reachable after a pilot or
// a coexistence stage, any pilot, coexistence or cutover stage can be rolled back to the
// stage before it, and retiring the old state is a separate decision by an approver.
package evolution

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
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

var (
	kinds     = []string{"prepare", "pilot", "coexist", "cutover", "decommission"}
	critTypes = []string{"change_succeeded", "no_open_incidents", "readiness_ready", "manual"}
	deciders  = []string{"owner", "admin", "approver"}
)

// Service runs evolution paths.
type Service struct {
	Now func() time.Time
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

// Criterion is one validation of a stage.
type Criterion struct {
	Type     string `json:"type"`
	ChangeID string `json:"change_id,omitempty"`
	Label    string `json:"label,omitempty"`
	// Result of the last validation.
	Met         *bool      `json:"met,omitempty"`
	Detail      string     `json:"detail,omitempty"`
	AttestedBy  string     `json:"attested_by,omitempty"`
	AttestedAt  *time.Time `json:"attested_at,omitempty"`
	AttestNote  string     `json:"attest_note,omitempty"`
	ValidatedAt *time.Time `json:"validated_at,omitempty"`
}

// Stage is one step of a path.
type Stage struct {
	Seq         int         `json:"seq"`
	Name        string      `json:"name"`
	Kind        string      `json:"kind"`
	Description string      `json:"description"`
	Rollback    string      `json:"rollback"`
	Criteria    []Criterion `json:"criteria"`
	Status      string      `json:"status"` // pending | active | passed | rolled_back
	StartedAt   *time.Time  `json:"started_at,omitempty"`
	FinishedAt  *time.Time  `json:"finished_at,omitempty"`
}

// Event is one entry of a path's history.
type Event struct {
	At     time.Time `json:"at"`
	Actor  string    `json:"actor"`
	Action string    `json:"action"`
	Stage  int       `json:"stage"`
	Note   string    `json:"note"`
}

// Path is an evolution path.
type Path struct {
	ID           string     `json:"id"`
	Name         string     `json:"name"`
	From         string     `json:"from"`
	To           string     `json:"to"`
	FindingID    *string    `json:"finding_id,omitempty"`
	ServiceID    *string    `json:"service_id,omitempty"`
	Owner        string     `json:"owner"`
	Status       string     `json:"status"` // draft | active | completed | abandoned
	Outcome      *string    `json:"outcome,omitempty"`
	Current      int        `json:"current_stage"`
	Stages       []Stage    `json:"stages"`
	History      []Event    `json:"history"`
	DecidedBy    *string    `json:"decided_by,omitempty"`
	Rationale    *string    `json:"decision_rationale,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	CompletedAt  *time.Time `json:"completed_at,omitempty"`
	RollbackCnt  int        `json:"rollbacks"`
	CoexistSince *time.Time `json:"coexisting_since,omitempty"`
}

// Input creates a path.
type Input struct {
	Name      string  `json:"name"`
	From      string  `json:"from"`
	To        string  `json:"to"`
	FindingID *string `json:"finding_id"`
	ServiceID *string `json:"service_id"`
	Stages    []Stage `json:"stages"`
}

// Caller is who acts.
type Caller struct {
	Actor string
	Role  string
}

func validate(in Input) error {
	if strings.TrimSpace(in.Name) == "" || len(in.Name) > 200 || strings.TrimSpace(in.From) == "" || strings.TrimSpace(in.To) == "" || len(in.From) > 500 || len(in.To) > 500 {
		return bad("name, from and to are required (name at most 200 characters, from and to at most 500)")
	}
	if len(in.Stages) < 2 || len(in.Stages) > 20 {
		return bad("a path has 2-20 stages")
	}
	safe := false
	for i, st := range in.Stages {
		if strings.TrimSpace(st.Name) == "" || len(st.Name) > 200 || len(st.Description) > 4000 || len(st.Rollback) > 4000 {
			return bad("stage %d: a name is required (descriptions and rollback plans at most 4000 characters)", i+1)
		}
		if !slices.Contains(kinds, st.Kind) {
			return bad("stage %d: kind must be one of %s", i+1, strings.Join(kinds, ", "))
		}
		switch st.Kind {
		case "pilot", "coexist":
			safe = true
			fallthrough
		case "cutover":
			if strings.TrimSpace(st.Rollback) == "" {
				return bad("stage %d (%s): a rollback plan is required", i+1, st.Kind)
			}
		}
		if st.Kind == "cutover" && !safe {
			return bad("stage %d: a cutover needs a pilot or coexistence stage before it", i+1)
		}
		if st.Kind == "decommission" && i != len(in.Stages)-1 {
			return bad("decommissioning is the last stage")
		}
		if len(st.Criteria) == 0 && st.Kind != "decommission" {
			return bad("stage %d: say how it is validated (at least one criterion)", i+1)
		}
		for _, c := range st.Criteria {
			if !slices.Contains(critTypes, c.Type) {
				return bad("stage %d: criterion type must be one of %s", i+1, strings.Join(critTypes, ", "))
			}
			if c.Type == "change_succeeded" && !ids.Valid(c.ChangeID) {
				return bad("stage %d: change_succeeded needs change_id", i+1)
			}
			if (c.Type == "no_open_incidents" || c.Type == "readiness_ready") && in.ServiceID == nil {
				return bad("stage %d: %s needs the path's service_id", i+1, c.Type)
			}
			if c.Type == "manual" && strings.TrimSpace(c.Label) == "" {
				return bad("stage %d: a manual criterion needs a label saying what is attested", i+1)
			}
		}
	}
	return nil
}

func (s *Service) event(ctx context.Context, tx pgx.Tx, tenantID, cellID, pathID, actor, action string, stage int, note string) error {
	if _, err := tx.Exec(ctx, `INSERT INTO evolution_events (tenant_id,cell_id,path_id,actor,action,stage,note,at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		tenantID, cellID, pathID, actor, action, stage, note, s.now()); err != nil {
		return err
	}
	_, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "evolution." + action, Target: "evolution_path:" + pathID,
		Outcome: "success", Payload: map[string]any{"stage": stage, "note": note}})
	return err
}

// Create records a draft path.
func (s *Service) Create(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in Input) (*Path, error) {
	if err := validate(in); err != nil {
		return nil, err
	}
	if in.FindingID != nil {
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM mem_findings WHERE id=$1`, *in.FindingID).Scan(&n); err != nil || n == 0 {
			return nil, bad("finding_id names no evolution finding")
		}
	}
	if in.ServiceID != nil {
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM ops_services WHERE id=$1`, *in.ServiceID).Scan(&n); err != nil || n == 0 {
			return nil, bad("service_id names no service")
		}
	}
	for i := range in.Stages {
		in.Stages[i].Seq, in.Stages[i].Status, in.Stages[i].StartedAt, in.Stages[i].FinishedAt = i+1, "pending", nil, nil
		for j := range in.Stages[i].Criteria {
			c := &in.Stages[i].Criteria[j]
			c.Met, c.Detail, c.AttestedBy, c.AttestedAt, c.ValidatedAt, c.AttestNote = nil, "", "", nil, nil, ""
		}
	}
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO evolution_paths (id,tenant_id,cell_id,name,from_state,to_state,finding_id,service_id,owner,stages) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
		id, tenantID, cellID, strings.TrimSpace(in.Name), in.From, in.To, in.FindingID, in.ServiceID, actor, in.Stages); err != nil {
		return nil, err
	}
	if err := s.event(ctx, tx, tenantID, cellID, id, actor, "path_created", 0, in.Name); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, id)
}

const cols = `id::text, name, from_state, to_state, finding_id::text, service_id::text, owner, status, outcome, current_stage, stages, decided_by, decision_rationale, created_at, completed_at`

// Get reads a path with its history.
func (s *Service) Get(ctx context.Context, tx pgx.Tx, id string) (*Path, error) {
	if !ids.Valid(id) {
		return nil, &Error{404, "path not found"}
	}
	var p Path
	if err := tx.QueryRow(ctx, `SELECT `+cols+` FROM evolution_paths WHERE id=$1`, id).Scan(&p.ID, &p.Name, &p.From, &p.To, &p.FindingID, &p.ServiceID, &p.Owner,
		&p.Status, &p.Outcome, &p.Current, &p.Stages, &p.DecidedBy, &p.Rationale, &p.CreatedAt, &p.CompletedAt); err != nil {
		return nil, db.NotFound(err)
	}
	rows, err := tx.Query(ctx, `SELECT at, actor, action, stage, note FROM evolution_events WHERE path_id=$1 ORDER BY id`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	p.History = []Event{}
	for rows.Next() {
		var e Event
		if err := rows.Scan(&e.At, &e.Actor, &e.Action, &e.Stage, &e.Note); err != nil {
			return nil, err
		}
		p.History = append(p.History, e)
		if e.Action == "stage_rolled_back" {
			p.RollbackCnt++
		}
	}
	for _, st := range p.Stages {
		if st.Kind == "coexist" && st.StartedAt != nil && (st.Status == "active" || st.Status == "passed") && p.Outcome == nil {
			p.CoexistSince = st.StartedAt
		}
	}
	return &p, rows.Err()
}

// List lists paths, newest first.
func (s *Service) List(ctx context.Context, tx pgx.Tx, before string) ([]Path, error) {
	rows, err := tx.Query(ctx, `SELECT id::text FROM evolution_paths WHERE ($1='' OR (created_at,id) < (SELECT created_at,id FROM evolution_paths WHERE id=nullif($1,'')::uuid)) ORDER BY created_at DESC, id DESC LIMIT 200`, before)
	if err != nil {
		return nil, err
	}
	idl, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	out := []Path{}
	for _, id := range idl {
		p, err := s.Get(ctx, tx, id)
		if err != nil {
			return nil, err
		}
		out = append(out, *p)
	}
	return out, nil
}

func (s *Service) save(ctx context.Context, tx pgx.Tx, p *Path) error {
	_, err := tx.Exec(ctx, `UPDATE evolution_paths SET status=$2, outcome=$3, current_stage=$4, stages=$5, decided_by=$6, decision_rationale=$7, completed_at=$8, updated_at=now() WHERE id=$1`,
		p.ID, p.Status, p.Outcome, p.Current, p.Stages, p.DecidedBy, p.Rationale, p.CompletedAt)
	return err
}

func (s *Service) load(ctx context.Context, tx pgx.Tx, id string) (*Path, error) {
	if !ids.Valid(id) {
		return nil, &Error{404, "path not found"}
	}
	if _, err := tx.Exec(ctx, `SELECT 1 FROM evolution_paths WHERE id=$1 FOR UPDATE`, id); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, id)
}

func (p *Path) stage() *Stage {
	if p.Current < 1 || p.Current > len(p.Stages) {
		return nil
	}
	return &p.Stages[p.Current-1]
}

func (s *Service) activate(p *Path, seq int) {
	p.Current = seq
	st := p.stage()
	now := s.now()
	st.Status, st.StartedAt, st.FinishedAt = "active", &now, nil
	for i := range st.Criteria {
		st.Criteria[i].Met, st.Criteria[i].Detail, st.Criteria[i].ValidatedAt = nil, "", nil
		st.Criteria[i].AttestedBy, st.Criteria[i].AttestedAt, st.Criteria[i].AttestNote = "", nil, ""
	}
}

// Start activates the first stage.
func (s *Service) Start(ctx context.Context, tx pgx.Tx, tenantID, cellID string, c Caller, id string) (*Path, error) {
	p, err := s.load(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if p.Status != "draft" {
		return nil, conflict("the path is %s", p.Status)
	}
	p.Status = "active"
	s.activate(p, 1)
	if err := s.save(ctx, tx, p); err != nil {
		return nil, err
	}
	if err := s.event(ctx, tx, tenantID, cellID, id, c.Actor, "path_started", 1, ""); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, id)
}

func (s *Service) active(ctx context.Context, tx pgx.Tx, id string) (*Path, *Stage, error) {
	p, err := s.load(ctx, tx, id)
	if err != nil {
		return nil, nil, err
	}
	if p.Status != "active" {
		return nil, nil, conflict("the path is %s", p.Status)
	}
	return p, p.stage(), nil
}

// Attest records a manual criterion of the current stage; the path's owner cannot attest.
func (s *Service) Attest(ctx context.Context, tx pgx.Tx, tenantID, cellID string, c Caller, id string, index int, note string) (*Path, error) {
	p, st, err := s.active(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if index < 0 || index >= len(st.Criteria) || st.Criteria[index].Type != "manual" {
		return nil, bad("criterion %d of the current stage is not a manual one", index)
	}
	if c.Actor == p.Owner {
		return nil, &Error{403, "the path's owner cannot attest its own criteria"}
	}
	if strings.TrimSpace(note) == "" || len(note) > 2000 {
		return nil, bad("a note saying what was checked is required")
	}
	now := s.now()
	cr := &st.Criteria[index]
	cr.AttestedBy, cr.AttestedAt, cr.AttestNote = c.Actor, &now, note
	if err := s.save(ctx, tx, p); err != nil {
		return nil, err
	}
	if err := s.event(ctx, tx, tenantID, cellID, id, c.Actor, "criterion_attested", p.Current, cr.Label+": "+note); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, id)
}

// evaluate checks one criterion against the records.
func (s *Service) evaluate(ctx context.Context, tx pgx.Tx, p *Path, cr *Criterion) error {
	met := false
	switch cr.Type {
	case "change_succeeded":
		var status string
		if err := tx.QueryRow(ctx, `SELECT status FROM change_requests WHERE id=$1`, cr.ChangeID).Scan(&status); err != nil {
			cr.Detail = "change not found"
		} else {
			met, cr.Detail = status == "succeeded", "change "+status
		}
	case "no_open_incidents":
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM incidents WHERE service_id=$1 AND severity IN ('sev1','sev2') AND status IN ('triggered','acknowledged','mitigated')`,
			*p.ServiceID).Scan(&n); err != nil {
			return err
		}
		met, cr.Detail = n == 0, fmt.Sprintf("%d open sev1/sev2 incidents", n)
	case "readiness_ready":
		var verdict string
		var at time.Time
		err := tx.QueryRow(ctx, `SELECT verdict, created_at FROM readiness_evaluations WHERE service_id=$1 ORDER BY created_at DESC LIMIT 1`, *p.ServiceID).Scan(&verdict, &at)
		switch {
		case err == pgx.ErrNoRows:
			cr.Detail = "no readiness evaluation"
		case err != nil:
			return err
		default:
			met, cr.Detail = verdict == "ready", "latest readiness evaluation "+verdict+" at "+at.Format(time.RFC3339)
		}
	case "manual":
		met = cr.AttestedBy != ""
		if met {
			cr.Detail = "attested by " + cr.AttestedBy
		} else {
			cr.Detail = "not attested yet"
		}
	}
	now := s.now()
	cr.Met, cr.ValidatedAt = &met, &now
	return nil
}

// Advance validates the current stage and, when every criterion is met, moves to the next one
// (or completes the path). A decommission stage is passed by Decide, not here.
func (s *Service) Advance(ctx context.Context, tx pgx.Tx, tenantID, cellID string, c Caller, id string) (*Path, error) {
	p, st, err := s.active(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if st.Kind == "decommission" {
		return nil, conflict("retiring %q is decided with the decommission decision", p.From)
	}
	var missing []string
	for i := range st.Criteria {
		if err := s.evaluate(ctx, tx, p, &st.Criteria[i]); err != nil {
			return nil, err
		}
		if !*st.Criteria[i].Met {
			missing = append(missing, st.Criteria[i].Type+" ("+st.Criteria[i].Detail+")")
		}
	}
	if len(missing) > 0 {
		if err := s.save(ctx, tx, p); err != nil {
			return nil, err
		}
		if err := s.event(ctx, tx, tenantID, cellID, id, c.Actor, "stage_validation_failed", p.Current, strings.Join(missing, "; ")); err != nil {
			return nil, err
		}
		return s.Get(ctx, tx, id)
	}
	now := s.now()
	st.Status, st.FinishedAt = "passed", &now
	if err := s.event(ctx, tx, tenantID, cellID, id, c.Actor, "stage_passed", p.Current, st.Name); err != nil {
		return nil, err
	}
	if p.Current == len(p.Stages) {
		out := "evolved"
		p.Status, p.Outcome, p.CompletedAt = "completed", &out, &now
		if err := s.event(ctx, tx, tenantID, cellID, id, c.Actor, "path_completed", p.Current, out); err != nil {
			return nil, err
		}
	} else {
		s.activate(p, p.Current+1)
	}
	if err := s.save(ctx, tx, p); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, id)
}

// Rollback returns from a pilot, coexistence or cutover stage to the stage before it, which
// becomes active again and must be validated anew.
func (s *Service) Rollback(ctx context.Context, tx pgx.Tx, tenantID, cellID string, c Caller, id, reason string) (*Path, error) {
	p, st, err := s.active(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if st.Kind != "pilot" && st.Kind != "coexist" && st.Kind != "cutover" {
		return nil, conflict("only pilot, coexistence and cutover stages are rolled back (this one is %s)", st.Kind)
	}
	if strings.TrimSpace(reason) == "" || len(reason) > 2000 {
		return nil, bad("a reason is required")
	}
	now := s.now()
	st.Status, st.FinishedAt = "rolled_back", &now
	from := p.Current
	if p.Current > 1 {
		s.activate(p, p.Current-1)
	} else {
		s.activate(p, 1)
	}
	if err := s.save(ctx, tx, p); err != nil {
		return nil, err
	}
	if err := s.event(ctx, tx, tenantID, cellID, id, c.Actor, "stage_rolled_back", from, reason+" | plan: "+st.Rollback); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, id)
}

// Decide takes the decommissioning decision of the last stage: retire the old state, or keep
// both. Approvers, admins and owners decide; never the path's owner.
func (s *Service) Decide(ctx context.Context, tx pgx.Tx, tenantID, cellID string, c Caller, id string, decommission bool, rationale string) (*Path, error) {
	p, st, err := s.active(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if st.Kind != "decommission" {
		return nil, conflict("the current stage is %s, not decommissioning", st.Kind)
	}
	if !slices.Contains(deciders, c.Role) || c.Actor == p.Owner {
		return nil, &Error{403, "an approver, admin or owner other than the path's owner decides decommissioning"}
	}
	if strings.TrimSpace(rationale) == "" || len(rationale) > 2000 {
		return nil, bad("a rationale is required")
	}
	for i := range st.Criteria {
		if err := s.evaluate(ctx, tx, p, &st.Criteria[i]); err != nil {
			return nil, err
		}
		if decommission && !*st.Criteria[i].Met {
			if err := s.save(ctx, tx, p); err != nil {
				return nil, err
			}
			return nil, conflict("decommissioning criteria are not met: %s", st.Criteria[i].Detail)
		}
	}
	now := s.now()
	out := "kept_both"
	if decommission {
		out = "decommissioned"
	}
	st.Status, st.FinishedAt = "passed", &now
	p.Status, p.Outcome, p.CompletedAt, p.DecidedBy, p.Rationale = "completed", &out, &now, &c.Actor, &rationale
	if err := s.save(ctx, tx, p); err != nil {
		return nil, err
	}
	if decommission && p.FindingID != nil {
		if _, err := tx.Exec(ctx, `UPDATE mem_findings SET status='resolved', note=$2 WHERE id=$1 AND status<>'resolved'`, *p.FindingID,
			"resolved by evolution path "+p.Name); err != nil {
			return nil, err
		}
	}
	if err := s.event(ctx, tx, tenantID, cellID, id, c.Actor, "decommission_decided", p.Current, out+": "+rationale); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, id)
}

// Abandon stops a path that will not continue.
func (s *Service) Abandon(ctx context.Context, tx pgx.Tx, tenantID, cellID string, c Caller, id, reason string) (*Path, error) {
	p, err := s.load(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if p.Status == "completed" || p.Status == "abandoned" {
		return nil, conflict("the path is %s", p.Status)
	}
	if strings.TrimSpace(reason) == "" {
		return nil, bad("a reason is required")
	}
	now := s.now()
	out := "abandoned"
	p.Status, p.Outcome, p.CompletedAt = "abandoned", &out, &now
	if err := s.save(ctx, tx, p); err != nil {
		return nil, err
	}
	if err := s.event(ctx, tx, tenantID, cellID, id, c.Actor, "path_abandoned", p.Current, reason); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, id)
}
