// Package failover runs failover and failback workflows (CAP-BDR-014) and failover rehearsals
// that measure the recovery time and recovery point actually achieved (CAP-NEX-030).
//
// A plan lists ordered steps for each direction. An automated step is an ordinary change request
// (origin "failover") on a connection: it is planned, checked by policy, approved when policy asks
// for it, executed by the execution plane and verified independently, exactly like a change a
// person requests. A step's parameters may use facts that an earlier step's independent
// verification observed, written "$step.fact" (for example the fenced primary's final WAL
// position, "$fence.wal_lsn"). A manual step (for example re-seeding a former primary) waits until
// a person confirms it. Nothing is skipped: a step that does not succeed stops the run, and the
// run reports exactly which steps were applied, because a half-finished failover is not rolled
// back automatically.
//
// The recovery time is measured from the start of the run until the step marked restores_service
// (or the last step) verified. The recovery point is the largest data loss any step's plan
// measured (rpo_bytes, for example how far the promoted standby was behind the fenced primary).
// A run whose recovery point no step measured does not claim the target was met.
package failover

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/change"
	"github.com/aetherion/aetherion/internal/evidence"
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
func notFound(f string, a ...any) error { return &Error{404, fmt.Sprintf(f, a...)} }

// Run statuses.
const (
	Running             = "running"
	WaitingConfirmation = "waiting_confirmation"
	Succeeded           = "succeeded"
	Failed              = "failed"
	Aborted             = "aborted"
)

// Service wires failover workflows.
type Service struct {
	DB       *db.DB
	Changes  *change.Service
	Evidence *evidence.Service
	Now      func() time.Time
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

// Register advances runs when their step changes finish.
func (s *Service) Register() {
	s.Changes.OnTerminal = append(s.Changes.OnTerminal, s.onChangeTerminal)
}

// Step is one step of a direction.
type Step struct {
	Name            string         `json:"name"`
	ConnectionID    string         `json:"connection_id,omitempty"`
	Operation       string         `json:"operation,omitempty"`
	Params          map[string]any `json:"params,omitempty"`
	Manual          string         `json:"manual,omitempty"` // instructions; makes the step manual
	RestoresService bool           `json:"restores_service,omitempty"`
}

// PlanInput creates a plan.
type PlanInput struct {
	Name           string `json:"name"`
	Description    string `json:"description"`
	Environment    string `json:"environment"`
	RTOTargetS     int    `json:"rto_target_s"`
	RPOTargetBytes *int64 `json:"rpo_target_bytes"`
	Failover       []Step `json:"failover"`
	Failback       []Step `json:"failback"`
}

// Plan is a stored failover plan.
type Plan struct {
	ID             string    `json:"id"`
	Name           string    `json:"name"`
	Description    string    `json:"description"`
	Environment    string    `json:"environment"`
	RTOTargetS     int       `json:"rto_target_s"`
	RPOTargetBytes *int64    `json:"rpo_target_bytes,omitempty"`
	Failover       []Step    `json:"failover"`
	Failback       []Step    `json:"failback"`
	CreatedBy      string    `json:"created_by"`
	CreatedAt      time.Time `json:"created_at"`
}

// StepState is the progress of one step in a run.
type StepState struct {
	Step
	Status         string         `json:"status"` // pending | running | waiting_confirmation | succeeded | failed
	ResolvedParams map[string]any `json:"resolved_params,omitempty"`
	ChangeID       string         `json:"change_id,omitempty"`
	ChangeStatus   string         `json:"change_status,omitempty"`
	PlanFacts      map[string]any `json:"plan_facts,omitempty"`
	Facts          map[string]any `json:"facts,omitempty"`
	ConfirmedBy    string         `json:"confirmed_by,omitempty"`
	Note           string         `json:"note,omitempty"`
	StartedAt      *time.Time     `json:"started_at,omitempty"`
	FinishedAt     *time.Time     `json:"finished_at,omitempty"`
}

// Result is the measured outcome of a finished run.
type Result struct {
	RTOSeconds     *float64 `json:"rto_s,omitempty"`
	RTOTargetS     int      `json:"rto_target_s"`
	RTOMet         *bool    `json:"rto_met,omitempty"`
	RPOBytes       *int64   `json:"rpo_bytes,omitempty"`
	RPOTargetBytes *int64   `json:"rpo_target_bytes,omitempty"`
	RPOMet         *bool    `json:"rpo_met,omitempty"`
	TargetsMet     bool     `json:"targets_met"`
	AppliedSteps   []string `json:"applied_steps"`
	Notes          []string `json:"notes,omitempty"`
}

// Run is one execution of a direction of a plan.
type Run struct {
	ID          string      `json:"id"`
	PlanID      string      `json:"plan_id"`
	PlanName    string      `json:"plan_name"`
	Direction   string      `json:"direction"`
	Rehearsal   bool        `json:"rehearsal"`
	Status      string      `json:"status"`
	CurrentStep int         `json:"current_step"`
	Steps       []StepState `json:"steps"`
	Result      *Result     `json:"result,omitempty"`
	Error       *string     `json:"error,omitempty"`
	EvidenceID  *string     `json:"evidence_id,omitempty"`
	StartedBy   string      `json:"started_by"`
	StartedAt   time.Time   `json:"started_at"`
	FinishedAt  *time.Time  `json:"finished_at,omitempty"`
}

var (
	nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	refRe  = regexp.MustCompile(`^\$([a-z0-9][a-z0-9_-]*)\.([a-z_][a-z0-9_]*)$`)
	envs   = map[string]bool{"development": true, "test": true, "staging": true, "production": true, "dr": true, "preview": true, "sandbox": true, "performance": true}
)

func (s *Service) validateSteps(ctx context.Context, tx pgx.Tx, dir string, steps []Step, required bool) error {
	if required && len(steps) == 0 {
		return bad("%s needs at least one step", dir)
	}
	if len(steps) > 50 {
		return bad("%s has more than 50 steps", dir)
	}
	seen := map[string]bool{}
	for i, st := range steps {
		if !nameRe.MatchString(st.Name) {
			return bad("%s step %d: name must be lowercase letters, digits, - or _", dir, i+1)
		}
		if seen[st.Name] {
			return bad("%s step %q appears twice", dir, st.Name)
		}
		if st.Manual != "" {
			if st.ConnectionID != "" || st.Operation != "" || len(st.Params) > 0 {
				return bad("%s step %q: a manual step has instructions only", dir, st.Name)
			}
			if len(st.Manual) > 4000 {
				return bad("%s step %q: instructions are longer than 4000 characters", dir, st.Name)
			}
		} else {
			if st.ConnectionID == "" || st.Operation == "" {
				return bad("%s step %q needs connection_id and operation, or manual instructions", dir, st.Name)
			}
			conn, err := s.Changes.Discovery.Get(ctx, tx, st.ConnectionID)
			if err != nil {
				return bad("%s step %q: connection not found", dir, st.Name)
			}
			caps, ok := s.Changes.Registry.Describe(conn.Provider)
			if !ok {
				return bad("%s step %q: provider %s is not installed", dir, st.Name, conn.Provider)
			}
			if _, ok := caps.Operation(st.Operation); !ok {
				return bad("%s step %q: provider %s does not declare operation %q", dir, st.Name, conn.Provider, st.Operation)
			}
			for k, v := range st.Params {
				str, ok := v.(string)
				if !ok || !strings.HasPrefix(str, "$") {
					continue
				}
				m := refRe.FindStringSubmatch(str)
				if m == nil {
					return bad("%s step %q: parameter %s: references are written $step.fact", dir, st.Name, k)
				}
				if !seen[m[1]] {
					return bad("%s step %q: parameter %s refers to %q, which is not an earlier step", dir, st.Name, k, m[1])
				}
			}
		}
		seen[st.Name] = true
	}
	return nil
}

// CreatePlan stores a plan after checking every step's connection and operation.
func (s *Service) CreatePlan(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in PlanInput) (*Plan, error) {
	if !nameRe.MatchString(in.Name) {
		return nil, bad("name must be lowercase letters, digits, - or _")
	}
	if in.Environment == "" {
		in.Environment = "production"
	}
	if !envs[in.Environment] {
		return nil, bad("unknown environment %s", in.Environment)
	}
	if in.RTOTargetS <= 0 || in.RTOTargetS > 7*24*3600 {
		return nil, bad("rto_target_s must be between 1 and 604800")
	}
	if in.RPOTargetBytes != nil && *in.RPOTargetBytes < 0 {
		return nil, bad("rpo_target_bytes must not be negative")
	}
	if err := s.validateSteps(ctx, tx, "failover", in.Failover, true); err != nil {
		return nil, err
	}
	if err := s.validateSteps(ctx, tx, "failback", in.Failback, false); err != nil {
		return nil, err
	}
	if in.Failback == nil {
		in.Failback = []Step{}
	}
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO failover_plans(id,tenant_id,cell_id,name,description,environment,rto_target_s,rpo_target_bytes,failover_steps,failback_steps,created_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, id, tenantID, cellID, in.Name, in.Description, in.Environment, in.RTOTargetS, in.RPOTargetBytes, in.Failover, in.Failback, actor); err != nil {
		if strings.Contains(err.Error(), "failover_plans_tenant_id_name_key") {
			return nil, conflict("a failover plan named %s already exists", in.Name)
		}
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: kindOf(actor), Action: "failover.plan_create", Target: "failover_plan:" + id,
		Outcome: "success", Payload: map[string]any{"name": in.Name, "failover_steps": len(in.Failover), "failback_steps": len(in.Failback)}}); err != nil {
		return nil, err
	}
	return s.GetPlan(ctx, tx, id)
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

const planCols = `id,name,description,environment,rto_target_s,rpo_target_bytes,failover_steps,failback_steps,created_by,created_at`

func scanPlan(r pgx.Row) (*Plan, error) {
	p := &Plan{}
	err := r.Scan(&p.ID, &p.Name, &p.Description, &p.Environment, &p.RTOTargetS, &p.RPOTargetBytes, &p.Failover, &p.Failback, &p.CreatedBy, &p.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, notFound("failover plan not found")
	}
	return p, err
}

// GetPlan returns one plan.
func (s *Service) GetPlan(ctx context.Context, tx pgx.Tx, id string) (*Plan, error) {
	if !ids.Valid(id) {
		return nil, notFound("failover plan not found")
	}
	return scanPlan(tx.QueryRow(ctx, `SELECT `+planCols+` FROM failover_plans WHERE id=$1`, id))
}

// Plans lists plans.
func (s *Service) Plans(ctx context.Context, tx pgx.Tx) ([]Plan, error) {
	rows, err := tx.Query(ctx, `SELECT `+planCols+` FROM failover_plans ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Plan{}
	for rows.Next() {
		p, err := scanPlan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *p)
	}
	return out, rows.Err()
}

// StartInput starts a run.
type StartInput struct {
	Direction string `json:"direction"`
	Rehearsal bool   `json:"rehearsal"`
}

// StartRun starts one direction of a plan. userID is the person the step changes are requested
// for, so approval rules (for example that a requester cannot approve their own change) apply.
func (s *Service) StartRun(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, userID, planID string, in StartInput) (*Run, error) {
	if userID == "" {
		return nil, bad("a failover is started by a signed-in person, not an API token")
	}
	p, err := s.GetPlan(ctx, tx, planID)
	if err != nil {
		return nil, err
	}
	if in.Direction == "" {
		in.Direction = "failover"
	}
	steps := p.Failover
	switch in.Direction {
	case "failover":
	case "failback":
		steps = p.Failback
		if len(steps) == 0 {
			return nil, bad("plan %s has no failback steps", p.Name)
		}
	default:
		return nil, bad("direction must be failover or failback")
	}
	if _, err := tx.Exec(ctx, `SELECT 1 FROM failover_plans WHERE id=$1 FOR UPDATE`, p.ID); err != nil {
		return nil, err
	}
	var active string
	if err := tx.QueryRow(ctx, `SELECT id FROM failover_runs WHERE plan_id=$1 AND status IN ('running','waiting_confirmation')`, p.ID).Scan(&active); err == nil {
		return nil, conflict("run %s of plan %s is still in progress", active, p.Name)
	}
	states := make([]StepState, len(steps))
	for i, st := range steps {
		states[i] = StepState{Step: st, Status: "pending"}
	}
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO failover_runs(id,tenant_id,cell_id,plan_id,direction,rehearsal,status,steps,started_by,requested_by,started_at)
		VALUES ($1,$2,$3,$4,$5,$6,'running',$7,$8,$9,$10)`, id, tenantID, cellID, p.ID, in.Direction, in.Rehearsal, states, actor, userID, s.now()); err != nil {
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: kindOf(actor), Action: "failover.run_start", Target: "failover_run:" + id,
		Outcome: "success", Payload: map[string]any{"plan": p.Name, "direction": in.Direction, "rehearsal": in.Rehearsal, "steps": len(steps)}}); err != nil {
		return nil, err
	}
	if err := s.advance(ctx, tx, tenantID, cellID, id); err != nil {
		return nil, err
	}
	return s.GetRun(ctx, tx, id)
}

const runCols = `r.id,r.plan_id,p.name,r.direction,r.rehearsal,r.status,r.current_step,r.steps,r.result,r.error,r.evidence_id,r.started_by,r.started_at,r.finished_at`

func scanRun(row pgx.Row) (*Run, error) {
	r := &Run{}
	var result []byte
	err := row.Scan(&r.ID, &r.PlanID, &r.PlanName, &r.Direction, &r.Rehearsal, &r.Status, &r.CurrentStep, &r.Steps, &result, &r.Error, &r.EvidenceID, &r.StartedBy, &r.StartedAt, &r.FinishedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, notFound("failover run not found")
	}
	if err != nil {
		return nil, err
	}
	if len(result) > 0 {
		r.Result = &Result{}
		if err := json.Unmarshal(result, r.Result); err != nil {
			return nil, err
		}
	}
	return r, nil
}

// GetRun returns one run.
func (s *Service) GetRun(ctx context.Context, tx pgx.Tx, id string) (*Run, error) {
	if !ids.Valid(id) {
		return nil, notFound("failover run not found")
	}
	return scanRun(tx.QueryRow(ctx, `SELECT `+runCols+` FROM failover_runs r JOIN failover_plans p ON p.id=r.plan_id WHERE r.id=$1`, id))
}

// Runs lists a plan's runs, newest first.
func (s *Service) Runs(ctx context.Context, tx pgx.Tx, planID string, before string, limit int) ([]Run, error) {
	rows, err := tx.Query(ctx, `SELECT `+runCols+` FROM failover_runs r JOIN failover_plans p ON p.id=r.plan_id WHERE r.plan_id=$1 AND ($3='' OR (r.started_at,r.id) < (SELECT started_at,id FROM failover_runs WHERE id=nullif($3,'')::uuid)) ORDER BY r.started_at DESC, r.id DESC LIMIT $2`, planID, limit, before)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Run{}
	for rows.Next() {
		r, err := scanRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	return out, rows.Err()
}

type lockedRun struct {
	id, planID, status, direction, startedBy, requestedBy string
	rehearsal                                             bool
	current                                               int
	steps                                                 []StepState
	startedAt                                             time.Time
}

func (s *Service) lock(ctx context.Context, tx pgx.Tx, id string) (*lockedRun, error) {
	r := &lockedRun{}
	err := tx.QueryRow(ctx, `SELECT id,plan_id,status,direction,started_by,requested_by::text,rehearsal,current_step,steps,started_at FROM failover_runs WHERE id=$1 FOR UPDATE`, id).
		Scan(&r.id, &r.planID, &r.status, &r.direction, &r.startedBy, &r.requestedBy, &r.rehearsal, &r.current, &r.steps, &r.startedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, notFound("failover run not found")
	}
	return r, err
}

func (s *Service) save(ctx context.Context, tx pgx.Tx, r *lockedRun) error {
	_, err := tx.Exec(ctx, `UPDATE failover_runs SET status=$2, current_step=$3, steps=$4 WHERE id=$1`, r.id, r.status, r.current, r.steps)
	return err
}

// resolve substitutes "$step.fact" references with facts earlier steps' verification observed.
func resolve(params map[string]any, done []StepState) (map[string]any, error) {
	out := make(map[string]any, len(params))
	for k, v := range params {
		str, ok := v.(string)
		if !ok || !strings.HasPrefix(str, "$") {
			out[k] = v
			continue
		}
		m := refRe.FindStringSubmatch(str)
		if m == nil {
			return nil, fmt.Errorf("parameter %s: invalid reference %q", k, str)
		}
		found := false
		for _, st := range done {
			if st.Name != m[1] {
				continue
			}
			fv, ok := st.Facts[m[2]]
			if !ok {
				return nil, fmt.Errorf("parameter %s: step %s did not report fact %s", k, m[1], m[2])
			}
			out[k], found = fv, true
		}
		if !found {
			return nil, fmt.Errorf("parameter %s: step %s has not run", k, m[1])
		}
	}
	return out, nil
}

// advance starts the next step of a running run, or finishes it. Callers may hold the row lock.
func (s *Service) advance(ctx context.Context, tx pgx.Tx, tenantID, cellID, id string) error {
	r, err := s.lock(ctx, tx, id)
	if err != nil {
		return err
	}
	if r.status != Running {
		return nil
	}
	if r.current >= len(r.steps) {
		return s.finish(ctx, tx, tenantID, cellID, r, Succeeded, "")
	}
	st := &r.steps[r.current]
	if st.Status != "pending" {
		return nil // already started; its change or confirmation advances the run
	}
	now := s.now()
	st.StartedAt = &now
	if st.Manual != "" {
		st.Status, r.status = WaitingConfirmation, WaitingConfirmation
		return s.save(ctx, tx, r)
	}
	params, err := resolve(st.Params, r.steps[:r.current])
	if err != nil {
		st.Status = "failed"
		return s.finish(ctx, tx, tenantID, cellID, r, Failed, fmt.Sprintf("step %s: %v", st.Name, err))
	}
	st.ResolvedParams = params
	var env string
	if err := tx.QueryRow(ctx, `SELECT environment FROM failover_plans WHERE id=$1`, r.planID).Scan(&env); err != nil {
		return err
	}
	label := r.direction
	if r.rehearsal {
		label += " rehearsal"
	}
	c, _, err := s.Changes.Create(ctx, tx, tenantID, cellID, r.requestedBy, "system:failover/"+r.id, change.Request{
		ConnectionID: st.ConnectionID, Operation: st.Operation, Params: params, Environment: env,
		Title: fmt.Sprintf("%s step %d/%d: %s", label, r.current+1, len(r.steps), st.Name), ActorKind: "system", Origin: "failover",
		IdempotencyKey: "failover:" + r.id + ":" + st.Name,
	}, "failover:"+r.id)
	if err != nil {
		var inv *change.ErrInvalid
		if errors.As(err, &inv) {
			st.Status = "failed"
			return s.finish(ctx, tx, tenantID, cellID, r, Failed, fmt.Sprintf("step %s: %s", st.Name, inv.Msg))
		}
		return err
	}
	st.Status, st.ChangeID, st.ChangeStatus = Running, c.ID, c.Status
	return s.save(ctx, tx, r)
}

func (s *Service) onChangeTerminal(ctx context.Context, tx pgx.Tx, tenantID, cellID, changeID, status string) error {
	var id string
	err := tx.QueryRow(ctx, `SELECT id FROM failover_runs WHERE tenant_id=$1 AND status='running'
		AND steps @> jsonb_build_array(jsonb_build_object('change_id',$2::text))`, tenantID, changeID).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil // not a failover step
	}
	if err != nil {
		return err
	}
	r, err := s.lock(ctx, tx, id)
	if err != nil {
		return err
	}
	if r.status != Running || r.current >= len(r.steps) || r.steps[r.current].ChangeID != changeID {
		return nil
	}
	st := &r.steps[r.current]
	c, err := s.Changes.Get(ctx, tx, changeID)
	if err != nil {
		return err
	}
	now := s.now()
	st.FinishedAt, st.ChangeStatus = &now, status
	var plan struct {
		Facts map[string]any `json:"facts"`
	}
	var ver struct {
		Facts map[string]any `json:"facts"`
	}
	_ = json.Unmarshal(c.Plan, &plan)
	_ = json.Unmarshal(c.Verification, &ver)
	st.PlanFacts, st.Facts = plan.Facts, ver.Facts
	if status != change.StatusSucceeded {
		st.Status = "failed"
		return s.finish(ctx, tx, tenantID, cellID, r, Failed, fmt.Sprintf("step %s: change %s ended %s", st.Name, changeID, status))
	}
	st.Status = Succeeded
	r.current++
	if err := s.save(ctx, tx, r); err != nil {
		return err
	}
	return s.advance(ctx, tx, tenantID, cellID, r.id)
}

// ConfirmInput confirms a manual step.
type ConfirmInput struct {
	Step string `json:"step"`
	Note string `json:"note"`
}

// Confirm records that a person carried out the manual step the run is waiting for.
func (s *Service) Confirm(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id string, in ConfirmInput) (*Run, error) {
	r, err := s.lock(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if r.status != WaitingConfirmation {
		return nil, conflict("the run is %s, not waiting for a confirmation", r.status)
	}
	st := &r.steps[r.current]
	if in.Step != st.Name {
		return nil, conflict("the run is waiting for step %s, not %q", st.Name, in.Step)
	}
	if len(in.Note) > 2000 {
		return nil, bad("note is longer than 2000 characters")
	}
	now := s.now()
	st.Status, st.ConfirmedBy, st.Note, st.FinishedAt = Succeeded, actor, in.Note, &now
	r.status = Running
	r.current++
	if err := s.save(ctx, tx, r); err != nil {
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: kindOf(actor), Action: "failover.step_confirm", Target: "failover_run:" + id,
		Outcome: "success", Payload: map[string]any{"step": st.Name, "note": in.Note}}); err != nil {
		return nil, err
	}
	if err := s.advance(ctx, tx, tenantID, cellID, id); err != nil {
		return nil, err
	}
	return s.GetRun(ctx, tx, id)
}

// Abort stops a run. Steps already applied stay applied; the run's evidence lists them.
func (s *Service) Abort(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id, reason string) (*Run, error) {
	r, err := s.lock(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if r.status != Running && r.status != WaitingConfirmation {
		return nil, conflict("the run already ended %s", r.status)
	}
	if strings.TrimSpace(reason) == "" {
		return nil, bad("reason is required")
	}
	if r.current < len(r.steps) && r.steps[r.current].ChangeID != "" {
		if c, err := s.Changes.Get(ctx, tx, r.steps[r.current].ChangeID); err == nil && !change.Terminal(c.Status) {
			r.steps[r.current].ChangeStatus = c.Status
		}
	}
	if err := s.finish(ctx, tx, tenantID, cellID, r, Aborted, "aborted by "+actor+": "+reason); err != nil {
		return nil, err
	}
	return s.GetRun(ctx, tx, id)
}

func (s *Service) measure(p *Plan, r *lockedRun, status string) Result {
	res := Result{RTOTargetS: p.RTOTargetS, RPOTargetBytes: p.RPOTargetBytes, AppliedSteps: []string{}}
	var restored *time.Time
	var rpo *int64
	for i := range r.steps {
		st := &r.steps[i]
		if st.Status == Succeeded {
			res.AppliedSteps = append(res.AppliedSteps, st.Name)
			if st.RestoresService && restored == nil {
				restored = st.FinishedAt
			}
		}
		for _, facts := range []map[string]any{st.PlanFacts, st.Facts} {
			if v, ok := facts["rpo_bytes"].(float64); ok {
				b := int64(v)
				if rpo == nil || b > *rpo {
					rpo = &b
				}
			}
		}
	}
	if status == Succeeded {
		if restored == nil {
			last := r.steps[len(r.steps)-1].FinishedAt
			restored = last
			res.Notes = append(res.Notes, "no step is marked restores_service; the recovery time runs to the last step")
		}
		if restored != nil {
			v := restored.Sub(r.startedAt).Seconds()
			met := v <= float64(p.RTOTargetS)
			res.RTOSeconds, res.RTOMet = &v, &met
		}
	} else {
		res.Notes = append(res.Notes, "the run did not finish, so no recovery time was achieved")
	}
	res.RPOBytes = rpo
	switch {
	case rpo == nil:
		res.Notes = append(res.Notes, "no step measured the recovery point (rpo_bytes); the recovery point target is not claimed")
	case p.RPOTargetBytes != nil:
		met := *rpo <= *p.RPOTargetBytes
		res.RPOMet = &met
	}
	res.TargetsMet = status == Succeeded && res.RTOMet != nil && *res.RTOMet && (p.RPOTargetBytes == nil || (res.RPOMet != nil && *res.RPOMet))
	return res
}

func (s *Service) finish(ctx context.Context, tx pgx.Tx, tenantID, cellID string, r *lockedRun, status, msg string) error {
	p, err := s.GetPlan(ctx, tx, r.planID)
	if err != nil {
		return err
	}
	r.status = status
	res := s.measure(p, r, status)
	end := s.now()
	kind := "failover_run"
	if r.rehearsal {
		kind = "failover_rehearsal"
	}
	b := &evidence.Bundle{Subject: "failover_run:" + r.id, Kind: kind, CreatedAt: end, Summary: map[string]any{
		"plan": p.Name, "direction": r.direction, "rehearsal": r.rehearsal, "status": status, "rto_s": res.RTOSeconds, "rto_met": res.RTOMet,
		"rpo_bytes": res.RPOBytes, "rpo_met": res.RPOMet, "targets_met": res.TargetsMet, "applied_steps": res.AppliedSteps, "error": msg,
	}}
	for _, part := range []struct {
		name string
		v    any
	}{{"plan", p}, {"steps", r.steps}, {"result", res}} {
		it, err := evidence.NewItem(part.name, part.v)
		if err != nil {
			return err
		}
		b.Items = append(b.Items, it)
	}
	rec, err := s.Evidence.Save(ctx, tx, tenantID, cellID, b)
	if err != nil {
		return err
	}
	var errText *string
	if msg != "" {
		errText = &msg
	}
	if _, err := tx.Exec(ctx, `UPDATE failover_runs SET status=$2, current_step=$3, steps=$4, result=$5, error=$6, evidence_id=$7, finished_at=$8 WHERE id=$1`,
		r.id, status, r.current, r.steps, res, errText, rec.ID, end); err != nil {
		return err
	}
	_, err = audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: "system:failover", ActorKind: "system", Action: "failover.run_" + status, Target: "failover_run:" + r.id,
		Outcome: map[bool]string{true: "success", false: "failure"}[status == Succeeded], Payload: map[string]any{
			"plan": p.Name, "direction": r.direction, "rehearsal": r.rehearsal, "targets_met": res.TargetsMet, "evidence_id": rec.ID, "error": msg}})
	return err
}
