package agentrun

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
)

// ---- controlled multi-agent orchestration (CAP-AIF-012) ----
//
// An agent workflow is a fixed, ordered list of steps; each step is one sandboxed run of one
// agent, within that agent's own authority (its egress rules, the sandbox image list and
// ceilings). Steps cannot add steps, call other agents or change the plan: orchestration is
// decided by the platform, not by the agents. A step's output (the tail of its log) is handed
// to the next step only when that step asks for it, as untrusted data in AETH_INPUT. A step
// can require a human approval before it starts, given by someone other than the person who
// started the workflow. Any failed step stops the workflow, and the kill switch or a revoked
// agent stops it at the next step.

// MaxSteps bounds a workflow; MaxHandoff bounds the data passed between steps.
const (
	MaxSteps   = 8
	MaxHandoff = 16 << 10
)

// Step is one step of a workflow.
type Step struct {
	Name     string `json:"name"`
	AgentID  string `json:"agent_id"`
	Run      Input  `json:"run"`
	Approval bool   `json:"approval"`  // a person approves before the step starts
	UseInput bool   `json:"use_input"` // receive the previous step's output as AETH_INPUT
	RunID    string `json:"run_id,omitempty"`
}

// WorkflowInput starts a workflow.
type WorkflowInput struct {
	Name  string `json:"name"`
	Steps []Step `json:"steps"`
}

// Decision is an approval or rejection of a gated step.
type Decision struct {
	Step     int       `json:"step"`
	Decision string    `json:"decision"`
	By       string    `json:"by"`
	Comment  string    `json:"comment,omitempty"`
	At       time.Time `json:"at"`
}

// Workflow is one multi-agent workflow.
type Workflow struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Steps      []Step     `json:"steps"`
	Current    int        `json:"current"`
	Status     string     `json:"status"`
	Error      *string    `json:"error,omitempty"`
	Decisions  []Decision `json:"decisions"`
	CreatedBy  string     `json:"created_by"`
	CreatedAt  time.Time  `json:"created_at"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
	Runs       []Run      `json:"runs,omitempty"`
}

const wfCols = `id::text, name, steps, current, status, error, decisions, created_by, created_at, finished_at`

func scanWF(r pgx.Row) (*Workflow, error) {
	var w Workflow
	return &w, r.Scan(&w.ID, &w.Name, &w.Steps, &w.Current, &w.Status, &w.Error, &w.Decisions, &w.CreatedBy, &w.CreatedAt, &w.FinishedAt)
}

// GetWorkflow returns a workflow with its runs.
func (s *Service) GetWorkflow(ctx context.Context, tx pgx.Tx, id string) (*Workflow, error) {
	if !ids.Valid(id) {
		return nil, &Error{404, "not found"}
	}
	w, err := scanWF(tx.QueryRow(ctx, `SELECT `+wfCols+` FROM agent_workflows WHERE id=$1`, id))
	if err != nil {
		return nil, db.NotFound(err)
	}
	rows, err := tx.Query(ctx, `SELECT `+runCols+` FROM agent_runs WHERE workflow_id=$1 ORDER BY step`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		r, err := scanRun(rows)
		if err != nil {
			return nil, err
		}
		w.Runs = append(w.Runs, *r)
	}
	return w, rows.Err()
}

// Workflows lists workflows, newest first.
func (s *Service) Workflows(ctx context.Context, tx pgx.Tx, before string) ([]Workflow, error) {
	rows, err := tx.Query(ctx, `SELECT `+wfCols+` FROM agent_workflows WHERE ($1='' OR (created_at,id) < (SELECT created_at,id FROM agent_workflows WHERE id=nullif($1,'')::uuid)) ORDER BY created_at DESC, id DESC LIMIT 200`, before)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Workflow{}
	for rows.Next() {
		w, err := scanWF(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *w)
	}
	return out, rows.Err()
}

// StartWorkflow validates every step up front, then starts the first (or waits for its approval).
func (s *Service) StartWorkflow(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in WorkflowInput, corrID string) (*Workflow, error) {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len(in.Name) > 100 {
		return nil, bad("name is required (at most 100 characters)")
	}
	if len(in.Steps) == 0 || len(in.Steps) > MaxSteps {
		return nil, bad("a workflow has 1-%d steps", MaxSteps)
	}
	for i := range in.Steps {
		st := &in.Steps[i]
		if st.Name == "" {
			st.Name = fmt.Sprintf("step-%d", i+1)
		}
		if i == 0 && st.UseInput {
			return nil, bad("the first step has no previous output")
		}
		p, err := s.prepare(ctx, tx, st.AgentID, st.Run)
		if err != nil {
			return nil, fmt.Errorf("step %d (%s): %w", i+1, st.Name, err)
		}
		st.Run = p.in
		st.RunID = ""
	}
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO agent_workflows (id, tenant_id, cell_id, name, steps, created_by) VALUES ($1,$2,$3,$4,$5,$6)`,
		id, tenantID, cellID, in.Name, in.Steps, actor); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "user", "ai.agent_workflow.started", "agent_workflow:"+id, map[string]any{"name": in.Name, "steps": len(in.Steps)}); err != nil {
		return nil, err
	}
	if err := s.enter(ctx, tx, tenantID, cellID, id, 0, "", corrID); err != nil {
		return nil, err
	}
	return s.GetWorkflow(ctx, tx, id)
}

// enter moves the workflow to step i: it waits for approval or starts the step's run.
func (s *Service) enter(ctx context.Context, tx pgx.Tx, tenantID, cellID, id string, i int, input, corrID string) error {
	w, err := scanWF(tx.QueryRow(ctx, `SELECT `+wfCols+` FROM agent_workflows WHERE id=$1 FOR UPDATE`, id))
	if err != nil {
		return db.NotFound(err)
	}
	if w.Steps[i].Approval && !approved(w, i) {
		_, err := tx.Exec(ctx, `UPDATE agent_workflows SET current=$2, status='awaiting_approval' WHERE id=$1`, id, i)
		return err
	}
	return s.runStep(ctx, tx, tenantID, cellID, w, i, input, corrID)
}

func approved(w *Workflow, i int) bool {
	for _, d := range w.Decisions {
		if d.Step == i && d.Decision == "approved" {
			return true
		}
	}
	return false
}

func (s *Service) runStep(ctx context.Context, tx pgx.Tx, tenantID, cellID string, w *Workflow, i int, input, corrID string) error {
	st := w.Steps[i]
	// Re-validate at start: the agent, the kill switch and the sandbox may have changed.
	p, err := s.prepare(ctx, tx, st.AgentID, st.Run)
	if err != nil {
		return s.fail(ctx, tx, tenantID, cellID, w.ID, fmt.Sprintf("step %d (%s) could not start: %v", i+1, st.Name, err))
	}
	if !st.UseInput {
		input = ""
	}
	run, err := s.launch(ctx, tx, tenantID, cellID, "workflow:"+w.ID, p, input, w.ID, i, corrID)
	if err != nil {
		return err
	}
	w.Steps[i].RunID = run.ID
	_, err = tx.Exec(ctx, `UPDATE agent_workflows SET current=$2, status='running', steps=$3 WHERE id=$1`, w.ID, i, w.Steps)
	return err
}

func (s *Service) fail(ctx context.Context, tx pgx.Tx, tenantID, cellID, id, msg string) error {
	if _, err := tx.Exec(ctx, `UPDATE agent_workflows SET status='failed', error=$2, finished_at=now() WHERE id=$1`, id, msg); err != nil {
		return err
	}
	return s.audit(ctx, tx, tenantID, cellID, "system", "system", "ai.agent_workflow.failed", "agent_workflow:"+id, map[string]any{"error": msg})
}

// handoff is the tail of a run's log, bounded.
func handoff(result json.RawMessage) string {
	var r struct {
		Log string `json:"log"`
	}
	_ = json.Unmarshal(result, &r)
	if len(r.Log) > MaxHandoff {
		return r.Log[len(r.Log)-MaxHandoff:]
	}
	return r.Log
}

// stepFinished advances the workflow of a finished run, if it has one.
func (s *Service) stepFinished(ctx context.Context, tx pgx.Tx, tenantID, cellID, runID string) error {
	var wfID *string
	var step int
	var status string
	var result json.RawMessage
	if err := tx.QueryRow(ctx, `SELECT workflow_id::text, step, status, result FROM agent_runs WHERE id=$1`, runID).Scan(&wfID, &step, &status, &result); err != nil || wfID == nil {
		return err
	}
	w, err := scanWF(tx.QueryRow(ctx, `SELECT `+wfCols+` FROM agent_workflows WHERE id=$1 FOR UPDATE`, *wfID))
	if err != nil {
		return err
	}
	if w.Status != "running" || w.Current != step {
		return nil // cancelled, or a stale event
	}
	if status != "succeeded" {
		return s.fail(ctx, tx, tenantID, cellID, w.ID, fmt.Sprintf("step %d (%s) ended %s", step+1, w.Steps[step].Name, status))
	}
	if step+1 == len(w.Steps) {
		if _, err := tx.Exec(ctx, `UPDATE agent_workflows SET status='succeeded', finished_at=now() WHERE id=$1`, w.ID); err != nil {
			return err
		}
		return s.audit(ctx, tx, tenantID, cellID, "system", "system", "ai.agent_workflow.succeeded", "agent_workflow:"+w.ID, map[string]any{"steps": len(w.Steps)})
	}
	return s.enter(ctx, tx, tenantID, cellID, w.ID, step+1, handoff(result), "")
}

// Decide approves or rejects the step a workflow waits on. The person who started the
// workflow cannot approve its gates.
func (s *Service) Decide(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id string, approve bool, comment string) (*Workflow, error) {
	w, err := s.GetWorkflow(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if w.Status != "awaiting_approval" {
		return nil, conflict("workflow is %s, not awaiting approval", w.Status)
	}
	if actor == w.CreatedBy {
		return nil, forbidden("the person who started the workflow cannot approve its steps")
	}
	d := Decision{Step: w.Current, Decision: "rejected", By: actor, Comment: comment, At: time.Now().UTC()}
	if approve {
		d.Decision = "approved"
	}
	w.Decisions = append(w.Decisions, d)
	if _, err := tx.Exec(ctx, `UPDATE agent_workflows SET decisions=$2 WHERE id=$1`, id, w.Decisions); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "user", "ai.agent_workflow."+d.Decision, "agent_workflow:"+id, map[string]any{"step": w.Current + 1}); err != nil {
		return nil, err
	}
	if !approve {
		if _, err := tx.Exec(ctx, `UPDATE agent_workflows SET status='cancelled', error=$2, finished_at=now() WHERE id=$1`, id, fmt.Sprintf("step %d rejected by %s", w.Current+1, actor)); err != nil {
			return nil, err
		}
		return s.GetWorkflow(ctx, tx, id)
	}
	input := ""
	if w.Current > 0 {
		for _, r := range w.Runs {
			if r.Step == w.Current-1 {
				input = handoff(r.Result)
			}
		}
	}
	if err := s.enter(ctx, tx, tenantID, cellID, id, w.Current, input, ""); err != nil {
		return nil, err
	}
	return s.GetWorkflow(ctx, tx, id)
}

// Cancel stops a workflow: no further step starts. A run already started finishes in its
// sandbox (bounded by its timeout).
func (s *Service) Cancel(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id string) (*Workflow, error) {
	w, err := s.GetWorkflow(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if w.Status != "running" && w.Status != "awaiting_approval" {
		return nil, conflict("workflow is already %s", w.Status)
	}
	if _, err := tx.Exec(ctx, `UPDATE agent_workflows SET status='cancelled', error=$2, finished_at=now() WHERE id=$1`, id, "cancelled by "+actor); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "user", "ai.agent_workflow.cancelled", "agent_workflow:"+id, nil); err != nil {
		return nil, err
	}
	return s.GetWorkflow(ctx, tx, id)
}
