package ops

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
)

// ---- runbooks (CAP-OBS-012) ----

// RunbookStep is one instruction.
type RunbookStep struct {
	Title  string `json:"title"`
	Detail string `json:"detail"`
}

// Runbook is an immutable, versioned list of steps. Saving a runbook under an existing name
// creates the next version; executions keep the version they started with.
type Runbook struct {
	ID          string        `json:"id"`
	Name        string        `json:"name"`
	Version     int           `json:"version"`
	Title       string        `json:"title"`
	Description string        `json:"description"`
	Steps       []RunbookStep `json:"steps"`
	ServiceID   *string       `json:"service_id,omitempty"`
	Digest      string        `json:"digest"`
	CreatedBy   string        `json:"created_by"`
	CreatedAt   time.Time     `json:"created_at"`
}

// RunbookInput saves a runbook version.
type RunbookInput struct {
	Name        string        `json:"name"`
	Title       string        `json:"title"`
	Description string        `json:"description"`
	Steps       []RunbookStep `json:"steps"`
	ServiceID   *string       `json:"service_id"`
}

// StepState is the progress of one step in an execution.
type StepState struct {
	Index  int        `json:"index"`
	Title  string     `json:"title"`
	Status string     `json:"status"` // pending | done | skipped
	By     string     `json:"by,omitempty"`
	At     *time.Time `json:"at,omitempty"`
	Note   string     `json:"note,omitempty"`
}

// Execution is a runbook being followed during an incident.
type Execution struct {
	ID          string      `json:"id"`
	IncidentID  string      `json:"incident_id"`
	RunbookID   string      `json:"runbook_id"`
	Runbook     string      `json:"runbook"`
	Version     int         `json:"version"`
	Steps       []StepState `json:"steps"`
	StartedBy   string      `json:"started_by"`
	StartedAt   time.Time   `json:"started_at"`
	CompletedAt *time.Time  `json:"completed_at,omitempty"`
}

// SaveRunbook stores a new runbook or the next version of an existing one. Saving identical
// content returns the current version unchanged.
func (s *Service) SaveRunbook(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in RunbookInput) (*Runbook, error) {
	if !nameRe.MatchString(in.Name) {
		return nil, bad("name must be 2-63 lowercase letters, digits or dashes")
	}
	in.Title = strings.TrimSpace(in.Title)
	if in.Title == "" || len(in.Title) > 200 {
		return nil, bad("title is required (at most 200 characters)")
	}
	if len(in.Steps) == 0 || len(in.Steps) > 50 {
		return nil, bad("a runbook has 1-50 steps")
	}
	for i, st := range in.Steps {
		if strings.TrimSpace(st.Title) == "" || len(st.Title) > 300 || len(st.Detail) > 8000 {
			return nil, bad("step %d needs a title (at most 300 characters) and at most 8000 characters of detail", i+1)
		}
	}
	in.ServiceID = emptyToNil(in.ServiceID)
	if in.ServiceID != nil {
		if _, err := s.GetService(ctx, tx, *in.ServiceID); err != nil {
			return nil, bad("service not found")
		}
	}
	canon, _ := json.Marshal(map[string]any{"title": in.Title, "description": in.Description, "steps": in.Steps, "service_id": in.ServiceID})
	h := sha256.Sum256(canon)
	digest := hex.EncodeToString(h[:])
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, "runbook:"+tenantID+":"+in.Name); err != nil {
		return nil, err
	}
	var latestID, latestDigest string
	version := 1
	err := tx.QueryRow(ctx, `SELECT id,digest,version FROM runbooks WHERE name=$1 ORDER BY version DESC LIMIT 1`, in.Name).Scan(&latestID, &latestDigest, &version)
	switch {
	case err == nil && latestDigest == digest:
		return s.GetRunbook(ctx, tx, latestID)
	case err == nil:
		version++
	case err != pgx.ErrNoRows:
		return nil, err
	}
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO runbooks(id,tenant_id,cell_id,name,version,title,description,steps,service_id,digest,created_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, id, tenantID, cellID, in.Name, version, in.Title, in.Description, in.Steps, in.ServiceID, digest, actor); err != nil {
		return nil, err
	}
	if err := record(ctx, tx, tenantID, cellID, actor, "runbook.saved", "runbook:"+id, map[string]any{"name": in.Name, "version": version, "digest": digest}); err != nil {
		return nil, err
	}
	return s.GetRunbook(ctx, tx, id)
}

const runbookCols = `id,name,version,title,description,steps,service_id::text,digest,created_by,created_at`

func scanRunbook(row pgx.Row) (*Runbook, error) {
	r := &Runbook{}
	err := row.Scan(&r.ID, &r.Name, &r.Version, &r.Title, &r.Description, &r.Steps, &r.ServiceID, &r.Digest, &r.CreatedBy, &r.CreatedAt)
	return r, err
}

// GetRunbook loads a runbook version.
func (s *Service) GetRunbook(ctx context.Context, tx pgx.Tx, id string) (*Runbook, error) {
	if !ids.Valid(id) {
		return nil, db.ErrNotFound
	}
	r, err := scanRunbook(tx.QueryRow(ctx, `SELECT `+runbookCols+` FROM runbooks WHERE id=$1`, id))
	return r, db.NotFound(err)
}

// Runbooks lists the latest version of each runbook, or every version of one name.
func (s *Service) Runbooks(ctx context.Context, tx pgx.Tx, name string) ([]Runbook, error) {
	q := `SELECT DISTINCT ON (name) ` + runbookCols + ` FROM runbooks ORDER BY name, version DESC`
	args := []any{}
	if name != "" {
		q, args = `SELECT `+runbookCols+` FROM runbooks WHERE name=$1 ORDER BY version DESC`, []any{name}
	}
	rows, err := tx.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Runbook, error) { x, err := scanRunbook(r); return *x, err })
	if out == nil {
		out = []Runbook{}
	}
	return out, err
}

// StartRunbook begins following a runbook in an incident.
func (s *Service) StartRunbook(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, incidentID, runbookID string) (*Execution, error) {
	inc, err := s.GetIncident(ctx, tx, incidentID)
	if err != nil {
		return nil, err
	}
	if inc.Status == "closed" {
		return nil, conflict("incident is closed")
	}
	rb, err := s.GetRunbook(ctx, tx, runbookID)
	if err != nil {
		return nil, bad("runbook not found")
	}
	steps := make([]StepState, len(rb.Steps))
	for i, st := range rb.Steps {
		steps[i] = StepState{Index: i, Title: st.Title, Status: "pending"}
	}
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO runbook_executions(id,tenant_id,cell_id,incident_id,runbook_id,steps,started_by) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
		id, tenantID, cellID, incidentID, runbookID, steps, actor); err != nil {
		if db.IsUniqueViolation(err) {
			return nil, conflict("this runbook version is already running in the incident")
		}
		return nil, err
	}
	if err := s.addEvent(ctx, tx, tenantID, cellID, incidentID, actor, "runbook", fmt.Sprintf("Runbook %s v%d started", rb.Name, rb.Version),
		map[string]any{"execution_id": id, "runbook_id": runbookID}); err != nil {
		return nil, err
	}
	return s.execution(ctx, tx, id)
}

func (s *Service) execution(ctx context.Context, tx pgx.Tx, id string) (*Execution, error) {
	e := &Execution{}
	err := tx.QueryRow(ctx, `SELECT x.id,x.incident_id,x.runbook_id,r.name,r.version,x.steps,x.started_by,x.started_at,x.completed_at
		FROM runbook_executions x JOIN runbooks r ON r.id=x.runbook_id WHERE x.id::text=$1`, id).
		Scan(&e.ID, &e.IncidentID, &e.RunbookID, &e.Runbook, &e.Version, &e.Steps, &e.StartedBy, &e.StartedAt, &e.CompletedAt)
	return e, db.NotFound(err)
}

// Executions lists runbook executions of an incident.
func (s *Service) Executions(ctx context.Context, tx pgx.Tx, incidentID string) ([]Execution, error) {
	rows, err := tx.Query(ctx, `SELECT id::text FROM runbook_executions WHERE incident_id=$1 ORDER BY started_at`, incidentID)
	if err != nil {
		return nil, err
	}
	list, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	out := []Execution{}
	for _, id := range list {
		e, err := s.execution(ctx, tx, id)
		if err != nil {
			return nil, err
		}
		out = append(out, *e)
	}
	return out, nil
}

// CompleteStep marks a pending step done or skipped and records it on the timeline.
func (s *Service) CompleteStep(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, incidentID, execID string, index int, status, note string) (*Execution, error) {
	if status != "done" && status != "skipped" {
		return nil, bad("status must be done or skipped")
	}
	if status == "skipped" && strings.TrimSpace(note) == "" {
		return nil, bad("say why the step was skipped")
	}
	e, err := s.execution(ctx, tx, execID)
	if err != nil {
		return nil, err
	}
	if e.IncidentID != incidentID {
		return nil, db.ErrNotFound
	}
	inc, err := s.GetIncident(ctx, tx, incidentID)
	if err != nil {
		return nil, err
	}
	if inc.Status == "closed" {
		return nil, conflict("incident is closed")
	}
	if index < 0 || index >= len(e.Steps) {
		return nil, bad("step index out of range")
	}
	if e.Steps[index].Status != "pending" {
		return nil, conflict("step %d is already %s", index+1, e.Steps[index].Status)
	}
	now := s.now()
	e.Steps[index] = StepState{Index: index, Title: e.Steps[index].Title, Status: status, By: actor, At: &now, Note: note}
	done := true
	for _, st := range e.Steps {
		if st.Status == "pending" {
			done = false
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE runbook_executions SET steps=$2, completed_at=CASE WHEN $3 THEN $4::timestamptz ELSE NULL END WHERE id=$1`,
		execID, e.Steps, done, now); err != nil {
		return nil, err
	}
	body := fmt.Sprintf("%s step %d (%s): %s", e.Runbook, index+1, status, e.Steps[index].Title)
	if note != "" {
		body += " — " + note
	}
	if err := s.addEvent(ctx, tx, tenantID, cellID, incidentID, actor, "runbook_step", body, map[string]any{"execution_id": execID, "index": index, "status": status}); err != nil {
		return nil, err
	}
	return s.execution(ctx, tx, execID)
}
