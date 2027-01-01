package ops

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
)

// ---- postmortems and action tracking (CAP-OBS-010) ----

// Postmortem is the blameless review of an incident.
type Postmortem struct {
	ID           string          `json:"id"`
	IncidentID   string          `json:"incident_id"`
	Status       string          `json:"status"` // draft | in_review | published
	Summary      string          `json:"summary"`
	Impact       string          `json:"impact"`
	RootCause    string          `json:"root_cause"`
	Contributing []string        `json:"contributing"`
	Lessons      string          `json:"lessons"`
	Timeline     []TimelineEntry `json:"timeline"`
	Author       string          `json:"author"`
	PublishedBy  *string         `json:"published_by,omitempty"`
	PublishedAt  *time.Time      `json:"published_at,omitempty"`
	CreatedAt    time.Time       `json:"created_at"`
	UpdatedAt    time.Time       `json:"updated_at"`
	Actions      []Task          `json:"actions"`
}

// PostmortemInput edits a postmortem's narrative.
type PostmortemInput struct {
	Summary      *string  `json:"summary"`
	Impact       *string  `json:"impact"`
	RootCause    *string  `json:"root_cause"`
	Contributing []string `json:"contributing"`
	Lessons      *string  `json:"lessons"`
}

// GetPostmortem loads the incident's postmortem with its actions.
func (s *Service) GetPostmortem(ctx context.Context, tx pgx.Tx, incidentID string) (*Postmortem, error) {
	if !ids.Valid(incidentID) {
		return nil, db.ErrNotFound
	}
	p := &Postmortem{}
	if err := tx.QueryRow(ctx, `SELECT id,incident_id,status,summary,impact,root_cause,contributing,lessons,timeline,author,published_by,published_at,created_at,updated_at
		FROM postmortems WHERE incident_id=$1`, incidentID).Scan(&p.ID, &p.IncidentID, &p.Status, &p.Summary, &p.Impact, &p.RootCause, &p.Contributing,
		&p.Lessons, &p.Timeline, &p.Author, &p.PublishedBy, &p.PublishedAt, &p.CreatedAt, &p.UpdatedAt); err != nil {
		return nil, db.NotFound(err)
	}
	var err error
	p.Actions, err = s.Tasks(ctx, tx, TaskFilter{IncidentID: incidentID, Source: "postmortem"})
	return p, err
}

// StartPostmortem drafts a postmortem for a mitigated, resolved or closed incident, seeded
// with the key timeline entries and a factual impact statement.
func (s *Service) StartPostmortem(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, incidentID string) (*Postmortem, error) {
	inc, err := s.GetIncident(ctx, tx, incidentID)
	if err != nil {
		return nil, err
	}
	if inc.Status == "triggered" || inc.Status == "acknowledged" {
		return nil, conflict("start the postmortem once the incident is mitigated")
	}
	tl, err := s.Timeline(ctx, tx, incidentID)
	if err != nil {
		return nil, err
	}
	key := []TimelineEntry{}
	for _, e := range tl {
		switch e.Kind {
		case "created", "status", "page", "escalate", "alert", "note", "runbook_step", "updated", "assign":
			key = append(key, e)
		}
	}
	end := s.now()
	if inc.ResolvedAt != nil {
		end = *inc.ResolvedAt
	} else if inc.MitigatedAt != nil {
		end = *inc.MitigatedAt
	}
	svc := "an unassigned service"
	if inc.Service != nil {
		svc = *inc.Service
	}
	impact := fmt.Sprintf("%s impact (%s) on %s for %s, from %s to %s UTC.", strings.ToUpper(inc.Impact[:1])+inc.Impact[1:], inc.Severity, svc,
		end.Sub(inc.StartedAt).Round(time.Minute), inc.StartedAt.Format("2006-01-02 15:04"), end.Format("2006-01-02 15:04"))
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO postmortems(id,tenant_id,cell_id,incident_id,status,summary,impact,timeline,author) VALUES ($1,$2,$3,$4,'draft',$5,$6,$7,$8)`,
		id, tenantID, cellID, incidentID, inc.Summary, impact, key, actor); err != nil {
		if db.IsUniqueViolation(err) {
			return nil, conflict("this incident already has a postmortem")
		}
		return nil, err
	}
	if err := s.addEvent(ctx, tx, tenantID, cellID, incidentID, actor, "postmortem", "Postmortem drafted", nil); err != nil {
		return nil, err
	}
	if err := record(ctx, tx, tenantID, cellID, actor, "postmortem.started", "incident:"+incidentID, nil); err != nil {
		return nil, err
	}
	return s.GetPostmortem(ctx, tx, incidentID)
}

// EditPostmortem updates the narrative of a draft or in-review postmortem.
func (s *Service) EditPostmortem(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, incidentID string, in PostmortemInput) (*Postmortem, error) {
	p, err := s.GetPostmortem(ctx, tx, incidentID)
	if err != nil {
		return nil, err
	}
	if p.Status == "published" {
		return nil, conflict("a published postmortem is immutable")
	}
	set := func(dst *string, v *string) {
		if v != nil {
			*dst = strings.TrimSpace(*v)
		}
	}
	set(&p.Summary, in.Summary)
	set(&p.Impact, in.Impact)
	set(&p.RootCause, in.RootCause)
	set(&p.Lessons, in.Lessons)
	if in.Contributing != nil {
		p.Contributing = in.Contributing
	}
	if p.Contributing == nil {
		p.Contributing = []string{}
	}
	for _, f := range []string{p.Summary, p.Impact, p.RootCause, p.Lessons} {
		if len(f) > 20000 {
			return nil, bad("each section is at most 20000 characters")
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE postmortems SET summary=$2,impact=$3,root_cause=$4,contributing=$5,lessons=$6,updated_at=now() WHERE id=$1`,
		p.ID, p.Summary, p.Impact, p.RootCause, p.Contributing, p.Lessons); err != nil {
		return nil, err
	}
	if err := record(ctx, tx, tenantID, cellID, actor, "postmortem.edited", "incident:"+incidentID, nil); err != nil {
		return nil, err
	}
	return s.GetPostmortem(ctx, tx, incidentID)
}

// SubmitPostmortem sends a complete draft for review.
func (s *Service) SubmitPostmortem(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, incidentID string) (*Postmortem, error) {
	p, err := s.GetPostmortem(ctx, tx, incidentID)
	if err != nil {
		return nil, err
	}
	if p.Status != "draft" {
		return nil, conflict("only a draft can be submitted (status is %s)", p.Status)
	}
	var missing []string
	if p.Summary == "" {
		missing = append(missing, "summary")
	}
	if p.RootCause == "" {
		missing = append(missing, "root_cause")
	}
	if p.Impact == "" {
		missing = append(missing, "impact")
	}
	if len(missing) > 0 {
		return nil, bad("complete %s before review", strings.Join(missing, ", "))
	}
	if _, err := tx.Exec(ctx, `UPDATE postmortems SET status='in_review',updated_at=now() WHERE id=$1`, p.ID); err != nil {
		return nil, err
	}
	if err := s.addEvent(ctx, tx, tenantID, cellID, incidentID, actor, "postmortem", "Postmortem submitted for review", nil); err != nil {
		return nil, err
	}
	if err := record(ctx, tx, tenantID, cellID, actor, "postmortem.submitted", "incident:"+incidentID, nil); err != nil {
		return nil, err
	}
	return s.GetPostmortem(ctx, tx, incidentID)
}

// PublishPostmortem publishes a reviewed postmortem; the reviewer must not be its author.
func (s *Service) PublishPostmortem(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, incidentID string) (*Postmortem, error) {
	p, err := s.GetPostmortem(ctx, tx, incidentID)
	if err != nil {
		return nil, err
	}
	if p.Status != "in_review" {
		return nil, conflict("only a postmortem in review can be published (status is %s)", p.Status)
	}
	if p.Author == actor {
		return nil, forbidden("the author cannot publish their own postmortem; another person must review it")
	}
	if _, err := tx.Exec(ctx, `UPDATE postmortems SET status='published',published_by=$2,published_at=now(),updated_at=now() WHERE id=$1`, p.ID, actor); err != nil {
		return nil, err
	}
	if err := s.addEvent(ctx, tx, tenantID, cellID, incidentID, actor, "postmortem", "Postmortem published", map[string]any{"actions": len(p.Actions)}); err != nil {
		return nil, err
	}
	if err := record(ctx, tx, tenantID, cellID, actor, "postmortem.published", "incident:"+incidentID, map[string]any{"author": p.Author}); err != nil {
		return nil, err
	}
	return s.GetPostmortem(ctx, tx, incidentID)
}

// ---- tasks: postmortem actions, alert follow-ups and manual work (CAP-OBS-010/011) ----

// Task is a tracked action item.
type Task struct {
	ID          string     `json:"id"`
	IncidentID  *string    `json:"incident_id,omitempty"`
	Incident    *int       `json:"incident_number,omitempty"`
	AlertID     *string    `json:"alert_id,omitempty"`
	Title       string     `json:"title"`
	Description string     `json:"description"`
	OwnerID     *string    `json:"owner_id,omitempty"`
	DueAt       *time.Time `json:"due_at,omitempty"`
	Status      string     `json:"status"`
	Source      string     `json:"source"`
	Overdue     bool       `json:"overdue"`
	CreatedBy   string     `json:"created_by"`
	CreatedAt   time.Time  `json:"created_at"`
	CompletedAt *time.Time `json:"completed_at,omitempty"`
}

// TaskInput creates a task.
type TaskInput struct {
	Title       string     `json:"title"`
	Description string     `json:"description"`
	OwnerID     *string    `json:"owner_id"`
	DueAt       *time.Time `json:"due_at"`
	IncidentID  *string    `json:"incident_id"`
}

// TaskPatch updates a task.
type TaskPatch struct {
	Title   *string    `json:"title"`
	Status  *string    `json:"status"`
	OwnerID *string    `json:"owner_id"`
	DueAt   *time.Time `json:"due_at"`
}

// CreateTask stores a task. source is manual, postmortem or alert_rule.
func (s *Service) CreateTask(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in TaskInput, source string, alertID *string) (*Task, error) {
	in.Title = strings.TrimSpace(in.Title)
	if in.Title == "" || len(in.Title) > 300 {
		return nil, bad("title is required (at most 300 characters)")
	}
	in.OwnerID, in.IncidentID = emptyToNil(in.OwnerID), emptyToNil(in.IncidentID)
	if in.OwnerID != nil {
		if err := checkMembers(ctx, tx, []string{*in.OwnerID}); err != nil {
			return nil, err
		}
	}
	if in.IncidentID != nil {
		if _, err := s.GetIncident(ctx, tx, *in.IncidentID); err != nil {
			return nil, bad("incident not found")
		}
	}
	if source == "postmortem" && in.IncidentID == nil {
		return nil, bad("postmortem actions belong to an incident")
	}
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO ops_tasks(id,tenant_id,cell_id,incident_id,alert_id,title,description,owner_id,due_at,source,created_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, id, tenantID, cellID, in.IncidentID, alertID, in.Title, in.Description, in.OwnerID, in.DueAt, source, actor); err != nil {
		return nil, err
	}
	if in.IncidentID != nil {
		if err := s.addEvent(ctx, tx, tenantID, cellID, *in.IncidentID, actor, "action", "Action added: "+in.Title, map[string]any{"task_id": id, "source": source}); err != nil {
			return nil, err
		}
	}
	if err := record(ctx, tx, tenantID, cellID, actor, "ops_task.created", "ops_task:"+id, map[string]any{"source": source, "incident_id": in.IncidentID}); err != nil {
		return nil, err
	}
	return s.GetTask(ctx, tx, id)
}

// UpdateTask changes status, owner, due date or title.
func (s *Service) UpdateTask(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id string, p TaskPatch) (*Task, error) {
	t, err := s.GetTask(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if p.Title != nil && strings.TrimSpace(*p.Title) != "" {
		t.Title = strings.TrimSpace(*p.Title)
	}
	if p.Status != nil {
		switch *p.Status {
		case "open", "in_progress", "done", "wont_do":
			t.Status = *p.Status
		default:
			return nil, bad("status must be open, in_progress, done or wont_do")
		}
	}
	if p.OwnerID != nil {
		t.OwnerID = emptyToNil(p.OwnerID)
		if t.OwnerID != nil {
			if err := checkMembers(ctx, tx, []string{*t.OwnerID}); err != nil {
				return nil, err
			}
		}
	}
	if p.DueAt != nil {
		t.DueAt = p.DueAt
	}
	if _, err := tx.Exec(ctx, `UPDATE ops_tasks SET title=$2,status=$3,owner_id=$4,due_at=$5,
		completed_at=CASE WHEN $3 IN ('done','wont_do') THEN coalesce(completed_at,now()) ELSE NULL END WHERE id=$1`, id, t.Title, t.Status, t.OwnerID, t.DueAt); err != nil {
		return nil, err
	}
	if err := record(ctx, tx, tenantID, cellID, actor, "ops_task.updated", "ops_task:"+id, map[string]any{"status": t.Status}); err != nil {
		return nil, err
	}
	return s.GetTask(ctx, tx, id)
}

const taskCols = `t.id,t.incident_id::text,i.number,t.alert_id::text,t.title,t.description,t.owner_id::text,t.due_at,t.status,t.source,
	coalesce(t.status IN ('open','in_progress') AND t.due_at < now(), false),t.created_by,t.created_at,t.completed_at`

func scanTask(row pgx.Row) (*Task, error) {
	t := &Task{}
	err := row.Scan(&t.ID, &t.IncidentID, &t.Incident, &t.AlertID, &t.Title, &t.Description, &t.OwnerID, &t.DueAt, &t.Status, &t.Source, &t.Overdue,
		&t.CreatedBy, &t.CreatedAt, &t.CompletedAt)
	return t, err
}

// GetTask loads a task.
func (s *Service) GetTask(ctx context.Context, tx pgx.Tx, id string) (*Task, error) {
	if !ids.Valid(id) {
		return nil, db.ErrNotFound
	}
	t, err := scanTask(tx.QueryRow(ctx, `SELECT `+taskCols+` FROM ops_tasks t LEFT JOIN incidents i ON i.id=t.incident_id WHERE t.id=$1`, id))
	return t, db.NotFound(err)
}

// TaskFilter narrows Tasks.
type TaskFilter struct {
	Before     string // id of the last entry of the previous page
	IncidentID string
	Status     string
	Source     string
	OwnerID    string
	Overdue    bool
}

// Tasks lists tasks: open first, then by due date.
func (s *Service) Tasks(ctx context.Context, tx pgx.Tx, f TaskFilter) ([]Task, error) {
	rows, err := tx.Query(ctx, `SELECT `+taskCols+` FROM ops_tasks t LEFT JOIN incidents i ON i.id=t.incident_id
		WHERE ($1='' OR t.incident_id::text=$1) AND ($2='' OR t.status=$2) AND ($3='' OR t.source=$3) AND ($4='' OR t.owner_id::text=$4)
		AND (NOT $5 OR (t.status IN ('open','in_progress') AND t.due_at < now()))
		AND ($6='' OR ((t.status IN ('done','wont_do')), coalesce(t.due_at,'infinity'), t.created_at, t.id) > (SELECT (status IN ('done','wont_do')), coalesce(due_at,'infinity'), created_at, id FROM ops_tasks WHERE id=nullif($6,'')::uuid))
		ORDER BY (t.status IN ('done','wont_do')), coalesce(t.due_at,'infinity'), t.created_at, t.id LIMIT 500`, f.IncidentID, f.Status, f.Source, f.OwnerID, f.Overdue, f.Before)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Task, error) { t, err := scanTask(r); return *t, err })
	if out == nil {
		out = []Task{}
	}
	return out, err
}

func isNotFound(err error) bool { return errors.Is(err, db.ErrNotFound) }
