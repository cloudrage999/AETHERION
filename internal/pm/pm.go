// Package pm is project management and collaboration: work items (epics, stories, tasks, bugs,
// issues, changes) with milestones, sprints and dependencies; boards, roadmaps and Gantt data;
// approvals, attachments, comments with mentions and decision logs; traceability from items to
// commits, runs, releases, deployments and resources; a versioned knowledge center with access
// control; and connectors that sync with ticketing, chat, change and on-call tools.
package pm

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/devportal"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
)

// Error is a typed failure with an HTTP-like status.
type Error struct {
	Code int
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

func bad(f string, a ...any) error       { return &Error{400, fmt.Sprintf(f, a...)} }
func notFound(what string) error         { return &Error{404, what + " not found"} }
func conflict(f string, a ...any) error  { return &Error{409, fmt.Sprintf(f, a...)} }
func forbidden(f string, a ...any) error { return &Error{403, fmt.Sprintf(f, a...)} }

// SecretResolver resolves secret references (connector signing secrets, routing keys).
type SecretResolver interface {
	Resolve(ctx context.Context, tenantID, ref string) (string, error)
}

// Service wires project management.
type Service struct {
	DB        *db.DB
	DevPortal *devportal.Service
	Secrets   SecretResolver
	HTTP      *http.Client
	Now       func() time.Time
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
	case strings.HasPrefix(actor, "connector:"):
		return "integration"
	}
	return "user"
}

func (s *Service) audit(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, action, target string, payload map[string]any) error {
	_, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: kindOf(actor), Action: action, Target: target, Outcome: "success", Payload: payload})
	return err
}

func (s *Service) activity(ctx context.Context, tx pgx.Tx, tenantID, cellID, itemID, actor, action string, detail map[string]any) error {
	if detail == nil {
		detail = map[string]any{}
	}
	_, err := tx.Exec(ctx, `INSERT INTO pm_activity (id, tenant_id, cell_id, item_id, actor, action, detail) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
		ids.New(), tenantID, cellID, itemID, actor, action, detail)
	return err
}

// ---- Settings ----

// Settings are the organization's project management settings.
type Settings struct {
	KeyPrefix string `json:"key_prefix"`
	NextSeq   int64  `json:"next_seq"`
}

// GetSettings returns the settings (defaults when unset).
func (s *Service) GetSettings(ctx context.Context, tx pgx.Tx) (*Settings, error) {
	st := &Settings{KeyPrefix: "AE", NextSeq: 1}
	err := tx.QueryRow(ctx, `SELECT key_prefix, next_seq FROM pm_settings`).Scan(&st.KeyPrefix, &st.NextSeq)
	if err == pgx.ErrNoRows {
		return st, nil
	}
	return st, err
}

// SetKeyPrefix changes the prefix of new item keys (existing keys keep theirs).
func (s *Service) SetKeyPrefix(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, prefix string) (*Settings, error) {
	prefix = strings.ToUpper(strings.TrimSpace(prefix))
	if len(prefix) < 2 || len(prefix) > 10 || strings.Trim(prefix, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") != "" || prefix[0] < 'A' || prefix[0] > 'Z' {
		return nil, bad("key prefix must be 2-10 letters or digits, starting with a letter")
	}
	if _, err := tx.Exec(ctx, `INSERT INTO pm_settings (tenant_id, cell_id, key_prefix) VALUES ($1,$2,$3)
		ON CONFLICT (tenant_id) DO UPDATE SET key_prefix=EXCLUDED.key_prefix, updated_at=now()`, tenantID, cellID, prefix); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "pm.settings.updated", "org:"+tenantID, map[string]any{"key_prefix": prefix}); err != nil {
		return nil, err
	}
	return s.GetSettings(ctx, tx)
}

func (s *Service) nextKey(ctx context.Context, tx pgx.Tx, tenantID, cellID string) (string, error) {
	var prefix string
	var seq int64
	err := tx.QueryRow(ctx, `INSERT INTO pm_settings (tenant_id, cell_id, next_seq) VALUES ($1,$2,2)
		ON CONFLICT (tenant_id) DO UPDATE SET next_seq=pm_settings.next_seq+1 RETURNING key_prefix, next_seq-1`, tenantID, cellID).Scan(&prefix, &seq)
	return fmt.Sprintf("%s-%d", prefix, seq), err
}

// ---- Milestones and sprints ----

// Milestone is a dated goal.
type Milestone struct {
	ID          string     `json:"id"`
	ProjectID   *string    `json:"project_id,omitempty"`
	Name        string     `json:"name"`
	Description string     `json:"description"`
	DueDate     *string    `json:"due_date,omitempty"`
	Status      string     `json:"status"`
	CreatedBy   string     `json:"created_by"`
	CreatedAt   time.Time  `json:"created_at"`
	Items       int        `json:"items"`
	Done        int        `json:"done"`
	Progress    float64    `json:"progress"`
	AtRisk      bool       `json:"at_risk"`
	ForecastEnd *time.Time `json:"-"`
}

// MilestoneInput creates a milestone.
type MilestoneInput struct {
	ProjectID   *string `json:"project_id"`
	Name        string  `json:"name"`
	Description string  `json:"description"`
	DueDate     *string `json:"due_date"`
	Status      string  `json:"status"`
}

func validDate(d *string) error {
	if d == nil || *d == "" {
		return nil
	}
	if _, err := time.Parse("2006-01-02", *d); err != nil {
		return bad("dates must be YYYY-MM-DD")
	}
	return nil
}

// ownProject checks that a project is one of this organization's. A query sees only those, unlike a
// foreign key, which also accepts a row that row-level security hides.
func ownProject(ctx context.Context, tx pgx.Tx, id *string) error {
	if id == nil {
		return nil
	}
	var ok bool
	if ids.Valid(*id) {
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM projects WHERE id=$1)`, *id).Scan(&ok); err != nil {
			return err
		}
	}
	if !ok {
		return bad("project not found")
	}
	return nil
}

// CreateMilestone creates a milestone.
func (s *Service) CreateMilestone(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in MilestoneInput) (*Milestone, error) {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" {
		return nil, bad("name is required")
	}
	if err := validDate(in.DueDate); err != nil {
		return nil, err
	}
	if err := ownProject(ctx, tx, in.ProjectID); err != nil {
		return nil, err
	}
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO pm_milestones (id, tenant_id, cell_id, project_id, name, description, due_date, created_by) VALUES ($1,$2,$3,$4,$5,$6,$7::date,$8)`,
		id, tenantID, cellID, in.ProjectID, in.Name, in.Description, in.DueDate, actor); err != nil {
		if strings.Contains(err.Error(), "pm_milestones_tenant_id_name_key") {
			return nil, conflict("a milestone with this name exists")
		}
		return nil, err
	}
	return s.milestone(ctx, tx, id)
}

const milestoneSelect = `SELECT m.id::text, m.project_id::text, m.name, m.description, to_char(m.due_date,'YYYY-MM-DD'), m.status, m.created_by, m.created_at,
	count(i.id) FILTER (WHERE i.status<>'cancelled'), count(i.id) FILTER (WHERE i.status='done'),
	m.due_date IS NOT NULL AND m.due_date < current_date + 7 AND m.status='open' AND count(i.id) FILTER (WHERE i.status NOT IN ('done','cancelled')) > 0
	FROM pm_milestones m LEFT JOIN pm_items i ON i.milestone_id=m.id`

func scanMilestone(r pgx.Row) (*Milestone, error) {
	var m Milestone
	if err := r.Scan(&m.ID, &m.ProjectID, &m.Name, &m.Description, &m.DueDate, &m.Status, &m.CreatedBy, &m.CreatedAt, &m.Items, &m.Done, &m.AtRisk); err != nil {
		return nil, err
	}
	if m.Items > 0 {
		m.Progress = float64(m.Done) / float64(m.Items)
	}
	return &m, nil
}

func (s *Service) milestone(ctx context.Context, tx pgx.Tx, id string) (*Milestone, error) {
	m, err := scanMilestone(tx.QueryRow(ctx, milestoneSelect+` WHERE m.id=$1 GROUP BY m.id`, id))
	if err == pgx.ErrNoRows {
		return nil, notFound("milestone")
	}
	return m, err
}

// Milestones lists milestones with progress.
func (s *Service) Milestones(ctx context.Context, tx pgx.Tx) ([]Milestone, error) {
	rows, err := tx.Query(ctx, milestoneSelect+` GROUP BY m.id ORDER BY m.due_date NULLS LAST, m.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Milestone
	for rows.Next() {
		m, err := scanMilestone(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *m)
	}
	return out, rows.Err()
}

// Sprint is a time box.
type Sprint struct {
	ID        string     `json:"id"`
	ProjectID *string    `json:"project_id,omitempty"`
	Name      string     `json:"name"`
	Goal      string     `json:"goal"`
	StartDate string     `json:"start_date"`
	EndDate   string     `json:"end_date"`
	Status    string     `json:"status"`
	CreatedBy string     `json:"created_by"`
	CreatedAt time.Time  `json:"created_at"`
	ClosedAt  *time.Time `json:"closed_at,omitempty"`
	Committed float64    `json:"committed_points"`
	Completed float64    `json:"completed_points"`
	Items     int        `json:"items"`
	DoneItems int        `json:"done_items"`
}

// SprintInput creates a sprint.
type SprintInput struct {
	ProjectID *string `json:"project_id"`
	Name      string  `json:"name"`
	Goal      string  `json:"goal"`
	StartDate string  `json:"start_date"`
	EndDate   string  `json:"end_date"`
}

const sprintSelect = `SELECT s.id::text, s.project_id::text, s.name, s.goal, to_char(s.start_date,'YYYY-MM-DD'), to_char(s.end_date,'YYYY-MM-DD'), s.status,
	s.created_by, s.created_at, s.closed_at, COALESCE(sum(i.estimate) FILTER (WHERE i.status<>'cancelled'),0)::float8,
	COALESCE(sum(i.estimate) FILTER (WHERE i.status='done'),0)::float8, count(i.id) FILTER (WHERE i.status<>'cancelled'), count(i.id) FILTER (WHERE i.status='done')
	FROM pm_sprints s LEFT JOIN pm_items i ON i.sprint_id=s.id`

func scanSprint(r pgx.Row) (*Sprint, error) {
	var x Sprint
	return &x, r.Scan(&x.ID, &x.ProjectID, &x.Name, &x.Goal, &x.StartDate, &x.EndDate, &x.Status, &x.CreatedBy, &x.CreatedAt, &x.ClosedAt,
		&x.Committed, &x.Completed, &x.Items, &x.DoneItems)
}

// CreateSprint creates a planned sprint.
func (s *Service) CreateSprint(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in SprintInput) (*Sprint, error) {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" {
		return nil, bad("name is required")
	}
	if err := validDate(&in.StartDate); err != nil || in.StartDate == "" {
		return nil, bad("start_date is required (YYYY-MM-DD)")
	}
	if err := validDate(&in.EndDate); err != nil || in.EndDate == "" || in.EndDate < in.StartDate {
		return nil, bad("end_date is required and must not be before start_date")
	}
	if err := ownProject(ctx, tx, in.ProjectID); err != nil {
		return nil, err
	}
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO pm_sprints (id, tenant_id, cell_id, project_id, name, goal, start_date, end_date, created_by) VALUES ($1,$2,$3,$4,$5,$6,$7::date,$8::date,$9)`,
		id, tenantID, cellID, in.ProjectID, in.Name, in.Goal, in.StartDate, in.EndDate, actor); err != nil {
		if strings.Contains(err.Error(), "pm_sprints_tenant_id_name_key") {
			return nil, conflict("a sprint with this name exists")
		}
		return nil, err
	}
	return s.sprint(ctx, tx, id)
}

func (s *Service) sprint(ctx context.Context, tx pgx.Tx, id string) (*Sprint, error) {
	if !ids.Valid(id) {
		return nil, notFound("sprint")
	}
	x, err := scanSprint(tx.QueryRow(ctx, sprintSelect+` WHERE s.id=$1 GROUP BY s.id`, id))
	if err == pgx.ErrNoRows {
		return nil, notFound("sprint")
	}
	return x, err
}

// Sprints lists sprints with committed and completed points.
func (s *Service) Sprints(ctx context.Context, tx pgx.Tx) ([]Sprint, error) {
	rows, err := tx.Query(ctx, sprintSelect+` GROUP BY s.id ORDER BY s.start_date DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Sprint
	for rows.Next() {
		x, err := scanSprint(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *x)
	}
	return out, rows.Err()
}

// StartSprint activates a sprint; only one sprint per project is active at a time.
func (s *Service) StartSprint(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id string) (*Sprint, error) {
	x, err := s.sprint(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if x.Status != "planned" {
		return nil, conflict("sprint is %s", x.Status)
	}
	var active int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM pm_sprints WHERE status='active' AND project_id IS NOT DISTINCT FROM $1::uuid`, x.ProjectID).Scan(&active); err != nil {
		return nil, err
	}
	if active > 0 {
		return nil, conflict("another sprint is active; close it first")
	}
	if _, err := tx.Exec(ctx, `UPDATE pm_sprints SET status='active' WHERE id=$1`, id); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "pm.sprint.started", "sprint:"+id, map[string]any{"name": x.Name, "committed_points": x.Committed}); err != nil {
		return nil, err
	}
	return s.sprint(ctx, tx, id)
}

// CloseSprint closes an active sprint; unfinished items move to the next planned sprint or the backlog.
func (s *Service) CloseSprint(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id, carryTo string) (*Sprint, int, error) {
	x, err := s.sprint(ctx, tx, id)
	if err != nil {
		return nil, 0, err
	}
	if x.Status != "active" {
		return nil, 0, conflict("sprint is %s, not active", x.Status)
	}
	var target *string
	if carryTo != "" {
		t, err := s.sprint(ctx, tx, carryTo)
		if err != nil {
			return nil, 0, err
		}
		if t.Status != "planned" {
			return nil, 0, bad("unfinished items can only move to a planned sprint")
		}
		target = &t.ID
	}
	tag, err := tx.Exec(ctx, `UPDATE pm_items SET sprint_id=$2, updated_at=now() WHERE sprint_id=$1 AND status NOT IN ('done','cancelled')`, id, target)
	if err != nil {
		return nil, 0, err
	}
	if _, err := tx.Exec(ctx, `UPDATE pm_sprints SET status='closed', closed_at=now() WHERE id=$1`, id); err != nil {
		return nil, 0, err
	}
	moved := int(tag.RowsAffected())
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "pm.sprint.closed", "sprint:"+id, map[string]any{"completed_points": x.Completed,
		"committed_points": x.Committed, "carried_over": moved}); err != nil {
		return nil, 0, err
	}
	out, err := s.sprint(ctx, tx, id)
	return out, moved, err
}

// Velocity is completed points per closed sprint, newest first, with the mean of the last three.
func (s *Service) Velocity(ctx context.Context, tx pgx.Tx) (map[string]any, error) {
	rows, err := tx.Query(ctx, `SELECT s.name, COALESCE(sum(i.estimate) FILTER (WHERE i.status='done'),0)::float8 FROM pm_sprints s
		LEFT JOIN pm_items i ON i.sprint_id=s.id WHERE s.status='closed' GROUP BY s.id ORDER BY s.end_date DESC LIMIT 10`)
	if err != nil {
		return nil, err
	}
	type pt struct {
		Sprint string  `json:"sprint"`
		Points float64 `json:"points"`
	}
	pts, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (pt, error) {
		var p pt
		return p, r.Scan(&p.Sprint, &p.Points)
	})
	if err != nil {
		return nil, err
	}
	mean := 0.0
	n := min(3, len(pts))
	for _, p := range pts[:n] {
		mean += p.Points
	}
	if n > 0 {
		mean /= float64(n)
	}
	if pts == nil {
		pts = []pt{}
	}
	return map[string]any{"sprints": pts, "mean_last_3": mean}, nil
}

// ---- Items (CAP-PMC-001) ----

// Item is a work item.
type Item struct {
	ID          string     `json:"id"`
	Key         string     `json:"key"`
	ProjectID   *string    `json:"project_id,omitempty"`
	Type        string     `json:"type"`
	Title       string     `json:"title"`
	Description string     `json:"description"`
	Status      string     `json:"status"`
	Priority    string     `json:"priority"`
	AssigneeID  *string    `json:"assignee_id,omitempty"`
	Assignee    *string    `json:"assignee,omitempty"`
	Reporter    string     `json:"reporter"`
	ParentID    *string    `json:"parent_id,omitempty"`
	ParentKey   *string    `json:"parent_key,omitempty"`
	MilestoneID *string    `json:"milestone_id,omitempty"`
	SprintID    *string    `json:"sprint_id,omitempty"`
	ServiceID   *string    `json:"service_id,omitempty"`
	Estimate    *float64   `json:"estimate,omitempty"`
	StartDate   *string    `json:"start_date,omitempty"`
	DueDate     *string    `json:"due_date,omitempty"`
	Labels      []string   `json:"labels"`
	Rank        float64    `json:"rank"`
	ExtSystem   *string    `json:"ext_system,omitempty"`
	ExtKey      *string    `json:"ext_key,omitempty"`
	ExtURL      *string    `json:"ext_url,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
	ClosedAt    *time.Time `json:"closed_at,omitempty"`
	BlockedBy   []string   `json:"blocked_by"`
	Children    *int       `json:"children,omitempty"`
}

// ItemInput creates or patches an item. Nil fields are left unchanged on patch.
type ItemInput struct {
	ProjectID   *string   `json:"project_id"`
	Type        string    `json:"type"`
	Title       *string   `json:"title"`
	Description *string   `json:"description"`
	Status      *string   `json:"status"`
	Priority    *string   `json:"priority"`
	AssigneeID  *string   `json:"assignee_id"`
	ParentID    *string   `json:"parent_id"`
	MilestoneID *string   `json:"milestone_id"`
	SprintID    *string   `json:"sprint_id"`
	ServiceID   *string   `json:"service_id"`
	Estimate    *float64  `json:"estimate"`
	StartDate   *string   `json:"start_date"`
	DueDate     *string   `json:"due_date"`
	Labels      *[]string `json:"labels"`
	ExtSystem   *string   `json:"ext_system"`
	ExtKey      *string   `json:"ext_key"`
	ExtURL      *string   `json:"ext_url"`
}

var (
	itemTypes  = []string{"epic", "story", "task", "bug", "issue", "change"}
	statuses   = []string{"backlog", "todo", "in_progress", "in_review", "blocked", "done", "cancelled"}
	priorities = []string{"p0", "p1", "p2", "p3"}
)

const itemSelect = `SELECT i.id::text, i.key, i.project_id::text, i.type, i.title, i.description, i.status, i.priority, i.assignee_id::text, u.display_name,
	i.reporter, i.parent_id::text, p.key, i.milestone_id::text, i.sprint_id::text, i.service_id::text, i.estimate::float8, to_char(i.start_date,'YYYY-MM-DD'),
	to_char(i.due_date,'YYYY-MM-DD'), i.labels, i.rank, i.ext_system, i.ext_key, i.ext_url, i.created_at, i.updated_at, i.closed_at,
	COALESCE((SELECT array_agg(b.key ORDER BY b.key) FROM pm_item_deps d JOIN pm_items b ON b.id=d.depends_on_id WHERE d.item_id=i.id AND b.status NOT IN ('done','cancelled')),'{}')
	FROM pm_items i LEFT JOIN users u ON u.id=i.assignee_id LEFT JOIN pm_items p ON p.id=i.parent_id`

func scanItem(r pgx.Row) (*Item, error) {
	var x Item
	err := r.Scan(&x.ID, &x.Key, &x.ProjectID, &x.Type, &x.Title, &x.Description, &x.Status, &x.Priority, &x.AssigneeID, &x.Assignee,
		&x.Reporter, &x.ParentID, &x.ParentKey, &x.MilestoneID, &x.SprintID, &x.ServiceID, &x.Estimate, &x.StartDate, &x.DueDate, &x.Labels, &x.Rank,
		&x.ExtSystem, &x.ExtKey, &x.ExtURL, &x.CreatedAt, &x.UpdatedAt, &x.ClosedAt, &x.BlockedBy)
	return &x, err
}

// Item loads an item by id or key.
func (s *Service) Item(ctx context.Context, tx pgx.Tx, ref string) (*Item, error) {
	where := `i.key=$1`
	if ids.Valid(ref) {
		where = `i.id=$1::uuid`
	}
	x, err := scanItem(tx.QueryRow(ctx, itemSelect+` WHERE `+where, ref))
	if err == pgx.ErrNoRows {
		return nil, notFound("item")
	}
	if err != nil {
		return nil, err
	}
	if x.Type == "epic" {
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM pm_items WHERE parent_id=$1`, x.ID).Scan(&n); err != nil {
			return nil, err
		}
		x.Children = &n
	}
	return x, nil
}

func (s *Service) checkRefs(ctx context.Context, tx pgx.Tx, in ItemInput, selfID string) error {
	check := func(table, what string, id *string) error {
		if id == nil || *id == "" {
			return nil
		}
		if !ids.Valid(*id) {
			return bad("invalid %s", what)
		}
		var ok bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM `+table+` WHERE id=$1)`, *id).Scan(&ok); err != nil {
			return err
		}
		if !ok {
			return notFound(what)
		}
		return nil
	}
	if err := check("pm_milestones", "milestone", in.MilestoneID); err != nil {
		return err
	}
	if err := check("pm_sprints", "sprint", in.SprintID); err != nil {
		return err
	}
	if err := check("ops_services", "service", in.ServiceID); err != nil {
		return err
	}
	if in.AssigneeID != nil && *in.AssigneeID != "" {
		var ok bool
		if !ids.Valid(*in.AssigneeID) {
			return bad("invalid assignee_id")
		}
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM memberships WHERE user_id=$1)`, *in.AssigneeID).Scan(&ok); err != nil {
			return err
		}
		if !ok {
			return bad("assignee is not a member of this organization")
		}
	}
	if in.ParentID != nil && *in.ParentID != "" {
		if *in.ParentID == selfID {
			return bad("an item cannot be its own parent")
		}
		var typ string
		if err := tx.QueryRow(ctx, `SELECT type FROM pm_items WHERE id=$1`, *in.ParentID).Scan(&typ); err != nil {
			return notFound("parent item")
		}
		if typ != "epic" {
			return bad("the parent of an item must be an epic")
		}
	}
	for _, d := range []*string{in.StartDate, in.DueDate} {
		if err := validDate(d); err != nil {
			return err
		}
	}
	if in.StartDate != nil && in.DueDate != nil && *in.StartDate != "" && *in.DueDate != "" && *in.DueDate < *in.StartDate {
		return bad("due_date must not be before start_date")
	}
	if in.Estimate != nil && (*in.Estimate < 0 || *in.Estimate > 1000) {
		return bad("estimate must be between 0 and 1000")
	}
	return nil
}

func nz(p *string) *string {
	if p == nil || *p == "" {
		return nil
	}
	return p
}

// CreateItem creates a work item with the next key.
func (s *Service) CreateItem(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in ItemInput) (*Item, error) {
	if in.Type == "" {
		in.Type = "task"
	}
	if !slices.Contains(itemTypes, in.Type) {
		return nil, bad("type must be one of %s", strings.Join(itemTypes, ", "))
	}
	if in.Title == nil || strings.TrimSpace(*in.Title) == "" || len(*in.Title) > 300 {
		return nil, bad("title is required (at most 300 characters)")
	}
	status, priority := "backlog", "p2"
	if in.Status != nil {
		status = *in.Status
	}
	if in.Priority != nil {
		priority = *in.Priority
	}
	if !slices.Contains(statuses, status) {
		return nil, bad("status must be one of %s", strings.Join(statuses, ", "))
	}
	if !slices.Contains(priorities, priority) {
		return nil, bad("priority must be one of %s", strings.Join(priorities, ", "))
	}
	if in.Type == "epic" && nz(in.ParentID) != nil {
		return nil, bad("an epic cannot have a parent")
	}
	if err := s.checkRefs(ctx, tx, in, ""); err != nil {
		return nil, err
	}
	key, err := s.nextKey(ctx, tx, tenantID, cellID)
	if err != nil {
		return nil, err
	}
	desc := ""
	if in.Description != nil {
		desc = *in.Description
	}
	labels := []string{}
	if in.Labels != nil {
		labels = *in.Labels
	}
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO pm_items (id, tenant_id, cell_id, key, project_id, type, title, description, status, priority, assignee_id, reporter,
		parent_id, milestone_id, sprint_id, service_id, estimate, start_date, due_date, labels, rank, ext_system, ext_key, ext_url, closed_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18::date,$19::date,$20,
		  COALESCE((SELECT max(rank) FROM pm_items WHERE status=$9),0)+1024,$21,$22,$23, CASE WHEN $9 IN ('done','cancelled') THEN now() END)`,
		id, tenantID, cellID, key, nz(in.ProjectID), in.Type, strings.TrimSpace(*in.Title), desc, status, priority, nz(in.AssigneeID), actor,
		nz(in.ParentID), nz(in.MilestoneID), nz(in.SprintID), nz(in.ServiceID), in.Estimate, nz(in.StartDate), nz(in.DueDate), labels,
		nz(in.ExtSystem), nz(in.ExtKey), nz(in.ExtURL)); err != nil {
		if strings.Contains(err.Error(), "pm_items_ext") {
			return nil, conflict("an item is already linked to %s %s", *in.ExtSystem, *in.ExtKey)
		}
		return nil, err
	}
	if err := s.activity(ctx, tx, tenantID, cellID, id, actor, "created", map[string]any{"type": in.Type, "status": status}); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "pm.item.created", "item:"+key, map[string]any{"type": in.Type, "priority": priority}); err != nil {
		return nil, err
	}
	x, err := s.Item(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	return x, s.enqueueItem(ctx, tx, tenantID, cellID, "created", x, actor)
}

// UpdateItem patches an item and records each change in its activity.
func (s *Service) UpdateItem(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, ref string, in ItemInput) (*Item, error) {
	cur, err := s.Item(ctx, tx, ref)
	if err != nil {
		return nil, err
	}
	if in.Status != nil && !slices.Contains(statuses, *in.Status) {
		return nil, bad("status must be one of %s", strings.Join(statuses, ", "))
	}
	if in.Priority != nil && !slices.Contains(priorities, *in.Priority) {
		return nil, bad("priority must be one of %s", strings.Join(priorities, ", "))
	}
	if in.Title != nil && (strings.TrimSpace(*in.Title) == "" || len(*in.Title) > 300) {
		return nil, bad("title must not be empty (at most 300 characters)")
	}
	if cur.Type == "epic" && nz(in.ParentID) != nil {
		return nil, bad("an epic cannot have a parent")
	}
	// Dates are validated together with the current values.
	chk := in
	if chk.StartDate == nil {
		chk.StartDate = cur.StartDate
	}
	if chk.DueDate == nil {
		chk.DueDate = cur.DueDate
	}
	if err := s.checkRefs(ctx, tx, chk, cur.ID); err != nil {
		return nil, err
	}
	if in.Status != nil && *in.Status == "done" && len(cur.BlockedBy) > 0 {
		return nil, conflict("%s is blocked by %s", cur.Key, strings.Join(cur.BlockedBy, ", "))
	}
	changes := map[string]any{}
	set := []string{}
	args := []any{cur.ID}
	add := func(col string, v any, old, new any, cast string) {
		args = append(args, v)
		set = append(set, fmt.Sprintf("%s=$%d%s", col, len(args), cast))
		changes[col] = map[string]any{"from": old, "to": new}
	}
	str := func(p *string) string {
		if p == nil {
			return ""
		}
		return *p
	}
	if in.Title != nil && *in.Title != cur.Title {
		add("title", strings.TrimSpace(*in.Title), cur.Title, *in.Title, "")
	}
	if in.Description != nil && *in.Description != cur.Description {
		args = append(args, *in.Description)
		set = append(set, fmt.Sprintf("description=$%d", len(args)))
		changes["description"] = "edited"
	}
	if in.Status != nil && *in.Status != cur.Status {
		add("status", *in.Status, cur.Status, *in.Status, "")
		if *in.Status == "done" || *in.Status == "cancelled" {
			set = append(set, "closed_at=now()")
		} else {
			set = append(set, "closed_at=NULL")
		}
	}
	if in.Priority != nil && *in.Priority != cur.Priority {
		add("priority", *in.Priority, cur.Priority, *in.Priority, "")
	}
	type opt struct {
		col  string
		in   *string
		cur  *string
		cast string
	}
	for _, o := range []opt{{"assignee_id", in.AssigneeID, cur.AssigneeID, "::uuid"}, {"parent_id", in.ParentID, cur.ParentID, "::uuid"},
		{"milestone_id", in.MilestoneID, cur.MilestoneID, "::uuid"}, {"sprint_id", in.SprintID, cur.SprintID, "::uuid"},
		{"service_id", in.ServiceID, cur.ServiceID, "::uuid"}, {"start_date", in.StartDate, cur.StartDate, "::date"},
		{"due_date", in.DueDate, cur.DueDate, "::date"}, {"project_id", in.ProjectID, cur.ProjectID, "::uuid"},
		{"ext_system", in.ExtSystem, cur.ExtSystem, ""}, {"ext_key", in.ExtKey, cur.ExtKey, ""}, {"ext_url", in.ExtURL, cur.ExtURL, ""}} {
		if o.in != nil && str(o.in) != str(o.cur) {
			add(o.col, nz(o.in), str(o.cur), str(o.in), o.cast)
		}
	}
	if in.Estimate != nil && (cur.Estimate == nil || *cur.Estimate != *in.Estimate) {
		add("estimate", *in.Estimate, cur.Estimate, *in.Estimate, "")
	}
	if in.Labels != nil && !slices.Equal(*in.Labels, cur.Labels) {
		add("labels", *in.Labels, cur.Labels, *in.Labels, "")
	}
	if len(set) == 0 {
		return cur, nil
	}
	if _, err := tx.Exec(ctx, `UPDATE pm_items SET `+strings.Join(set, ", ")+`, updated_at=now() WHERE id=$1`, args...); err != nil {
		if strings.Contains(err.Error(), "pm_items_ext") {
			return nil, conflict("another item is already linked to that external key")
		}
		return nil, err
	}
	if err := s.activity(ctx, tx, tenantID, cellID, cur.ID, actor, "updated", changes); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "pm.item.updated", "item:"+cur.Key, map[string]any{"fields": keys(changes)}); err != nil {
		return nil, err
	}
	x, err := s.Item(ctx, tx, cur.ID)
	if err != nil {
		return nil, err
	}
	if in.AssigneeID != nil && x.AssigneeID != nil && str(cur.AssigneeID) != *x.AssigneeID {
		if err := s.notify(ctx, tx, tenantID, cellID, []string{*x.AssigneeID}, "pm.assigned", x.Key+" was assigned to you", x.Title, "/work/"+x.Key); err != nil {
			return nil, err
		}
	}
	return x, s.enqueueItem(ctx, tx, tenantID, cellID, "updated", x, actor)
}

func keys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// ItemFilter filters items.
type ItemFilter struct {
	Before                                                                            string // id of the last entry of the previous page
	Status, Type, AssigneeID, SprintID, MilestoneID, ParentID, Label, Text, ProjectID string
	Limit                                                                             int
	noEpics                                                                           bool
}

const itemWhere = ` WHERE ($1='' OR i.status=$1) AND ($2='' OR i.type=$2) AND ($3='' OR i.assignee_id::text=$3)
		AND ($4='' OR i.sprint_id::text=$4) AND ($5='' OR i.milestone_id::text=$5) AND ($6='' OR i.parent_id::text=$6) AND ($7='' OR $7=ANY(i.labels))
		AND ($8='' OR to_tsvector('simple', i.title||' '||i.description) @@ plainto_tsquery('simple',$8) OR i.key=upper($8))
		AND ($9='' OR i.project_id::text=$9) AND (NOT $10 OR i.type<>'epic')`

func (f ItemFilter) args() []any {
	return []any{f.Status, f.Type, f.AssigneeID, f.SprintID, f.MilestoneID, f.ParentID, f.Label, f.Text, f.ProjectID, f.noEpics}
}

// Items lists items by board order.
func (s *Service) Items(ctx context.Context, tx pgx.Tx, f ItemFilter) ([]Item, error) {
	if f.Limit <= 0 || f.Limit > 1000 {
		f.Limit = 200
	}
	rows, err := tx.Query(ctx, itemSelect+itemWhere+` AND ($12='' OR (i.rank,i.created_at,i.id) > (SELECT rank,created_at,id FROM pm_items WHERE id=nullif($12,'')::uuid))
		ORDER BY i.rank, i.created_at, i.id LIMIT $11`, append(f.args(), f.Limit, f.Before)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Item
	for rows.Next() {
		x, err := scanItem(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *x)
	}
	return out, rows.Err()
}

// ---- Dependencies, boards, roadmaps and Gantt (CAP-PMC-002) ----

// AddDependency records that item depends on (is blocked by) another; cycles are refused.
func (s *Service) AddDependency(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, itemRef, dependsOnRef string) error {
	a, err := s.Item(ctx, tx, itemRef)
	if err != nil {
		return err
	}
	b, err := s.Item(ctx, tx, dependsOnRef)
	if err != nil {
		return err
	}
	if a.ID == b.ID {
		return bad("an item cannot depend on itself")
	}
	var cycle bool
	if err := tx.QueryRow(ctx, `WITH RECURSIVE up(id) AS (SELECT depends_on_id FROM pm_item_deps WHERE item_id=$1
		UNION SELECT d.depends_on_id FROM pm_item_deps d JOIN up ON d.item_id=up.id) SELECT EXISTS (SELECT 1 FROM up WHERE id=$2)`, b.ID, a.ID).Scan(&cycle); err != nil {
		return err
	}
	if cycle {
		return conflict("%s already depends on %s (directly or indirectly); that would be a cycle", b.Key, a.Key)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO pm_item_deps (tenant_id, cell_id, item_id, depends_on_id, created_by) VALUES ($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING`,
		tenantID, cellID, a.ID, b.ID, actor); err != nil {
		return err
	}
	return s.activity(ctx, tx, tenantID, cellID, a.ID, actor, "dependency_added", map[string]any{"depends_on": b.Key})
}

// RemoveDependency removes a dependency.
func (s *Service) RemoveDependency(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, itemRef, dependsOnRef string) error {
	a, err := s.Item(ctx, tx, itemRef)
	if err != nil {
		return err
	}
	b, err := s.Item(ctx, tx, dependsOnRef)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM pm_item_deps WHERE item_id=$1 AND depends_on_id=$2`, a.ID, b.ID); err != nil {
		return err
	}
	return s.activity(ctx, tx, tenantID, cellID, a.ID, actor, "dependency_removed", map[string]any{"depends_on": b.Key})
}

// Move places an item in a board column, between two neighbours (either may be empty).
func (s *Service) Move(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, ref, status, after, before string) (*Item, error) {
	cur, err := s.Item(ctx, tx, ref)
	if err != nil {
		return nil, err
	}
	rankOf := func(r string) (*float64, error) {
		if r == "" {
			return nil, nil
		}
		x, err := s.Item(ctx, tx, r)
		if err != nil {
			return nil, err
		}
		return &x.Rank, nil
	}
	lo, err := rankOf(after)
	if err != nil {
		return nil, err
	}
	hi, err := rankOf(before)
	if err != nil {
		return nil, err
	}
	var rank float64
	switch {
	case lo != nil && hi != nil:
		rank = (*lo + *hi) / 2
	case lo != nil:
		rank = *lo + 1024
	case hi != nil:
		rank = *hi - 1024
	default:
		rank = cur.Rank
	}
	if status != "" && status != cur.Status {
		if _, err := s.UpdateItem(ctx, tx, tenantID, cellID, actor, cur.ID, ItemInput{Status: &status}); err != nil {
			return nil, err
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE pm_items SET rank=$2 WHERE id=$1`, cur.ID, rank); err != nil {
		return nil, err
	}
	return s.Item(ctx, tx, cur.ID)
}

// boardColumn bounds how many items one board column carries; the list pages through the rest.
const boardColumn = 200

// Board groups items into status columns with WIP counts and points.
func (s *Service) Board(ctx context.Context, tx pgx.Tx, f ItemFilter) (map[string]any, error) {
	type column struct {
		Status string  `json:"status"`
		Count  int     `json:"count"`
		Points float64 `json:"points"`
		Items  []Item  `json:"items"`
	}
	f.Status, f.Before, f.Limit, f.noEpics = "", "", boardColumn, true
	cols := map[string]*column{}
	var order []*column
	for _, st := range statuses {
		c := &column{Status: st, Items: []Item{}}
		cols[st] = c
		order = append(order, c)
	}
	// Counts and points cover every item; a column carries only its first boardColumn items.
	rows, err := tx.Query(ctx, `SELECT i.status, count(*), coalesce(sum(i.estimate),0)::float8 FROM pm_items i`+itemWhere+` GROUP BY 1`, f.args()...)
	if err != nil {
		return nil, err
	}
	var st string
	var n int
	var pts float64
	if _, err := pgx.ForEachRow(rows, []any{&st, &n, &pts}, func() error {
		if c := cols[st]; c != nil {
			c.Count, c.Points = n, pts
		}
		return nil
	}); err != nil {
		return nil, err
	}
	for _, c := range order {
		if c.Count == 0 {
			continue
		}
		f.Status = c.Status
		if c.Items, err = s.Items(ctx, tx, f); err != nil {
			return nil, err
		}
	}
	return map[string]any{"columns": order}, nil
}

// Roadmap lists epics with their dates (explicit, or derived from children) and progress.
func (s *Service) Roadmap(ctx context.Context, tx pgx.Tx) ([]map[string]any, error) {
	rows, err := tx.Query(ctx, `SELECT e.key, e.title, e.status, to_char(COALESCE(e.start_date, min(c.start_date)),'YYYY-MM-DD'),
		to_char(COALESCE(e.due_date, max(c.due_date)),'YYYY-MM-DD'), count(c.id) FILTER (WHERE c.status<>'cancelled'), count(c.id) FILTER (WHERE c.status='done'),
		m.name FROM pm_items e LEFT JOIN pm_items c ON c.parent_id=e.id LEFT JOIN pm_milestones m ON m.id=e.milestone_id
		WHERE e.type='epic' AND e.status<>'cancelled' GROUP BY e.id, m.name ORDER BY 4 NULLS LAST, e.key`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var key, title, status string
		var start, due, milestone *string
		var total, done int
		if err := rows.Scan(&key, &title, &status, &start, &due, &total, &done, &milestone); err != nil {
			return nil, err
		}
		progress := 0.0
		if total > 0 {
			progress = float64(done) / float64(total)
		}
		out = append(out, map[string]any{"key": key, "title": title, "status": status, "start_date": start, "due_date": due,
			"items": total, "done": done, "progress": progress, "milestone": milestone})
	}
	return out, rows.Err()
}

// GanttTask is one bar of a Gantt chart.
type GanttTask struct {
	Key       string   `json:"key"`
	Title     string   `json:"title"`
	Status    string   `json:"status"`
	Start     *string  `json:"start"`
	End       *string  `json:"end"`
	DependsOn []string `json:"depends_on"`
	Critical  bool     `json:"critical"`
	Overlaps  bool     `json:"starts_before_dependency_ends"`
}

// Gantt returns dated items with dependencies and marks the critical path (the longest chain of
// dependent items by duration) and items that end before a dependency ends.
func (s *Service) Gantt(ctx context.Context, tx pgx.Tx, milestoneID string) ([]GanttTask, error) {
	rows, err := tx.Query(ctx, `SELECT i.id::text, i.key, i.title, i.status, to_char(i.start_date,'YYYY-MM-DD'), to_char(i.due_date,'YYYY-MM-DD'),
		COALESCE((SELECT array_agg(b.key ORDER BY b.key) FROM pm_item_deps d JOIN pm_items b ON b.id=d.depends_on_id WHERE d.item_id=i.id),'{}')
		FROM pm_items i WHERE i.type<>'epic' AND i.status<>'cancelled' AND (i.start_date IS NOT NULL OR i.due_date IS NOT NULL)
		AND ($1='' OR i.milestone_id::text=$1) ORDER BY i.start_date NULLS LAST, i.key`, milestoneID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var tasks []GanttTask
	byKey := map[string]int{}
	for rows.Next() {
		var id string
		var t GanttTask
		if err := rows.Scan(&id, &t.Key, &t.Title, &t.Status, &t.Start, &t.End, &t.DependsOn); err != nil {
			return nil, err
		}
		byKey[t.Key] = len(tasks)
		tasks = append(tasks, t)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	dur := func(t GanttTask) float64 {
		if t.Start == nil || t.End == nil {
			return 1
		}
		a, _ := time.Parse("2006-01-02", *t.Start)
		b, _ := time.Parse("2006-01-02", *t.End)
		return b.Sub(a).Hours()/24 + 1
	}
	// Longest path over the dependency DAG (dependencies were checked acyclic on insert).
	memo := map[string]float64{}
	next := map[string]string{}
	var longest func(k string, depth int) float64
	longest = func(k string, depth int) float64 {
		if v, ok := memo[k]; ok {
			return v
		}
		i, ok := byKey[k]
		if !ok || depth > len(tasks) {
			return 0
		}
		best, via := 0.0, ""
		for _, d := range tasks[i].DependsOn {
			if v := longest(d, depth+1); v > best {
				best, via = v, d
			}
		}
		memo[k], next[k] = best+dur(tasks[i]), via
		return memo[k]
	}
	end, top := 0.0, ""
	for k := range byKey {
		if v := longest(k, 0); v > end || (v == end && k < top) {
			end, top = v, k
		}
	}
	for k := top; k != ""; k = next[k] {
		tasks[byKey[k]].Critical = true
	}
	for i, t := range tasks {
		for _, d := range t.DependsOn {
			j, ok := byKey[d]
			if ok && t.Start != nil && tasks[j].End != nil && *t.Start <= *tasks[j].End {
				tasks[i].Overlaps = true
			}
		}
	}
	if tasks == nil {
		tasks = []GanttTask{}
	}
	return tasks, nil
}
