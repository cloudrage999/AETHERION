// Package selfservice is developer self-service (CAP-DEV-013): the platform team publishes
// curated actions, each a typed form over one templated operation (a change through the
// change pipeline, or an environment from a blueprint), and developers run them without
// needing to know connections, operations or blueprint bindings. An action fixes everything
// except its declared inputs, restricts who may run it, can require a second person's
// approval before anything happens, and can limit runs per person per day. The resulting
// change or environment then goes through its own policies, approvals and evidence.
package selfservice

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/change"
	"github.com/aetherion/aetherion/internal/environment"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
)

// Error is a typed failure with an HTTP-like status.
type Error struct {
	Code int
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

func bad(f string, a ...any) error { return &Error{400, fmt.Sprintf(f, a...)} }

var (
	nameRe   = regexp.MustCompile(`^[a-z][a-z0-9-]{1,62}$`)
	fieldRe  = regexp.MustCompile(`^[a-z][a-z0-9_]{0,39}$`)
	placeRe  = regexp.MustCompile(`\$\{([a-z]+)(?:\.([a-z][a-z0-9_]*))?\}`)
	roles    = []string{"owner", "admin", "operator", "developer", "approver", "viewer", "auditor"}
	kinds    = []string{"change", "environment"}
	types    = []string{"string", "integer", "boolean", "enum"}
	approver = []string{"owner", "admin", "approver"}
)

// Service wires self-service actions.
type Service struct {
	Changes      *change.Service
	Environments *environment.Service
	Now          func() time.Time
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

// Field is one input of an action's form.
type Field struct {
	Name        string   `json:"name"`
	Label       string   `json:"label,omitempty"`
	Description string   `json:"description,omitempty"`
	Type        string   `json:"type"`
	Required    bool     `json:"required,omitempty"`
	Default     any      `json:"default,omitempty"`
	Enum        []string `json:"enum,omitempty"`
	Pattern     string   `json:"pattern,omitempty"`
	MaxLength   int      `json:"max_length,omitempty"`
	Min         *int64   `json:"min,omitempty"`
	Max         *int64   `json:"max,omitempty"`
}

// Action is a published self-service action.
type Action struct {
	ID               string         `json:"id"`
	Name             string         `json:"name"`
	Title            string         `json:"title"`
	Description      string         `json:"description"`
	Kind             string         `json:"kind"`
	Fields           []Field        `json:"fields"`
	Template         map[string]any `json:"template"`
	AllowedRoles     []string       `json:"allowed_roles"`
	RequiresApproval bool           `json:"requires_approval"`
	MaxRunsPerDay    int            `json:"max_runs_per_day"`
	Enabled          bool           `json:"enabled"`
	Version          int            `json:"version"`
	CreatedBy        string         `json:"created_by"`
	UpdatedAt        time.Time      `json:"updated_at"`
}

// ActionInput publishes or revises an action.
type ActionInput struct {
	Name             string         `json:"name"`
	Title            string         `json:"title"`
	Description      string         `json:"description"`
	Kind             string         `json:"kind"`
	Fields           []Field        `json:"fields"`
	Template         map[string]any `json:"template"`
	AllowedRoles     []string       `json:"allowed_roles"`
	RequiresApproval bool           `json:"requires_approval"`
	MaxRunsPerDay    int            `json:"max_runs_per_day"`
	Enabled          *bool          `json:"enabled"`
}

// Run is one run of an action.
type Run struct {
	ID            string         `json:"id"`
	ActionID      string         `json:"action_id"`
	Action        string         `json:"action"`
	ActionVersion int            `json:"action_version"`
	Inputs        map[string]any `json:"inputs"`
	Rendered      map[string]any `json:"rendered"`
	Status        string         `json:"status"`
	Requester     string         `json:"requester"`
	Approver      *string        `json:"approver,omitempty"`
	Note          string         `json:"note"`
	ResultKind    *string        `json:"result_kind,omitempty"`
	ResultID      *string        `json:"result_id,omitempty"`
	Error         *string        `json:"error,omitempty"`
	CreatedAt     time.Time      `json:"created_at"`
	DecidedAt     *time.Time     `json:"decided_at,omitempty"`
	// ResultStatus is the live status of the change or environment the run created.
	ResultStatus *string `json:"result_status,omitempty"`
}

// Caller is who acts.
type Caller struct {
	Actor  string
	UserID string
	Role   string
}

func (s *Service) audit(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, action, target string, payload map[string]any) error {
	_, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: action, Target: target, Outcome: "success", Payload: payload})
	return err
}

func validateFields(fs []Field) error {
	if len(fs) > 30 {
		return bad("an action has at most 30 fields")
	}
	seen := map[string]bool{}
	for i := range fs {
		f := &fs[i]
		if !fieldRe.MatchString(f.Name) || seen[f.Name] {
			return bad("field names are unique lowercase identifiers (%q)", f.Name)
		}
		seen[f.Name] = true
		if !slices.Contains(types, f.Type) {
			return bad("field %s: type must be string, integer, boolean or enum (secrets are never inputs)", f.Name)
		}
		if f.Type == "enum" && (len(f.Enum) == 0 || len(f.Enum) > 50) {
			return bad("field %s: an enum needs 1-50 values", f.Name)
		}
		if f.Pattern != "" {
			if f.Type != "string" {
				return bad("field %s: pattern applies to strings", f.Name)
			}
			if _, err := regexp.Compile(f.Pattern); err != nil || len(f.Pattern) > 200 {
				return bad("field %s: invalid pattern", f.Name)
			}
		}
		if f.MaxLength < 0 || f.MaxLength > 2000 {
			return bad("field %s: max_length is 0-2000", f.Name)
		}
		if f.Default != nil {
			if _, err := coerce(*f, f.Default); err != nil {
				return bad("field %s: default: %s", f.Name, err.Error())
			}
		}
	}
	return nil
}

// coerce checks one value against its field and returns it typed.
func coerce(f Field, v any) (any, error) {
	switch f.Type {
	case "string", "enum":
		s, ok := v.(string)
		if !ok {
			return nil, fmt.Errorf("must be a string")
		}
		max := f.MaxLength
		if max == 0 {
			max = 200
		}
		if len(s) > max {
			return nil, fmt.Errorf("at most %d characters", max)
		}
		if f.Type == "enum" && !slices.Contains(f.Enum, s) {
			return nil, fmt.Errorf("must be one of %s", strings.Join(f.Enum, ", "))
		}
		if f.Pattern != "" && !regexp.MustCompile(`^(?:`+f.Pattern+`)$`).MatchString(s) {
			return nil, fmt.Errorf("does not match %s", f.Pattern)
		}
		return s, nil
	case "integer":
		var n int64
		switch x := v.(type) {
		case float64:
			if x != float64(int64(x)) {
				return nil, fmt.Errorf("must be a whole number")
			}
			n = int64(x)
		case int:
			n = int64(x)
		case int64:
			n = x
		default:
			return nil, fmt.Errorf("must be a whole number")
		}
		if (f.Min != nil && n < *f.Min) || (f.Max != nil && n > *f.Max) {
			return nil, fmt.Errorf("out of range")
		}
		return n, nil
	case "boolean":
		b, ok := v.(bool)
		if !ok {
			return nil, fmt.Errorf("must be true or false")
		}
		return b, nil
	}
	return nil, fmt.Errorf("unknown type")
}

// placeholders checks every ${...} in the template names a field or the requester.
func placeholders(v any, fields map[string]bool) error {
	switch x := v.(type) {
	case string:
		for _, m := range placeRe.FindAllStringSubmatch(x, -1) {
			switch {
			case m[1] == "inputs" && fields[m[2]]:
			case m[1] == "requester" && m[2] == "":
			default:
				return bad("template placeholder %s names no field (use ${inputs.<field>} or ${requester})", m[0])
			}
		}
		if strings.Contains(placeRe.ReplaceAllString(x, ""), "${") {
			return bad("template has a malformed placeholder in %q", x)
		}
	case map[string]any:
		for _, e := range x {
			if err := placeholders(e, fields); err != nil {
				return err
			}
		}
	case []any:
		for _, e := range x {
			if err := placeholders(e, fields); err != nil {
				return err
			}
		}
	}
	return nil
}

// render substitutes inputs: a string that is exactly one placeholder takes the input's typed
// value; placeholders inside longer strings are interpolated as text.
func render(v any, in map[string]any, requester string) any {
	switch x := v.(type) {
	case string:
		if m := placeRe.FindStringSubmatch(x); m != nil && m[0] == x {
			if m[1] == "requester" {
				return requester
			}
			return in[m[2]]
		}
		return placeRe.ReplaceAllStringFunc(x, func(p string) string {
			m := placeRe.FindStringSubmatch(p)
			if m[1] == "requester" {
				return requester
			}
			if in[m[2]] == nil {
				return ""
			}
			return fmt.Sprint(in[m[2]])
		})
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			out[k] = render(e, in, requester)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = render(e, in, requester)
		}
		return out
	}
	return v
}

func str(m map[string]any, k string) string { s, _ := m[k].(string); return s }

func validateTemplate(kind string, t map[string]any) error {
	b, _ := json.Marshal(t)
	if len(b) > 32<<10 {
		return bad("template is limited to 32 KiB")
	}
	switch kind {
	case "change":
		for k := range t {
			if !slices.Contains([]string{"connection_id", "operation", "params", "environment", "title", "project_id"}, k) {
				return bad("a change template takes connection_id, operation, params, environment, title and project_id (not %s)", k)
			}
		}
		if !ids.Valid(str(t, "connection_id")) || str(t, "operation") == "" || strings.Contains(str(t, "connection_id")+str(t, "operation"), "${") {
			return bad("a change template fixes connection_id and operation")
		}
		if _, ok := t["params"].(map[string]any); t["params"] != nil && !ok {
			return bad("params must be an object")
		}
	case "environment":
		for k := range t {
			if !slices.Contains([]string{"name", "type", "blueprint_id", "blueprint", "blueprint_version", "inputs", "bindings", "ttl_hours", "project_id", "exclude"}, k) {
				return bad("an environment template takes name, type, blueprint_id or blueprint, blueprint_version, inputs, bindings, ttl_hours, project_id and exclude (not %s)", k)
			}
		}
		if (str(t, "blueprint_id") == "" && str(t, "blueprint") == "") || str(t, "type") == "" || str(t, "name") == "" {
			return bad("an environment template needs name, type and blueprint_id or blueprint")
		}
		if strings.Contains(str(t, "blueprint_id")+str(t, "blueprint"), "${") {
			return bad("an environment template fixes the blueprint")
		}
		if b, ok := t["bindings"].(map[string]any); ok {
			for _, v := range b {
				if s, _ := v.(string); strings.Contains(s, "${") {
					return bad("bindings are fixed by the action: developers never choose connections")
				}
			}
		}
	}
	return nil
}

// Put publishes an action, or revises the one with the same name (a new version).
func (s *Service) Put(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in ActionInput) (*Action, error) {
	if !nameRe.MatchString(in.Name) {
		return nil, bad("name must be 2-63 lowercase letters, digits or dashes")
	}
	if strings.TrimSpace(in.Title) == "" || len(in.Title) > 200 || len(in.Description) > 4000 {
		return nil, bad("title is required (at most 200 characters); description at most 4000")
	}
	if !slices.Contains(kinds, in.Kind) {
		return nil, bad("kind must be change or environment")
	}
	if in.Fields == nil {
		in.Fields = []Field{}
	}
	if err := validateFields(in.Fields); err != nil {
		return nil, err
	}
	names := map[string]bool{}
	for _, f := range in.Fields {
		names[f.Name] = true
	}
	if in.Template == nil {
		return nil, bad("template is required")
	}
	if err := placeholders(in.Template, names); err != nil {
		return nil, err
	}
	if err := validateTemplate(in.Kind, in.Template); err != nil {
		return nil, err
	}
	if len(in.AllowedRoles) == 0 {
		in.AllowedRoles = []string{"owner", "admin", "operator", "developer"}
	}
	for _, r := range in.AllowedRoles {
		if !slices.Contains(roles, r) {
			return nil, bad("allowed_roles must be organization roles")
		}
	}
	if in.MaxRunsPerDay < 0 || in.MaxRunsPerDay > 1000 {
		return nil, bad("max_runs_per_day is 0 (no limit) to 1000")
	}
	enabled := in.Enabled == nil || *in.Enabled
	fb, _ := json.Marshal(in.Fields)
	var id string
	err := tx.QueryRow(ctx, `INSERT INTO selfservice_actions (id,tenant_id,cell_id,name,title,description,kind,fields,template,allowed_roles,requires_approval,max_runs_per_day,enabled,created_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
		ON CONFLICT (tenant_id,name) DO UPDATE SET title=EXCLUDED.title, description=EXCLUDED.description, kind=EXCLUDED.kind, fields=EXCLUDED.fields,
		  template=EXCLUDED.template, allowed_roles=EXCLUDED.allowed_roles, requires_approval=EXCLUDED.requires_approval, max_runs_per_day=EXCLUDED.max_runs_per_day,
		  enabled=EXCLUDED.enabled, version=selfservice_actions.version+1, updated_at=now()
		RETURNING id::text`, ids.New(), tenantID, cellID, in.Name, strings.TrimSpace(in.Title), in.Description, in.Kind, fb, in.Template, in.AllowedRoles,
		in.RequiresApproval, in.MaxRunsPerDay, enabled, actor).Scan(&id)
	if err != nil {
		return nil, err
	}
	a, err := s.Get(ctx, tx, in.Name)
	if err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "selfservice.action_published", "selfservice_action:"+in.Name,
		map[string]any{"version": a.Version, "kind": a.Kind, "requires_approval": a.RequiresApproval, "enabled": a.Enabled}); err != nil {
		return nil, err
	}
	return a, nil
}

const actionCols = `id::text, name, title, description, kind, fields, template, allowed_roles, requires_approval, max_runs_per_day, enabled, version, created_by, updated_at`

func scanAction(r pgx.Row) (*Action, error) {
	var a Action
	err := r.Scan(&a.ID, &a.Name, &a.Title, &a.Description, &a.Kind, &a.Fields, &a.Template, &a.AllowedRoles, &a.RequiresApproval, &a.MaxRunsPerDay, &a.Enabled,
		&a.Version, &a.CreatedBy, &a.UpdatedAt)
	return &a, err
}

// Get reads an action by name.
func (s *Service) Get(ctx context.Context, tx pgx.Tx, name string) (*Action, error) {
	a, err := scanAction(tx.QueryRow(ctx, `SELECT `+actionCols+` FROM selfservice_actions WHERE name=$1`, name))
	if err != nil {
		return nil, db.NotFound(err)
	}
	return a, nil
}

// List lists actions; callers who are not managers see only the enabled ones they may run.
func (s *Service) List(ctx context.Context, tx pgx.Tx, role string, manager bool) ([]Action, error) {
	rows, err := tx.Query(ctx, `SELECT `+actionCols+` FROM selfservice_actions ORDER BY title`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Action{}
	for rows.Next() {
		a, err := scanAction(rows)
		if err != nil {
			return nil, err
		}
		if manager || (a.Enabled && slices.Contains(a.AllowedRoles, role)) {
			out = append(out, *a)
		}
	}
	return out, rows.Err()
}

// Start validates the inputs and runs the action, or holds it for approval.
func (s *Service) Start(ctx context.Context, tx pgx.Tx, tenantID, cellID string, c Caller, name string, in map[string]any, note, corrID string) (*Run, error) {
	a, err := s.Get(ctx, tx, name)
	if err != nil {
		return nil, err
	}
	if !a.Enabled || !slices.Contains(a.AllowedRoles, c.Role) {
		return nil, &Error{403, "this action is not available to your role"}
	}
	if len(note) > 1000 {
		return nil, bad("note is limited to 1000 characters")
	}
	if in == nil {
		in = map[string]any{}
	}
	typed := map[string]any{}
	var problems []string
	for k := range in {
		if !slices.ContainsFunc(a.Fields, func(f Field) bool { return f.Name == k }) {
			problems = append(problems, k+": not an input of this action")
		}
	}
	for _, f := range a.Fields {
		v, ok := in[f.Name]
		if !ok || v == nil {
			if f.Default != nil {
				v = f.Default
			} else if f.Required {
				problems = append(problems, f.Name+": required")
				continue
			} else {
				continue
			}
		}
		tv, err := coerce(f, v)
		if err != nil {
			problems = append(problems, f.Name+": "+err.Error())
			continue
		}
		typed[f.Name] = tv
	}
	if len(problems) > 0 {
		slices.Sort(problems)
		return nil, bad("invalid inputs: %s", strings.Join(problems, "; "))
	}
	if a.MaxRunsPerDay > 0 {
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM selfservice_runs WHERE action_id=$1 AND requester=$2 AND created_at > $3`,
			a.ID, c.Actor, s.now().Add(-24*time.Hour)).Scan(&n); err != nil {
			return nil, err
		}
		if n >= a.MaxRunsPerDay {
			return nil, &Error{429, fmt.Sprintf("you have run %s %d times in the last 24 hours (the limit)", a.Name, n)}
		}
	}
	rendered, _ := render(a.Template, typed, c.Actor).(map[string]any)
	id := ids.New()
	status := "submitted"
	if a.RequiresApproval {
		status = "awaiting_approval"
	}
	if _, err := tx.Exec(ctx, `INSERT INTO selfservice_runs (id,tenant_id,cell_id,action_id,action_version,inputs,rendered,status,requester,requester_user_id,note,created_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`, id, tenantID, cellID, a.ID, a.Version, typed, rendered, status, c.Actor, c.UserID, note, s.now()); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, c.Actor, "selfservice.run_requested", "selfservice_run:"+id,
		map[string]any{"action": a.Name, "version": a.Version, "requires_approval": a.RequiresApproval}); err != nil {
		return nil, err
	}
	if !a.RequiresApproval {
		if err := s.execute(ctx, tx, tenantID, cellID, id, a.Kind, rendered, c.UserID, c.Actor, corrID); err != nil {
			return nil, err
		}
	}
	return s.GetRun(ctx, tx, id)
}

// execute creates the change or environment; a refusal by that module fails the run (the
// refusal is the run's error) rather than the request.
func (s *Service) execute(ctx context.Context, tx pgx.Tx, tenantID, cellID, runID, kind string, t map[string]any, userID, actor, corrID string) error {
	sp, err := tx.Begin(ctx)
	if err != nil {
		return err
	}
	var resultID string
	b, _ := json.Marshal(t)
	switch kind {
	case "change":
		var r change.Request
		if err = json.Unmarshal(b, &r); err == nil {
			r.Origin = "self_service"
			r.IdempotencyKey = "selfservice:" + runID
			var c *change.Change
			c, _, err = s.Changes.Create(ctx, sp, tenantID, cellID, userID, actor, r, corrID)
			if err == nil {
				resultID = c.ID
			}
		}
	case "environment":
		var r environment.Request
		if err = json.Unmarshal(b, &r); err == nil {
			if r.Owner == "" {
				r.Owner = actor
			}
			var e *environment.Environment
			e, err = s.Environments.Create(ctx, sp, tenantID, cellID, userID, actor, r, corrID)
			if err == nil {
				resultID = e.ID
			}
		}
	}
	if err != nil {
		_ = sp.Rollback(ctx)
		msg := err.Error()
		if _, err := tx.Exec(ctx, `UPDATE selfservice_runs SET status='failed', error=$2 WHERE id=$1`, runID, msg); err != nil {
			return err
		}
		return s.audit(ctx, tx, tenantID, cellID, actor, "selfservice.run_failed", "selfservice_run:"+runID, map[string]any{"error": msg})
	}
	if err := sp.Commit(ctx); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE selfservice_runs SET status='submitted', result_kind=$2, result_id=$3 WHERE id=$1`, runID, kind, resultID); err != nil {
		return err
	}
	return s.audit(ctx, tx, tenantID, cellID, actor, "selfservice.run_submitted", "selfservice_run:"+runID, map[string]any{"result_kind": kind, "result_id": resultID})
}

// Decide approves or rejects a run held for approval. The requester cannot decide their own.
func (s *Service) Decide(ctx context.Context, tx pgx.Tx, tenantID, cellID string, c Caller, runID string, approve bool, note, corrID string) (*Run, error) {
	if !slices.Contains(approver, c.Role) {
		return nil, &Error{403, "only approvers, admins and owners decide self-service runs"}
	}
	r, err := s.GetRun(ctx, tx, runID)
	if err != nil {
		return nil, err
	}
	if r.Status != "awaiting_approval" {
		return nil, &Error{409, "the run is " + r.Status}
	}
	if r.Requester == c.Actor {
		return nil, &Error{403, "you cannot approve your own request"}
	}
	var kind, userID string
	if err := tx.QueryRow(ctx, `SELECT a.kind, r.requester_user_id FROM selfservice_runs r JOIN selfservice_actions a ON a.id=r.action_id WHERE r.id=$1 FOR UPDATE OF r`, runID).Scan(&kind, &userID); err != nil {
		return nil, err
	}
	status := "rejected"
	if approve {
		status = "approved"
	}
	if _, err := tx.Exec(ctx, `UPDATE selfservice_runs SET status=$2, approver=$3, decision_note=$4, decided_at=$5 WHERE id=$1`, runID, status, c.Actor, note, s.now()); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, c.Actor, "selfservice.run_"+status, "selfservice_run:"+runID, map[string]any{"note": note}); err != nil {
		return nil, err
	}
	if approve {
		// The change or environment is created on the requester's behalf.
		if err := s.execute(ctx, tx, tenantID, cellID, runID, kind, r.Rendered, userID, r.Requester, corrID); err != nil {
			return nil, err
		}
	}
	return s.GetRun(ctx, tx, runID)
}

const runCols = `r.id::text, r.action_id::text, a.name, r.action_version, r.inputs, r.rendered, r.status, r.requester, r.approver, r.note, r.result_kind, r.result_id::text,
	r.error, r.created_at, r.decided_at, CASE r.result_kind WHEN 'change' THEN (SELECT c.status FROM change_requests c WHERE c.id=r.result_id)
	WHEN 'environment' THEN (SELECT e.status FROM environments e WHERE e.id=r.result_id) END`

func scanRun(row pgx.Row) (*Run, error) {
	var r Run
	err := row.Scan(&r.ID, &r.ActionID, &r.Action, &r.ActionVersion, &r.Inputs, &r.Rendered, &r.Status, &r.Requester, &r.Approver, &r.Note, &r.ResultKind, &r.ResultID,
		&r.Error, &r.CreatedAt, &r.DecidedAt, &r.ResultStatus)
	return &r, err
}

// GetRun reads a run with the live status of what it created.
func (s *Service) GetRun(ctx context.Context, tx pgx.Tx, id string) (*Run, error) {
	if !ids.Valid(id) {
		return nil, &Error{404, "run not found"}
	}
	r, err := scanRun(tx.QueryRow(ctx, `SELECT `+runCols+` FROM selfservice_runs r JOIN selfservice_actions a ON a.id=r.action_id WHERE r.id=$1`, id))
	if err != nil {
		return nil, db.NotFound(err)
	}
	return r, nil
}

// Runs lists runs, newest first: all of them for managers and approvers, otherwise the caller's own.
func (s *Service) Runs(ctx context.Context, tx pgx.Tx, c Caller, all bool, status string, before string) ([]Run, error) {
	q := `SELECT ` + runCols + ` FROM selfservice_runs r JOIN selfservice_actions a ON a.id=r.action_id WHERE ($1 OR r.requester=$2) AND ($3='' OR r.status=$3) AND ($4='' OR (r.created_at,r.id) < (SELECT created_at,id FROM selfservice_runs WHERE id=nullif($4,'')::uuid)) ORDER BY r.created_at DESC, r.id DESC LIMIT 200`
	rows, err := tx.Query(ctx, q, all, c.Actor, status, before)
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
