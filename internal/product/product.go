// Package product takes a product from idea to an accepted architecture (CAP-S2P-001..004):
// idea intake, requirements discovery through a rule-based questionnaire, a versioned product
// specification approved by a second person, and architecture proposals derived from the
// specification with every scoring reason. Accepting a proposal creates the operations service
// with its SLO and returns a repository-init spec for the chosen stack.
//
// Nothing here needs an AI model: questions, requirements, specifications and proposals come
// from fixed rules, so the same answers always give the same result.
package product

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/blueprint"
	"github.com/aetherion/aetherion/internal/delivery"
	"github.com/aetherion/aetherion/internal/environment"
	"github.com/aetherion/aetherion/internal/evidence"
	"github.com/aetherion/aetherion/internal/ops"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/internal/workspace"
)

// Error is a request error with an HTTP status.
type Error struct {
	Code int
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

func bad(f string, a ...any) error      { return &Error{400, fmt.Sprintf(f, a...)} }
func conflict(f string, a ...any) error { return &Error{409, fmt.Sprintf(f, a...)} }
func notFound(what string) error        { return &Error{404, what + " not found"} }

// Service stores product ideas and derives the rest.
type Service struct {
	Evidence     *evidence.Service
	Ops          *ops.Service
	Blueprints   *blueprint.Service
	Environments *environment.Service
	Delivery     *delivery.Service
	Workspaces   *workspace.Service
	Data         *DataSetup // optional: database and API setup (CAP-S2P-008)
}

// Constraints are what the founder already knows.
type Constraints struct {
	BudgetMonthly float64  `json:"budget_monthly,omitempty"`
	Currency      string   `json:"currency,omitempty"`
	Deadline      string   `json:"deadline,omitempty"` // YYYY-MM-DD
	Compliance    []string `json:"compliance,omitempty"`
}

// IdeaInput is an idea at intake (CAP-S2P-001).
type IdeaInput struct {
	Name        string      `json:"name"`
	Title       string      `json:"title"`
	Problem     string      `json:"problem"`
	Audience    string      `json:"audience"`
	Value       string      `json:"value"`
	Constraints Constraints `json:"constraints"`
}

// Idea is a stored product idea.
type Idea struct {
	ID          string         `json:"id"`
	Name        string         `json:"name"`
	Title       string         `json:"title"`
	Problem     string         `json:"problem"`
	Audience    string         `json:"audience"`
	Value       string         `json:"value"`
	Constraints Constraints    `json:"constraints"`
	Answers     map[string]any `json:"answers"`
	Status      string         `json:"status"` // intake | discovering | specified | accepted
	ServiceID   *string        `json:"service_id,omitempty"`
	ProjectID   *string        `json:"project_id,omitempty"`
	Decision    map[string]any `json:"decision,omitempty"`
	CreatedBy   string         `json:"created_by"`
	CreatedAt   time.Time      `json:"created_at"`
	UpdatedAt   time.Time      `json:"updated_at"`
}

var nameRe = regexp.MustCompile(`^[a-z][a-z0-9-]{1,40}$`)

const ideaCols = `id::text, name, title, problem, audience, value, constraints, answers, status, service_id::text, project_id::text, decision, created_by, created_at, updated_at`

func scanIdea(r pgx.CollectableRow) (Idea, error) {
	var x Idea
	var cj, aj, dj []byte
	err := r.Scan(&x.ID, &x.Name, &x.Title, &x.Problem, &x.Audience, &x.Value, &cj, &aj, &x.Status, &x.ServiceID, &x.ProjectID, &dj, &x.CreatedBy, &x.CreatedAt, &x.UpdatedAt)
	_ = json.Unmarshal(cj, &x.Constraints)
	_ = json.Unmarshal(aj, &x.Answers)
	if len(dj) > 0 && string(dj) != "null" {
		_ = json.Unmarshal(dj, &x.Decision)
	}
	return x, err
}

func (s *Service) audit(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, action, target string, payload map[string]any) error {
	_, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: action, Target: target, Outcome: "success", Payload: payload})
	return err
}

// CreateIdea records an idea.
func (s *Service) CreateIdea(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in IdeaInput) (*Idea, error) {
	if !nameRe.MatchString(in.Name) {
		return nil, bad("name must be 2-41 lowercase letters, digits or dashes, starting with a letter")
	}
	in.Title, in.Problem, in.Audience, in.Value = strings.TrimSpace(in.Title), strings.TrimSpace(in.Problem), strings.TrimSpace(in.Audience), strings.TrimSpace(in.Value)
	if in.Title == "" || in.Problem == "" || in.Audience == "" {
		return nil, bad("title, problem and audience are required")
	}
	for _, f := range []string{in.Title, in.Problem, in.Audience, in.Value} {
		if len(f) > 2000 {
			return nil, bad("fields are at most 2000 characters")
		}
	}
	if in.Constraints.BudgetMonthly < 0 {
		return nil, bad("budget_monthly cannot be negative")
	}
	if in.Constraints.Deadline != "" {
		if _, err := time.Parse("2006-01-02", in.Constraints.Deadline); err != nil {
			return nil, bad("deadline must be YYYY-MM-DD")
		}
	}
	if in.Constraints.BudgetMonthly > 0 && in.Constraints.Currency == "" {
		in.Constraints.Currency = "USD"
	}
	var n int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM product_ideas WHERE name=$1`, in.Name).Scan(&n); err != nil {
		return nil, err
	}
	if n > 0 {
		return nil, conflict("an idea named %s exists", in.Name)
	}
	id := ids.New()
	cj, _ := json.Marshal(in.Constraints)
	if _, err := tx.Exec(ctx, `INSERT INTO product_ideas (id, tenant_id, cell_id, name, title, problem, audience, value, constraints, created_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, id, tenantID, cellID, in.Name, in.Title, in.Problem, in.Audience, in.Value, cj, actor); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "product_idea.created", "product_idea:"+id, map[string]any{"name": in.Name}); err != nil {
		return nil, err
	}
	return s.GetIdea(ctx, tx, id)
}

// GetIdea loads one idea.
func (s *Service) GetIdea(ctx context.Context, tx pgx.Tx, id string) (*Idea, error) {
	if !ids.Valid(id) {
		return nil, notFound("idea")
	}
	rows, err := tx.Query(ctx, `SELECT `+ideaCols+` FROM product_ideas WHERE id=$1`, id)
	if err != nil {
		return nil, err
	}
	x, err := pgx.CollectExactlyOneRow(rows, scanIdea)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, notFound("idea")
	}
	return &x, err
}

// Ideas lists ideas, newest first.
func (s *Service) Ideas(ctx context.Context, tx pgx.Tx, before string) ([]Idea, error) {
	rows, err := tx.Query(ctx, `SELECT `+ideaCols+` FROM product_ideas WHERE ($1='' OR (created_at,id) < (SELECT created_at,id FROM product_ideas WHERE id=nullif($1,'')::uuid)) ORDER BY created_at DESC, id DESC LIMIT 200`, before)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, scanIdea)
	if out == nil {
		out = []Idea{}
	}
	return out, err
}

// ---- requirements discovery (CAP-S2P-002) ----

// Question is one discovery question. When names the answers it depends on.
type Question struct {
	Key      string   `json:"key"`
	Text     string   `json:"text"`
	Type     string   `json:"type"` // enum | bool | list | int | text
	Options  []string `json:"options,omitempty"`
	Required bool     `json:"required"`
	Why      string   `json:"why"`
	when     func(a map[string]any) bool
}

func yes(k string) func(map[string]any) bool {
	return func(a map[string]any) bool { b, _ := a[k].(bool); return b }
}

// Questions is the discovery questionnaire, in order.
var Questions = []Question{
	{Key: "workload", Text: "What does the product mainly run as?", Type: "enum", Options: []string{"api", "web", "worker", "data", "ml", "cli"}, Required: true,
		Why: "decides the stack and the shape of the architecture"},
	{Key: "features", Text: "List the features users must have at launch.", Type: "list", Required: true, Why: "each becomes a functional requirement"},
	{Key: "users_expected", Text: "How many users do you expect in the first year?", Type: "enum", Options: []string{"under_100", "100_10k", "10k_1m", "over_1m"}, Required: true,
		Why: "decides scale-out, caching and whether a message broker is needed"},
	{Key: "availability", Text: "How available must it be?", Type: "enum", Options: []string{"best_effort", "99.5", "99.9", "99.95"}, Required: true,
		Why: "becomes the availability SLO and decides redundancy"},
	{Key: "team_languages", Text: "Which languages does the team already know?", Type: "list", Required: true, Why: "a stack the team knows ships sooner"},
	{Key: "latency", Text: "Do users need low-latency responses (under 100 ms)?", Type: "enum", Options: []string{"low", "normal"}, Why: "favours compiled stacks and caching"},
	{Key: "realtime", Text: "Does it push live updates to users?", Type: "bool", Why: "needs websockets or a broker"},
	{Key: "auth", Text: "How do users sign in?", Type: "enum", Options: []string{"none", "password", "sso"}, Required: true, Why: "identity is a requirement of its own"},
	{Key: "personal_data", Text: "Does it store personal data?", Type: "bool", Required: true, Why: "brings retention, residency and access requirements"},
	{Key: "data_residency", Text: "Where must personal data stay (region or country)?", Type: "text", Required: true, Why: "a hard placement constraint", when: yes("personal_data")},
	{Key: "retention_days", Text: "How long may personal data be kept (days)?", Type: "int", Required: true, Why: "becomes a retention requirement", when: yes("personal_data")},
	{Key: "payments", Text: "Does it take payments?", Type: "bool", Required: true, Why: "card data brings PCI DSS scope"},
	{Key: "integrations", Text: "Which outside systems must it integrate with?", Type: "list", Why: "each becomes a functional requirement"},
}

// Discovery is the questionnaire state of an idea.
type Discovery struct {
	Answers  map[string]any `json:"answers"`
	Open     []Question     `json:"open"`
	Complete bool           `json:"complete"` // every required, applicable question is answered
}

func applicable(q Question, a map[string]any) bool { return q.when == nil || q.when(a) }

// Discover returns the open questions of an idea.
func (s *Service) Discover(ctx context.Context, tx pgx.Tx, id string) (*Discovery, error) {
	x, err := s.GetIdea(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	return discovery(x.Answers), nil
}

func discovery(a map[string]any) *Discovery {
	d := &Discovery{Answers: a, Open: []Question{}, Complete: true}
	for _, q := range Questions {
		if !applicable(q, a) {
			continue
		}
		if _, ok := a[q.Key]; ok {
			continue
		}
		d.Open = append(d.Open, q)
		if q.Required {
			d.Complete = false
		}
	}
	return d
}

func validAnswer(q Question, v any) (any, error) {
	switch q.Type {
	case "enum":
		s, _ := v.(string)
		if !slices.Contains(q.Options, s) {
			return nil, bad("%s must be one of %s", q.Key, strings.Join(q.Options, ", "))
		}
		return s, nil
	case "bool":
		b, ok := v.(bool)
		if !ok {
			return nil, bad("%s must be true or false", q.Key)
		}
		return b, nil
	case "int":
		f, ok := v.(float64)
		if !ok || f < 0 || f != float64(int(f)) {
			return nil, bad("%s must be a whole number", q.Key)
		}
		return int(f), nil
	case "text":
		s, _ := v.(string)
		if s = strings.TrimSpace(s); s == "" || len(s) > 500 {
			return nil, bad("%s must be 1-500 characters", q.Key)
		}
		return s, nil
	case "list":
		raw, ok := v.([]any)
		if !ok || len(raw) > 50 {
			return nil, bad("%s must be a list of at most 50 entries", q.Key)
		}
		out := []string{}
		for _, r := range raw {
			s, _ := r.(string)
			if s = strings.TrimSpace(s); s == "" || len(s) > 300 {
				return nil, bad("%s entries must be 1-300 characters", q.Key)
			}
			out = append(out, s)
		}
		return out, nil
	}
	return nil, bad("unknown question type")
}

// Answer stores answers, drops answers to questions that no longer apply, and re-derives the
// requirements that come from answers. Manual requirements are kept.
func (s *Service) Answer(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id string, answers map[string]any) (*Discovery, error) {
	x, err := s.GetIdea(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if x.Status == "accepted" {
		return nil, conflict("the idea's architecture is accepted; start a new idea to change its requirements")
	}
	a := x.Answers
	if a == nil {
		a = map[string]any{}
	}
	byKey := map[string]Question{}
	for _, q := range Questions {
		byKey[q.Key] = q
	}
	for k, v := range answers {
		q, ok := byKey[k]
		if !ok {
			return nil, bad("unknown question %s", k)
		}
		if v == nil {
			delete(a, k)
			continue
		}
		val, err := validAnswer(q, v)
		if err != nil {
			return nil, err
		}
		a[k] = val
	}
	for _, q := range Questions {
		if !applicable(q, a) {
			delete(a, q.Key)
		}
	}
	// Round-trip so stored answers have JSON types.
	aj, _ := json.Marshal(a)
	_ = json.Unmarshal(aj, &a)
	status := "discovering"
	if x.Status == "specified" {
		status = "specified" // a new spec version picks the changes up
	}
	if _, err := tx.Exec(ctx, `UPDATE product_ideas SET answers=$2, status=$3, updated_at=now() WHERE id=$1`, id, aj, status); err != nil {
		return nil, err
	}
	if err := s.deriveRequirements(ctx, tx, tenantID, cellID, id, a); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "product_idea.answered", "product_idea:"+id, map[string]any{"keys": keys(answers)}); err != nil {
		return nil, err
	}
	return discovery(a), nil
}

func keys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// Requirement is one functional or non-functional requirement.
type Requirement struct {
	ID        string    `json:"id"`
	Key       string    `json:"key"`
	Kind      string    `json:"kind"`     // functional | non_functional | constraint
	Priority  string    `json:"priority"` // must | should | could
	Text      string    `json:"text"`
	Source    string    `json:"source"` // answer:<key> | manual
	CreatedAt time.Time `json:"created_at"`
}

type derived struct{ key, kind, priority, text, source string }

func slug(s string) string {
	s = strings.ToLower(s)
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case b.Len() > 0 && !strings.HasSuffix(b.String(), "-"):
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 40 {
		out = out[:40]
	}
	return out
}

func strs(v any) []string {
	switch t := v.(type) {
	case []string:
		return t
	case []any:
		out := []string{}
		for _, x := range t {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// derive is the rulebook from answers to requirements.
func derive(a map[string]any) []derived {
	var out []derived
	add := func(key, kind, pri, text, src string) {
		out = append(out, derived{key, kind, pri, text, "answer:" + src})
	}
	for _, f := range strs(a["features"]) {
		add("feature-"+slug(f), "functional", "must", "Users can "+strings.TrimSuffix(f, "."), "features")
	}
	for _, i := range strs(a["integrations"]) {
		add("integration-"+slug(i), "functional", "should", "Integrates with "+i, "integrations")
	}
	if v, ok := a["availability"].(string); ok && v != "best_effort" {
		add("availability", "non_functional", "must", fmt.Sprintf("Available %s%% of the time over 30 days (availability SLO)", v), "availability")
		if v == "99.95" || v == "99.9" {
			add("redundancy", "non_functional", "must", "No single instance failure takes the product down: at least two instances and a replicated database", "availability")
		}
	}
	switch a["users_expected"] {
	case "10k_1m":
		add("scale", "non_functional", "must", "Scales horizontally to 1 million users; stateless application instances", "users_expected")
	case "over_1m":
		add("scale", "non_functional", "must", "Scales horizontally beyond 1 million users; asynchronous work goes through a message broker", "users_expected")
	}
	if a["latency"] == "low" {
		add("latency", "non_functional", "must", "95th percentile response time under 100 ms for user-facing requests", "latency")
	}
	if b, _ := a["realtime"].(bool); b {
		add("realtime", "functional", "must", "Pushes live updates to connected users", "realtime")
	}
	switch a["auth"] {
	case "password":
		add("auth", "functional", "must", "Users sign in with a password; passwords are stored with a memory-hard hash", "auth")
	case "sso":
		add("auth", "functional", "must", "Users sign in through the customer's identity provider (OIDC or SAML)", "auth")
	}
	if b, _ := a["personal_data"].(bool); b {
		add("personal-data", "non_functional", "must", "Personal data is encrypted at rest and in transit, and access to it is audited", "personal_data")
		if r, ok := a["data_residency"].(string); ok {
			add("residency", "constraint", "must", "Personal data stays in "+r, "data_residency")
		}
		if d, ok := a["retention_days"].(float64); ok {
			add("retention", "constraint", "must", fmt.Sprintf("Personal data is deleted after %d days", int(d)), "retention_days")
		}
	}
	if b, _ := a["payments"].(bool); b {
		add("payments", "constraint", "must", "Card data never touches the product's systems; payments go through a PCI DSS compliant provider", "payments")
	}
	add("backups", "non_functional", "must", "The database is backed up daily and restores are verified", "availability")
	return out
}

func (s *Service) deriveRequirements(ctx context.Context, tx pgx.Tx, tenantID, cellID, ideaID string, a map[string]any) error {
	if _, err := tx.Exec(ctx, `DELETE FROM product_requirements WHERE idea_id=$1 AND source LIKE 'answer:%'`, ideaID); err != nil {
		return err
	}
	for _, d := range derive(a) {
		if _, err := tx.Exec(ctx, `INSERT INTO product_requirements (id, tenant_id, cell_id, idea_id, key, kind, priority, text, source) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
			ON CONFLICT (idea_id, key) DO NOTHING`, ids.New(), tenantID, cellID, ideaID, d.key, d.kind, d.priority, d.text, d.source); err != nil {
			return err
		}
	}
	return nil
}

// RequirementInput adds a requirement by hand.
type RequirementInput struct {
	Key      string `json:"key"`
	Kind     string `json:"kind"`
	Priority string `json:"priority"`
	Text     string `json:"text"`
}

var keyRe = regexp.MustCompile(`^[a-z][a-z0-9-]{1,50}$`)

// AddRequirement adds a manual requirement.
func (s *Service) AddRequirement(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, ideaID string, in RequirementInput) (*Requirement, error) {
	x, err := s.GetIdea(ctx, tx, ideaID)
	if err != nil {
		return nil, err
	}
	if x.Status == "accepted" {
		return nil, conflict("the idea's architecture is accepted")
	}
	if !keyRe.MatchString(in.Key) {
		return nil, bad("key must be 2-51 lowercase letters, digits or dashes")
	}
	if !slices.Contains([]string{"functional", "non_functional", "constraint"}, in.Kind) {
		return nil, bad("kind must be functional, non_functional or constraint")
	}
	if in.Priority == "" {
		in.Priority = "should"
	}
	if !slices.Contains([]string{"must", "should", "could"}, in.Priority) {
		return nil, bad("priority must be must, should or could")
	}
	if in.Text = strings.TrimSpace(in.Text); in.Text == "" || len(in.Text) > 1000 {
		return nil, bad("text must be 1-1000 characters")
	}
	id := ids.New()
	ct, err := tx.Exec(ctx, `INSERT INTO product_requirements (id, tenant_id, cell_id, idea_id, key, kind, priority, text, source) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'manual')
		ON CONFLICT (idea_id, key) DO NOTHING`, id, tenantID, cellID, ideaID, in.Key, in.Kind, in.Priority, in.Text)
	if err != nil {
		return nil, err
	}
	if ct.RowsAffected() == 0 {
		return nil, conflict("requirement %s exists", in.Key)
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "product_requirement.added", "product_idea:"+ideaID, map[string]any{"key": in.Key}); err != nil {
		return nil, err
	}
	rs, err := s.Requirements(ctx, tx, ideaID)
	if err != nil {
		return nil, err
	}
	for _, r := range rs {
		if r.ID == id {
			return &r, nil
		}
	}
	return nil, notFound("requirement")
}

// Requirements lists an idea's requirements: must before should before could.
func (s *Service) Requirements(ctx context.Context, tx pgx.Tx, ideaID string) ([]Requirement, error) {
	if !ids.Valid(ideaID) {
		return nil, notFound("idea")
	}
	rows, err := tx.Query(ctx, `SELECT id::text, key, kind, priority, text, source, created_at FROM product_requirements WHERE idea_id=$1
		ORDER BY array_position(ARRAY['must','should','could'], priority), kind, key`, ideaID)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Requirement, error) {
		var x Requirement
		err := r.Scan(&x.ID, &x.Key, &x.Kind, &x.Priority, &x.Text, &x.Source, &x.CreatedAt)
		return x, err
	})
	if out == nil {
		out = []Requirement{}
	}
	return out, err
}

// ---- product specification (CAP-S2P-003) ----

// SpecDocument is the structured specification.
type SpecDocument struct {
	Title         string         `json:"title"`
	Problem       string         `json:"problem"`
	Audience      string         `json:"audience"`
	Value         string         `json:"value"`
	Constraints   Constraints    `json:"constraints"`
	Functional    []Requirement  `json:"functional"`
	NonFunctional []Requirement  `json:"non_functional"`
	Limits        []Requirement  `json:"constraint_requirements"`
	Answers       map[string]any `json:"answers"`
	OpenQuestions []string       `json:"open_questions"`
}

// Spec is one version of a product specification.
type Spec struct {
	ID         string       `json:"id"`
	IdeaID     string       `json:"idea_id"`
	Version    int          `json:"version"`
	Document   SpecDocument `json:"document"`
	Markdown   string       `json:"markdown"`
	Digest     string       `json:"digest"`
	Status     string       `json:"status"` // draft | approved | superseded
	CreatedBy  string       `json:"created_by"`
	ApprovedBy *string      `json:"approved_by,omitempty"`
	CreatedAt  time.Time    `json:"created_at"`
	ApprovedAt *time.Time   `json:"approved_at,omitempty"`
}

func render(d SpecDocument, version int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s — product specification v%d\n\n", d.Title, version)
	fmt.Fprintf(&b, "## Problem\n\n%s\n\n## Audience\n\n%s\n\n", d.Problem, d.Audience)
	if d.Value != "" {
		fmt.Fprintf(&b, "## Value\n\n%s\n\n", d.Value)
	}
	section := func(title string, rs []Requirement) {
		if len(rs) == 0 {
			return
		}
		fmt.Fprintf(&b, "## %s\n\n", title)
		for _, r := range rs {
			fmt.Fprintf(&b, "- **%s** (%s) %s\n", r.Key, r.Priority, r.Text)
		}
		b.WriteString("\n")
	}
	section("Functional requirements", d.Functional)
	section("Non-functional requirements", d.NonFunctional)
	section("Constraints", d.Limits)
	c := d.Constraints
	if c.BudgetMonthly > 0 || c.Deadline != "" || len(c.Compliance) > 0 {
		b.WriteString("## Business constraints\n\n")
		if c.BudgetMonthly > 0 {
			fmt.Fprintf(&b, "- Budget: %.0f %s per month\n", c.BudgetMonthly, c.Currency)
		}
		if c.Deadline != "" {
			fmt.Fprintf(&b, "- Launch by %s\n", c.Deadline)
		}
		if len(c.Compliance) > 0 {
			fmt.Fprintf(&b, "- Compliance: %s\n", strings.Join(c.Compliance, ", "))
		}
		b.WriteString("\n")
	}
	if len(d.OpenQuestions) > 0 {
		b.WriteString("## Open questions\n\n")
		for _, q := range d.OpenQuestions {
			fmt.Fprintf(&b, "- %s\n", q)
		}
	}
	return b.String()
}

// CreateSpec writes the next specification version from the idea, its answers and its
// requirements. Every required question must be answered first.
func (s *Service) CreateSpec(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, ideaID string) (*Spec, error) {
	x, err := s.GetIdea(ctx, tx, ideaID)
	if err != nil {
		return nil, err
	}
	if x.Status == "accepted" {
		return nil, conflict("the idea's architecture is accepted")
	}
	d := discovery(x.Answers)
	if !d.Complete {
		var open []string
		for _, q := range d.Open {
			if q.Required {
				open = append(open, q.Key)
			}
		}
		return nil, conflict("answer the required questions first: %s", strings.Join(open, ", "))
	}
	rs, err := s.Requirements(ctx, tx, ideaID)
	if err != nil {
		return nil, err
	}
	doc := SpecDocument{Title: x.Title, Problem: x.Problem, Audience: x.Audience, Value: x.Value, Constraints: x.Constraints, Answers: x.Answers,
		Functional: []Requirement{}, NonFunctional: []Requirement{}, Limits: []Requirement{}, OpenQuestions: []string{}}
	for _, r := range rs {
		switch r.Kind {
		case "functional":
			doc.Functional = append(doc.Functional, r)
		case "non_functional":
			doc.NonFunctional = append(doc.NonFunctional, r)
		default:
			doc.Limits = append(doc.Limits, r)
		}
	}
	for _, q := range d.Open {
		doc.OpenQuestions = append(doc.OpenQuestions, q.Text)
	}
	if len(doc.Functional) == 0 {
		return nil, conflict("the specification needs at least one functional requirement")
	}
	var version int
	if err := tx.QueryRow(ctx, `SELECT COALESCE(max(version),0)+1 FROM product_specs WHERE idea_id=$1`, ideaID).Scan(&version); err != nil {
		return nil, err
	}
	md := render(doc, version)
	dj, _ := json.Marshal(doc)
	sum := sha256.Sum256(dj)
	id := ids.New()
	if _, err := tx.Exec(ctx, `UPDATE product_specs SET status='superseded' WHERE idea_id=$1 AND status IN ('draft','approved')`, ideaID); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO product_specs (id, tenant_id, cell_id, idea_id, version, document, markdown, digest, created_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		id, tenantID, cellID, ideaID, version, dj, md, "sha256:"+hex.EncodeToString(sum[:]), actor); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE product_ideas SET status='specified', updated_at=now() WHERE id=$1`, ideaID); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "product_spec.created", "product_idea:"+ideaID, map[string]any{"version": version}); err != nil {
		return nil, err
	}
	return s.GetSpec(ctx, tx, id)
}

const specCols = `id::text, idea_id::text, version, document, markdown, digest, status, created_by, approved_by, created_at, approved_at`

func scanSpec(r pgx.CollectableRow) (Spec, error) {
	var x Spec
	var dj []byte
	err := r.Scan(&x.ID, &x.IdeaID, &x.Version, &dj, &x.Markdown, &x.Digest, &x.Status, &x.CreatedBy, &x.ApprovedBy, &x.CreatedAt, &x.ApprovedAt)
	_ = json.Unmarshal(dj, &x.Document)
	return x, err
}

// GetSpec loads one specification version.
func (s *Service) GetSpec(ctx context.Context, tx pgx.Tx, id string) (*Spec, error) {
	if !ids.Valid(id) {
		return nil, notFound("specification")
	}
	rows, err := tx.Query(ctx, `SELECT `+specCols+` FROM product_specs WHERE id=$1`, id)
	if err != nil {
		return nil, err
	}
	x, err := pgx.CollectExactlyOneRow(rows, scanSpec)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, notFound("specification")
	}
	return &x, err
}

// Specs lists an idea's specification versions, newest first.
func (s *Service) Specs(ctx context.Context, tx pgx.Tx, ideaID string) ([]Spec, error) {
	if !ids.Valid(ideaID) {
		return nil, notFound("idea")
	}
	rows, err := tx.Query(ctx, `SELECT `+specCols+` FROM product_specs WHERE idea_id=$1 ORDER BY version DESC`, ideaID)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, scanSpec)
	if out == nil {
		out = []Spec{}
	}
	return out, err
}

// ApproveSpec approves the newest draft. The author cannot approve their own specification.
func (s *Service) ApproveSpec(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, specID string) (*Spec, error) {
	sp, err := s.GetSpec(ctx, tx, specID)
	if err != nil {
		return nil, err
	}
	if sp.Status != "draft" {
		return nil, conflict("specification v%d is %s", sp.Version, sp.Status)
	}
	if sp.CreatedBy == actor {
		return nil, &Error{403, "the author of a specification cannot approve it"}
	}
	if _, err := tx.Exec(ctx, `UPDATE product_specs SET status='approved', approved_by=$2, approved_at=now() WHERE id=$1`, specID, actor); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "product_spec.approved", "product_idea:"+sp.IdeaID, map[string]any{"version": sp.Version, "digest": sp.Digest}); err != nil {
		return nil, err
	}
	return s.GetSpec(ctx, tx, specID)
}

func (s *Service) approvedSpec(ctx context.Context, tx pgx.Tx, ideaID string) (*Spec, error) {
	rows, err := tx.Query(ctx, `SELECT `+specCols+` FROM product_specs WHERE idea_id=$1 AND status='approved'`, ideaID)
	if err != nil {
		return nil, err
	}
	x, err := pgx.CollectExactlyOneRow(rows, scanSpec)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, conflict("the idea has no approved specification")
	}
	return &x, err
}
