// Package intent compiles a structured intent into an execution plan and runs it
// (CAP-NEX-016), and turns plain sentences into such an intent (CAP-AIF-011).
//
// An intent names what should exist: environments from blueprints, budgets on them and
// changes on connections, with dependencies between them. Compiling checks every step against
// the live platform (the blueprint is published, the connection exists and its provider
// supports the operation with the required parameters, references point to earlier steps),
// orders the steps, lists the permissions the plan needs and fixes its digest. Nothing runs at
// compile time.
//
// Executing walks the plan with the executor's identity. Each step goes through the normal
// path for its kind: an environment is installed like any other (its resource changes go
// through change policy and approvals), a change goes through the change pipeline. A step
// starts once the steps it depends on have succeeded; a failed step stops the plan and the
// steps not yet started are skipped. The outcome is an evidence bundle that ties the intent's
// digest to every step's target and status.
package intent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/blueprint"
	"github.com/aetherion/aetherion/internal/change"
	"github.com/aetherion/aetherion/internal/discovery"
	"github.com/aetherion/aetherion/internal/envguard"
	"github.com/aetherion/aetherion/internal/environment"
	"github.com/aetherion/aetherion/internal/evidence"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/internal/providers"
	"github.com/aetherion/aetherion/pkg/provider"
)

// Error is a request error with an HTTP status.
type Error struct {
	Code int
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

func bad(f string, a ...any) error      { return &Error{400, fmt.Sprintf(f, a...)} }
func conflict(f string, a ...any) error { return &Error{409, fmt.Sprintf(f, a...)} }

// Service compiles and executes intents.
type Service struct {
	Blueprints   *blueprint.Service
	Environments *environment.Service
	Changes      *change.Service
	Guardrails   *envguard.Service
	Discovery    *discovery.Service
	Registry     *providers.Registry
	Evidence     *evidence.Service
}

// Step kinds.
const (
	KindEnvironment = "environment"
	KindBudget      = "budget"
	KindChange      = "change"
)

// Step is one thing the intent wants. With holds the kind's fields; string values may refer
// to an earlier step's output as ${step.field}.
type Step struct {
	ID    string         `json:"id"`
	Kind  string         `json:"kind"`
	After []string       `json:"after,omitempty"`
	With  map[string]any `json:"with"`
}

// Document is a structured intent.
type Document struct {
	Name      string `json:"name"`
	Title     string `json:"title,omitempty"`
	ProjectID string `json:"project_id,omitempty"`
	Steps     []Step `json:"steps"`
}

// PlannedStep is a compiled step.
type PlannedStep struct {
	Step
	Level      int      `json:"level"` // steps of one level may run at the same time
	DependsOn  []string `json:"depends_on"`
	Permission []string `json:"permissions"`
	Summary    string   `json:"summary"`
	Checks     []string `json:"checks"` // what compiling verified
}

// Plan is a compiled intent.
type Plan struct {
	Steps       []PlannedStep `json:"steps"`
	Permissions []string      `json:"permissions"`
	Levels      int           `json:"levels"`
}

// StepState is a step's progress during execution.
type StepState struct {
	StepID     string         `json:"step_id"`
	Kind       string         `json:"kind"`
	Status     string         `json:"status"` // pending | running | succeeded | failed | skipped
	TargetKind *string        `json:"target_kind,omitempty"`
	TargetID   *string        `json:"target_id,omitempty"`
	Outputs    map[string]any `json:"outputs"`
	Error      *string        `json:"error,omitempty"`
	StartedAt  *time.Time     `json:"started_at,omitempty"`
	FinishedAt *time.Time     `json:"finished_at,omitempty"`
}

// Intent is a stored, compiled intent.
type Intent struct {
	ID         string      `json:"id"`
	Name       string      `json:"name"`
	Document   Document    `json:"document"`
	Plan       Plan        `json:"plan"`
	Digest     string      `json:"digest"`
	Source     *string     `json:"source_text,omitempty"` // the sentences it was parsed from, if any
	Status     string      `json:"status"`                // compiled | running | succeeded | failed
	Steps      []StepState `json:"steps"`
	ExecutedBy *string     `json:"executed_by,omitempty"`
	EvidenceID *string     `json:"evidence_id,omitempty"`
	CreatedBy  string      `json:"created_by"`
	CreatedAt  time.Time   `json:"created_at"`
	FinishedAt *time.Time  `json:"finished_at,omitempty"`
}

var (
	nameRe = regexp.MustCompile(`^[a-z][a-z0-9-]{1,62}$`)
	stepRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,30}$`)
	refRe  = regexp.MustCompile(`\$\{([a-z][a-z0-9_]{0,30})\.([a-z_]+)\}`)
	// outputs each kind publishes for later steps.
	outputs = map[string][]string{KindEnvironment: {"id", "name"}, KindChange: {"id"}, KindBudget: {"id"}}
)

const maxSteps = 50

func str(m map[string]any, k string) string {
	s, _ := m[k].(string)
	return s
}

func num(m map[string]any, k string) (float64, bool) {
	switch v := m[k].(type) {
	case float64:
		return v, true
	case int:
		return float64(v), true
	case json.Number:
		f, err := v.Float64()
		return f, err == nil
	}
	return 0, false
}

// refs lists the step ids a value refers to.
func refs(v any, out map[string]bool, bad *[]string, field func(step, f string) bool) {
	switch t := v.(type) {
	case string:
		for _, m := range refRe.FindAllStringSubmatch(t, -1) {
			if field(m[1], m[2]) {
				out[m[1]] = true
			} else {
				*bad = append(*bad, m[0])
			}
		}
		if strings.Contains(refRe.ReplaceAllString(t, ""), "${") {
			*bad = append(*bad, t)
		}
	case map[string]any:
		for _, x := range t {
			refs(x, out, bad, field)
		}
	case []any:
		for _, x := range t {
			refs(x, out, bad, field)
		}
	}
}

// hasRef reports whether a value still holds a reference (so it can only be checked at run time).
func hasRef(v any) bool {
	s, ok := v.(string)
	return ok && refRe.MatchString(s)
}

// Compile checks a document against the live platform and returns its plan.
func (s *Service) Compile(ctx context.Context, tx pgx.Tx, d *Document) (*Plan, error) {
	if !nameRe.MatchString(d.Name) {
		return nil, bad("name must be 2-63 lowercase letters, digits or dashes")
	}
	if d.ProjectID != "" && !ids.Valid(d.ProjectID) {
		return nil, bad("project_id is not valid")
	}
	if len(d.Steps) == 0 || len(d.Steps) > maxSteps {
		return nil, bad("an intent has between 1 and %d steps", maxSteps)
	}
	kinds := map[string]string{}
	for _, st := range d.Steps {
		if !stepRe.MatchString(st.ID) {
			return nil, bad("step id %q must be a lowercase identifier", st.ID)
		}
		if _, dup := kinds[st.ID]; dup {
			return nil, bad("step %s is declared twice", st.ID)
		}
		if _, ok := outputs[st.Kind]; !ok {
			return nil, bad("step %s: kind %q is not one of environment, budget, change", st.ID, st.Kind)
		}
		kinds[st.ID] = st.Kind
	}
	deps := map[string][]string{}
	for i := range d.Steps {
		st := &d.Steps[i]
		if st.With == nil {
			st.With = map[string]any{}
		}
		set := map[string]bool{}
		for _, a := range st.After {
			if _, ok := kinds[a]; !ok || a == st.ID {
				return nil, bad("step %s: after names %q, which is not another step", st.ID, a)
			}
			set[a] = true
		}
		var badRefs []string
		refs(st.With, set, &badRefs, func(step, f string) bool {
			k, ok := kinds[step]
			return ok && step != st.ID && slices.Contains(outputs[k], f)
		})
		if len(badRefs) > 0 {
			return nil, bad("step %s: %s does not refer to an output of another step (environment: id, name; change: id; budget: id)", st.ID, strings.Join(badRefs, ", "))
		}
		for k := range set {
			deps[st.ID] = append(deps[st.ID], k)
		}
		sort.Strings(deps[st.ID])
	}
	// Levels by longest path; a step that cannot be levelled is on a cycle.
	level := map[string]int{}
	var visit func(id string, path []string) error
	visit = func(id string, path []string) error {
		if slices.Contains(path, id) {
			return bad("steps depend on each other in a cycle: %s", strings.Join(append(path, id), " -> "))
		}
		if _, ok := level[id]; ok {
			return nil
		}
		l := 0
		for _, dep := range deps[id] {
			if err := visit(dep, append(path, id)); err != nil {
				return err
			}
			l = max(l, level[dep]+1)
		}
		level[id] = l
		return nil
	}
	for _, st := range d.Steps {
		if err := visit(st.ID, nil); err != nil {
			return nil, err
		}
	}
	plan := &Plan{Permissions: []string{}}
	perms := map[string]bool{}
	for _, st := range d.Steps {
		ps := PlannedStep{Step: st, Level: level[st.ID], DependsOn: deps[st.ID], Checks: []string{}}
		if ps.DependsOn == nil {
			ps.DependsOn = []string{}
		}
		if err := s.check(ctx, tx, kinds, &ps); err != nil {
			return nil, err
		}
		for _, p := range ps.Permission {
			perms[p] = true
		}
		plan.Steps = append(plan.Steps, ps)
		plan.Levels = max(plan.Levels, ps.Level+1)
	}
	sort.SliceStable(plan.Steps, func(i, j int) bool { return plan.Steps[i].Level < plan.Steps[j].Level })
	for p := range perms {
		plan.Permissions = append(plan.Permissions, p)
	}
	sort.Strings(plan.Permissions)
	return plan, nil
}

// check validates one step and fills its summary, permissions and checks.
func (s *Service) check(ctx context.Context, tx pgx.Tx, kinds map[string]string, ps *PlannedStep) error {
	w := ps.With
	allowed := func(keys ...string) error {
		for k := range w {
			if !slices.Contains(keys, k) {
				return bad("step %s: unknown field %q (allowed: %s)", ps.ID, k, strings.Join(keys, ", "))
			}
		}
		return nil
	}
	switch ps.Kind {
	case KindEnvironment:
		if err := allowed("name", "type", "blueprint", "blueprint_version", "inputs", "bindings", "ttl_hours"); err != nil {
			return err
		}
		name, bp, typ := str(w, "name"), str(w, "blueprint"), str(w, "type")
		if name == "" || bp == "" || typ == "" {
			return bad("step %s: an environment needs name, type and blueprint", ps.ID)
		}
		b, err := s.Blueprints.Resolve(ctx, tx, bp, str(w, "blueprint_version"))
		if err != nil {
			return bad("step %s: blueprint %s is not published", ps.ID, bp)
		}
		ps.Checks = append(ps.Checks, fmt.Sprintf("blueprint %s %s is published", b.Name, b.Version))
		binds, _ := w["bindings"].(map[string]any)
		for k, v := range binds {
			id, _ := v.(string)
			if hasRef(v) {
				continue
			}
			c, err := s.Discovery.Get(ctx, tx, id)
			if err != nil {
				return bad("step %s: binding %s names connection %q, which does not exist", ps.ID, k, id)
			}
			ps.Checks = append(ps.Checks, fmt.Sprintf("binding %s: connection %s (%s) exists", k, c.Name, c.Provider))
		}
		if ttl, ok := num(w, "ttl_hours"); ok && (ttl < 1 || ttl > 24*90) {
			return bad("step %s: ttl_hours must be between 1 and 2160", ps.ID)
		}
		ps.Permission = []string{authz.EnvironmentWrite, authz.ChangeCreate}
		ps.Summary = fmt.Sprintf("install %s environment %s from blueprint %s %s", typ, name, b.Name, b.Version)
	case KindBudget:
		if err := allowed("environment", "amount", "currency", "period", "enforce"); err != nil {
			return err
		}
		env := str(w, "environment")
		amt, ok := num(w, "amount")
		if env == "" || !ok || amt <= 0 || len(str(w, "currency")) != 3 {
			return bad("step %s: a budget needs environment, a positive amount and a three-letter currency", ps.ID)
		}
		if !hasRef(env) {
			if _, err := s.Environments.Get(ctx, tx, env); err != nil {
				return bad("step %s: environment %s does not exist", ps.ID, env)
			}
			ps.Checks = append(ps.Checks, "environment exists")
		} else if m := refRe.FindStringSubmatch(env); kinds[m[1]] != KindEnvironment || m[2] != "id" {
			return bad("step %s: environment must be an environment step's ${step.id}", ps.ID)
		}
		if _, ok := w["enforce"].(bool); !ok && w["enforce"] != nil {
			return bad("step %s: enforce is true or false", ps.ID)
		}
		ps.Permission = []string{authz.EnvironmentWrite, authz.CostWrite}
		ps.Summary = fmt.Sprintf("set a budget of %.2f %s on %s", amt, strings.ToUpper(str(w, "currency")), env)
	case KindChange:
		if err := allowed("connection_id", "operation", "params", "environment", "title"); err != nil {
			return err
		}
		cid, op := str(w, "connection_id"), str(w, "operation")
		if cid == "" || op == "" {
			return bad("step %s: a change needs connection_id and operation", ps.ID)
		}
		c, err := s.Discovery.Get(ctx, tx, cid)
		if err != nil {
			return bad("step %s: connection %q does not exist", ps.ID, cid)
		}
		caps, ok := s.Registry.Describe(c.Provider)
		if !ok {
			return bad("step %s: provider %s is not installed", ps.ID, c.Provider)
		}
		spec, ok := caps.Operation(op)
		if !ok {
			return bad("step %s: %s (%s) has no operation %s", ps.ID, c.Name, c.Provider, op)
		}
		params, _ := w["params"].(map[string]any)
		var missing []string
		for _, p := range spec.Params {
			if _, set := params[p.Name]; p.Required && !set {
				missing = append(missing, p.Name)
			}
		}
		if len(missing) > 0 {
			return bad("step %s: %s needs %s", ps.ID, op, strings.Join(missing, ", "))
		}
		for k := range params {
			if !slices.ContainsFunc(spec.Params, func(p provider.ParamSpec) bool { return p.Name == k }) {
				return bad("step %s: %s has no parameter %s", ps.ID, op, k)
			}
		}
		ps.Checks = append(ps.Checks, fmt.Sprintf("connection %s (%s) supports %s with the required parameters", c.Name, c.Provider, op))
		ps.Permission = []string{authz.ChangeCreate}
		ps.Summary = fmt.Sprintf("%s on %s", op, c.Name)
	}
	return nil
}

func digestOf(d Document) string {
	b, _ := json.Marshal(d)
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Create compiles and stores an intent.
func (s *Service) Create(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, d Document, source string) (*Intent, error) {
	plan, err := s.Compile(ctx, tx, &d)
	if err != nil {
		return nil, err
	}
	id := ids.New()
	var src *string
	if source != "" {
		src = &source
	}
	if _, err := tx.Exec(ctx, `INSERT INTO intents (id,tenant_id,cell_id,name,document,plan,digest,source_text,created_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		id, tenantID, cellID, d.Name, d, plan, digestOf(d), src, actor); err != nil {
		return nil, err
	}
	for _, st := range plan.Steps {
		if _, err := tx.Exec(ctx, `INSERT INTO intent_steps (intent_id,tenant_id,step_id,kind) VALUES ($1,$2,$3,$4)`, id, tenantID, st.ID, st.Kind); err != nil {
			return nil, err
		}
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "intent.compiled", Target: "intent:" + id,
		Payload: map[string]any{"name": d.Name, "steps": len(plan.Steps), "digest": digestOf(d), "from_text": source != ""}}); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, id)
}

const cols = `id::text,name,document,plan,digest,source_text,status,executed_by,evidence_id::text,created_by,created_at,finished_at`

// Get reads an intent with its step states.
func (s *Service) Get(ctx context.Context, tx pgx.Tx, id string) (*Intent, error) {
	if !ids.Valid(id) {
		return nil, &Error{404, "intent not found"}
	}
	var x Intent
	err := tx.QueryRow(ctx, `SELECT `+cols+` FROM intents WHERE id=$1`, id).Scan(&x.ID, &x.Name, &x.Document, &x.Plan, &x.Digest, &x.Source, &x.Status,
		&x.ExecutedBy, &x.EvidenceID, &x.CreatedBy, &x.CreatedAt, &x.FinishedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, &Error{404, "intent not found"}
	}
	if err != nil {
		return nil, err
	}
	x.Steps, err = s.steps(ctx, tx, id)
	return &x, err
}

func (s *Service) steps(ctx context.Context, tx pgx.Tx, id string) ([]StepState, error) {
	rows, err := tx.Query(ctx, `SELECT step_id,kind,status,target_kind,target_id::text,outputs,error,started_at,finished_at FROM intent_steps WHERE intent_id=$1 ORDER BY step_id`, id)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (StepState, error) {
		var st StepState
		err := r.Scan(&st.StepID, &st.Kind, &st.Status, &st.TargetKind, &st.TargetID, &st.Outputs, &st.Error, &st.StartedAt, &st.FinishedAt)
		if st.Outputs == nil {
			st.Outputs = map[string]any{}
		}
		return st, err
	})
}

// List lists intents, newest first.
func (s *Service) List(ctx context.Context, tx pgx.Tx, before string) ([]Intent, error) {
	rows, err := tx.Query(ctx, `SELECT id::text FROM intents WHERE ($1='' OR (created_at,id) < (SELECT created_at,id FROM intents WHERE id=nullif($1,'')::uuid)) ORDER BY created_at DESC, id DESC LIMIT 200`, before)
	if err != nil {
		return nil, err
	}
	idl, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	out := []Intent{}
	for _, id := range idl {
		x, err := s.Get(ctx, tx, id)
		if err != nil {
			return nil, err
		}
		out = append(out, *x)
	}
	return out, nil
}

// Exec holds the executor's identity and the organisation settings steps need.
type Exec struct {
	UserID          string `json:"user_id"`
	Actor           string `json:"actor"`
	RequestID       string `json:"request_id"`
	DefaultTTLHours int    `json:"default_ttl_hours"`
}

// Execute re-compiles the stored document against the platform as it is now, checks that it
// is unchanged, and starts the steps without dependencies.
func (s *Service) Execute(ctx context.Context, tx pgx.Tx, tenantID, cellID, id string, ex Exec, can func(string) bool) (*Intent, error) {
	x, err := s.Get(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if x.Status != "compiled" {
		return nil, conflict("intent is %s; an intent runs once", x.Status)
	}
	plan, err := s.Compile(ctx, tx, &x.Document)
	if err != nil {
		return nil, conflict("the platform changed since compiling: %v", err)
	}
	if digestOf(x.Document) != x.Digest {
		return nil, conflict("the intent's document changed since compiling")
	}
	var missing []string
	for _, p := range plan.Permissions {
		if !can(p) {
			missing = append(missing, p)
		}
	}
	if len(missing) > 0 {
		return nil, &Error{403, "executing this intent needs " + strings.Join(missing, ", ")}
	}
	if _, err := tx.Exec(ctx, `UPDATE intents SET status='running', plan=$2, executed_by=$3, exec=$4, started_at=now() WHERE id=$1`, id, plan, ex.Actor, ex); err != nil {
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: ex.Actor, ActorKind: "user", Action: "intent.executed", Target: "intent:" + id,
		Payload: map[string]any{"digest": x.Digest, "permissions": plan.Permissions}}); err != nil {
		return nil, err
	}
	if err := s.advance(ctx, tx, tenantID, cellID, id); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, id)
}

// Register hooks step completion.
func (s *Service) Register() {
	s.Changes.OnTerminal = append(s.Changes.OnTerminal, s.onChange)
	s.Environments.OnSettled = append(s.Environments.OnSettled, s.onEnvironment)
}

func (s *Service) onChange(ctx context.Context, tx pgx.Tx, tenantID, cellID, changeID, status string) error {
	return s.targetDone(ctx, tx, tenantID, cellID, "change", changeID, status == "succeeded", "change "+status)
}

func (s *Service) onEnvironment(ctx context.Context, tx pgx.Tx, tenantID, cellID, envID, to string) error {
	switch to {
	case environment.StatusReady:
		return s.targetDone(ctx, tx, tenantID, cellID, "environment", envID, true, "")
	case environment.StatusFailed:
		return s.targetDone(ctx, tx, tenantID, cellID, "environment", envID, false, "environment failed")
	}
	return nil
}

func (s *Service) targetDone(ctx context.Context, tx pgx.Tx, tenantID, cellID, kind, target string, ok bool, msg string) error {
	var intentID, stepID string
	err := tx.QueryRow(ctx, `SELECT intent_id::text, step_id FROM intent_steps WHERE target_kind=$1 AND target_id=$2 AND status='running'`, kind, target).Scan(&intentID, &stepID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := s.finishStep(ctx, tx, intentID, stepID, ok, msg); err != nil {
		return err
	}
	return s.advance(ctx, tx, tenantID, cellID, intentID)
}

func (s *Service) finishStep(ctx context.Context, tx pgx.Tx, intentID, stepID string, ok bool, msg string) error {
	status := "succeeded"
	var errp *string
	if !ok {
		status, errp = "failed", &msg
	}
	_, err := tx.Exec(ctx, `UPDATE intent_steps SET status=$3, error=$4, finished_at=now() WHERE intent_id=$1 AND step_id=$2`, intentID, stepID, status, errp)
	return err
}

// advance starts every step whose dependencies have succeeded, and finishes the intent when
// nothing is left to start or wait for.
func (s *Service) advance(ctx context.Context, tx pgx.Tx, tenantID, cellID, id string) error {
	for {
		x, err := s.Get(ctx, tx, id)
		if err != nil {
			return err
		}
		if x.Status != "running" {
			return nil
		}
		state := map[string]*StepState{}
		for i := range x.Steps {
			state[x.Steps[i].StepID] = &x.Steps[i]
		}
		failed, running, started := false, false, false
		for _, st := range x.Steps {
			failed = failed || st.Status == "failed"
			running = running || st.Status == "running"
		}
		if !failed {
			for _, ps := range x.Plan.Steps {
				st := state[ps.ID]
				if st.Status != "pending" {
					continue
				}
				ready := true
				for _, d := range ps.DependsOn {
					ready = ready && state[d].Status == "succeeded"
				}
				if !ready {
					continue
				}
				if err := s.start(ctx, tx, tenantID, cellID, x, ps, state); err != nil {
					msg := err.Error()
					if _, err := tx.Exec(ctx, `UPDATE intent_steps SET status='failed', error=$3, started_at=now(), finished_at=now() WHERE intent_id=$1 AND step_id=$2`, id, ps.ID, msg); err != nil {
						return err
					}
				}
				started = true
				break // re-read: a synchronous step may unblock others
			}
		}
		if started {
			continue
		}
		if running {
			return nil
		}
		final := "succeeded"
		if failed {
			final = "failed"
			if _, err := tx.Exec(ctx, `UPDATE intent_steps SET status='skipped', finished_at=now() WHERE intent_id=$1 AND status='pending'`, id); err != nil {
				return err
			}
		}
		return s.finish(ctx, tx, tenantID, cellID, id, final)
	}
}

// resolve replaces ${step.field} with the outputs of finished steps.
func resolve(v any, state map[string]*StepState) any {
	switch t := v.(type) {
	case string:
		return refRe.ReplaceAllStringFunc(t, func(m string) string {
			p := refRe.FindStringSubmatch(m)
			if st, ok := state[p[1]]; ok {
				if o, ok := st.Outputs[p[2]].(string); ok {
					return o
				}
			}
			return m
		})
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, x := range t {
			out[k] = resolve(x, state)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, x := range t {
			out[i] = resolve(x, state)
		}
		return out
	}
	return v
}

func (s *Service) start(ctx context.Context, tx pgx.Tx, tenantID, cellID string, x *Intent, ps PlannedStep, state map[string]*StepState) error {
	var ex Exec
	if err := tx.QueryRow(ctx, `SELECT exec FROM intents WHERE id=$1`, x.ID).Scan(&ex); err != nil {
		return err
	}
	w := resolve(ps.With, state).(map[string]any)
	mark := func(kind, target string, outputs map[string]any, running bool) error {
		status := "running"
		if !running {
			status = "succeeded"
		}
		_, err := tx.Exec(ctx, `UPDATE intent_steps SET status=$3, target_kind=$4, target_id=$5, outputs=$6, started_at=now(),
			finished_at=CASE WHEN $3='succeeded' THEN now() END WHERE intent_id=$1 AND step_id=$2`, x.ID, ps.ID, status, kind, target, outputs)
		return err
	}
	switch ps.Kind {
	case KindEnvironment:
		r := environment.Request{Name: str(w, "name"), Type: str(w, "type"), Blueprint: str(w, "blueprint"), BlueprintVersion: str(w, "blueprint_version"),
			ProjectID: x.Document.ProjectID, DefaultTTLHours: ex.DefaultTTLHours, Bindings: map[string]string{}}
		if in, ok := w["inputs"].(map[string]any); ok {
			r.Inputs = in
		}
		if b, ok := w["bindings"].(map[string]any); ok {
			for k, v := range b {
				r.Bindings[k], _ = v.(string)
			}
		}
		if ttl, ok := num(w, "ttl_hours"); ok {
			r.TTLHours = int(ttl)
		}
		e, err := s.Environments.Create(ctx, tx, tenantID, cellID, ex.UserID, ex.Actor, r, ex.RequestID)
		if err != nil {
			return err
		}
		if err := mark("environment", e.ID, map[string]any{"id": e.ID, "name": e.Name}, true); err != nil {
			return err
		}
		if e.Status == environment.StatusReady || e.Status == environment.StatusFailed {
			return s.finishStep(ctx, tx, x.ID, ps.ID, e.Status == environment.StatusReady, "environment failed")
		}
		return nil
	case KindBudget:
		amt, _ := num(w, "amount")
		enforce, _ := w["enforce"].(bool)
		g, err := s.Guardrails.SetBudget(ctx, tx, tenantID, cellID, ex.Actor, ex.UserID, str(w, "environment"), envguard.BudgetInput{Amount: amt,
			Currency: strings.ToUpper(str(w, "currency")), Period: str(w, "period"), Enforce: enforce})
		if err != nil {
			return err
		}
		out := map[string]any{}
		var target string
		if g.Budget != nil {
			target = g.Budget.ID
			out["id"] = g.Budget.ID
		}
		return mark("budget", target, out, false)
	case KindChange:
		params, _ := w["params"].(map[string]any)
		title := str(w, "title")
		if title == "" {
			title = x.Name + ": " + ps.ID
		}
		c, _, err := s.Changes.Create(ctx, tx, tenantID, cellID, ex.UserID, ex.Actor, change.Request{ConnectionID: str(w, "connection_id"), Operation: str(w, "operation"),
			Params: params, Environment: str(w, "environment"), Title: title, ProjectID: x.Document.ProjectID, IdempotencyKey: "intent:" + x.ID + ":" + ps.ID}, ex.RequestID)
		if err != nil {
			return err
		}
		return mark("change", c.ID, map[string]any{"id": c.ID}, true)
	}
	return fmt.Errorf("unknown step kind %s", ps.Kind)
}

func (s *Service) finish(ctx context.Context, tx pgx.Tx, tenantID, cellID, id, status string) error {
	if _, err := tx.Exec(ctx, `UPDATE intents SET status=$2, finished_at=now() WHERE id=$1`, id, status); err != nil {
		return err
	}
	x, err := s.Get(ctx, tx, id)
	if err != nil {
		return err
	}
	steps := []map[string]any{}
	for _, st := range x.Steps {
		m := map[string]any{"step": st.StepID, "kind": st.Kind, "status": st.Status}
		if st.TargetID != nil {
			m["target"] = *st.TargetKind + ":" + *st.TargetID
		}
		if st.Error != nil {
			m["error"] = *st.Error
		}
		steps = append(steps, m)
	}
	sum := map[string]any{"intent": x.Name, "digest": x.Digest, "status": status, "steps": steps}
	b := &evidence.Bundle{Subject: "intent:" + id, Kind: "intent_execution", CreatedAt: time.Now().UTC(), Summary: sum}
	it, err := evidence.NewItem("plan", x.Plan)
	if err != nil {
		return err
	}
	b.Items = append(b.Items, it)
	rec, err := s.Evidence.Save(ctx, tx, tenantID, cellID, b)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE intents SET evidence_id=$2 WHERE id=$1`, id, rec.ID); err != nil {
		return err
	}
	outcome := "success"
	if status != "succeeded" {
		outcome = "failure"
	}
	_, err = audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: "system", ActorKind: "system", Action: "intent." + status, Target: "intent:" + id, Outcome: outcome, Payload: sum})
	return err
}
