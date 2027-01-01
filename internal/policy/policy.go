// Package policy runs organization-defined change policies written in Rego on an embedded OPA
// engine (CAP-SEC-003). Custom policies layer on top of the built-in rule set and can only
// tighten a decision: a Rego policy can deny a change or require approval, never allow
// something the built-in rules hold back. Policies are compiled with a restricted set of
// built-in functions (no network, no clock, no randomness), evaluated with a deadline, and
// must pass their own test cases before they are saved.
package policy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/platform/ids"
)

// Package is the Rego package every change policy declares.
const Package = "aetherion.change"

// EvalTimeout bounds one policy evaluation.
const EvalTimeout = 500 * time.Millisecond

// MaxModuleBytes bounds the source of one policy.
const MaxModuleBytes = 64 << 10

// Modes of a policy.
const (
	ModeEnforce = "enforce"
	ModeAudit   = "audit"
)

// forbiddenBuiltins are removed from the engine's capabilities: they would let a policy reach the
// network, read the host or make decisions that cannot be reproduced from the recorded input.
var forbiddenBuiltins = map[string]bool{
	"http.send": true, "net.lookup_ip_addr": true, "opa.runtime": true, "trace": true,
	"time.now_ns": true, "rand.intn": true, "uuid.rfc4122": true, "uuid.parse": false,
	"io.jwt.decode_verify": true, "providers.aws.sign_req": true, "crypto.x509.parse_and_verify_certificates_with_options": false,
}

var capabilities = func() *ast.Capabilities {
	c := ast.CapabilitiesForThisVersion()
	keep := c.Builtins[:0]
	for _, b := range c.Builtins {
		if !forbiddenBuiltins[b.Name] {
			keep = append(keep, b)
		}
	}
	c.Builtins = keep
	c.AllowNet = []string{}
	return c
}()

// Error is a typed failure with an HTTP status.
type Error struct {
	Code int
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

func bad(f string, a ...any) error { return &Error{400, fmt.Sprintf(f, a...)} }

// TestCase is an input and the effect this policy alone must produce for it.
type TestCase struct {
	Name   string            `json:"name"`
	Input  authz.ChangeInput `json:"input"`
	Expect string            `json:"expect"` // allow | require_approval | deny
}

// Policy is one stored Rego change policy.
type Policy struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Description string     `json:"description"`
	Module      string     `json:"module"`
	SHA256      string     `json:"sha256"`
	Mode        string     `json:"mode"`
	Enabled     bool       `json:"enabled"`
	Version     int        `json:"version"`
	Tests       []TestCase `json:"tests"`
	UpdatedBy   string     `json:"updated_by"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
}

// Input creates or replaces a policy.
type Input struct {
	Name        string     `json:"name"`
	Description string     `json:"description"`
	Module      string     `json:"module"`
	Mode        string     `json:"mode"`
	Enabled     *bool      `json:"enabled"`
	Tests       []TestCase `json:"tests"`
	Reason      string     `json:"reason"`
}

// Outcome is what one policy contributes for one input.
type Outcome struct {
	Effect   string         `json:"effect"`
	Deny     []string       `json:"deny"`
	Approval []ApprovalNeed `json:"require_approval"`
	Info     []string       `json:"info"`
}

// ApprovalNeed is one require_approval result.
type ApprovalNeed struct {
	Message      string   `json:"msg"`
	Roles        []string `json:"roles,omitempty"`
	MinApprovals int      `json:"min_approvals,omitempty"`
}

// TestResult reports one test case.
type TestResult struct {
	Name   string `json:"name"`
	Expect string `json:"expect"`
	Got    string `json:"got"`
	Pass   bool   `json:"pass"`
	Error  string `json:"error,omitempty"`
}

var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}$`)

// Compiled is a prepared policy.
type Compiled struct{ q rego.PreparedEvalQuery }

// Compile parses and prepares a module, refusing anything outside the contract.
func Compile(ctx context.Context, name, module string) (*Compiled, error) {
	if len(module) == 0 || len(module) > MaxModuleBytes {
		return nil, bad("module must be 1..%d bytes", MaxModuleBytes)
	}
	m, err := ast.ParseModuleWithOpts(name+".rego", module, ast.ParserOptions{RegoVersion: ast.RegoV1, Capabilities: capabilities})
	if err != nil {
		return nil, bad("rego parse: %v", err)
	}
	if got := strings.TrimPrefix(m.Package.Path.String(), "data."); got != Package {
		return nil, bad("module must declare `package %s` (got %s)", Package, got)
	}
	for _, imp := range m.Imports {
		p := imp.Path.String()
		if p != "rego.v1" && !strings.HasPrefix(p, "input") && !strings.HasPrefix(p, "future.") {
			return nil, bad("import %s is not allowed: policies see only their input", p)
		}
	}
	q, err := rego.New(rego.Query("data."+Package), rego.Module(name+".rego", module), rego.Capabilities(capabilities),
		rego.StrictBuiltinErrors(true), rego.SetRegoVersion(ast.RegoV1)).PrepareForEval(ctx)
	if err != nil {
		return nil, bad("rego compile: %v", err)
	}
	return &Compiled{q: q}, nil
}

// Eval runs the policy on a change input. builtinEffect is the built-in engine's effect.
func (c *Compiled) Eval(ctx context.Context, in authz.ChangeInput, builtinEffect string) (Outcome, error) {
	ctx, cancel := context.WithTimeout(ctx, EvalTimeout)
	defer cancel()
	raw, err := json.Marshal(in)
	if err != nil {
		return Outcome{}, err
	}
	var change map[string]any
	_ = json.Unmarshal(raw, &change)
	rs, err := c.q.Eval(ctx, rego.EvalInput(map[string]any{"change": change, "builtin": map[string]any{"effect": builtinEffect}}))
	if err != nil {
		return Outcome{}, fmt.Errorf("rego eval: %w", err)
	}
	out := Outcome{Effect: authz.EffectAllow}
	if len(rs) == 0 || len(rs[0].Expressions) == 0 {
		return out, nil
	}
	doc, _ := rs[0].Expressions[0].Value.(map[string]any)
	out.Deny = strs(doc["deny"])
	out.Info = strs(doc["info"])
	for _, v := range list(doc["require_approval"]) {
		switch x := v.(type) {
		case string:
			out.Approval = append(out.Approval, ApprovalNeed{Message: x})
		case map[string]any:
			a := ApprovalNeed{}
			a.Message, _ = x["msg"].(string)
			a.Roles = strs(x["roles"])
			if n, ok := x["min_approvals"].(json.Number); ok {
				i, _ := n.Int64()
				a.MinApprovals = int(i)
			}
			if a.Message == "" {
				return Outcome{}, errors.New("require_approval objects need a msg")
			}
			for _, r := range a.Roles {
				if !authz.ValidRole(r) {
					return Outcome{}, fmt.Errorf("require_approval names unknown role %q", r)
				}
			}
			if a.MinApprovals < 0 || a.MinApprovals > 5 {
				return Outcome{}, errors.New("min_approvals must be 0..5")
			}
			out.Approval = append(out.Approval, a)
		default:
			return Outcome{}, fmt.Errorf("require_approval entries must be strings or objects, got %T", v)
		}
	}
	sort.Slice(out.Approval, func(i, j int) bool { return out.Approval[i].Message < out.Approval[j].Message })
	switch {
	case len(out.Deny) > 0:
		out.Effect = authz.EffectDeny
	case len(out.Approval) > 0:
		out.Effect = authz.EffectRequireApproval
	}
	return out, nil
}

func list(v any) []any {
	l, _ := v.([]any)
	return l
}

func strs(v any) []string {
	var out []string
	for _, x := range list(v) {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// RunTests evaluates every test case; the policy is valid only when all pass.
func (c *Compiled) RunTests(ctx context.Context, tests []TestCase) ([]TestResult, bool) {
	ok := true
	res := make([]TestResult, 0, len(tests))
	for _, tc := range tests {
		r := TestResult{Name: tc.Name, Expect: tc.Expect}
		o, err := c.Eval(ctx, tc.Input, authz.EffectAllow)
		if err != nil {
			r.Error = err.Error()
		} else {
			r.Got = o.Effect
			r.Pass = o.Effect == tc.Expect
		}
		ok = ok && r.Pass
		res = append(res, r)
	}
	return res, ok
}

// Service stores and applies policies.
type Service struct{}

func validate(ctx context.Context, in *Input) (*Compiled, []TestResult, error) {
	in.Name = strings.TrimSpace(in.Name)
	if !nameRe.MatchString(in.Name) {
		return nil, nil, bad("name must be 2-63 lowercase letters, digits and dashes")
	}
	if in.Mode == "" {
		in.Mode = ModeEnforce
	}
	if in.Mode != ModeEnforce && in.Mode != ModeAudit {
		return nil, nil, bad("mode must be enforce or audit")
	}
	if len(in.Tests) == 0 {
		return nil, nil, bad("at least one test case is required; policies are code and are tested before they are saved")
	}
	if len(in.Tests) > 100 {
		return nil, nil, bad("at most 100 test cases")
	}
	for i, tc := range in.Tests {
		if tc.Expect != authz.EffectAllow && tc.Expect != authz.EffectRequireApproval && tc.Expect != authz.EffectDeny {
			return nil, nil, bad("test %d: expect must be allow, require_approval or deny", i+1)
		}
	}
	c, err := Compile(ctx, in.Name, in.Module)
	if err != nil {
		return nil, nil, err
	}
	res, ok := c.RunTests(ctx, in.Tests)
	if !ok {
		return c, res, &TestFailure{Results: res}
	}
	return c, res, nil
}

// TestFailure is returned when a policy's own tests fail; the policy is not saved.
type TestFailure struct{ Results []TestResult }

func (e *TestFailure) Error() string {
	var failed []string
	for _, r := range e.Results {
		if !r.Pass {
			failed = append(failed, r.Name)
		}
	}
	return "policy tests failed: " + strings.Join(failed, ", ")
}

// Check compiles a module and runs its tests without saving anything.
func (s *Service) Check(ctx context.Context, in Input) (map[string]any, error) {
	_, res, err := validate(ctx, &in)
	var tf *TestFailure
	if errors.As(err, &tf) {
		return map[string]any{"valid": false, "tests": res, "error": err.Error()}, nil
	}
	if err != nil {
		return nil, err
	}
	return map[string]any{"valid": true, "tests": res}, nil
}

const cols = `id, name, description, module, sha256, mode, enabled, version, tests, updated_by, created_at, updated_at`

func scan(row pgx.Row) (*Policy, error) {
	var p Policy
	err := row.Scan(&p.ID, &p.Name, &p.Description, &p.Module, &p.SHA256, &p.Mode, &p.Enabled, &p.Version, &p.Tests, &p.UpdatedBy, &p.CreatedAt, &p.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, &Error{404, "policy not found"}
	}
	return &p, err
}

// List returns the organization's policies.
func (s *Service) List(ctx context.Context, tx pgx.Tx) ([]Policy, error) {
	rows, err := tx.Query(ctx, `SELECT `+cols+` FROM change_policies ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Policy{}
	for rows.Next() {
		p, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *p)
	}
	return out, rows.Err()
}

// Get returns one policy.
func (s *Service) Get(ctx context.Context, tx pgx.Tx, id string) (*Policy, error) {
	return scan(tx.QueryRow(ctx, `SELECT `+cols+` FROM change_policies WHERE id=$1`, id))
}

func sum(module string) string {
	h := sha256.Sum256([]byte(module))
	return hex.EncodeToString(h[:])
}

// Put creates a policy (id empty) or replaces one, after compiling it and running its tests.
func (s *Service) Put(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id string, in Input) (*Policy, error) {
	if _, _, err := validate(ctx, &in); err != nil {
		return nil, err
	}
	if strings.TrimSpace(in.Reason) == "" {
		return nil, bad("reason is required: policy changes are audited")
	}
	enabled := in.Enabled == nil || *in.Enabled
	tests, _ := json.Marshal(in.Tests)
	var p *Policy
	var err error
	action := "policy.created"
	if id == "" {
		p, err = scan(tx.QueryRow(ctx, `INSERT INTO change_policies (id, tenant_id, cell_id, name, description, module, sha256, mode, enabled, version, tests, updated_by)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,1,$10,$11) RETURNING `+cols,
			ids.New(), tenantID, cellID, in.Name, in.Description, in.Module, sum(in.Module), in.Mode, enabled, tests, actor))
		if err != nil && strings.Contains(err.Error(), "change_policies_name") {
			return nil, &Error{409, "a policy with this name exists"}
		}
	} else {
		action = "policy.updated"
		p, err = scan(tx.QueryRow(ctx, `UPDATE change_policies SET name=$2, description=$3, module=$4, sha256=$5, mode=$6, enabled=$7, tests=$8,
			updated_by=$9, version=version+1, updated_at=now() WHERE id=$1 RETURNING `+cols,
			id, in.Name, in.Description, in.Module, sum(in.Module), in.Mode, enabled, tests, actor))
	}
	if err != nil {
		return nil, err
	}
	_, err = audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: kindOf(actor), Action: action, Target: "policy:" + p.ID, Outcome: "success",
		Payload: map[string]any{"name": p.Name, "version": p.Version, "sha256": p.SHA256, "mode": p.Mode, "enabled": p.Enabled, "reason": in.Reason}})
	return p, err
}

// Delete removes a policy; the audit log keeps its hash and version.
func (s *Service) Delete(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id, reason string) error {
	if strings.TrimSpace(reason) == "" {
		return bad("reason is required: removing a policy loosens change control")
	}
	p, err := s.Get(ctx, tx, id)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM change_policies WHERE id=$1`, id); err != nil {
		return err
	}
	_, err = audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: kindOf(actor), Action: "policy.deleted", Target: "policy:" + id, Outcome: "success",
		Payload: map[string]any{"name": p.Name, "version": p.Version, "sha256": p.SHA256, "reason": reason}})
	return err
}

func kindOf(actor string) string {
	if strings.HasPrefix(actor, "service:") {
		return "service"
	}
	return "user"
}

var seniorRoles = []string{"admin", "owner"}

// Apply layers the organization's enabled policies onto a built-in decision. It never loosens
// a decision. A policy that fails to compile or evaluate holds the change for admin approval.
func (s *Service) Apply(ctx context.Context, tx pgx.Tx, tenantID string, in authz.ChangeInput, d authz.ChangeDecision) authz.ChangeDecision {
	rows, err := tx.Query(ctx, `SELECT `+cols+` FROM change_policies WHERE tenant_id=$1 AND enabled ORDER BY name`, tenantID)
	if err != nil {
		return Hold(d, "rego", "custom policies could not be loaded: "+err.Error())
	}
	var ps []Policy
	for rows.Next() {
		p, err := scan(rows)
		if err != nil {
			rows.Close()
			return Hold(d, "rego", "custom policies could not be loaded: "+err.Error())
		}
		ps = append(ps, *p)
	}
	rows.Close()
	if err := rows.Err(); err != nil { // part of the policies would let through what the rest forbid
		return Hold(d, "rego", "custom policies could not be loaded: "+err.Error())
	}
	if len(ps) == 0 {
		return d
	}
	builtin := d.Effect
	d.Engine = "builtin+rego"
	for _, p := range ps {
		rule := fmt.Sprintf("rego:%s@v%d", p.Name, p.Version)
		c, err := Compile(ctx, p.Name, p.Module)
		var o Outcome
		if err == nil {
			o, err = c.Eval(ctx, in, builtin)
		}
		if err != nil {
			if p.Mode == ModeAudit {
				d.Reasons = append(d.Reasons, authz.Reason{Rule: rule, Effect: "info", Message: "audit-mode policy failed: " + err.Error()})
				continue
			}
			d = Hold(d, rule, "policy failed to evaluate, change held for admin approval: "+err.Error())
			continue
		}
		for _, m := range o.Info {
			d.Reasons = append(d.Reasons, authz.Reason{Rule: rule, Effect: "info", Message: m})
		}
		if p.Mode == ModeAudit {
			for _, m := range o.Deny {
				d.Reasons = append(d.Reasons, authz.Reason{Rule: rule, Effect: "info", Message: "audit mode, would deny: " + m})
			}
			for _, a := range o.Approval {
				d.Reasons = append(d.Reasons, authz.Reason{Rule: rule, Effect: "info", Message: "audit mode, would require approval: " + a.Message})
			}
			continue
		}
		for _, m := range o.Deny {
			d.Effect, d.RequiredRoles, d.MinApprovals = authz.EffectDeny, nil, 0
			d.Reasons = append(d.Reasons, authz.Reason{Rule: rule, Effect: authz.EffectDeny, Message: m})
		}
		for _, a := range o.Approval {
			d = escalate(d, a.Roles, max(a.MinApprovals, 1))
			d.Reasons = append(d.Reasons, authz.Reason{Rule: rule, Effect: authz.EffectRequireApproval, Message: a.Message})
		}
	}
	return d
}

// Hold requires the approval of an admin or owner.
func Hold(d authz.ChangeDecision, rule, msg string) authz.ChangeDecision {
	d = escalate(d, seniorRoles, 1)
	d.Reasons = append(d.Reasons, authz.Reason{Rule: rule, Effect: authz.EffectRequireApproval, Message: msg})
	return d
}

// escalate requires approval: roles narrow to their intersection with what is already
// required, and the approval count only grows.
func escalate(d authz.ChangeDecision, roles []string, n int) authz.ChangeDecision {
	if d.Effect == authz.EffectDeny {
		return d
	}
	if d.Effect != authz.EffectRequireApproval {
		d.Effect = authz.EffectRequireApproval
		d.RequiredRoles = []string{"approver", "admin", "owner"}
	}
	if len(roles) > 0 {
		var both []string
		for _, r := range d.RequiredRoles {
			for _, x := range roles {
				if r == x {
					both = append(both, r)
				}
			}
		}
		if len(both) == 0 {
			both = []string{"owner"}
		}
		d.RequiredRoles = both
	}
	if n > d.MinApprovals {
		d.MinApprovals = n
	}
	return d
}
