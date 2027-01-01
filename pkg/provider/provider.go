// Package provider defines the AETHERION provider contract (ADR-0010).
//
// A provider connects AETHERION to one kind of external system. It declares exactly what it
// supports (and what it does not) in Describe, and implements discovery, planning, apply and
// independent verification. Providers run only in the execution plane (aeth-worker, edge agent
// or an out-of-process plugin); the control plane only reads Describe and ValidateConfig.
package provider

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/aetherion/aetherion/pkg/provider/netguard"
	"slices"
	"strconv"
	"strings"
	"time"
)

// ContractVersion is bumped on breaking changes to this package.
const ContractVersion = "1.0"

// Support levels for a capability.
type Support string

const (
	Supported           Support = "supported"
	SupportedWithLimits Support = "supported_with_limits"
	Unsupported         Support = "unsupported"
)

// ParamSpec describes a config field or operation parameter.
type ParamSpec struct {
	Name        string   `json:"name"`
	Type        string   `json:"type"` // string | int | bool | string_list | secret
	Required    bool     `json:"required"`
	Description string   `json:"description"`
	Default     any      `json:"default,omitempty"`
	Enum        []string `json:"enum,omitempty"`
}

// OperationSpec declares one change operation.
type OperationSpec struct {
	Name        string       `json:"name"`
	Title       string       `json:"title"`
	Description string       `json:"description"`
	Support     Support      `json:"support"`
	Destructive bool         `json:"destructive"`
	BaseRisk    string       `json:"base_risk"` // low | medium | high | critical
	Idempotent  bool         `json:"idempotent"`
	PlanExact   bool         `json:"plan_exact"`
	Rollback    string       `json:"rollback"`       // how (or whether) the change can be undone
	Undo        []Undo       `json:"undo,omitempty"` // ways to undo it with one click, in order of preference
	Params      []ParamSpec  `json:"params"`
	Limitations []string     `json:"limitations,omitempty"`
	Deprecated  *Deprecation `json:"deprecated,omitempty"`
}

// Deprecation marks a provider or operation that is being retired (CAP-PRV-010). The host
// keeps it working until RemovedIn, warns on every plan that uses it, and lists it as
// deprecated; see docs/providers/LIFECYCLE.md.
type Deprecation struct {
	Since       string `json:"since"`                 // provider version that deprecated it
	RemovedIn   string `json:"removed_in,omitempty"`  // provider version that will remove it
	Replacement string `json:"replacement,omitempty"` // operation or provider to use instead
	Note        string `json:"note"`
}

// DeprecationWarnings returns the plan warnings for using op of a provider declared as c.
func DeprecationWarnings(c Capabilities, op OperationSpec) []string {
	var out []string
	add := func(what string, d *Deprecation) {
		w := what + " is deprecated since " + d.Since
		if d.RemovedIn != "" {
			w += " and will be removed in " + d.RemovedIn
		}
		if d.Replacement != "" {
			w += "; use " + d.Replacement + " instead"
		}
		out = append(out, w+": "+d.Note)
	}
	if c.Deprecated != nil {
		add("provider "+c.Name, c.Deprecated)
	}
	if op.Deprecated != nil {
		add("operation "+op.Name, op.Deprecated)
	}
	return out
}

// Compatible reports whether a provider built for contract version v can be hosted: the
// major version must match and the minor version must not be newer than the host's.
func Compatible(v string) error {
	hm, hn, _ := strings.Cut(ContractVersion, ".")
	m, n, ok := strings.Cut(v, ".")
	if !ok || m != hm {
		return fmt.Errorf("provider contract %q is incompatible with host contract %s (major versions differ)", v, ContractVersion)
	}
	pn, err1 := strconv.Atoi(n)
	hostN, err2 := strconv.Atoi(hn)
	if err1 != nil || err2 != nil || pn > hostN {
		return fmt.Errorf("provider contract %q is newer than host contract %s", v, ContractVersion)
	}
	return nil
}

// Capabilities is the honest capability declaration of a provider.
type Capabilities struct {
	Name            string          `json:"name"`
	DisplayName     string          `json:"display_name"`
	Category        string          `json:"category"`
	Version         string          `json:"version"`
	ContractVersion string          `json:"contract_version"`
	Publisher       string          `json:"publisher"`
	License         string          `json:"license"`
	Simulated       bool            `json:"simulated"`
	TestedVersions  []string        `json:"tested_versions"`
	Discover        Support         `json:"discover"`
	Operations      []OperationSpec `json:"operations"`
	Config          []ParamSpec     `json:"config"`
	SecretHint      string          `json:"secret_hint"`
	Limitations     []string        `json:"limitations"`
	CatalogIDs      []string        `json:"catalog_ids"`
	Backup          *BackupSupport  `json:"backup,omitempty"`
	Deprecated      *Deprecation    `json:"deprecated,omitempty"`
}

// Operation finds an operation declaration.
func (c Capabilities) Operation(name string) (OperationSpec, bool) {
	for _, o := range c.Operations {
		if o.Name == name {
			return o, true
		}
	}
	return OperationSpec{}, false
}

// Connection is what a provider receives to talk to a target.
type Connection struct {
	ID     string         `json:"id"`
	Config map[string]any `json:"config"`
	Secret string         `json:"-"` // resolved by the credential broker for this job only
}

// EntityObservation is one observed resource.
type EntityObservation struct {
	Type           string         `json:"type"`
	Name           string         `json:"name"`
	ProviderRef    string         `json:"provider_ref"`
	Attrs          map[string]any `json:"attrs,omitempty"`
	ObservedState  map[string]any `json:"observed_state,omitempty"`
	Classification string         `json:"classification,omitempty"`
}

// Discovery methods for relationships (ADR-0012).
const (
	MethodDeclared        = "declared"
	MethodObservedConfig  = "observed_config"
	MethodObservedRuntime = "observed_runtime"
	MethodInferred        = "inferred"
)

// RelationshipObservation is one observed edge, by provider references.
type RelationshipObservation struct {
	SrcRef     string  `json:"src_ref"`
	DstRef     string  `json:"dst_ref"`
	Type       string  `json:"type"` // contains | depends_on | hosts | ...
	Method     string  `json:"method"`
	Confidence float64 `json:"confidence"`
}

// Observation is the result of a discovery run.
type Observation struct {
	ObservedAt    time.Time                 `json:"observed_at"`
	Entities      []EntityObservation       `json:"entities"`
	Relationships []RelationshipObservation `json:"relationships"`
	Coverage      map[string]any            `json:"coverage"` // what was and was not inspected
	Warnings      []string                  `json:"warnings,omitempty"`
	// Unread names parts of the target this run could not read or cut short. What is known about
	// them stays as it was: not being able to look is no evidence that something is gone.
	Unread []Scope `json:"unread,omitempty"`
}

// Scope selects entities by type, by the start of their provider reference, or both. With
// Relationship set it selects relationships of that type instead.
type Scope struct {
	Type         string `json:"type,omitempty"`
	Under        string `json:"under,omitempty"`
	Relationship string `json:"relationship,omitempty"`
}

// Covers reports whether the scope includes an entity.
func (s Scope) Covers(typ, ref string) bool {
	return s.Relationship == "" && (s.Type != "" || s.Under != "") && (s.Type == "" || s.Type == typ) && strings.HasPrefix(ref, s.Under)
}

// NotRead records a warning together with what could not be read because of it.
func (o *Observation) NotRead(warning string, scopes ...Scope) {
	if warning != "" {
		o.Warnings = append(o.Warnings, warning)
	}
	o.Unread = append(o.Unread, scopes...)
}

// ChangeRequest asks for a plan/apply/verify of one operation.
type ChangeRequest struct {
	Operation string         `json:"operation"`
	Params    map[string]any `json:"params"`
}

// PlannedChange is one resource-level effect of a plan.
type PlannedChange struct {
	Action      string `json:"action"` // create | delete | update | noop
	Type        string `json:"type"`
	ProviderRef string `json:"provider_ref"`
	Detail      string `json:"detail,omitempty"`
}

// Plan is a dry run.
type Plan struct {
	Exact      bool            `json:"exact"`
	Noop       bool            `json:"noop"`
	TargetRef  string          `json:"target_ref"`
	Statements []string        `json:"statements"`
	Changes    []PlannedChange `json:"changes"`
	Warnings   []string        `json:"warnings,omitempty"`
	Facts      map[string]any  `json:"facts,omitempty"`
}

// Digest identifies what the plan would do: the target, the statements and the resource changes.
// Warnings and facts are left out, because they may carry values that move on their own. Two
// plans of the same request against the same state must have the same digest, so a provider must
// not put times, random names or other volatile values in Statements or Changes. The order of
// changes and statements does not matter to the digest, so map iteration is harmless.
func (p Plan) Digest() string {
	c := slices.Clone(p.Changes)
	slices.SortFunc(c, func(a, b PlannedChange) int {
		return cmp.Or(cmp.Compare(a.ProviderRef, b.ProviderRef), cmp.Compare(a.Type, b.Type), cmp.Compare(a.Action, b.Action), cmp.Compare(a.Detail, b.Detail))
	})
	st := slices.Clone(p.Statements)
	slices.Sort(st)
	// Length-prefixed by JSON, so no two different plans can serialize alike.
	b, _ := json.Marshal([]any{p.Exact, p.Noop, p.TargetRef, append([]string{}, st...), append([]PlannedChange{}, c...)})
	h := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(h[:])
}

// ApplyResult reports what the provider did. It is never treated as proof of success.
type ApplyResult struct {
	Applied bool     `json:"applied"`
	Output  []string `json:"output"`
}

// Verification outcomes.
const (
	Verified     = "verified"
	VerifyFailed = "failed"
	Inconclusive = "inconclusive"
	// PartiallyApplied: the desired configuration is in place but the target has not
	// converged (for example a rollout that is not ready), or only part of the change landed.
	PartiallyApplied = "partially_applied"
)

// Check is one independent verification check.
type Check struct {
	Name   string `json:"name"`
	Passed bool   `json:"passed"`
	Detail string `json:"detail"`
}

// VerifyResult is the independent verification result.
type VerifyResult struct {
	Outcome string  `json:"outcome"`
	Checks  []Check `json:"checks"`
	// Facts are observed values (for example a WAL position) that later
	// steps of a workflow may consume. They never contain secrets.
	Facts map[string]any `json:"facts,omitempty"`
}

// Provider is the contract every provider implements.
type Provider interface {
	Describe() Capabilities
	ValidateConfig(cfg map[string]any) error
	Health(ctx context.Context, c Connection) error
	Discover(ctx context.Context, c Connection) (*Observation, error)
	Plan(ctx context.Context, c Connection, r ChangeRequest) (*Plan, error)
	Apply(ctx context.Context, c Connection, r ChangeRequest) (*ApplyResult, error)
	Verify(ctx context.Context, c Connection, r ChangeRequest) (*VerifyResult, error)
}

// Error classes for provider failures.
const (
	ClassTransient = "transient"
	ClassPermanent = "permanent"
	ClassBusiness  = "business"
)

// Normalized error codes (CAP-PRV-009): providers map their native errors onto these so
// retry, circuit-breaking and user messages behave the same for every provider.
const (
	CodeAuth        = "auth_failed"
	CodeNotFound    = "not_found"
	CodeConflict    = "conflict"
	CodeRateLimited = "rate_limited"
	CodeUnavailable = "unavailable"
	CodeTimeout     = "timeout"
	CodeInvalid     = "invalid"
	CodeInternal    = "internal"
	// CodeEgressDenied: the worker egress policy refused the destination (CAP-SEC-018).
	CodeEgressDenied = "egress_denied"
)

// Error is a classified provider error.
type Error struct {
	Class      string
	Code       string // normalized code; empty means derive from Class
	Msg        string
	Err        error
	RetryAfter time.Duration // minimum delay before a retry (rate limits)
}

func (e *Error) Error() string {
	if e.Err != nil {
		return e.Msg + ": " + e.Err.Error()
	}
	return e.Msg
}
func (e *Error) Unwrap() error { return e.Err }

// Transient wraps a retryable error.
func Transient(msg string, err error) error { return &Error{Class: ClassTransient, Msg: msg, Err: err} }

// Permanent wraps a non-retryable error.
func Permanent(msg string, err error) error { return &Error{Class: ClassPermanent, Msg: msg, Err: err} }

// Business wraps a domain-negative outcome (e.g. precondition not met).
func Business(format string, a ...any) error {
	return &Error{Class: ClassBusiness, Msg: fmt.Sprintf(format, a...)}
}

// RateLimited wraps a throttling error; the retry waits at least after.
func RateLimited(msg string, after time.Duration, err error) error {
	return &Error{Class: ClassTransient, Code: CodeRateLimited, Msg: msg, Err: err, RetryAfter: after}
}

// Settling is what a verifier returns when the target is still on its way: an instance that starts, a
// snapshot that is being written. The check is repeated later, and if the target never settles
// the outcome is inconclusive. A VerifyFailed would say that the change went wrong.
func Settling(detail string) error {
	return &Error{Class: ClassTransient, Msg: detail + "; not settled yet", RetryAfter: 30 * time.Second}
}

// WithCode sets the normalized code of a classified error.
func WithCode(err error, code string) error {
	var e *Error
	if errors.As(err, &e) {
		c := *e
		c.Code = code
		return &c
	}
	return &Error{Class: ClassPermanent, Code: code, Msg: err.Error(), Err: err}
}

// Normalize returns the classified view of any error: deadline and cancellation are
// transient timeouts, unclassified errors are permanent internal errors.
func Normalize(err error) Error {
	// A destination refused by the egress policy is never retried, whatever the provider
	// made of the dial error.
	var refused *netguard.Refused
	if errors.As(err, &refused) {
		return Error{Class: ClassPermanent, Code: CodeEgressDenied, Msg: refused.Error(), Err: err}
	}
	var e *Error
	if errors.As(err, &e) {
		n := *e
		if n.Code == "" {
			n.Code = map[string]string{ClassTransient: CodeUnavailable, ClassBusiness: CodeConflict}[n.Class]
			if n.Code == "" {
				n.Code = CodeInternal
			}
		}
		return n
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return Error{Class: ClassTransient, Code: CodeTimeout, Msg: "timed out", Err: err}
	}
	return Error{Class: ClassPermanent, Code: CodeInternal, Msg: err.Error(), Err: err}
}

// ClassOf returns the class of err (permanent if unclassified).
func ClassOf(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Class
	}
	return ClassPermanent
}

// StringParam reads a string parameter.
func StringParam(p map[string]any, k string) string {
	if v, ok := p[k].(string); ok {
		return v
	}
	return ""
}

// BoolParam reads a bool parameter.
func BoolParam(p map[string]any, k string, def bool) bool {
	if v, ok := p[k].(bool); ok {
		return v
	}
	return def
}

// IntParam reads an int parameter (JSON numbers decode as float64).
func IntParam(p map[string]any, k string, def int) int {
	switch v := p[k].(type) {
	case float64:
		return int(v)
	case int:
		return v
	}
	return def
}

// StringListParam reads a list of strings.
func StringListParam(p map[string]any, k string) []string {
	switch v := p[k].(type) {
	case []string:
		return v
	case []any:
		out := make([]string, 0, len(v))
		for _, x := range v {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}
