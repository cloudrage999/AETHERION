// Package envguard completes an environment's guardrails (CAP-ENV-011): a budget, a network
// policy and a workload identity, next to the owner, quotas, isolation tier and TTL that the
// environment module already enforces.
//
//   - Budget: an environment-scoped finops budget. Setting it refuses an enforcing budget that
//     the environment's own provisioning estimate already exceeds, an extension of an
//     environment whose enforcing budget is spent is refused, and spend alerts come from the
//     budget like any other. Spend counts actual cost records only, never estimates.
//   - Network policy: ingress and egress defaults with exceptions, rendered for one of the
//     environment's bound connections (nftables or Kubernetes) and applied as an ordinary change
//     request, so it is planned, approved, verified and evidenced like every other change.
//     Teardown removes it.
//   - Identity: a service account for the environment's workloads with one API token, stored
//     only in the secret store; callers see the reference, never the token. Teardown revokes it.
package envguard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/change"
	"github.com/aetherion/aetherion/internal/discovery"
	"github.com/aetherion/aetherion/internal/environment"
	"github.com/aetherion/aetherion/internal/events"
	"github.com/aetherion/aetherion/internal/finops"
	"github.com/aetherion/aetherion/internal/identity"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/secrets"
)

// Error is a typed failure with an HTTP-like status.
type Error struct {
	Code int
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

func bad(f string, a ...any) error      { return &Error{400, fmt.Sprintf(f, a...)} }
func conflict(f string, a ...any) error { return &Error{409, fmt.Sprintf(f, a...)} }

// IdentityRoles are the roles an environment identity may hold.
var IdentityRoles = []string{"viewer", "developer", "operator"}

// Service manages environment guardrails.
type Service struct {
	Environments *environment.Service
	Changes      *change.Service
	Discovery    *discovery.Service
	FinOps       *finops.Service
	Secrets      *secrets.Service
	Identity     *identity.Service
}

// Register hooks the service into environments (extension check, teardown) and changes
// (network policy outcome).
func (s *Service) Register() {
	s.Environments.OnSettled = append(s.Environments.OnSettled, s.onSettled)
	s.Environments.ExtendGuards = append(s.Environments.ExtendGuards, s.checkExtend)
	s.Changes.OnTerminal = append(s.Changes.OnTerminal, s.onChangeTerminal)
}

// Direction is the policy for one traffic direction: a default and exceptions to it.
type Direction struct {
	Default string `json:"default"` // allow | deny
	Rules   []Rule `json:"rules"`
}

// Rule is one exception to a direction's default: with default deny it allows the traffic,
// with default allow it drops it.
type Rule struct {
	Proto   string   `json:"proto"` // tcp | udp | any
	Ports   []int    `json:"ports,omitempty"`
	CIDRs   []string `json:"cidrs,omitempty"` // peers: sources for ingress, destinations for egress
	Comment string   `json:"comment,omitempty"`
}

// NetworkPolicy is an environment's desired network policy.
type NetworkPolicy struct {
	ConnectionID string           `json:"connection_id"`
	Namespace    string           `json:"namespace,omitempty"` // Kubernetes: where the policy applies
	Ingress      Direction        `json:"ingress"`
	Egress       Direction        `json:"egress"`
	Expect       []map[string]any `json:"expect,omitempty"` // nftables: reachability probes after the change
}

// Network is the stored policy with its rollout.
type Network struct {
	Policy   NetworkPolicy  `json:"policy"`
	Provider string         `json:"provider"`
	Rendered map[string]any `json:"rendered"`
	ChangeID *string        `json:"change_id,omitempty"`
	Status   string         `json:"status"`
}

// Identity is the environment's workload identity. The token itself is never returned.
type Identity struct {
	AccountID string     `json:"account_id"`
	TokenID   string     `json:"token_id"`
	SecretRef string     `json:"secret_ref"`
	Role      string     `json:"role"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
}

// Guardrails is the full picture for one environment.
type Guardrails struct {
	EnvironmentID string            `json:"environment_id"`
	Owner         string            `json:"owner"`
	Type          string            `json:"type"`
	ExpiresAt     *time.Time        `json:"expires_at,omitempty"`
	Bindings      map[string]string `json:"bindings"`
	Estimate      *float64          `json:"estimated_monthly,omitempty"`
	Currency      string            `json:"estimate_currency,omitempty"`
	Budget        *finops.Budget    `json:"budget,omitempty"`
	Network       *Network          `json:"network,omitempty"`
	Identity      *Identity         `json:"identity,omitempty"`
	UpdatedBy     string            `json:"updated_by,omitempty"`
	UpdatedAt     *time.Time        `json:"updated_at,omitempty"`
}

type row struct {
	budgetID                    *string
	network                     []byte
	connID, changeID, netStatus *string
	accountID, tokenID, secret  *string
	role                        *string
	identityExpires, revokedAt  *time.Time
	updatedBy                   string
	updatedAt                   time.Time
}

func load(ctx context.Context, tx pgx.Tx, envID string) (*row, error) {
	r := &row{}
	err := tx.QueryRow(ctx, `SELECT budget_id::text,network,network_connection_id::text,network_change_id::text,network_status,
		identity_account_id::text,identity_token_id::text,identity_secret_ref,identity_role,identity_expires_at,identity_revoked_at,updated_by,updated_at
		FROM env_guardrails WHERE environment_id=$1`, envID).Scan(&r.budgetID, &r.network, &r.connID, &r.changeID, &r.netStatus,
		&r.accountID, &r.tokenID, &r.secret, &r.role, &r.identityExpires, &r.revokedAt, &r.updatedBy, &r.updatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return r, err
}

func ensure(ctx context.Context, tx pgx.Tx, tenantID, cellID, envID, actor string) error {
	_, err := tx.Exec(ctx, `INSERT INTO env_guardrails(environment_id,tenant_id,cell_id,updated_by) VALUES ($1,$2,$3,$4)
		ON CONFLICT (environment_id) DO UPDATE SET updated_by=EXCLUDED.updated_by, updated_at=now()`, envID, tenantID, cellID, actor)
	return err
}

// Get returns an environment's guardrails.
func (s *Service) Get(ctx context.Context, tx pgx.Tx, envID string) (*Guardrails, error) {
	e, err := s.Environments.Get(ctx, tx, envID)
	if err != nil {
		return nil, err
	}
	g := &Guardrails{EnvironmentID: e.ID, Owner: e.Owner, Type: e.Type, ExpiresAt: e.ExpiresAt, Bindings: e.Bindings,
		Estimate: e.EstimatedMonthly, Currency: e.EstimateCurrency}
	r, err := load(ctx, tx, envID)
	if err != nil || r == nil {
		return g, err
	}
	g.UpdatedBy, g.UpdatedAt = r.updatedBy, &r.updatedAt
	if r.budgetID != nil {
		if b, err := s.FinOps.GetBudget(ctx, tx, *r.budgetID, time.Now()); err == nil {
			g.Budget = b
		} else if !errors.Is(err, db.ErrNotFound) {
			return nil, err
		}
	}
	if r.network != nil {
		n := &Network{ChangeID: r.changeID}
		if err := json.Unmarshal(r.network, n); err != nil {
			return nil, err
		}
		if r.netStatus != nil {
			n.Status = *r.netStatus
		}
		g.Network = n
	}
	if r.accountID != nil {
		g.Identity = &Identity{AccountID: *r.accountID, TokenID: deref(r.tokenID), SecretRef: deref(r.secret), Role: deref(r.role),
			ExpiresAt: r.identityExpires, RevokedAt: r.revokedAt}
	}
	return g, nil
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func live(e *environment.Environment) error {
	switch e.Status {
	case environment.StatusTornDown, environment.StatusTearingDown, environment.StatusTeardownFailed:
		return conflict("environment is %s", e.Status)
	}
	return nil
}

// BudgetInput is an environment budget.
type BudgetInput struct {
	Amount     float64 `json:"amount"`
	Currency   string  `json:"currency"`
	Period     string  `json:"period,omitempty"`
	Thresholds []int32 `json:"thresholds,omitempty"`
	Enforce    bool    `json:"enforce"`
}

// SetBudget creates or updates the environment's budget. An enforcing budget below the
// environment's own provisioning estimate (same currency) is refused: it would be exceeded
// by design.
func (s *Service) SetBudget(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, userID, envID string, in BudgetInput) (*Guardrails, error) {
	e, err := s.Environments.Get(ctx, tx, envID)
	if err != nil {
		return nil, err
	}
	if err := live(e); err != nil {
		return nil, err
	}
	if in.Period == "" {
		in.Period = "monthly"
	}
	if in.Enforce && e.EstimatedMonthly != nil && e.EstimateCurrency == in.Currency && *e.EstimatedMonthly > in.Amount {
		return nil, conflict("the environment's provisioning estimate (%.2f %s per month) already exceeds the budget of %.2f", *e.EstimatedMonthly, in.Currency, in.Amount)
	}
	bi := finops.BudgetInput{Name: "env " + e.Name, ScopeKind: "environment", ScopeID: e.ID, Amount: in.Amount, Currency: in.Currency,
		Period: in.Period, Thresholds: in.Thresholds, Enforce: in.Enforce}
	r, err := load(ctx, tx, envID)
	if err != nil {
		return nil, err
	}
	if err := ensure(ctx, tx, tenantID, cellID, envID, actor); err != nil {
		return nil, err
	}
	var b *finops.Budget
	if r != nil && r.budgetID != nil {
		b, err = s.FinOps.UpdateBudget(ctx, tx, *r.budgetID, bi)
	} else {
		b, err = s.FinOps.CreateBudget(ctx, tx, tenantID, cellID, actor, userID, bi)
	}
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE env_guardrails SET budget_id=$2 WHERE environment_id=$1`, envID, b.ID); err != nil {
		return nil, err
	}
	if _, err := events.Publish(ctx, tx, tenantID, cellID, "environment.guardrail_changed", envID, "",
		map[string]any{"environment_id": envID, "guardrail": "budget", "amount": in.Amount, "currency": in.Currency, "enforce": in.Enforce, "actor": actor}); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, envID)
}

// checkExtend refuses extending an environment whose enforcing budget is spent.
func (s *Service) checkExtend(ctx context.Context, tx pgx.Tx, envID string) error {
	r, err := load(ctx, tx, envID)
	if err != nil || r == nil || r.budgetID == nil {
		return err
	}
	b, err := s.FinOps.GetBudget(ctx, tx, *r.budgetID, time.Now())
	if errors.Is(err, db.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if b.Enforce && b.ArchivedAt == nil && b.Spent >= b.Amount {
		return conflict("environment budget %q is spent (%.2f of %.2f %s this period): raise the budget before extending", b.Name, b.Spent, b.Amount, b.Currency)
	}
	return nil
}

// ---- network policy ----

func validDirection(d *Direction, what string) error {
	if d.Default == "" {
		d.Default = "allow"
	}
	if d.Default != "allow" && d.Default != "deny" {
		return bad("%s.default must be allow or deny", what)
	}
	if len(d.Rules) > 64 {
		return bad("%s: at most 64 rules", what)
	}
	for i := range d.Rules {
		r := &d.Rules[i]
		if r.Proto == "" {
			r.Proto = "tcp"
		}
		if !slices.Contains([]string{"tcp", "udp", "any"}, r.Proto) {
			return bad("%s rule %d: proto must be tcp, udp or any", what, i+1)
		}
		if r.Proto == "any" && len(r.Ports) > 0 {
			return bad("%s rule %d: ports need tcp or udp", what, i+1)
		}
		for _, p := range r.Ports {
			if p < 1 || p > 65535 {
				return bad("%s rule %d: port %d out of range", what, i+1, p)
			}
		}
		for _, c := range r.CIDRs {
			if _, err := netip.ParsePrefix(c); err != nil {
				return bad("%s rule %d: %q is not a CIDR", what, i+1, c)
			}
		}
		if len(r.Comment) > 60 {
			return bad("%s rule %d: comment max 60 characters", what, i+1)
		}
	}
	return nil
}

func ports(r Rule) []any {
	out := make([]any, len(r.Ports))
	for i, p := range r.Ports {
		out[i] = p
	}
	return out
}

func cidrs(r Rule) []any {
	out := make([]any, len(r.CIDRs))
	for i, c := range r.CIDRs {
		out[i] = c
	}
	return out
}

// renderNFT turns the policy into nftables input and output chains: exceptions to a deny
// default accept, exceptions to an allow default drop.
func renderNFT(p NetworkPolicy, envName string) map[string]any {
	chain := func(d Direction, peer string) map[string]any {
		policy, action := "accept", "drop"
		if d.Default == "deny" {
			policy, action = "drop", "accept"
		}
		rules := []any{}
		for i, r := range d.Rules {
			m := map[string]any{"proto": r.Proto, "action": action}
			if len(r.Ports) > 0 {
				m["ports"] = ports(r)
			}
			if len(r.CIDRs) > 0 {
				m[peer] = cidrs(r)
			}
			c := r.Comment
			if c == "" {
				c = fmt.Sprintf("env %s rule %d", envName, i+1)
			}
			m["comment"] = c
			rules = append(rules, m)
		}
		return map[string]any{"policy": policy, "rules": rules}
	}
	return map[string]any{"input": chain(p.Ingress, "sources"), "output": chain(p.Egress, "destinations")}
}

// renderK8s turns the policy into a NetworkPolicy for every pod in the namespace. Kubernetes
// policies can only allow, so exceptions need a deny default.
func renderK8s(p NetworkPolicy, envName string) (map[string]any, error) {
	if p.Namespace == "" {
		return nil, bad("namespace is required for a Kubernetes connection")
	}
	spec := map[string]any{"podSelector": map[string]any{}, "policyTypes": []any{"Ingress", "Egress"}}
	dir := func(d Direction, what, peerKey string) ([]any, error) {
		if d.Default == "allow" {
			if len(d.Rules) > 0 {
				return nil, bad("%s: Kubernetes network policies can only allow traffic; use default deny with exceptions", what)
			}
			return []any{map[string]any{}}, nil
		}
		out := []any{}
		for _, r := range d.Rules {
			m := map[string]any{}
			if len(r.CIDRs) > 0 {
				peers := []any{}
				for _, c := range r.CIDRs {
					peers = append(peers, map[string]any{"ipBlock": map[string]any{"cidr": c}})
				}
				m[peerKey] = peers
			}
			if r.Proto != "any" {
				ps := []any{}
				for _, port := range r.Ports {
					ps = append(ps, map[string]any{"protocol": strings.ToUpper(r.Proto), "port": port})
				}
				if len(ps) == 0 {
					ps = append(ps, map[string]any{"protocol": strings.ToUpper(r.Proto)})
				}
				m["ports"] = ps
			}
			out = append(out, m)
		}
		return out, nil
	}
	in, err := dir(p.Ingress, "ingress", "from")
	if err != nil {
		return nil, err
	}
	eg, err := dir(p.Egress, "egress", "to")
	if err != nil {
		return nil, err
	}
	spec["ingress"], spec["egress"] = in, eg
	return map[string]any{"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
		"metadata": map[string]any{"name": "aeth-env-" + envName, "namespace": p.Namespace,
			"labels": map[string]any{"app.kubernetes.io/managed-by": "aetherion", "aetherion.io/environment": envName}},
		"spec": spec}, nil
}

func (s *Service) launch(ctx context.Context, tx pgx.Tx, tenantID, cellID, userID, actor, corrID string, e *environment.Environment, connID, op, title string, params map[string]any) (*change.Change, error) {
	req := change.Request{ConnectionID: connID, Operation: op, Params: params, Environment: e.Type, Title: title,
		Origin: "environment_guardrail", EnvironmentID: e.ID}
	if e.ProjectID != nil {
		req.ProjectID = *e.ProjectID
	}
	c, _, err := s.Changes.Create(ctx, tx, tenantID, cellID, userID, actor, req, corrID)
	return c, err
}

// SetNetwork validates the policy, renders it for the bound connection and requests the
// change. The connection must be one of the environment's bindings.
func (s *Service) SetNetwork(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, userID, corrID, envID string, p NetworkPolicy) (*Guardrails, error) {
	e, err := s.Environments.Get(ctx, tx, envID)
	if err != nil {
		return nil, err
	}
	if err := live(e); err != nil {
		return nil, err
	}
	bound := false
	for _, id := range e.Bindings {
		bound = bound || id == p.ConnectionID
	}
	if !bound {
		return nil, bad("connection_id must be one of the environment's bindings")
	}
	if err := validDirection(&p.Ingress, "ingress"); err != nil {
		return nil, err
	}
	if err := validDirection(&p.Egress, "egress"); err != nil {
		return nil, err
	}
	if len(p.Expect) > 16 {
		return nil, bad("at most 16 probes")
	}
	conn, err := s.Discovery.Get(ctx, tx, p.ConnectionID)
	if err != nil {
		return nil, err
	}
	r, err := load(ctx, tx, envID)
	if err != nil {
		return nil, err
	}
	if r != nil && r.netStatus != nil && *r.netStatus == "pending" {
		return nil, conflict("the previous network policy change is still in progress")
	}
	if r != nil && r.connID != nil && *r.connID != p.ConnectionID && r.netStatus != nil && *r.netStatus == "applied" {
		return nil, conflict("the policy is applied on another connection: remove it first")
	}
	var op string
	var rendered, params map[string]any
	switch conn.Provider {
	case "nftables":
		op = "nftables.apply_policy"
		rendered = renderNFT(p, e.Name)
		params = map[string]any{"policy": rendered}
		if len(p.Expect) > 0 {
			ex := make([]any, len(p.Expect))
			for i, x := range p.Expect {
				ex[i] = x
			}
			params["expect"] = ex
		}
	case "kubernetes":
		if len(p.Expect) > 0 {
			return nil, bad("probes are only supported for nftables connections")
		}
		op = "kubernetes.apply"
		if rendered, err = renderK8s(p, e.Name); err != nil {
			return nil, err
		}
		b, _ := json.Marshal(rendered)
		params = map[string]any{"manifest": string(b), "namespace": p.Namespace}
	default:
		return nil, bad("network policies are rendered for nftables and Kubernetes connections, not %s", conn.Provider)
	}
	c, err := s.launch(ctx, tx, tenantID, cellID, userID, actor, corrID, e, p.ConnectionID, op, "env "+e.Name+": network policy", params)
	if err != nil {
		return nil, err
	}
	stored, _ := json.Marshal(Network{Policy: p, Provider: conn.Provider, Rendered: rendered})
	if err := ensure(ctx, tx, tenantID, cellID, envID, actor); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE env_guardrails SET network=$2, network_connection_id=$3, network_change_id=$4, network_status='pending' WHERE environment_id=$1`,
		envID, stored, p.ConnectionID, c.ID); err != nil {
		return nil, err
	}
	if _, err := events.Publish(ctx, tx, tenantID, cellID, "environment.guardrail_changed", envID, "",
		map[string]any{"environment_id": envID, "guardrail": "network", "change_id": c.ID, "provider": conn.Provider, "actor": actor}); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, envID)
}

// RemoveNetwork requests removal of the applied policy.
func (s *Service) RemoveNetwork(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, userID, corrID, envID string) (*Guardrails, error) {
	e, err := s.Environments.Get(ctx, tx, envID)
	if err != nil {
		return nil, err
	}
	if err := s.removeNetwork(ctx, tx, tenantID, cellID, userID, actor, corrID, e); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, envID)
}

func (s *Service) removeNetwork(ctx context.Context, tx pgx.Tx, tenantID, cellID, userID, actor, corrID string, e *environment.Environment) error {
	r, err := load(ctx, tx, e.ID)
	if err != nil {
		return err
	}
	if r == nil || r.network == nil || r.netStatus == nil || (*r.netStatus != "applied" && *r.netStatus != "failed" && *r.netStatus != "remove_failed") {
		return conflict("no network policy to remove")
	}
	var n Network
	if err := json.Unmarshal(r.network, &n); err != nil {
		return err
	}
	var op string
	params := map[string]any{}
	switch n.Provider {
	case "nftables":
		op = "nftables.remove_policy"
	case "kubernetes":
		op = "kubernetes.delete"
		params = map[string]any{"kind": "NetworkPolicy", "namespace": n.Policy.Namespace, "name": "aeth-env-" + e.Name}
	default:
		return conflict("unknown provider %s", n.Provider)
	}
	c, err := s.launch(ctx, tx, tenantID, cellID, userID, actor, corrID, e, *r.connID, op, "env "+e.Name+": remove network policy", params)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE env_guardrails SET network_change_id=$2, network_status='removing', updated_by=$3, updated_at=now() WHERE environment_id=$1`, e.ID, c.ID, actor)
	return err
}

// onChangeTerminal records the outcome of a network policy change.
func (s *Service) onChangeTerminal(ctx context.Context, tx pgx.Tx, tenantID, cellID, changeID, status string) error {
	var envID, st string
	err := tx.QueryRow(ctx, `SELECT environment_id::text, network_status FROM env_guardrails WHERE network_change_id=$1`, changeID).Scan(&envID, &st)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	next := map[bool]map[string]string{true: {"pending": "applied", "removing": "removed"}, false: {"pending": "failed", "removing": "remove_failed"}}[status == change.StatusSucceeded][st]
	if next == "" {
		return nil
	}
	if _, err := tx.Exec(ctx, `UPDATE env_guardrails SET network_status=$2 WHERE environment_id=$1`, envID, next); err != nil {
		return err
	}
	_, err = events.Publish(ctx, tx, tenantID, cellID, "environment.guardrail_changed", envID, "",
		map[string]any{"environment_id": envID, "guardrail": "network", "change_id": changeID, "status": next})
	return err
}

// ---- identity ----

// IdentityName is the service account name for an environment.
func IdentityName(envName string) string {
	n := "env-" + envName
	if len(n) > 41 {
		n = n[:41]
	}
	return strings.TrimRight(n, "-")
}

// CheckIdentity validates an identity request before the account is created.
func (s *Service) CheckIdentity(ctx context.Context, tx pgx.Tx, envID, role string, ttlDays, maxDays int) (*environment.Environment, error) {
	e, err := s.Environments.Get(ctx, tx, envID)
	if err != nil {
		return nil, err
	}
	if err := live(e); err != nil {
		return nil, err
	}
	if !slices.Contains(IdentityRoles, role) {
		return nil, bad("role must be one of %s", strings.Join(IdentityRoles, ", "))
	}
	if ttlDays < 1 || ttlDays > maxDays {
		return nil, bad("ttl_days must be 1-%d", maxDays)
	}
	r, err := load(ctx, tx, envID)
	if err != nil {
		return nil, err
	}
	if r != nil && r.accountID != nil && r.revokedAt == nil {
		return nil, conflict("the environment already has an identity: revoke it first")
	}
	return e, nil
}

// AttachIdentity issues the account's token, stores it in the secret store and records the
// identity. The account was created (in a system transaction) by the caller.
func (s *Service) AttachIdentity(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, userID string, e *environment.Environment, accountID, role string, ttl time.Duration) (*Guardrails, error) {
	scopes := []string{"read"}
	if role != "viewer" {
		scopes = []string{"*"} // bounded by the account's role
	}
	plain, tok, err := s.Identity.CreateServiceToken(ctx, tx, tenantID, cellID, accountID, userID, "environment "+e.Name, scopes, ttl)
	if err != nil {
		return nil, err
	}
	ref, err := s.Secrets.Put(ctx, tx, tenantID, cellID, "env-"+e.ID+"-identity", plain)
	if err != nil {
		return nil, err
	}
	if err := ensure(ctx, tx, tenantID, cellID, e.ID, actor); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE env_guardrails SET identity_account_id=$2, identity_token_id=$3, identity_secret_ref=$4, identity_role=$5,
		identity_expires_at=$6, identity_revoked_at=NULL WHERE environment_id=$1`, e.ID, accountID, tok.ID, ref, role, tok.ExpiresAt); err != nil {
		return nil, err
	}
	if _, err := events.Publish(ctx, tx, tenantID, cellID, "environment.guardrail_changed", e.ID, "",
		map[string]any{"environment_id": e.ID, "guardrail": "identity", "account_id": accountID, "role": role, "secret_ref": ref, "actor": actor}); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, e.ID)
}

// RevokeIdentity revokes the token and deletes the stored copy. It returns the account so the
// caller can remove its membership.
func (s *Service) RevokeIdentity(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, envID string) (string, error) {
	r, err := load(ctx, tx, envID)
	if err != nil {
		return "", err
	}
	if r == nil || r.accountID == nil || r.revokedAt != nil {
		return "", conflict("the environment has no active identity")
	}
	if err := s.revoke(ctx, tx, tenantID, cellID, actor, envID, r); err != nil {
		return "", err
	}
	return *r.accountID, nil
}

func (s *Service) revoke(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, envID string, r *row) error {
	if _, err := tx.Exec(ctx, `UPDATE api_tokens SET revoked_at=now() WHERE id=$1 AND revoked_at IS NULL`, r.tokenID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM secrets WHERE tenant_id=$1 AND name=$2`, tenantID, "env-"+envID+"-identity"); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE env_guardrails SET identity_revoked_at=now(), updated_by=$2, updated_at=now() WHERE environment_id=$1`, envID, actor); err != nil {
		return err
	}
	_, err := events.Publish(ctx, tx, tenantID, cellID, "environment.guardrail_changed", envID, "",
		map[string]any{"environment_id": envID, "guardrail": "identity", "revoked": true, "actor": actor})
	return err
}

// onSettled cleans up when an environment is torn down: the identity is revoked, the network
// policy removal is requested and the budget is archived.
func (s *Service) onSettled(ctx context.Context, tx pgx.Tx, tenantID, cellID, envID, to string) error {
	if to != environment.StatusTornDown {
		return nil
	}
	r, err := load(ctx, tx, envID)
	if err != nil || r == nil {
		return err
	}
	const actor = "system:environment-guardrails"
	if r.accountID != nil && r.revokedAt == nil {
		if err := s.revoke(ctx, tx, tenantID, cellID, actor, envID, r); err != nil {
			return err
		}
	}
	if r.netStatus != nil && (*r.netStatus == "applied" || *r.netStatus == "failed") {
		e, err := s.Environments.Get(ctx, tx, envID)
		if err != nil {
			return err
		}
		var by string
		if err := tx.QueryRow(ctx, `SELECT requested_by::text FROM change_requests WHERE id=$1`, r.changeID).Scan(&by); err != nil {
			return err
		}
		if err := s.removeNetwork(ctx, tx, tenantID, cellID, by, actor, "environment:"+envID, e); err != nil {
			return err
		}
	}
	if r.budgetID != nil {
		if err := s.FinOps.ArchiveBudget(ctx, tx, *r.budgetID); err != nil && !errors.Is(err, db.ErrNotFound) {
			return err
		}
	}
	return nil
}
