// Package environment installs signed blueprints as environments (CAP-ENV-010..012,
// CAP-RPF-008). Every resource apply and teardown is an ordinary change request, so policy,
// approvals, independent verification and evidence apply to environments exactly as they do to
// hand-written changes. Progress is driven by change.Service terminal hooks inside the same
// transaction, so an environment can never disagree with the changes that built it.
package environment

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/blueprint"
	"github.com/aetherion/aetherion/internal/change"
	"github.com/aetherion/aetherion/internal/discovery"
	"github.com/aetherion/aetherion/internal/events"
	"github.com/aetherion/aetherion/internal/evidence"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/internal/providers"
)

// Environment statuses.
const (
	StatusProvisioning   = "provisioning"
	StatusReady          = "ready"
	StatusFailed         = "failed"
	StatusUpgrading      = "upgrading"
	StatusTearingDown    = "tearing_down"
	StatusTornDown       = "torn_down"
	StatusTeardownFailed = "teardown_failed"
)

// Resource statuses.
const (
	ResPending        = "pending"
	ResApplying       = "applying"
	ResApplied        = "applied"
	ResFailed         = "failed"
	ResSkipped        = "skipped"
	ResTearingDown    = "tearing_down"
	ResTornDown       = "torn_down"
	ResTeardownFailed = "teardown_failed"
	ResRetained       = "retained"
	ResSuperseded     = "superseded"
)

// Service orchestrates environments.
type Service struct {
	DB         *db.DB
	Blueprints *blueprint.Service
	Changes    *change.Service
	Discovery  *discovery.Service
	Registry   *providers.Registry
	Evidence   *evidence.Service
	Resources  AllocationChecker // optional: enforces resource allocations
	Budget     BudgetGuard       // optional: prices installs and enforces budgets
	Log        *slog.Logger
	// OnSettled hooks run in the settling transaction when an environment reaches a resting
	// status (for example, the delivery workflow finishing a deployment, CAP-S2P-013).
	OnSettled []func(ctx context.Context, tx pgx.Tx, tenantID, cellID, envID, to string) error
	// ExtendGuards may refuse extending an environment's TTL (for example, a spent
	// environment budget, CAP-ENV-011).
	ExtendGuards []func(ctx context.Context, tx pgx.Tx, envID string) error
}

// CostItem is one resource an install would create, for pricing.
type CostItem struct {
	Resource  string `json:"resource"`
	Provider  string `json:"provider"`
	Operation string `json:"operation"`
}

// CostEstimate is a priced install (an estimate, never an actual).
type CostEstimate struct {
	Monthly  float64
	Currency string
	Detail   map[string]any
}

// BudgetGuard prices an install and refuses it when an enforcing budget would be exceeded.
type BudgetGuard interface {
	GuardProvision(ctx context.Context, tx pgx.Tx, projectID *string, items []CostItem) (*CostEstimate, error)
}

// AllocationChecker enforces that managed resources are bound only under an active allocation.
type AllocationChecker interface {
	CheckBindings(ctx context.Context, tx pgx.Tx, projectID string, connectionIDs []string) error
}

func (s *Service) checkAllocations(ctx context.Context, tx pgx.Tx, project *string, conns map[string]*discovery.Connection) error {
	if s.Resources == nil {
		return nil
	}
	p := ""
	if project != nil {
		p = *project
	}
	cids := make([]string, 0, len(conns))
	for _, c := range conns {
		cids = append(cids, c.ID)
	}
	slices.Sort(cids)
	return s.Resources.CheckBindings(ctx, tx, p, cids)
}

// Register installs the change terminal hook.
func (s *Service) Register() {
	s.Changes.OnTerminal = append(s.Changes.OnTerminal, s.onChangeTerminal)
}

// Environment is an installed blueprint.
type Environment struct {
	ID               string            `json:"id"`
	ProjectID        *string           `json:"project_id,omitempty"`
	Name             string            `json:"name"`
	Type             string            `json:"type"`
	BlueprintID      string            `json:"blueprint_id"`
	BlueprintName    string            `json:"blueprint_name"`
	BlueprintVersion string            `json:"blueprint_version"`
	BlueprintDigest  string            `json:"blueprint_digest"`
	Inputs           map[string]any    `json:"inputs"`
	Bindings         map[string]string `json:"bindings"`
	Status           string            `json:"status"`
	Owner            string            `json:"owner"`
	ExpiresAt        *time.Time        `json:"expires_at,omitempty"`
	TeardownReason   *string           `json:"teardown_reason,omitempty"`
	PromotedFrom     *string           `json:"promoted_from,omitempty"`
	ReadyAt          *time.Time        `json:"ready_at,omitempty"`
	Revision         int               `json:"revision"`
	Purpose          string            `json:"purpose"`
	Error            *string           `json:"error,omitempty"`
	EvidenceID       *string           `json:"evidence_id,omitempty"`
	CreatedBy        string            `json:"created_by"`
	CreatedAt        time.Time         `json:"created_at"`
	UpdatedAt        time.Time         `json:"updated_at"`
	Progress         Progress          `json:"progress"`
	EstimatedMonthly *float64          `json:"estimated_monthly,omitempty"` // provisioning estimate, never an actual
	EstimateCurrency string            `json:"estimate_currency,omitempty"`
	Estimate         map[string]any    `json:"estimate,omitempty"`
	Resources        []Resource        `json:"resources,omitempty"`
	Excluded         []string          `json:"excluded"`
}

// Progress summarizes resource states.
type Progress struct {
	Total   int `json:"total"`
	Applied int `json:"applied"`
	Done    int `json:"done"`
}

// Resource is one blueprint resource inside an environment.
type Resource struct {
	ResourceID           string         `json:"resource_id"`
	Position             int            `json:"position"`
	Title                string         `json:"title"`
	Binding              string         `json:"binding"`
	ConnectionID         string         `json:"connection_id"`
	ConnectionName       string         `json:"connection_name"`
	Provider             string         `json:"provider"`
	Simulated            bool           `json:"simulated"`
	Operation            string         `json:"operation"`
	Params               map[string]any `json:"params"`
	DependsOn            []string       `json:"depends_on"`
	TeardownOperation    *string        `json:"teardown_operation,omitempty"`
	TeardownParams       map[string]any `json:"teardown_params,omitempty"`
	Status               string         `json:"status"`
	ChangeID             *string        `json:"change_id,omitempty"`
	ChangeStatus         *string        `json:"change_status,omitempty"`
	TeardownChangeID     *string        `json:"teardown_change_id,omitempty"`
	TeardownChangeStatus *string        `json:"teardown_change_status,omitempty"`
	Retire               bool           `json:"retire,omitempty"`
}

// Request is the create-environment input.
type Request struct {
	Name             string            `json:"name"`
	Type             string            `json:"type"`
	BlueprintID      string            `json:"blueprint_id,omitempty"`
	Blueprint        string            `json:"blueprint,omitempty"`
	BlueprintVersion string            `json:"blueprint_version,omitempty"`
	Inputs           map[string]any    `json:"inputs,omitempty"`
	Bindings         map[string]string `json:"bindings"`
	TTLHours         int               `json:"ttl_hours,omitempty"`
	ProjectID        string            `json:"project_id,omitempty"`
	Owner            string            `json:"owner,omitempty"`
	// Exclude leaves optional blueprint resources out of this environment (CAP-ENV-007).
	Exclude         []string `json:"exclude,omitempty"`
	DefaultTTLHours int      `json:"-"` // organisation default, applied when neither request nor blueprint sets one
	promotedFrom    string
	testOf          bool // blueprint test harness: drafts allowed, purpose blueprint_test
	rehearsal       bool // rehearsal copy (CAP-NEX-012), purpose rehearsal
}

var nameRe = regexp.MustCompile(`^[a-z][a-z0-9-]{1,62}$`)

func invalid(f string, a ...any) error { return &change.ErrInvalid{Msg: fmt.Sprintf(f, a...)} }

func conflict(f string, a ...any) error { return &change.ErrConflict{Msg: fmt.Sprintf(f, a...)} }

// Create validates the request against the signed blueprint, renders every resource and starts
// provisioning (CAP-ENV-005 install → plan → approve → apply → verify).
func (s *Service) Create(ctx context.Context, tx pgx.Tx, tenantID, cellID, userID, actor string, r Request, requestID string) (*Environment, error) {
	if !nameRe.MatchString(r.Name) {
		return nil, invalid("name must match %s", nameRe)
	}
	if !slices.Contains(blueprint.EnvironmentTypes, r.Type) {
		return nil, invalid("type must be one of %s", strings.Join(blueprint.EnvironmentTypes, ", "))
	}
	if r.TTLHours < 0 || r.TTLHours > 24*365 {
		return nil, invalid("ttl_hours must be between 0 and 8760")
	}
	var bp *blueprint.Blueprint
	var err error
	switch {
	case r.BlueprintID != "":
		if !ids.Valid(r.BlueprintID) {
			return nil, invalid("invalid blueprint_id")
		}
		bp, err = s.Blueprints.Get(ctx, tx, r.BlueprintID)
	case r.Blueprint != "":
		bp, err = s.Blueprints.Resolve(ctx, tx, r.Blueprint, r.BlueprintVersion)
	default:
		return nil, invalid("blueprint or blueprint_id is required")
	}
	if err != nil {
		return nil, invalid("blueprint not found (only published versions can be installed)")
	}
	draftTest := r.testOf && bp.Status == blueprint.StatusDraft
	if bp.Status != blueprint.StatusPublished && !draftTest {
		return nil, invalid("blueprint %s@%s is %s; only published versions can be installed", bp.Name, bp.Version, bp.Status)
	}
	// Provenance: refuse anything whose digest or signature does not verify (CAP-ENV-002).
	// Unsigned drafts may only be installed by the test harness, into ephemeral test environments.
	keyID := "unsigned-draft"
	if !draftTest {
		v, err := s.Blueprints.Verify(ctx, tx, bp.ID)
		if err != nil {
			return nil, err
		}
		if !v.Valid {
			return nil, invalid("blueprint %s@%s failed provenance verification: %s", bp.Name, bp.Version, strings.Join(v.Problems, "; "))
		}
		keyID = v.KeyID
	}
	spec, err := blueprint.FromJSON(bp.Spec)
	if err != nil {
		return nil, err
	}
	if len(r.Exclude) > 50 {
		return nil, invalid("exclude lists at most 50 resources")
	}
	slices.Sort(r.Exclude)
	r.Exclude = slices.Compact(r.Exclude)
	if spec, err = blueprint.Select(spec, r.Exclude); err != nil {
		return nil, invalid("%v", err)
	}
	if c := spec.Constraints.EnvironmentTypes; len(c) > 0 && !slices.Contains(c, r.Type) {
		return nil, invalid("blueprint %s allows environment types %s, not %s", bp.Name, strings.Join(c, ", "), r.Type)
	}
	ttl := r.TTLHours
	if ttl == 0 && spec.Constraints.MaxTTLHours > 0 {
		ttl = spec.Constraints.MaxTTLHours
	}
	if ttl == 0 && r.DefaultTTLHours > 0 {
		ttl = r.DefaultTTLHours
	}
	if spec.Constraints.MaxTTLHours > 0 && ttl > spec.Constraints.MaxTTLHours {
		return nil, invalid("ttl_hours %d exceeds the blueprint maximum of %d", ttl, spec.Constraints.MaxTTLHours)
	}
	if spec.Constraints.RequireTTL && ttl == 0 {
		return nil, invalid("blueprint %s requires a TTL", bp.Name)
	}
	inputs, err := blueprint.ResolveInputs(spec, r.Inputs)
	if err != nil {
		return nil, invalid("%v", err)
	}
	conns, err := s.bindConnections(ctx, tx, spec, r.Bindings, r.Type)
	if err != nil {
		return nil, err
	}
	var project *string
	if r.ProjectID != "" {
		if !ids.Valid(r.ProjectID) {
			return nil, invalid("invalid project_id")
		}
		project = &r.ProjectID
	}
	owner := r.Owner
	if owner == "" {
		owner = actor
	}
	if len(owner) > 200 {
		return nil, invalid("owner too long")
	}
	var expires *time.Time
	if ttl > 0 {
		t := time.Now().UTC().Add(time.Duration(ttl) * time.Hour)
		expires = &t
	}

	id := ids.New()
	rows, err := s.renderResources(spec, inputs, blueprint.Env{ID: id, Name: r.Name, Type: r.Type}, conns)
	if err != nil {
		return nil, err
	}
	bindings := map[string]string{}
	for k, c := range conns {
		bindings[k] = c.ID
	}
	if err := s.checkAllocations(ctx, tx, project, conns); err != nil {
		return nil, err
	}
	if err := s.checkQuotas(ctx, tx, tenantID, quotaCheck{envType: r.Type, owner: owner, newEnv: true, resources: len(rows), ttlHours: ttl}); err != nil {
		return nil, err
	}
	var est *CostEstimate
	if s.Budget != nil {
		items := make([]CostItem, 0, len(rows))
		for _, rw := range rows {
			items = append(items, CostItem{Resource: rw.res.ID, Provider: conns[rw.res.Binding].Provider, Operation: rw.res.Operation})
		}
		var err error
		if est, err = s.Budget.GuardProvision(ctx, tx, project, items); err != nil {
			return nil, err
		}
	}
	var promotedFrom *string
	if r.promotedFrom != "" {
		promotedFrom = &r.promotedFrom
	}
	purpose := "standard"
	if r.testOf {
		purpose = "blueprint_test"
	}
	if r.rehearsal {
		purpose = "rehearsal"
	}
	excluded := r.Exclude
	if excluded == nil {
		excluded = []string{}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO environments(id,tenant_id,cell_id,project_id,name,type,blueprint_id,inputs,bindings,status,owner,expires_at,created_by,promoted_from,purpose,excluded)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,'provisioning',$10,$11,$12,$13,$14,$15)`, id, tenantID, cellID, project, r.Name, r.Type, bp.ID, inputs, bindings, owner, expires, userID, promotedFrom, purpose, excluded); err != nil {
		if db.IsUniqueViolation(err) {
			return nil, conflict("an environment named %s already exists", r.Name)
		}
		return nil, err
	}
	if est != nil && est.Currency != "" {
		if _, err := tx.Exec(ctx, `UPDATE environments SET estimated_monthly=$2, estimate_currency=$3, estimate=$4 WHERE id=$1`, id, est.Monthly, est.Currency, est.Detail); err != nil {
			return nil, err
		}
	}
	for _, rw := range rows {
		var tdOp *string
		if rw.res.Teardown != nil {
			tdOp = &rw.res.Teardown.Operation
		}
		deps := rw.res.DependsOn
		if deps == nil {
			deps = []string{}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO environment_resources(id,tenant_id,cell_id,environment_id,resource_id,position,title,binding,connection_id,operation,params,depends_on,teardown_operation,teardown_params,status)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,'pending')`, ids.New(), tenantID, cellID, id, rw.res.ID, rw.pos, rw.res.Title,
			rw.res.Binding, conns[rw.res.Binding].ID, rw.res.Operation, rw.params, deps, tdOp, rw.tdParams); err != nil {
			return nil, err
		}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO environment_revisions(id,tenant_id,cell_id,environment_id,revision,kind,blueprint_id,inputs,bindings,created_by)
		VALUES ($1,$2,$3,$4,1,'install',$5,$6,$7,$8)`, ids.New(), tenantID, cellID, id, bp.ID, inputs, bindings, userID); err != nil {
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "environment.create",
		Target: "environment:" + id, Outcome: "success", RequestID: requestID, Payload: map[string]any{"name": r.Name, "type": r.Type,
			"blueprint": bp.Name, "version": bp.Version, "digest": bp.Digest, "key_id": keyID, "inputs": inputs, "bindings": bindings, "ttl_hours": ttl}}); err != nil {
		return nil, err
	}
	if _, err := events.Publish(ctx, tx, tenantID, cellID, "environment.created", requestID, "", map[string]any{"environment_id": id, "name": r.Name}); err != nil {
		return nil, err
	}
	if err := s.advance(ctx, tx, tenantID, cellID, id); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, id)
}

// bindConnections resolves and checks connection bindings, including production-data isolation.
func (s *Service) bindConnections(ctx context.Context, tx pgx.Tx, spec *blueprint.Spec, bindings map[string]string, envType string) (map[string]*discovery.Connection, error) {
	conns := map[string]*discovery.Connection{}
	for _, b := range spec.Bindings {
		cid := bindings[b.Name]
		if cid == "" || !ids.Valid(cid) {
			return nil, invalid("binding %q needs a %s connection id", b.Name, b.Provider)
		}
		c, err := s.Discovery.Get(ctx, tx, cid)
		if err != nil {
			return nil, invalid("binding %q: connection not found", b.Name)
		}
		if c.Status == "retired" {
			return nil, invalid("binding %q: connection %s is retired", b.Name, c.Name)
		}
		if c.Provider != b.Provider {
			return nil, invalid("binding %q needs a %s connection; %s is %s", b.Name, b.Provider, c.Name, c.Provider)
		}
		// Production-data isolation (CAP-ENV-013 guard): only production and DR environments may
		// bind connections that reach production systems or data.
		if c.Tier == "production" && envType != "production" && envType != "dr" {
			return nil, invalid("binding %q: connection %s is production-tier; %s environments may not use production systems or data", b.Name, c.Name, envType)
		}
		conns[b.Name] = c
	}
	for k := range bindings {
		if _, ok := conns[k]; !ok {
			return nil, invalid("blueprint declares no binding %q", k)
		}
	}
	return conns, nil
}

type rendered struct {
	res      blueprint.Resource
	params   map[string]any
	tdParams map[string]any
	pos      int
}

// renderResources renders every resource and teardown step and checks them against the
// provider's declared operations.
func (s *Service) renderResources(spec *blueprint.Spec, inputs map[string]any, env blueprint.Env, conns map[string]*discovery.Connection) ([]rendered, error) {
	order, err := blueprint.Order(spec)
	if err != nil {
		return nil, err
	}
	pos := map[string]int{}
	for i, rid := range order {
		pos[rid] = i
	}
	rows := make([]rendered, 0, len(spec.Resources))
	for _, res := range spec.Resources {
		caps, _ := s.Registry.Describe(conns[res.Binding].Provider)
		params, err := blueprint.Render(res.Params, inputs, env)
		if err != nil {
			return nil, invalid("resource %s: %v", res.ID, err)
		}
		if err := blueprint.CheckRendered(caps, res.Operation, params); err != nil {
			return nil, invalid("resource %s: %v", res.ID, err)
		}
		rw := rendered{res: res, params: params, pos: pos[res.ID]}
		if res.Teardown != nil {
			td, err := blueprint.Render(res.Teardown.Params, inputs, env)
			if err != nil {
				return nil, invalid("resource %s teardown: %v", res.ID, err)
			}
			if err := blueprint.CheckRendered(caps, res.Teardown.Operation, td); err != nil {
				return nil, invalid("resource %s teardown: %v", res.ID, err)
			}
			rw.tdParams = td
		}
		rows = append(rows, rw)
	}
	return rows, nil
}

// Teardown starts verified teardown in reverse dependency order (CAP-ENV-012).
func (s *Service) Teardown(ctx context.Context, tx pgx.Tx, tenantID, cellID, id, actor, actorKind, reason, requestID string) (*Environment, error) {
	var status string
	if err := tx.QueryRow(ctx, `SELECT status FROM environments WHERE id=$1 AND tenant_id=$2 FOR UPDATE`, id, tenantID).Scan(&status); err != nil {
		return nil, db.NotFound(err)
	}
	switch status {
	case StatusReady, StatusFailed:
	case StatusTeardownFailed:
		// Retry: failed teardowns become eligible again; resources stay applied until verified gone.
		if _, err := tx.Exec(ctx, `UPDATE environment_resources SET status=CASE WHEN `+changeSucceeded+` THEN 'applied' ELSE 'failed' END, teardown_change_id=NULL, updated_at=now()
			WHERE environment_id=$1 AND status='teardown_failed' AND removed_at IS NULL`, id); err != nil {
			return nil, err
		}
	case StatusProvisioning, StatusUpgrading:
		return nil, conflict("environment is still %s; cancel its pending change or wait until it is ready or failed", status)
	default:
		return nil, conflict("environment is already %s", status)
	}
	if reason == "" {
		reason = "requested by " + actor
	}
	if err := s.setStatus(ctx, tx, tenantID, cellID, id, StatusTearingDown, &reason, nil); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE environments SET teardown_reason=$2 WHERE id=$1`, id, reason); err != nil {
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: actorKind, Action: "environment.teardown",
		Target: "environment:" + id, Outcome: "success", RequestID: requestID, Payload: map[string]any{"reason": reason}}); err != nil {
		return nil, err
	}
	if err := s.advance(ctx, tx, tenantID, cellID, id); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, id)
}

// Extend sets a new expiry ttlHours from now, within the blueprint maximum.
func (s *Service) Extend(ctx context.Context, tx pgx.Tx, tenantID, cellID, id, actor string, ttlHours int, requestID string) (*Environment, error) {
	e, err := s.Get(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if e.Status != StatusReady && e.Status != StatusProvisioning && e.Status != StatusFailed && e.Status != StatusUpgrading {
		return nil, conflict("cannot extend an environment that is %s", e.Status)
	}
	var raw []byte
	if err := tx.QueryRow(ctx, `SELECT spec FROM blueprints WHERE id=$1`, e.BlueprintID).Scan(&raw); err != nil {
		return nil, err
	}
	spec, err := blueprint.FromJSON(raw)
	if err != nil {
		return nil, err
	}
	if ttlHours <= 0 && spec.Constraints.RequireTTL {
		return nil, invalid("blueprint %s requires a TTL", e.BlueprintName)
	}
	if spec.Constraints.MaxTTLHours > 0 && ttlHours > spec.Constraints.MaxTTLHours {
		return nil, invalid("ttl_hours %d exceeds the blueprint maximum of %d", ttlHours, spec.Constraints.MaxTTLHours)
	}
	if err := s.checkQuotas(ctx, tx, tenantID, quotaCheck{envType: e.Type, owner: e.Owner, exclude: e.ID, ttlHours: ttlHours}); err != nil {
		return nil, err
	}
	for _, g := range s.ExtendGuards {
		if err := g(ctx, tx, id); err != nil {
			return nil, err
		}
	}
	var expires *time.Time
	if ttlHours > 0 {
		t := time.Now().UTC().Add(time.Duration(ttlHours) * time.Hour)
		expires = &t
	}
	if _, err := tx.Exec(ctx, `UPDATE environments SET expires_at=$2, updated_at=now() WHERE id=$1`, id, expires); err != nil {
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "environment.extend",
		Target: "environment:" + id, Outcome: "success", RequestID: requestID, Payload: map[string]any{"ttl_hours": ttlHours, "expires_at": expires}}); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, id)
}

// ReconcileTTL tears down expired environments across all tenants. It is safe to run on every
// aetherd replica: rows are claimed with SKIP LOCKED.
func (s *Service) ReconcileTTL(ctx context.Context) (int, error) {
	type exp struct{ id, tenant, cell string }
	var due []exp
	err := s.DB.System(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id,tenant_id,cell_id FROM environments WHERE expires_at < now() AND status IN ('ready','failed')
			ORDER BY expires_at LIMIT 50 FOR UPDATE SKIP LOCKED`)
		if err != nil {
			return err
		}
		due, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (exp, error) {
			var e exp
			return e, r.Scan(&e.id, &e.tenant, &e.cell)
		})
		return err
	})
	if err != nil {
		return 0, err
	}
	n := 0
	for _, e := range due {
		err := s.DB.InTenant(ctx, e.tenant, func(tx pgx.Tx) error {
			_, err := s.Teardown(ctx, tx, e.tenant, e.cell, e.id, "system:ttl-reconciler", "system", "TTL expired", "ttl:"+e.id)
			return err
		})
		var cerr *change.ErrConflict
		switch {
		case err == nil:
			n++
		case errors.As(err, &cerr):
			// Status changed concurrently; nothing to do.
		default:
			if s.Log != nil {
				s.Log.Error("ttl teardown failed", "environment", e.id, "err", err)
			}
		}
	}
	return n, nil
}

// RunReconciler runs ReconcileTTL every interval until ctx ends.
func (s *Service) RunReconciler(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if n, err := s.ReconcileTTL(ctx); err != nil && s.Log != nil {
				s.Log.Error("ttl reconciler", "err", err)
			} else if n > 0 && s.Log != nil {
				s.Log.Info("ttl reconciler started teardowns", "count", n)
			}
		}
	}
}

// onChangeTerminal records a resource's change outcome and advances its environment.
func (s *Service) onChangeTerminal(ctx context.Context, tx pgx.Tx, tenantID, cellID, changeID, status string) error {
	var envID, resID string
	var isTeardown bool
	err := tx.QueryRow(ctx, `SELECT environment_id,resource_id,(teardown_change_id IS NOT DISTINCT FROM $2::uuid) FROM environment_resources
		WHERE tenant_id=$1 AND (change_id=$2 OR teardown_change_id=$2) AND removed_at IS NULL`, tenantID, changeID).Scan(&envID, &resID, &isTeardown)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil // not an environment change
	}
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `SELECT 1 FROM environments WHERE id=$1 FOR UPDATE`, envID); err != nil {
		return err
	}
	next := ResFailed
	if isTeardown {
		next = ResTeardownFailed
		if status == change.StatusSucceeded {
			next = ResTornDown
		}
	} else if status == change.StatusSucceeded {
		next = ResApplied
	}
	if _, err := tx.Exec(ctx, `UPDATE environment_resources SET status=$3, updated_at=now(),
		removed_at=CASE WHEN retire AND $3='torn_down' THEN now() END WHERE environment_id=$1 AND resource_id=$2`, envID, resID, next); err != nil {
		return err
	}
	if next == ResFailed || next == ResTeardownFailed {
		msg := fmt.Sprintf("resource %s: change %s ended %s", resID, changeID, status)
		if _, err := tx.Exec(ctx, `UPDATE environments SET error=$2 WHERE id=$1`, envID, msg); err != nil {
			return err
		}
	}
	return s.advance(ctx, tx, tenantID, cellID, envID)
}

// Conditions on environment_resources rows about the change that applied them.
const (
	changeSucceeded  = `EXISTS (SELECT 1 FROM change_requests c WHERE c.id=change_id AND c.status='succeeded')`
	changeMayHaveRun = `EXISTS (SELECT 1 FROM change_requests c WHERE c.id=change_id AND c.execution NOT IN ('not_started','not_executed'))`
)

type resState struct {
	retire                               bool
	mayExist                             bool // the apply step ran, or may have, although the change did not succeed
	id, status, connID, operation, title string
	params, tdParams                     map[string]any
	deps                                 []string
	tdOp                                 *string
}

// toRemove reports whether teardown still has something to take away: an applied resource, or a
// failed one whose apply step may have left something behind.
func (r *resState) toRemove() bool {
	return r.status == ResApplied || (r.status == ResFailed && r.mayExist)
}

// advance is the environment state machine. Callers hold the environment row lock.
func (s *Service) advance(ctx context.Context, tx pgx.Tx, tenantID, cellID, envID string) error {
	var status, name, typ, createdBy string
	var project *string
	if err := tx.QueryRow(ctx, `SELECT status,name,type,created_by,project_id FROM environments WHERE id=$1 AND tenant_id=$2 FOR UPDATE`, envID, tenantID).
		Scan(&status, &name, &typ, &createdBy, &project); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `SELECT resource_id,status,connection_id,operation,title,params,teardown_params,depends_on,teardown_operation,retire,
		`+changeMayHaveRun+`
		FROM environment_resources WHERE environment_id=$1 AND removed_at IS NULL ORDER BY position`, envID)
	if err != nil {
		return err
	}
	res, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (resState, error) {
		var x resState
		err := r.Scan(&x.id, &x.status, &x.connID, &x.operation, &x.title, &x.params, &x.tdParams, &x.deps, &x.tdOp, &x.retire, &x.mayExist)
		return x, err
	})
	if err != nil {
		return err
	}
	byID := map[string]*resState{}
	for i := range res {
		byID[res[i].id] = &res[i]
	}
	setRes := func(rid, st string, changeCol string, changeID string) error {
		q := `UPDATE environment_resources SET status=$3, updated_at=now(),
			removed_at=CASE WHEN retire AND $3 IN ('retained','superseded') THEN now() END WHERE environment_id=$1 AND resource_id=$2`
		args := []any{envID, rid, st}
		if changeCol != "" {
			q = `UPDATE environment_resources SET status=$3, ` + changeCol + `=$4, updated_at=now() WHERE environment_id=$1 AND resource_id=$2`
			args = append(args, changeID)
		}
		_, err := tx.Exec(ctx, q, args...)
		byID[rid].status = st
		return err
	}
	launch := func(r *resState, op string, params map[string]any, kind string) (string, error) {
		title := fmt.Sprintf("env %s: %s %s", name, kind, r.id)
		if r.title != "" && kind == "apply" {
			title = fmt.Sprintf("env %s: %s", name, r.title)
		}
		req := change.Request{ConnectionID: r.connID, Operation: op, Params: params, Environment: typ, Title: title, ActorKind: "system",
			Origin: "environment_" + kind, EnvironmentID: envID}
		if project != nil {
			req.ProjectID = *project
		}
		c, _, err := s.Changes.Create(ctx, tx, tenantID, cellID, createdBy, "system:environment/"+name, req, "environment:"+envID)
		if err != nil {
			return "", fmt.Errorf("resource %s: %w", r.id, err)
		}
		return c.ID, nil
	}

	switch status {
	case StatusUpgrading:
		return s.advanceUpgrade(ctx, tx, tenantID, cellID, envID, res, byID, setRes, launch)
	case StatusProvisioning:
		failed := false
		inFlight := false
		for _, r := range res {
			failed = failed || r.status == ResFailed
			inFlight = inFlight || r.status == ResApplying
		}
		if failed {
			for _, r := range res {
				if r.status == ResPending {
					if err := setRes(r.id, ResSkipped, "", ""); err != nil {
						return err
					}
				}
			}
			if inFlight {
				return nil // let running changes finish before declaring failure
			}
			return s.settle(ctx, tx, tenantID, cellID, envID, StatusFailed)
		}
		allApplied := true
		for i := range res {
			r := &res[i]
			if r.status == ResApplied {
				continue
			}
			allApplied = false
			if r.status != ResPending {
				continue
			}
			ready := true
			for _, d := range r.deps {
				ready = ready && byID[d].status == ResApplied
			}
			if !ready {
				continue
			}
			cid, err := launch(r, r.operation, r.params, "apply")
			if err != nil {
				return err
			}
			if err := setRes(r.id, ResApplying, "change_id", cid); err != nil {
				return err
			}
		}
		if allApplied {
			return s.settle(ctx, tx, tenantID, cellID, envID, StatusReady)
		}
	case StatusTearingDown:
		// dependents[x] = resources that depend on x; x may only go once they are gone.
		dependents := map[string][]string{}
		for _, r := range res {
			for _, d := range r.deps {
				dependents[d] = append(dependents[d], r.id)
			}
		}
		gone := func(r *resState) bool {
			st := r.status
			return st == ResTornDown || st == ResSkipped || st == ResPending || st == ResRetained || (st == ResFailed && !r.mayExist)
		}
		blockedByFailure := false
		inFlight := false
		for _, r := range res {
			blockedByFailure = blockedByFailure || r.status == ResTeardownFailed
			inFlight = inFlight || r.status == ResTearingDown
		}
		if !blockedByFailure {
			// Iterate in reverse topological order; retained resources free their dependencies
			// immediately, so loop until no further progress.
			for progress := true; progress; {
				progress = false
				for i := len(res) - 1; i >= 0; i-- {
					r := &res[i]
					if !r.toRemove() {
						continue
					}
					ok := true
					for _, dep := range dependents[r.id] {
						ok = ok && gone(byID[dep])
					}
					if !ok {
						continue
					}
					if r.tdOp == nil {
						if err := setRes(r.id, ResRetained, "", ""); err != nil {
							return err
						}
						progress = true
						continue
					}
					cid, err := launch(r, *r.tdOp, r.tdParams, "teardown")
					if err != nil {
						return err
					}
					if err := setRes(r.id, ResTearingDown, "teardown_change_id", cid); err != nil {
						return err
					}
					inFlight = true
				}
			}
		}
		if inFlight {
			return nil
		}
		for _, r := range res {
			if r.status == ResTearingDown {
				return nil
			}
		}
		final := StatusTornDown
		for _, r := range res {
			if r.status == ResTeardownFailed || r.toRemove() {
				final = StatusTeardownFailed
			}
		}
		return s.settle(ctx, tx, tenantID, cellID, envID, final)
	}
	return nil
}

func (s *Service) setStatus(ctx context.Context, tx pgx.Tx, tenantID, cellID, envID, to string, note *string, evidenceID *string) error {
	var from string
	if err := tx.QueryRow(ctx, `UPDATE environments e SET status=$3, updated_at=now(), evidence_id=COALESCE($4, e.evidence_id)
		FROM (SELECT status FROM environments WHERE id=$1 AND tenant_id=$2 FOR UPDATE) old
		WHERE e.id=$1 AND e.tenant_id=$2 RETURNING old.status`, envID, tenantID, to, evidenceID).Scan(&from); err != nil {
		return err
	}
	payload := map[string]any{"environment_id": envID, "from": from, "to": to}
	if note != nil {
		payload["note"] = *note
	}
	_, err := events.Publish(ctx, tx, tenantID, cellID, "environment.status_changed", envID, "", payload)
	return err
}

// settle moves the environment to a resting status and writes an evidence bundle that ties the
// signed blueprint, inputs, bindings and every resource change (with its own evidence) together.
func (s *Service) settle(ctx context.Context, tx pgx.Tx, tenantID, cellID, envID, to string) error {
	e, err := s.Get(ctx, tx, envID)
	if err != nil {
		return err
	}
	if e.Status == to {
		return nil
	}
	var sig, keyID *string
	_ = tx.QueryRow(ctx, `SELECT encode(signature,'base64'),key_id FROM blueprints WHERE id=$1`, e.BlueprintID).Scan(&sig, &keyID)
	type resEv struct {
		Resource          string  `json:"resource"`
		Status            string  `json:"status"`
		Operation         string  `json:"operation"`
		ChangeID          *string `json:"change_id,omitempty"`
		ChangeEvidence    *string `json:"change_evidence_id,omitempty"`
		TeardownOperation *string `json:"teardown_operation,omitempty"`
		TeardownChangeID  *string `json:"teardown_change_id,omitempty"`
		TeardownEvidence  *string `json:"teardown_evidence_id,omitempty"`
		Simulated         bool    `json:"simulated"`
	}
	evOf := func(cid *string) *string {
		if cid == nil {
			return nil
		}
		var ev *string
		_ = tx.QueryRow(ctx, `SELECT evidence_id::text FROM change_requests WHERE id=$1`, *cid).Scan(&ev)
		return ev
	}
	var rs []resEv
	simulated := false
	for _, r := range e.Resources {
		simulated = simulated || r.Simulated
		if r.Retire && r.Status == ResApplied {
			continue
		}
		rs = append(rs, resEv{Resource: r.ResourceID, Status: r.Status, Operation: r.Operation, ChangeID: r.ChangeID, ChangeEvidence: evOf(r.ChangeID),
			TeardownOperation: r.TeardownOperation, TeardownChangeID: r.TeardownChangeID, TeardownEvidence: evOf(r.TeardownChangeID), Simulated: r.Simulated})
	}
	items := []evidence.BundleItem{}
	add := func(n string, v any) {
		if it, err := evidence.NewItem(n, v); err == nil {
			items = append(items, it)
		}
	}
	add("environment", map[string]any{"id": e.ID, "name": e.Name, "type": e.Type, "revision": e.Revision, "owner": e.Owner, "expires_at": e.ExpiresAt,
		"inputs": e.Inputs, "bindings": e.Bindings, "teardown_reason": e.TeardownReason, "error": e.Error})
	add("blueprint", map[string]any{"id": e.BlueprintID, "name": e.BlueprintName, "version": e.BlueprintVersion, "digest": e.BlueprintDigest,
		"signature": sig, "key_id": keyID, "algorithm": "ed25519"})
	add("resources", rs)
	ev, err := s.Evidence.Save(ctx, tx, tenantID, cellID, &evidence.Bundle{Subject: "environment:" + e.ID, Kind: "environment", CreatedAt: time.Now().UTC(),
		Items: items, Summary: map[string]any{"environment_id": e.ID, "status": to, "blueprint": e.BlueprintName + "@" + e.BlueprintVersion, "simulated": simulated}})
	if err != nil {
		return err
	}
	if err := s.setStatus(ctx, tx, tenantID, cellID, envID, to, nil, &ev.ID); err != nil {
		return err
	}
	if to == StatusReady {
		if _, err := tx.Exec(ctx, `UPDATE environments SET ready_at=now(), error=NULL WHERE id=$1`, envID); err != nil {
			return err
		}
	}
	if to == StatusReady || to == StatusFailed {
		rs := "succeeded"
		if to == StatusFailed {
			rs = "failed"
		}
		if _, err := tx.Exec(ctx, `UPDATE environment_revisions SET status=$3, finished_at=now()
			WHERE environment_id=$1 AND revision=$2 AND status='in_progress'`, envID, e.Revision, rs); err != nil {
			return err
		}
	}
	outcome := "success"
	if to == StatusFailed || to == StatusTeardownFailed {
		outcome = "failure"
	}
	if _, err = audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: "system", ActorKind: "system", Action: "environment." + to,
		Target: "environment:" + envID, Outcome: outcome, Payload: map[string]any{"evidence_id": ev.ID, "evidence_sha256": ev.BlobSHA256}}); err != nil {
		return err
	}
	if err := s.onTestSettled(ctx, tx, tenantID, cellID, envID, to); err != nil {
		return err
	}
	if err := s.onRehearsalSettled(ctx, tx, tenantID, cellID, envID, to); err != nil {
		return err
	}
	for _, h := range s.OnSettled {
		if err := h(ctx, tx, tenantID, cellID, envID, to); err != nil {
			return err
		}
	}
	return nil
}

const envCols = `e.id,e.project_id,e.name,e.type,e.blueprint_id,b.name,b.version,b.digest,e.inputs,e.bindings,e.status,e.owner,e.expires_at,
	e.teardown_reason,e.promoted_from,e.ready_at,e.revision,e.purpose,e.error,e.evidence_id,e.created_by,e.created_at,e.updated_at,
	(SELECT count(*) FROM environment_resources r WHERE r.environment_id=e.id AND r.removed_at IS NULL AND NOT r.retire),
	(SELECT count(*) FROM environment_resources r WHERE r.environment_id=e.id AND r.removed_at IS NULL AND NOT r.retire AND r.status='applied'),
	(SELECT count(*) FROM environment_resources r WHERE r.environment_id=e.id AND r.removed_at IS NULL AND NOT r.retire AND r.status IN ('applied','failed','skipped','torn_down','teardown_failed','retained')),
	e.estimated_monthly::float8, e.estimate_currency, e.estimate, e.excluded`

func scanEnv(r pgx.Row) (*Environment, error) {
	e := &Environment{}
	err := r.Scan(&e.ID, &e.ProjectID, &e.Name, &e.Type, &e.BlueprintID, &e.BlueprintName, &e.BlueprintVersion, &e.BlueprintDigest, &e.Inputs, &e.Bindings,
		&e.Status, &e.Owner, &e.ExpiresAt, &e.TeardownReason, &e.PromotedFrom, &e.ReadyAt, &e.Revision, &e.Purpose, &e.Error, &e.EvidenceID, &e.CreatedBy, &e.CreatedAt, &e.UpdatedAt,
		&e.Progress.Total, &e.Progress.Applied, &e.Progress.Done, &e.EstimatedMonthly, &e.EstimateCurrency, &e.Estimate, &e.Excluded)
	return e, err
}

// Get loads an environment with its resources.
func (s *Service) Get(ctx context.Context, tx pgx.Tx, id string) (*Environment, error) {
	e, err := scanEnv(tx.QueryRow(ctx, `SELECT `+envCols+` FROM environments e JOIN blueprints b ON b.id=e.blueprint_id WHERE e.id=$1`, id))
	if err != nil {
		return nil, db.NotFound(err)
	}
	rows, err := tx.Query(ctx, `SELECT r.resource_id,r.position,r.title,r.binding,r.connection_id,cn.name,cn.provider,r.operation,r.params,r.depends_on,
		r.teardown_operation,r.teardown_params,r.status,r.change_id,c1.status,r.teardown_change_id,c2.status,r.retire
		FROM environment_resources r JOIN connections cn ON cn.id=r.connection_id
		LEFT JOIN change_requests c1 ON c1.id=r.change_id LEFT JOIN change_requests c2 ON c2.id=r.teardown_change_id
		WHERE r.environment_id=$1 AND r.removed_at IS NULL ORDER BY r.retire, r.position`, id)
	if err != nil {
		return nil, err
	}
	e.Resources, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Resource, error) {
		var x Resource
		err := r.Scan(&x.ResourceID, &x.Position, &x.Title, &x.Binding, &x.ConnectionID, &x.ConnectionName, &x.Provider, &x.Operation, &x.Params, &x.DependsOn,
			&x.TeardownOperation, &x.TeardownParams, &x.Status, &x.ChangeID, &x.ChangeStatus, &x.TeardownChangeID, &x.TeardownChangeStatus, &x.Retire)
		if caps, ok := s.Registry.Describe(x.Provider); ok {
			x.Simulated = caps.Simulated
		}
		return x, err
	})
	return e, err
}

// List lists environments, optionally by status.
func (s *Service) List(ctx context.Context, tx pgx.Tx, status string, before string) ([]Environment, error) {
	rows, err := tx.Query(ctx, `SELECT `+envCols+` FROM environments e JOIN blueprints b ON b.id=e.blueprint_id
		WHERE ($1='' OR e.status=$1) AND ($2='' OR (e.created_at,e.id) < (SELECT created_at,id FROM environments WHERE id=nullif($2,'')::uuid)) ORDER BY e.created_at DESC, e.id DESC LIMIT 500`, status, before)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Environment{}
	for rows.Next() {
		e, err := scanEnv(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *e)
	}
	return out, rows.Err()
}

// ByChange returns the environment a change belongs to, if any (used by the console).
func (s *Service) ByChange(ctx context.Context, tx pgx.Tx, changeID string) (string, error) {
	var id string
	err := tx.QueryRow(ctx, `SELECT environment_id FROM environment_resources WHERE change_id=$1 OR teardown_change_id=$1 LIMIT 1`, changeID).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return id, err
}
