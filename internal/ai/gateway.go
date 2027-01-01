package ai

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/identity"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/internal/secrets"
)

// Service wires the AI gateway and agent controls.
type Service struct {
	DB       *db.DB
	Identity *identity.Service
	Secrets  interface {
		Resolve(ctx context.Context, tenantID, ref string) (string, error)
	}
	Now func() time.Time
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

// Error is a typed failure with an HTTP status.
type Error struct {
	Code int
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

func bad(f string, a ...any) error       { return &Error{400, fmt.Sprintf(f, a...)} }
func notFound(what string) error         { return &Error{404, what + " not found"} }
func conflict(f string, a ...any) error  { return &Error{409, fmt.Sprintf(f, a...)} }
func forbidden(f string, a ...any) error { return &Error{403, fmt.Sprintf(f, a...)} }

func kindOf(actor string) string {
	switch {
	case strings.HasPrefix(actor, "system"):
		return "system"
	case strings.HasPrefix(actor, "service:"):
		return "service"
	case strings.HasPrefix(actor, "token:"):
		return "api_token"
	}
	return "user"
}

func (s *Service) audit(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, action, target, outcome string, payload map[string]any) error {
	_, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: kindOf(actor), Action: action, Target: target, Outcome: outcome, Payload: payload})
	return err
}

var (
	nameRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
	saName   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,33}$`)
	classes  = []string{"public", "internal", "confidential", "restricted"}
	classIdx = map[string]int{"public": 0, "internal": 1, "confidential": 2, "restricted": 3}
)

// ---- endpoints ----

// Endpoint is a model provider endpoint.
type Endpoint struct {
	ID                  string     `json:"id"`
	Name                string     `json:"name"`
	Provider            string     `json:"provider"`
	BaseURL             string     `json:"base_url"`
	HasSecret           bool       `json:"has_secret"`
	DeploymentKind      string     `json:"deployment_kind"`
	SelfHosted          bool       `json:"self_hosted"`
	WorkloadRef         *string    `json:"workload_ref,omitempty"`
	GPUModel            *string    `json:"gpu_model,omitempty"`
	GPUCount            int        `json:"gpu_count,omitempty"`
	Region              string     `json:"region"`
	MaxClassification   string     `json:"max_classification"`
	Enabled             bool       `json:"enabled"`
	Healthy             bool       `json:"healthy"`
	ConsecutiveFailures int        `json:"consecutive_failures"`
	OpenUntil           *time.Time `json:"circuit_open_until,omitempty"`
	LastCheckAt         *time.Time `json:"last_check_at,omitempty"`
	LastCheckOK         *bool      `json:"last_check_ok,omitempty"`
	LastError           *string    `json:"last_error,omitempty"`
	CreatedBy           string     `json:"created_by"`
	CreatedAt           time.Time  `json:"created_at"`
	secretRef           *string
}

// EndpointInput registers an endpoint.
type EndpointInput struct {
	Name              string `json:"name"`
	Provider          string `json:"provider"`
	BaseURL           string `json:"base_url"`
	SecretRef         string `json:"secret_ref"`
	DeploymentKind    string `json:"deployment_kind"`
	WorkloadRef       string `json:"workload_ref"`
	GPUModel          string `json:"gpu_model"`
	GPUCount          int    `json:"gpu_count"`
	Region            string `json:"region"`
	MaxClassification string `json:"max_classification"`
}

const endpointSelect = `SELECT id::text, name, provider, base_url, secret_ref, deployment_kind, workload_ref::text, gpu_model, gpu_count, region, max_classification, enabled, consecutive_failures, open_until,
	last_check_at, last_check_ok, last_error, created_by, created_at FROM ai_endpoints`

func (s *Service) scanEndpoint(r pgx.Row) (*Endpoint, error) {
	var e Endpoint
	if err := r.Scan(&e.ID, &e.Name, &e.Provider, &e.BaseURL, &e.secretRef, &e.DeploymentKind, &e.WorkloadRef, &e.GPUModel, &e.GPUCount, &e.Region, &e.MaxClassification, &e.Enabled,
		&e.ConsecutiveFailures, &e.OpenUntil, &e.LastCheckAt, &e.LastCheckOK, &e.LastError, &e.CreatedBy, &e.CreatedAt); err != nil {
		return nil, err
	}
	e.HasSecret = e.secretRef != nil
	e.SelfHosted = e.DeploymentKind != "external_api"
	e.Healthy = e.Enabled && (e.OpenUntil == nil || !e.OpenUntil.After(s.now()))
	return &e, nil
}

// CreateEndpoint registers a model endpoint. External APIs default to taking at most internal
// data; customer-hosted endpoints may take restricted data.
func (s *Service) CreateEndpoint(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in EndpointInput) (*Endpoint, error) {
	in.Name = strings.TrimSpace(in.Name)
	if !nameRe.MatchString(in.Name) {
		return nil, bad("name must be lowercase letters, digits, dots, dashes or underscores")
	}
	if !slices.Contains(Providers, in.Provider) {
		return nil, bad("provider must be one of %s", strings.Join(Providers, ", "))
	}
	if err := validateURL(in.BaseURL); err != nil {
		return nil, err
	}
	if in.DeploymentKind == "" {
		in.DeploymentKind = "external_api"
		if in.Provider == "vllm" || in.Provider == "ollama" {
			in.DeploymentKind = "customer_hosted"
		}
	}
	if !slices.Contains(DeploymentKinds, in.DeploymentKind) {
		return nil, bad("deployment_kind must be one of %s", strings.Join(DeploymentKinds, ", "))
	}
	var workload, gpuModel *string
	switch in.DeploymentKind {
	case "aetherion_managed":
		// The model server is a workload this installation manages: it must be in the inventory.
		var n int
		if !ids.Valid(in.WorkloadRef) {
			return nil, bad("an aetherion_managed endpoint names the inventory resource that runs the model server (workload_ref)")
		}
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM resources WHERE id=$1 AND status <> 'retired'`, in.WorkloadRef).Scan(&n); err != nil {
			return nil, err
		}
		if n == 0 {
			return nil, notFound("resource " + in.WorkloadRef)
		}
		workload = &in.WorkloadRef
	case "dedicated_gpu":
		if strings.TrimSpace(in.GPUModel) == "" || len(in.GPUModel) > 100 || in.GPUCount < 1 || in.GPUCount > 64 {
			return nil, bad("a dedicated_gpu endpoint declares gpu_model and gpu_count (1-64)")
		}
		gpuModel = &in.GPUModel
	}
	if in.DeploymentKind != "aetherion_managed" && in.WorkloadRef != "" {
		return nil, bad("workload_ref is only for aetherion_managed endpoints")
	}
	if in.DeploymentKind != "dedicated_gpu" && (in.GPUModel != "" || in.GPUCount != 0) {
		return nil, bad("gpu_model and gpu_count are only for dedicated_gpu endpoints")
	}
	if in.MaxClassification == "" {
		in.MaxClassification = "internal"
		if in.DeploymentKind != "external_api" {
			in.MaxClassification = "restricted"
		}
	}
	if !slices.Contains(classes, in.MaxClassification) {
		return nil, bad("max_classification must be public, internal, confidential or restricted")
	}
	if in.SecretRef != "" && !secrets.ValidRef(in.SecretRef) {
		return nil, bad("secret_ref is not a valid secret reference")
	}
	needsKey := in.Provider == "openai" || in.Provider == "anthropic" || in.Provider == "google"
	if needsKey && in.SecretRef == "" {
		return nil, bad("%s needs secret_ref holding the API key", in.Provider)
	}
	id := ids.New()
	var ref *string
	if in.SecretRef != "" {
		ref = &in.SecretRef
	}
	if _, err := tx.Exec(ctx, `INSERT INTO ai_endpoints (id, tenant_id, cell_id, name, provider, base_url, secret_ref, deployment_kind, region, max_classification, created_by,
		workload_ref, gpu_model, gpu_count)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`, id, tenantID, cellID, in.Name, in.Provider, strings.TrimRight(in.BaseURL, "/"), ref, in.DeploymentKind,
		strings.ToLower(in.Region), in.MaxClassification, actor, workload, gpuModel, in.GPUCount); err != nil {
		if strings.Contains(err.Error(), "ai_endpoints_tenant_id_name_key") {
			return nil, conflict("endpoint %s exists", in.Name)
		}
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "ai.endpoint.created", "ai_endpoint:"+id, "success", map[string]any{"name": in.Name, "provider": in.Provider,
		"deployment_kind": in.DeploymentKind, "region": in.Region, "max_classification": in.MaxClassification, "workload_ref": workload,
		"gpu_model": gpuModel, "gpu_count": in.GPUCount}); err != nil {
		return nil, err
	}
	return s.Endpoint(ctx, tx, id)
}

// Endpoint loads one endpoint.
func (s *Service) Endpoint(ctx context.Context, tx pgx.Tx, id string) (*Endpoint, error) {
	if !ids.Valid(id) {
		return nil, notFound("endpoint")
	}
	e, err := s.scanEndpoint(tx.QueryRow(ctx, endpointSelect+` WHERE id=$1`, id))
	if err == pgx.ErrNoRows {
		return nil, notFound("endpoint")
	}
	return e, err
}

// Endpoints lists endpoints.
func (s *Service) Endpoints(ctx context.Context, tx pgx.Tx) ([]Endpoint, error) {
	rows, err := tx.Query(ctx, endpointSelect+` ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Endpoint{}
	for rows.Next() {
		e, err := s.scanEndpoint(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *e)
	}
	return out, rows.Err()
}

// SetEndpointEnabled enables or disables an endpoint.
func (s *Service) SetEndpointEnabled(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id string, enabled bool) (*Endpoint, error) {
	tag, err := tx.Exec(ctx, `UPDATE ai_endpoints SET enabled=$2, consecutive_failures=0, open_until=NULL WHERE id=$1`, id, enabled)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, notFound("endpoint")
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "ai.endpoint.updated", "ai_endpoint:"+id, "success", map[string]any{"enabled": enabled}); err != nil {
		return nil, err
	}
	return s.Endpoint(ctx, tx, id)
}

func (s *Service) apiKey(ctx context.Context, tenantID string, e *Endpoint) (string, error) {
	if e.secretRef == nil {
		return "", nil
	}
	if s.Secrets == nil {
		return "", errors.New("secrets are not configured")
	}
	k, err := s.Secrets.Resolve(ctx, tenantID, *e.secretRef)
	if err != nil {
		return "", &Error{424, "endpoint " + e.Name + ": API key is unavailable"}
	}
	return k, nil
}

// CheckEndpoint probes an endpoint and records the result.
func (s *Service) CheckEndpoint(ctx context.Context, tx pgx.Tx, tenantID, id string) (*Endpoint, error) {
	e, err := s.Endpoint(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	key, err := s.apiKey(ctx, tenantID, e)
	if err != nil {
		return nil, err
	}
	pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	perr := probe(pctx, e.Provider, e.BaseURL, key)
	var msg *string
	if perr != nil {
		m := perr.Error()
		msg = &m
	}
	if _, err := tx.Exec(ctx, `UPDATE ai_endpoints SET last_check_at=now(), last_check_ok=$2, last_error=$3,
		consecutive_failures=CASE WHEN $2 THEN 0 ELSE consecutive_failures END, open_until=CASE WHEN $2 THEN NULL ELSE open_until END WHERE id=$1`,
		id, perr == nil, msg); err != nil {
		return nil, err
	}
	return s.Endpoint(ctx, tx, id)
}

// ---- model registry (CAP-AIC-006) ----

// Model is a registered model version.
type Model struct {
	ID              string    `json:"id"`
	Name            string    `json:"name"`
	Version         string    `json:"version"`
	EndpointID      string    `json:"endpoint_id"`
	Endpoint        string    `json:"endpoint"`
	Provider        string    `json:"provider"`
	UpstreamModel   string    `json:"upstream_model"`
	PriceInPerMTok  float64   `json:"price_in_per_mtok"`
	PriceOutPerMTok float64   `json:"price_out_per_mtok"`
	ContextTokens   int       `json:"context_tokens"`
	Status          string    `json:"status"`
	Notes           string    `json:"notes"`
	CreatedBy       string    `json:"created_by"`
	CreatedAt       time.Time `json:"created_at"`
}

// ModelInput registers a model version.
type ModelInput struct {
	Name            string  `json:"name"`
	Version         string  `json:"version"`
	EndpointID      string  `json:"endpoint_id"`
	UpstreamModel   string  `json:"upstream_model"`
	PriceInPerMTok  float64 `json:"price_in_per_mtok"`
	PriceOutPerMTok float64 `json:"price_out_per_mtok"`
	ContextTokens   int     `json:"context_tokens"`
	Notes           string  `json:"notes"`
}

const modelSelect = `SELECT m.id::text, m.name, m.version, m.endpoint_id::text, e.name, e.provider, m.upstream_model, m.price_in_per_mtok::float8, m.price_out_per_mtok::float8,
	m.context_tokens, m.status, m.notes, m.created_by, m.created_at FROM ai_models m JOIN ai_endpoints e ON e.id=m.endpoint_id`

func scanModel(r pgx.Row) (*Model, error) {
	var m Model
	return &m, r.Scan(&m.ID, &m.Name, &m.Version, &m.EndpointID, &m.Endpoint, &m.Provider, &m.UpstreamModel, &m.PriceInPerMTok, &m.PriceOutPerMTok,
		&m.ContextTokens, &m.Status, &m.Notes, &m.CreatedBy, &m.CreatedAt)
}

// CreateModel registers an immutable model version on an endpoint.
func (s *Service) CreateModel(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in ModelInput) (*Model, error) {
	if !nameRe.MatchString(in.Name) || strings.TrimSpace(in.Version) == "" || strings.TrimSpace(in.UpstreamModel) == "" {
		return nil, bad("name, version and upstream_model are required")
	}
	if in.PriceInPerMTok < 0 || in.PriceOutPerMTok < 0 || in.ContextTokens < 0 {
		return nil, bad("prices and context_tokens cannot be negative")
	}
	if _, err := s.Endpoint(ctx, tx, in.EndpointID); err != nil {
		return nil, err
	}
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO ai_models (id, tenant_id, cell_id, name, version, endpoint_id, upstream_model, price_in_per_mtok, price_out_per_mtok, context_tokens, notes, created_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`, id, tenantID, cellID, in.Name, in.Version, in.EndpointID, in.UpstreamModel, in.PriceInPerMTok,
		in.PriceOutPerMTok, in.ContextTokens, in.Notes, actor); err != nil {
		if strings.Contains(err.Error(), "ai_models_tenant_id_name_version_key") {
			return nil, conflict("model %s version %s exists; versions are immutable", in.Name, in.Version)
		}
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "ai.model.registered", "ai_model:"+id, "success", map[string]any{"name": in.Name, "version": in.Version,
		"upstream_model": in.UpstreamModel, "price_in_per_mtok": in.PriceInPerMTok, "price_out_per_mtok": in.PriceOutPerMTok}); err != nil {
		return nil, err
	}
	return scanModel(tx.QueryRow(ctx, modelSelect+` WHERE m.id=$1`, id))
}

// Models lists model versions, newest first per name.
func (s *Service) Models(ctx context.Context, tx pgx.Tx) ([]Model, error) {
	rows, err := tx.Query(ctx, modelSelect+` ORDER BY m.name, m.created_at DESC`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Model, error) {
		m, err := scanModel(r)
		return *m, err
	})
}

// DeprecateModel marks a version deprecated; aliases may no longer route to it.
func (s *Service) DeprecateModel(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id string) (*Model, error) {
	if !ids.Valid(id) {
		return nil, notFound("model")
	}
	var inUse []string
	rows, err := tx.Query(ctx, `SELECT alias FROM ai_aliases WHERE $1::uuid = ANY(targets)`, id)
	if err != nil {
		return nil, err
	}
	if inUse, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
		return nil, err
	}
	if len(inUse) > 0 {
		return nil, conflict("model is routed by alias %s; repoint it first", strings.Join(inUse, ", "))
	}
	tag, err := tx.Exec(ctx, `UPDATE ai_models SET status='deprecated' WHERE id=$1`, id)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, notFound("model")
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "ai.model.deprecated", "ai_model:"+id, "success", nil); err != nil {
		return nil, err
	}
	return scanModel(tx.QueryRow(ctx, modelSelect+` WHERE m.id=$1`, id))
}

// Alias names an ordered list of model versions: the first healthy one serves, the rest are
// fallbacks. Access rules live on the alias (CAP-AIC-015).
type Alias struct {
	Alias         string   `json:"alias"`
	Targets       []string `json:"targets"`
	Models        []Model  `json:"models"`
	AllowedRoles  []string `json:"allowed_roles"`
	AgentsAllowed bool     `json:"agents_allowed"`
	// Routing is "ordered" (targets in the given order) or "hybrid": self-hosted endpoints first,
	// and external hosted APIs only as overflow for data up to ExternalMaxClassification.
	Routing                   string    `json:"routing"`
	ExternalMaxClassification string    `json:"external_max_classification"`
	UpdatedBy                 string    `json:"updated_by"`
	UpdatedAt                 time.Time `json:"updated_at"`
}

// AliasInput sets an alias.
type AliasInput struct {
	Targets                   []string `json:"targets"`
	AllowedRoles              []string `json:"allowed_roles"`
	AgentsAllowed             bool     `json:"agents_allowed"`
	Routing                   string   `json:"routing"`
	ExternalMaxClassification string   `json:"external_max_classification"`
}

// PutAlias points an alias at model versions and records the change.
func (s *Service) PutAlias(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, alias string, in AliasInput) (*Alias, error) {
	if !nameRe.MatchString(alias) {
		return nil, bad("alias must be lowercase letters, digits, dots, dashes or underscores")
	}
	if len(in.Targets) == 0 || len(in.Targets) > 5 {
		return nil, bad("an alias routes to 1-5 model versions")
	}
	for _, t := range in.Targets {
		var st string
		if !ids.Valid(t) || tx.QueryRow(ctx, `SELECT status FROM ai_models WHERE id=$1`, t).Scan(&st) != nil {
			return nil, notFound("model " + t)
		}
		if st != "active" {
			return nil, conflict("model %s is deprecated", t)
		}
	}
	if in.AllowedRoles == nil {
		in.AllowedRoles = []string{}
	}
	if in.Routing == "" {
		in.Routing = "ordered"
	}
	if in.Routing != "ordered" && in.Routing != "hybrid" {
		return nil, bad("routing must be ordered or hybrid")
	}
	if in.ExternalMaxClassification == "" {
		in.ExternalMaxClassification = "internal"
	}
	if !slices.Contains(classes, in.ExternalMaxClassification) {
		return nil, bad("external_max_classification must be public, internal, confidential or restricted")
	}
	if in.Routing == "hybrid" {
		self := 0
		for _, t := range in.Targets {
			var kind string
			if err := tx.QueryRow(ctx, `SELECT e.deployment_kind FROM ai_models m JOIN ai_endpoints e ON e.id=m.endpoint_id WHERE m.id=$1`, t).Scan(&kind); err != nil {
				return nil, err
			}
			if kind != "external_api" {
				self++
			}
		}
		if self == 0 {
			return nil, bad("hybrid routing needs at least one self-hosted target (customer_hosted, aetherion_managed or dedicated_gpu)")
		}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO ai_aliases (tenant_id, cell_id, alias, targets, allowed_roles, agents_allowed, updated_by, routing, external_max_classification)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
		ON CONFLICT (tenant_id, alias) DO UPDATE SET targets=EXCLUDED.targets, allowed_roles=EXCLUDED.allowed_roles, agents_allowed=EXCLUDED.agents_allowed,
		routing=EXCLUDED.routing, external_max_classification=EXCLUDED.external_max_classification,
		updated_by=EXCLUDED.updated_by, updated_at=now()`, tenantID, cellID, alias, in.Targets, in.AllowedRoles, in.AgentsAllowed, actor,
		in.Routing, in.ExternalMaxClassification); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO ai_alias_history (id, tenant_id, cell_id, alias, targets, changed_by) VALUES ($1,$2,$3,$4,$5,$6)`,
		ids.New(), tenantID, cellID, alias, in.Targets, actor); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "ai.alias.updated", "ai_alias:"+alias, "success", map[string]any{"targets": in.Targets,
		"allowed_roles": in.AllowedRoles, "agents_allowed": in.AgentsAllowed, "routing": in.Routing,
		"external_max_classification": in.ExternalMaxClassification}); err != nil {
		return nil, err
	}
	return s.GetAlias(ctx, tx, alias)
}

// GetAlias loads an alias with its models.
func (s *Service) GetAlias(ctx context.Context, tx pgx.Tx, alias string) (*Alias, error) {
	var a Alias
	if err := tx.QueryRow(ctx, `SELECT alias, targets::text[], allowed_roles, agents_allowed, routing, external_max_classification, updated_by, updated_at
		FROM ai_aliases WHERE alias=$1`, alias).
		Scan(&a.Alias, &a.Targets, &a.AllowedRoles, &a.AgentsAllowed, &a.Routing, &a.ExternalMaxClassification, &a.UpdatedBy, &a.UpdatedAt); err != nil {
		if err == pgx.ErrNoRows {
			return nil, notFound("model alias " + alias)
		}
		return nil, err
	}
	for _, t := range a.Targets {
		m, err := scanModel(tx.QueryRow(ctx, modelSelect+` WHERE m.id=$1`, t))
		if err != nil {
			return nil, err
		}
		a.Models = append(a.Models, *m)
	}
	return &a, nil
}

// Aliases lists aliases.
func (s *Service) Aliases(ctx context.Context, tx pgx.Tx) ([]Alias, error) {
	rows, err := tx.Query(ctx, `SELECT alias FROM ai_aliases ORDER BY alias`)
	if err != nil {
		return nil, err
	}
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	out := []Alias{}
	for _, n := range names {
		a, err := s.GetAlias(ctx, tx, n)
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
	}
	return out, nil
}

// AliasChange is one entry of an alias's history.
type AliasChange struct {
	ID        string    `json:"id"`
	Targets   []string  `json:"targets"`
	ChangedBy string    `json:"changed_by"`
	ChangedAt time.Time `json:"changed_at"`
}

// AliasHistory lists an alias's changes, newest first.
func (s *Service) AliasHistory(ctx context.Context, tx pgx.Tx, alias string) ([]AliasChange, error) {
	rows, err := tx.Query(ctx, `SELECT id::text, targets::text[], changed_by, changed_at FROM ai_alias_history WHERE alias=$1 ORDER BY changed_at DESC, id`, alias)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (AliasChange, error) {
		var c AliasChange
		return c, r.Scan(&c.ID, &c.Targets, &c.ChangedBy, &c.ChangedAt)
	})
}

// RollbackAlias points the alias back at its previous targets.
func (s *Service) RollbackAlias(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, alias string) (*Alias, error) {
	cur, err := s.GetAlias(ctx, tx, alias)
	if err != nil {
		return nil, err
	}
	hist, err := s.AliasHistory(ctx, tx, alias)
	if err != nil {
		return nil, err
	}
	for _, h := range hist {
		if !slices.Equal(h.Targets, cur.Targets) {
			return s.PutAlias(ctx, tx, tenantID, cellID, actor, alias, AliasInput{Targets: h.Targets, AllowedRoles: cur.AllowedRoles, AgentsAllowed: cur.AgentsAllowed})
		}
	}
	return nil, conflict("alias %s has no earlier targets", alias)
}

// ---- policy ----

// Policy is the organization's AI policy.
type Policy struct {
	AllowedRegions  []string   `json:"allowed_regions"` // empty: any region
	RedactionMode   string     `json:"redaction_mode"`  // redact | block | off
	ExtraPatterns   []string   `json:"extra_patterns"`
	UserDailyTokens int64      `json:"user_daily_tokens"` // 0: unlimited
	UserDailyCost   float64    `json:"user_daily_cost"`
	RPM             int        `json:"rpm"`
	KillSwitch      bool       `json:"kill_switch"`
	KillReason      *string    `json:"kill_reason,omitempty"`
	Configured      bool       `json:"configured"`
	UpdatedBy       string     `json:"updated_by,omitempty"`
	UpdatedAt       *time.Time `json:"updated_at,omitempty"`
}

// GetPolicy returns the policy or the defaults.
func (s *Service) GetPolicy(ctx context.Context, tx pgx.Tx) (*Policy, error) {
	p := &Policy{}
	err := tx.QueryRow(ctx, `SELECT allowed_regions, redaction_mode, extra_patterns, user_daily_tokens, user_daily_cost::float8, rpm, kill_switch, kill_reason, updated_by, updated_at FROM ai_policy`).
		Scan(&p.AllowedRegions, &p.RedactionMode, &p.ExtraPatterns, &p.UserDailyTokens, &p.UserDailyCost, &p.RPM, &p.KillSwitch, &p.KillReason, &p.UpdatedBy, &p.UpdatedAt)
	if err == pgx.ErrNoRows {
		return &Policy{AllowedRegions: []string{}, RedactionMode: "redact", ExtraPatterns: []string{}, RPM: 60}, nil
	}
	p.Configured = true
	return p, err
}

// PutPolicy stores the policy.
func (s *Service) PutPolicy(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in Policy) (*Policy, error) {
	if in.RedactionMode == "" {
		in.RedactionMode = "redact"
	}
	if !slices.Contains([]string{"redact", "block", "off"}, in.RedactionMode) {
		return nil, bad("redaction_mode must be redact, block or off")
	}
	if _, err := compilePatterns(in.ExtraPatterns); err != nil {
		return nil, err
	}
	if in.RPM < 0 || in.UserDailyTokens < 0 || in.UserDailyCost < 0 {
		return nil, bad("limits cannot be negative")
	}
	if in.AllowedRegions == nil {
		in.AllowedRegions = []string{}
	}
	if in.ExtraPatterns == nil {
		in.ExtraPatterns = []string{}
	}
	for i := range in.AllowedRegions {
		in.AllowedRegions[i] = strings.ToLower(in.AllowedRegions[i])
	}
	if _, err := tx.Exec(ctx, `INSERT INTO ai_policy (tenant_id, cell_id, allowed_regions, redaction_mode, extra_patterns, user_daily_tokens, user_daily_cost, rpm, updated_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT (tenant_id) DO UPDATE SET allowed_regions=EXCLUDED.allowed_regions, redaction_mode=EXCLUDED.redaction_mode,
		extra_patterns=EXCLUDED.extra_patterns, user_daily_tokens=EXCLUDED.user_daily_tokens, user_daily_cost=EXCLUDED.user_daily_cost, rpm=EXCLUDED.rpm,
		updated_by=EXCLUDED.updated_by, updated_at=now()`, tenantID, cellID, in.AllowedRegions, in.RedactionMode, in.ExtraPatterns, in.UserDailyTokens, in.UserDailyCost, in.RPM, actor); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "ai.policy.updated", "ai_policy", "success", map[string]any{"allowed_regions": in.AllowedRegions,
		"redaction_mode": in.RedactionMode, "extra_patterns": len(in.ExtraPatterns), "user_daily_tokens": in.UserDailyTokens, "user_daily_cost": in.UserDailyCost, "rpm": in.RPM}); err != nil {
		return nil, err
	}
	return s.GetPolicy(ctx, tx)
}

// SetKillSwitch halts (or resumes) all agent activity in the organization: agent model calls
// and tool calls are refused while it is on (CAP-AIF-006).
func (s *Service) SetKillSwitch(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, on bool, reason string) (*Policy, error) {
	if on && strings.TrimSpace(reason) == "" {
		return nil, bad("a reason is required")
	}
	if _, err := s.GetPolicy(ctx, tx); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO ai_policy (tenant_id, cell_id, kill_switch, kill_reason, updated_by) VALUES ($1,$2,$3,NULLIF($4,''),$5)
		ON CONFLICT (tenant_id) DO UPDATE SET kill_switch=EXCLUDED.kill_switch, kill_reason=EXCLUDED.kill_reason, updated_by=EXCLUDED.updated_by, updated_at=now()`,
		tenantID, cellID, on, reason, actor); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE ai_tool_calls SET status='rejected', decided_by=$1, decided_at=now(), reasons=array_append(reasons, 'organization kill switch')
		WHERE status='pending' AND $2`, actor, on); err != nil {
		return nil, err
	}
	action := "ai.kill_switch.released"
	if on {
		action = "ai.kill_switch.engaged"
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, action, "ai_policy", "success", map[string]any{"reason": reason}); err != nil {
		return nil, err
	}
	return s.GetPolicy(ctx, tx)
}

// ---- gateway (CAP-AIC-005, CAP-AIC-014, CAP-AIC-015) ----

// Caller identifies who is asking.
type Caller struct {
	Actor  string // audit actor
	Role   string // organization role
	UserID string // user or service account id
}

// ChatInput is a gateway request.
type ChatInput struct {
	Model          string    `json:"model"` // alias
	Messages       []Message `json:"messages"`
	MaxTokens      int       `json:"max_tokens"`
	Temperature    *float64  `json:"temperature"`
	Classification string    `json:"classification"` // public | internal (default) | confidential | restricted
}

// Attempt is one try against one model version.
type Attempt struct {
	ModelID    string  `json:"model_id"`
	Model      string  `json:"model"`
	Endpoint   string  `json:"endpoint"`
	Deployment string  `json:"deployment_kind,omitempty"`
	Outcome    string  `json:"outcome"` // succeeded | failed | skipped
	Reason     string  `json:"reason,omitempty"`
	LatencyMS  float64 `json:"latency_ms"`
	HTTPStatus int     `json:"http_status,omitempty"`
}

// ChatResult is a gateway response, also stored as the request trace.
type ChatResult struct {
	ID             string         `json:"id"`
	Alias          string         `json:"model"`
	ModelID        *string        `json:"model_id,omitempty"`
	ModelVersion   string         `json:"model_version,omitempty"`
	Endpoint       string         `json:"endpoint,omitempty"`
	Content        string         `json:"content,omitempty"`
	FinishReason   string         `json:"finish_reason,omitempty"`
	Status         string         `json:"status"`
	Refusal        string         `json:"refusal,omitempty"`
	Classification string         `json:"classification"`
	InputTokens    int            `json:"input_tokens"`
	OutputTokens   int            `json:"output_tokens"`
	Cost           float64        `json:"cost"`
	Redactions     map[string]int `json:"redactions"`
	Injection      []Finding      `json:"injection_findings"`
	InjectionScore int            `json:"injection_score"`
	Attempts       []Attempt      `json:"attempts"`
	LatencyMS      float64        `json:"latency_ms"`
	Principal      string         `json:"principal"`
	AgentID        *string        `json:"agent_id,omitempty"`
	CreatedAt      time.Time      `json:"created_at"`
}

// Circuit breaker settings.
const (
	breakerFailures = 3
	breakerOpen     = 30 * time.Second
)

// usage sums today's tokens and cost for a principal.
func usageToday(ctx context.Context, tx pgx.Tx, principal string) (int64, float64, error) {
	var tok int64
	var cost float64
	err := tx.QueryRow(ctx, `SELECT COALESCE(sum(input_tokens+output_tokens),0), COALESCE(sum(cost),0)::float8 FROM ai_requests
		WHERE principal=$1 AND created_at >= date_trunc('day', now())`, principal).Scan(&tok, &cost)
	return tok, cost, err
}

// Chat routes one request. Refusals (policy, quota, kill switch) are recorded like any other
// outcome, so the trace explains every decision. The returned error is non-nil only for
// failures to record; a refused or failed request returns its result with an Error.
func (s *Service) Chat(ctx context.Context, tenantID, cellID string, c Caller, in ChatInput) (*ChatResult, error) {
	start := time.Now()
	res := &ChatResult{ID: ids.New(), Alias: in.Model, Classification: in.Classification, Redactions: map[string]int{}, Injection: []Finding{}, Attempts: []Attempt{},
		Principal: c.Actor, CreatedAt: s.now()}
	if res.Classification == "" {
		res.Classification = "internal"
	}
	var refusal *Error
	var plan []routeTarget
	var pol *Policy
	var agent *Agent
	// Phase 1: policy decisions in one transaction.
	err := s.DB.InTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		refuse := func(code int, f string, a ...any) error { refusal = &Error{code, fmt.Sprintf(f, a...)}; return nil }
		if !slices.Contains(classes, res.Classification) {
			return refuse(400, "classification must be public, internal, confidential or restricted")
		}
		if len(in.Messages) == 0 || len(in.Messages) > 200 {
			return refuse(400, "messages must hold 1-200 messages")
		}
		size := 0
		for _, m := range in.Messages {
			if m.Role != "system" && m.Role != "user" && m.Role != "assistant" {
				return refuse(400, "message role must be system, user or assistant")
			}
			size += len(m.Content)
		}
		if size > 1<<20 {
			return refuse(413, "messages are limited to 1 MiB in total")
		}
		if in.MaxTokens < 0 || in.MaxTokens > 200000 {
			return refuse(400, "max_tokens must be 0-200000")
		}
		if pol, err = s.GetPolicy(ctx, tx); err != nil {
			return err
		}
		if agent, err = s.agentByAccount(ctx, tx, c.UserID); err != nil {
			return err
		}
		if agent != nil {
			res.AgentID = &agent.ID
			if pol.KillSwitch {
				return refuse(423, "agents are halted by the organization kill switch")
			}
			if reason := agent.inactive(s.now()); reason != "" {
				return refuse(403, "agent %s is %s", agent.Name, reason)
			}
		}
		a, err := s.GetAlias(ctx, tx, in.Model)
		if err != nil {
			var e *Error
			if errors.As(err, &e) {
				return refuse(e.Code, "%s", e.Msg)
			}
			return err
		}
		if agent != nil && !a.AgentsAllowed {
			return refuse(403, "model %s is not available to agents", a.Alias)
		}
		if agent == nil && len(a.AllowedRoles) > 0 && !slices.Contains(a.AllowedRoles, c.Role) {
			return refuse(403, "model %s is limited to roles %s", a.Alias, strings.Join(a.AllowedRoles, ", "))
		}
		// Rate limit and budgets, counting requests that are still running.
		busy, err := lockPrincipal(ctx, tx, tenantID, c.Actor)
		if err != nil {
			return err
		}
		if pol.RPM > 0 {
			var n int
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM ai_requests WHERE principal=$1 AND created_at > now() - interval '1 minute'`, c.Actor).Scan(&n); err != nil {
				return err
			}
			if n+busy.requests >= pol.RPM {
				return refuse(429, "rate limit: %d requests per minute", pol.RPM)
			}
		}
		tok, cost, err := usageToday(ctx, tx, c.Actor)
		if err != nil {
			return err
		}
		limTok, limCost := pol.UserDailyTokens, pol.UserDailyCost
		if agent != nil {
			limTok, limCost = agent.DailyTokens, agent.DailyCost
		}
		if limTok > 0 && tok+busy.tokens >= limTok {
			return refuse(429, "daily token budget of %d is used up", limTok)
		}
		if limCost > 0 && cost+busy.cost >= limCost {
			return refuse(429, "daily cost budget of %.2f is used up", limCost)
		}
		// Eligible targets: classification and residency.
		for _, m := range a.Models {
			e, err := s.Endpoint(ctx, tx, m.EndpointID)
			if err != nil {
				return err
			}
			t := routeTarget{model: m, endpoint: e}
			switch {
			case !e.Enabled:
				t.skip = "endpoint disabled"
			case classIdx[res.Classification] > classIdx[e.MaxClassification]:
				t.skip = fmt.Sprintf("endpoint takes at most %s data", e.MaxClassification)
			case len(pol.AllowedRegions) > 0 && !slices.Contains(pol.AllowedRegions, e.Region):
				t.skip = fmt.Sprintf("endpoint region %q is outside the allowed regions", e.Region)
			case !e.Healthy:
				t.skip = "circuit open after repeated failures"
			case a.Routing == "hybrid" && !e.SelfHosted && classIdx[res.Classification] > classIdx[a.ExternalMaxClassification]:
				t.skip = fmt.Sprintf("hybrid routing keeps %s data on self-hosted endpoints", res.Classification)
			}
			plan = append(plan, t)
		}
		if a.Routing == "hybrid" {
			// Self-hosted capacity first; external hosted APIs are overflow.
			slices.SortStableFunc(plan, func(x, y routeTarget) int {
				return boolRank(!x.endpoint.SelfHosted) - boolRank(!y.endpoint.SelfHosted)
			})
		}
		return reserve(ctx, tx, res.ID, tenantID, c.Actor, in, plan)
	})
	if err != nil {
		return nil, err
	}
	// From here on the request is finished and recorded even when the caller goes away: the
	// provider bills for it, so it has to count against the caller's budget.
	ctx = context.WithoutCancel(ctx)
	// Phase 2: redaction and injection fencing.
	msgs := in.Messages
	if refusal == nil {
		fenced, findings := Fence(msgs)
		res.Injection, res.InjectionScore = append(res.Injection, findings...), Score(findings)
		msgs = fenced
		if pol.RedactionMode != "off" {
			pats, _ := compilePatterns(pol.ExtraPatterns)
			for i := range msgs {
				red, counts := Redact(msgs[i].Content, pats)
				msgs[i].Content = red
				for k, v := range counts {
					res.Redactions[k] += v
				}
			}
			if pol.RedactionMode == "block" && len(res.Redactions) > 0 {
				kinds := make([]string, 0, len(res.Redactions))
				for k := range res.Redactions {
					kinds = append(kinds, k)
				}
				slices.Sort(kinds)
				refusal = &Error{422, "request contains sensitive data (" + strings.Join(kinds, ", ") + ") and the policy blocks it"}
			}
		}
	}
	// Phase 3: route with fallback.
	if refusal == nil {
		served := false
		for _, t := range plan {
			at := Attempt{ModelID: t.model.ID, Model: t.model.Name + "@" + t.model.Version, Endpoint: t.endpoint.Name, Deployment: t.endpoint.DeploymentKind}
			if t.skip != "" {
				at.Outcome, at.Reason = "skipped", t.skip
				res.Attempts = append(res.Attempts, at)
				continue
			}
			key, kerr := s.apiKey(ctx, tenantID, t.endpoint)
			if kerr != nil {
				at.Outcome, at.Reason = "failed", kerr.Error()
				res.Attempts = append(res.Attempts, at)
				continue
			}
			t0 := time.Now()
			actx, cancel := context.WithTimeout(ctx, 60*time.Second)
			comp, cerr := chat(actx, t.endpoint.Provider, chatCall{BaseURL: t.endpoint.BaseURL, APIKey: key, Model: t.model.UpstreamModel, Messages: msgs,
				MaxTokens: in.MaxTokens, Temperature: in.Temperature})
			cancel()
			at.LatencyMS = float64(time.Since(t0).Microseconds()) / 1000
			if cerr != nil {
				at.Outcome, at.Reason = "failed", cerr.Error()
				var ue *upstreamError
				retryable := true
				if errors.As(cerr, &ue) {
					at.HTTPStatus, retryable = ue.Status, ue.Retryable
				}
				if key != "" {
					at.Reason = strings.ReplaceAll(at.Reason, key, "[REDACTED]")
				}
				res.Attempts = append(res.Attempts, at)
				if retryable {
					s.recordFailure(ctx, tenantID, t.endpoint.ID)
				}
				continue
			}
			s.recordSuccess(ctx, tenantID, t.endpoint.ID, t.endpoint.ConsecutiveFailures)
			at.Outcome = "succeeded"
			res.Attempts = append(res.Attempts, at)
			res.Content, res.FinishReason = comp.Content, comp.FinishReason
			res.InputTokens, res.OutputTokens = comp.InputTokens, comp.OutputTokens
			res.Cost = round6(float64(comp.InputTokens)*t.model.PriceInPerMTok/1e6 + float64(comp.OutputTokens)*t.model.PriceOutPerMTok/1e6)
			id := t.model.ID
			res.ModelID, res.ModelVersion, res.Endpoint = &id, t.model.Version, t.endpoint.Name
			served = true
			break
		}
		if !served {
			res.Status = "failed"
			refusal = &Error{503, "no model endpoint could serve the request"}
			if len(plan) > 0 && allSkipped(res.Attempts) {
				refusal = &Error{409, "no eligible model endpoint: " + res.Attempts[0].Reason}
				res.Status = "refused"
			}
		} else {
			res.Status = "succeeded"
		}
	} else {
		res.Status = "refused"
	}
	if refusal != nil {
		res.Refusal = refusal.Msg
	}
	res.LatencyMS = float64(time.Since(start).Microseconds()) / 1000
	// Phase 4: record the trace and audit refusals.
	if err := s.DB.InTenant(ctx, tenantID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM ai_reservations WHERE id=$1`, res.ID); err != nil {
			return err
		}
		red, _ := json.Marshal(res.Redactions)
		inj, _ := json.Marshal(res.Injection)
		att, _ := json.Marshal(res.Attempts)
		var endpointID *string
		if res.ModelID != nil {
			for _, t := range plan {
				if t.model.ID == *res.ModelID {
					endpointID = &t.endpoint.ID
				}
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO ai_requests (id, tenant_id, cell_id, principal, agent_id, alias, model_id, endpoint_id, classification, status, refusal,
			input_tokens, output_tokens, cost, redactions, injection, attempts, latency_ms) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,NULLIF($11,''),$12,$13,$14,$15,$16,$17,$18)`,
			res.ID, tenantID, cellID, c.Actor, res.AgentID, in.Model, res.ModelID, endpointID, res.Classification, res.Status, res.Refusal, res.InputTokens,
			res.OutputTokens, res.Cost, red, inj, att, res.LatencyMS); err != nil {
			return err
		}
		if res.Status == "refused" {
			return s.audit(ctx, tx, tenantID, cellID, c.Actor, "ai.request.refused", "ai_request:"+res.ID, "denied", map[string]any{"model": in.Model, "reason": res.Refusal})
		}
		return nil
	}); err != nil {
		return nil, err
	}
	if refusal != nil {
		return res, refusal
	}
	return res, nil
}

type routeTarget struct {
	model    Model
	endpoint *Endpoint
	skip     string
}

func allSkipped(as []Attempt) bool {
	for _, a := range as {
		if a.Outcome != "skipped" {
			return false
		}
	}
	return true
}

func round6(f float64) float64 { return float64(int64(f*1e6+0.5)) / 1e6 }

func (s *Service) recordFailure(ctx context.Context, tenantID, endpointID string) {
	_ = s.DB.InTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE ai_endpoints SET consecutive_failures=consecutive_failures+1,
			open_until=CASE WHEN consecutive_failures+1 >= $2 THEN now() + make_interval(secs => $3) ELSE open_until END WHERE id=$1`,
			endpointID, breakerFailures, breakerOpen.Seconds())
		return err
	})
}

func (s *Service) recordSuccess(ctx context.Context, tenantID, endpointID string, failures int) {
	if failures == 0 {
		return
	}
	_ = s.DB.InTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE ai_endpoints SET consecutive_failures=0, open_until=NULL WHERE id=$1`, endpointID)
		return err
	})
}

// GetRequest loads one request trace.
func (s *Service) GetRequest(ctx context.Context, tx pgx.Tx, id string) (*ChatResult, error) {
	if !ids.Valid(id) {
		return nil, notFound("request")
	}
	rs, err := s.requests(ctx, tx, `WHERE r.id=$1`, id)
	if err != nil {
		return nil, err
	}
	if len(rs) == 0 {
		return nil, notFound("request")
	}
	return &rs[0], nil
}

// RequestFilter filters traces.
type RequestFilter struct {
	Before                            string // id of the last entry of the previous page
	Principal, Alias, Status, AgentID string
	Limit                             int
}

// Requests lists traces, newest first (content is never stored).
func (s *Service) Requests(ctx context.Context, tx pgx.Tx, f RequestFilter) ([]ChatResult, error) {
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 100
	}
	return s.requests(ctx, tx, `WHERE ($1='' OR r.principal=$1) AND ($2='' OR r.alias=$2) AND ($3='' OR r.status=$3) AND ($4='' OR r.agent_id::text=$4) AND ($6='' OR (r.created_at,r.id) < (SELECT created_at,id FROM ai_requests WHERE id=nullif($6,'')::uuid))
		ORDER BY r.created_at DESC, r.id DESC LIMIT $5`, f.Principal, f.Alias, f.Status, f.AgentID, f.Limit, f.Before)
}

func (s *Service) requests(ctx context.Context, tx pgx.Tx, where string, args ...any) ([]ChatResult, error) {
	rows, err := tx.Query(ctx, `SELECT r.id::text, r.alias, r.model_id::text, COALESCE(m.version,''), COALESCE(e.name,''), r.status, COALESCE(r.refusal,''), r.classification,
		r.input_tokens, r.output_tokens, r.cost::float8, r.redactions, r.injection, r.attempts, r.latency_ms, r.principal, r.agent_id::text, r.created_at
		FROM ai_requests r LEFT JOIN ai_models m ON m.id=r.model_id LEFT JOIN ai_endpoints e ON e.id=r.endpoint_id `+where, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (ChatResult, error) {
		var c ChatResult
		var red, inj, att []byte
		err := r.Scan(&c.ID, &c.Alias, &c.ModelID, &c.ModelVersion, &c.Endpoint, &c.Status, &c.Refusal, &c.Classification, &c.InputTokens, &c.OutputTokens,
			&c.Cost, &red, &inj, &att, &c.LatencyMS, &c.Principal, &c.AgentID, &c.CreatedAt)
		_ = json.Unmarshal(red, &c.Redactions)
		_ = json.Unmarshal(inj, &c.Injection)
		_ = json.Unmarshal(att, &c.Attempts)
		c.InjectionScore = Score(c.Injection)
		return c, err
	})
}

// UsageRow is one group of the usage report.
type UsageRow struct {
	Key          string  `json:"key"`
	Requests     int     `json:"requests"`
	Refused      int     `json:"refused"`
	Failed       int     `json:"failed"`
	InputTokens  int64   `json:"input_tokens"`
	OutputTokens int64   `json:"output_tokens"`
	Cost         float64 `json:"cost"`
}

// Usage reports requests, tokens and cost grouped by principal, model (alias), endpoint,
// agent or day since a time (CAP-AIC-014).
func (s *Service) Usage(ctx context.Context, tx pgx.Tx, group string, since time.Time) ([]UsageRow, error) {
	keys := map[string]string{"principal": "r.principal", "model": "r.alias", "endpoint": "COALESCE(e.name,'(none)')", "agent": "COALESCE(a.name,'(people)')",
		"day": "to_char(date_trunc('day', r.created_at), 'YYYY-MM-DD')", "model_version": "COALESCE(m.name||'@'||m.version,'(none)')",
		"deployment_kind": "COALESCE(e.deployment_kind,'(none)')"}
	k, ok := keys[group]
	if !ok {
		return nil, bad("group must be principal, model, model_version, endpoint, deployment_kind, agent or day")
	}
	rows, err := tx.Query(ctx, `SELECT `+k+`, count(*), count(*) FILTER (WHERE r.status='refused'), count(*) FILTER (WHERE r.status='failed'),
		COALESCE(sum(r.input_tokens),0), COALESCE(sum(r.output_tokens),0), COALESCE(sum(r.cost),0)::float8
		FROM ai_requests r LEFT JOIN ai_endpoints e ON e.id=r.endpoint_id LEFT JOIN ai_agents a ON a.id=r.agent_id LEFT JOIN ai_models m ON m.id=r.model_id
		WHERE r.created_at >= $1 GROUP BY 1 ORDER BY 7 DESC, 1`, since)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (UsageRow, error) {
		var u UsageRow
		err := r.Scan(&u.Key, &u.Requests, &u.Refused, &u.Failed, &u.InputTokens, &u.OutputTokens, &u.Cost)
		u.Cost = round6(u.Cost)
		return u, err
	})
}

func boolRank(b bool) int {
	if b {
		return 1
	}
	return 0
}

// DeploymentKinds are where a model endpoint runs. Everything but external_api is self-hosted:
// customer_hosted is a server the organization runs itself, aetherion_managed is a model server
// that runs as a workload in this installation's inventory, and dedicated_gpu is reserved GPU
// capacity declared with its accelerator model and count.
var DeploymentKinds = []string{"external_api", "customer_hosted", "aetherion_managed", "dedicated_gpu"}
