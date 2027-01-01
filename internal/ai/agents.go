package ai

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/internal/tenancy"
)

// ---- agents (CAP-AIF-002..006) ----

// Agent is a non-human identity with an owner and bounded authority. It acts through a
// service account and short-lived tokens.
type Agent struct {
	ID               string    `json:"id"`
	AccountID        string    `json:"account_id"`
	Name             string    `json:"name"`
	OwnerID          string    `json:"owner_id"`
	Purpose          string    `json:"purpose"`
	Version          string    `json:"version"`
	Mode             string    `json:"mode"`
	Template         *string   `json:"template,omitempty"`
	Role             string    `json:"role"`
	Scopes           []string  `json:"scopes"`
	Tools            []string  `json:"tools"`
	MaxRisk          string    `json:"max_risk"`
	DailyTokens      int64     `json:"daily_tokens"`
	DailyCost        float64   `json:"daily_cost"`
	ToolCallsPerHour int       `json:"tool_calls_per_hour"`
	Egress           []string  `json:"egress"`
	RetentionDays    int       `json:"retention_days"`
	ExpiresAt        time.Time `json:"expires_at"`
	Status           string    `json:"status"`
	StatusReason     *string   `json:"status_reason,omitempty"`
	CreatedBy        string    `json:"created_by"`
	CreatedAt        time.Time `json:"created_at"`
	UsageToday       *Usage    `json:"usage_today,omitempty"`
}

// Usage is a principal's consumption.
type Usage struct {
	Tokens    int64   `json:"tokens"`
	Cost      float64 `json:"cost"`
	ToolCalls int     `json:"tool_calls_last_hour"`
}

func (a *Agent) inactive(now time.Time) string {
	switch {
	case a.Status != "active":
		return a.Status
	case !a.ExpiresAt.After(now):
		return "expired"
	}
	return ""
}

func (a *Agent) actor() string { return "service:agent-" + a.Name }

// AgentInput creates an agent.
type AgentInput struct {
	Name             string   `json:"name"`
	Purpose          string   `json:"purpose"`
	Version          string   `json:"version"`
	Mode             string   `json:"mode"` // assisted | supervised | autonomous
	Role             string   `json:"role"` // viewer | developer | operator
	Scopes           []string `json:"scopes"`
	Tools            []string `json:"tools"`
	MaxRisk          string   `json:"max_risk"`
	DailyTokens      int64    `json:"daily_tokens"`
	DailyCost        float64  `json:"daily_cost"`
	ToolCallsPerHour int      `json:"tool_calls_per_hour"`
	Egress           []string `json:"egress"`
	RetentionDays    int      `json:"retention_days"`
	TTLDays          int      `json:"ttl_days"`
	// Template names a lifecycle agent template (CAP-AIF-013); the agent can be narrower, never wider.
	Template string `json:"template"`
}

var (
	modes  = []string{"assisted", "supervised", "autonomous"}
	risks  = []string{"read", "write", "destructive"}
	riskIx = map[string]int{"read": 0, "write": 1, "destructive": 2}
)

// MaxAgentTTL bounds an agent's lifetime; it must be renewed by recreating it.
const MaxAgentTTL = 90

const agentSelect = `SELECT a.id::text, a.account_id::text, a.name, a.owner_id::text, a.purpose, a.version, a.mode, a.template, COALESCE(m.role,''), a.scopes, a.tools, a.max_risk,
	a.daily_tokens, a.daily_cost::float8, a.tool_calls_per_hour, a.egress, a.retention_days, a.expires_at, a.status, a.status_reason, a.created_by, a.created_at
	FROM ai_agents a LEFT JOIN memberships m ON m.user_id=a.account_id AND m.tenant_id=a.tenant_id`

func scanAgent(r pgx.Row) (*Agent, error) {
	var a Agent
	return &a, r.Scan(&a.ID, &a.AccountID, &a.Name, &a.OwnerID, &a.Purpose, &a.Version, &a.Mode, &a.Template, &a.Role, &a.Scopes, &a.Tools, &a.MaxRisk, &a.DailyTokens,
		&a.DailyCost, &a.ToolCallsPerHour, &a.Egress, &a.RetentionDays, &a.ExpiresAt, &a.Status, &a.StatusReason, &a.CreatedBy, &a.CreatedAt)
}

func validHost(h string) bool {
	h = strings.TrimPrefix(h, "*.")
	return h != "" && !strings.ContainsAny(h, "/:@ ") && strings.Contains(h, ".")
}

// CreateAgent creates the agent and its service account (system transaction: accounts are
// global). The agent's role can never exceed its creator's, and its token scopes must be
// granted by that role.
func (s *Service) CreateAgent(ctx context.Context, tenantID, cellID, orgSlug, creatorRole, ownerID, actor string, in AgentInput) (*Agent, error) {
	in.Name = strings.TrimSpace(in.Name)
	if err := applyTemplate(&in); err != nil {
		return nil, err
	}
	if !saName.MatchString(in.Name) || len(in.Name) > 34 {
		return nil, bad("name must be 2-34 lowercase letters, digits or dashes")
	}
	if strings.TrimSpace(in.Purpose) == "" || len(in.Purpose) > 500 {
		return nil, bad("purpose is required (at most 500 characters)")
	}
	if in.Version == "" {
		in.Version = "1"
	}
	if in.Mode == "" {
		in.Mode = "assisted"
	}
	if !slices.Contains(modes, in.Mode) {
		return nil, bad("mode must be assisted, supervised or autonomous")
	}
	if in.Role == "" {
		in.Role = "viewer"
	}
	if !slices.Contains([]string{"viewer", "developer", "operator"}, in.Role) {
		return nil, bad("agent role must be viewer, developer or operator")
	}
	for _, p := range authz.Roles[in.Role] {
		if !slices.Contains(authz.Roles[creatorRole], p) {
			return nil, forbidden("an agent's role cannot exceed yours: %s grants %s", in.Role, p)
		}
	}
	if len(in.Scopes) == 0 {
		in.Scopes = []string{"read"}
	}
	if !authz.ValidScopes(in.Scopes) {
		return nil, bad("scopes are not valid token scopes")
	}
	for _, sc := range in.Scopes {
		if sc != "read" && sc != "*" && !strings.HasSuffix(sc, ":*") && !authz.Check(authz.Subject{Role: in.Role}, sc).Allowed {
			return nil, bad("scope %s is not granted by role %s", sc, in.Role)
		}
	}
	if in.MaxRisk == "" {
		in.MaxRisk = "write"
		if in.Mode == "assisted" {
			in.MaxRisk = "read"
		}
	}
	if !slices.Contains(risks, in.MaxRisk) {
		return nil, bad("max_risk must be read, write or destructive")
	}
	if in.DailyTokens < 0 || in.DailyCost < 0 || in.ToolCallsPerHour < 0 {
		return nil, bad("budgets cannot be negative")
	}
	for _, h := range in.Egress {
		if !validHost(h) {
			return nil, bad("egress entry %q must be a host name or *.domain", h)
		}
	}
	if in.RetentionDays == 0 {
		in.RetentionDays = 30
	}
	if in.RetentionDays < 1 || in.RetentionDays > 3650 {
		return nil, bad("retention_days must be 1-3650")
	}
	if in.TTLDays == 0 {
		in.TTLDays = 30
	}
	if in.TTLDays < 1 || in.TTLDays > MaxAgentTTL {
		return nil, bad("ttl_days must be 1-%d", MaxAgentTTL)
	}
	if in.Tools == nil {
		in.Tools = []string{}
	}
	if in.Egress == nil {
		in.Egress = []string{}
	}
	var out *Agent
	err := s.DB.System(ctx, func(tx pgx.Tx) error {
		for _, t := range in.Tools {
			var ok bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM ai_tools WHERE tenant_id=$1 AND name=$2)`, tenantID, t).Scan(&ok); err != nil {
				return err
			}
			if !ok {
				return notFound("tool " + t)
			}
		}
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM ai_agents WHERE tenant_id=$1 AND name=$2)`, tenantID, in.Name).Scan(&exists); err != nil {
			return err
		}
		if exists {
			return conflict("agent %s exists", in.Name)
		}
		acct, err := s.Identity.CreateServiceAccount(ctx, tx, tenantID, orgSlug, "agent-"+in.Name, "AI agent: "+in.Purpose, ownerID)
		if err != nil {
			return conflict("cannot create the agent's account: %v", err)
		}
		if err := tenancy.UpsertMember(ctx, tx, tenantID, cellID, acct.ID, in.Role); err != nil {
			return err
		}
		id := ids.New()
		if _, err := tx.Exec(ctx, `INSERT INTO ai_agents (id, tenant_id, cell_id, account_id, name, owner_id, purpose, version, mode, scopes, tools, max_risk, daily_tokens,
			daily_cost, tool_calls_per_hour, egress, retention_days, expires_at, created_by, template) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,NULLIF($20,''))`,
			id, tenantID, cellID, acct.ID, in.Name, ownerID, in.Purpose, in.Version, in.Mode, in.Scopes, in.Tools, in.MaxRisk, in.DailyTokens, in.DailyCost,
			in.ToolCallsPerHour, in.Egress, in.RetentionDays, s.now().Add(time.Duration(in.TTLDays)*24*time.Hour), actor, in.Template); err != nil {
			return err
		}
		if err := s.audit(ctx, tx, tenantID, cellID, actor, "ai.agent.created", "ai_agent:"+id, "success", map[string]any{"name": in.Name, "mode": in.Mode,
			"role": in.Role, "scopes": in.Scopes, "tools": in.Tools, "max_risk": in.MaxRisk, "egress": in.Egress, "ttl_days": in.TTLDays, "template": in.Template}); err != nil {
			return err
		}
		out, err = scanAgent(tx.QueryRow(ctx, agentSelect+` WHERE a.id=$1`, id))
		return err
	})
	return out, err
}

// GetAgent loads an agent with today's usage.
func (s *Service) GetAgent(ctx context.Context, tx pgx.Tx, id string) (*Agent, error) {
	if !ids.Valid(id) {
		return nil, notFound("agent")
	}
	a, err := scanAgent(tx.QueryRow(ctx, agentSelect+` WHERE a.id=$1`, id))
	if err == pgx.ErrNoRows {
		return nil, notFound("agent")
	}
	if err != nil {
		return nil, err
	}
	u := &Usage{}
	if u.Tokens, u.Cost, err = usageToday(ctx, tx, a.actor()); err != nil {
		return nil, err
	}
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM ai_tool_calls WHERE agent_id=$1 AND created_at > now() - interval '1 hour'`, id).Scan(&u.ToolCalls); err != nil {
		return nil, err
	}
	a.UsageToday = u
	return a, nil
}

// Agents lists agents.
func (s *Service) Agents(ctx context.Context, tx pgx.Tx) ([]Agent, error) {
	rows, err := tx.Query(ctx, agentSelect+` ORDER BY a.name`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Agent, error) {
		a, err := scanAgent(r)
		return *a, err
	})
}

func (s *Service) agentByAccount(ctx context.Context, tx pgx.Tx, accountID string) (*Agent, error) {
	if !ids.Valid(accountID) {
		return nil, nil
	}
	a, err := scanAgent(tx.QueryRow(ctx, agentSelect+` WHERE a.account_id=$1`, accountID))
	if err == pgx.ErrNoRows {
		return nil, nil
	}
	return a, err
}

// AgentFor returns the agent behind a service account, or nil for people.
func (s *Service) AgentFor(ctx context.Context, tx pgx.Tx, accountID string) (*Agent, error) {
	return s.agentByAccount(ctx, tx, accountID)
}

// AgentAccount returns the agent's account and scopes for issuing a token, refusing inactive
// agents and capping the token's lifetime at the agent's expiry.
func (s *Service) AgentAccount(ctx context.Context, tx pgx.Tx, id string, ttl time.Duration) (accountID string, scopes []string, capped time.Duration, err error) {
	a, err := s.GetAgent(ctx, tx, id)
	if err != nil {
		return "", nil, 0, err
	}
	if r := a.inactive(s.now()); r != "" {
		return "", nil, 0, conflict("agent is %s", r)
	}
	if ttl <= 0 || ttl > 24*time.Hour {
		ttl = time.Hour
	}
	if left := a.ExpiresAt.Sub(s.now()); ttl > left {
		ttl = left
	}
	return a.AccountID, a.Scopes, ttl, nil
}

// RevokeAgent is the per-agent kill switch: the agent is revoked, its account disabled, its
// tokens revoked and its pending tool calls rejected, in one transaction.
func (s *Service) RevokeAgent(ctx context.Context, tenantID, cellID, actor, id, reason string) (*Agent, error) {
	if strings.TrimSpace(reason) == "" {
		return nil, bad("a reason is required")
	}
	if !ids.Valid(id) {
		return nil, notFound("agent")
	}
	var out *Agent
	err := s.DB.System(ctx, func(tx pgx.Tx) error {
		var account string
		if err := tx.QueryRow(ctx, `UPDATE ai_agents SET status='revoked', status_reason=$3 WHERE id=$1 AND tenant_id=$2 RETURNING account_id::text`, id, tenantID, reason).Scan(&account); err != nil {
			return notFound("agent")
		}
		if err := s.Identity.DisableUser(ctx, tx, account, actor, "agent revoked: "+reason); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE ai_tool_calls SET status='rejected', decided_by=$2, decided_at=now(), reasons=array_append(reasons, 'agent revoked') WHERE agent_id=$1 AND status='pending'`, id, actor)
		if err != nil {
			return err
		}
		if err := s.audit(ctx, tx, tenantID, cellID, actor, "ai.agent.revoked", "ai_agent:"+id, "success", map[string]any{"reason": reason, "pending_rejected": tag.RowsAffected()}); err != nil {
			return err
		}
		out, err = scanAgent(tx.QueryRow(ctx, agentSelect+` WHERE a.id=$1`, id))
		return err
	})
	return out, err
}

// Housekeeping expires agents past their expiry (disabling their accounts) and deletes agent
// request traces and tool calls older than each agent's retention.
func (s *Service) Housekeeping(ctx context.Context) (expired, purged int, err error) {
	err = s.DB.System(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `UPDATE ai_agents SET status='expired', status_reason='reached its expiry' WHERE status='active' AND expires_at <= now()
			RETURNING id::text, tenant_id::text, cell_id, account_id::text`)
		if err != nil {
			return err
		}
		type ex struct{ id, tenant, cell, account string }
		list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (ex, error) {
			var e ex
			return e, r.Scan(&e.id, &e.tenant, &e.cell, &e.account)
		})
		if err != nil {
			return err
		}
		for _, e := range list {
			if err := s.Identity.DisableUser(ctx, tx, e.account, "system:ai", "agent expired"); err != nil {
				return err
			}
			if err := s.audit(ctx, tx, e.tenant, e.cell, "system:ai", "ai.agent.expired", "ai_agent:"+e.id, "success", nil); err != nil {
				return err
			}
		}
		expired = len(list)
		t1, err := tx.Exec(ctx, `DELETE FROM ai_requests r USING ai_agents a WHERE r.agent_id=a.id AND r.created_at < now() - make_interval(days => a.retention_days)`)
		if err != nil {
			return err
		}
		t2, err := tx.Exec(ctx, `DELETE FROM ai_tool_calls c USING ai_agents a WHERE c.agent_id=a.id AND c.status NOT IN ('pending') AND c.created_at < now() - make_interval(days => a.retention_days)`)
		if err != nil {
			return err
		}
		purged = int(t1.RowsAffected() + t2.RowsAffected())
		return nil
	})
	return
}

// RunHousekeeping runs Housekeeping every interval until ctx ends.
func (s *Service) RunHousekeeping(ctx context.Context, every time.Duration, log func(string, ...any)) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if _, _, err := s.Housekeeping(ctx); err != nil && log != nil {
				log("ai housekeeping failed", "err", err)
			}
		}
	}
}

// ---- tools (CAP-AIF-007) ----

// Tool is a capability agents may call.
type Tool struct {
	ID          string          `json:"id"`
	Name        string          `json:"name"`
	Kind        string          `json:"kind"`
	Description string          `json:"description"`
	Risk        string          `json:"risk"`
	Permission  string          `json:"permission"`
	TargetURL   string          `json:"target_url"`
	InputSchema json.RawMessage `json:"input_schema"`
	CreatedBy   string          `json:"created_by"`
	CreatedAt   time.Time       `json:"created_at"`
}

// ToolInput registers a tool.
type ToolInput struct {
	Name        string          `json:"name"`
	Kind        string          `json:"kind"`
	Description string          `json:"description"`
	Risk        string          `json:"risk"`
	Permission  string          `json:"permission"`
	TargetURL   string          `json:"target_url"`
	InputSchema json.RawMessage `json:"input_schema"`
}

const toolSelect = `SELECT id::text, name, kind, description, risk, permission, target_url, input_schema, created_by, created_at FROM ai_tools`

func scanTool(r pgx.Row) (*Tool, error) {
	var t Tool
	return &t, r.Scan(&t.ID, &t.Name, &t.Kind, &t.Description, &t.Risk, &t.Permission, &t.TargetURL, &t.InputSchema, &t.CreatedBy, &t.CreatedAt)
}

// schema is the subset of JSON Schema the platform enforces on tool arguments.
type schema struct {
	Type       string            `json:"type"`
	Required   []string          `json:"required"`
	Properties map[string]schema `json:"properties"`
	Enum       []any             `json:"enum"`
}

// CreateTool registers a tool.
func (s *Service) CreateTool(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in ToolInput) (*Tool, error) {
	if !nameRe.MatchString(in.Name) {
		return nil, bad("name must be lowercase letters, digits, dots, dashes or underscores")
	}
	if !slices.Contains([]string{"mcp", "openapi", "sdk", "cli", "event", "webhook"}, in.Kind) {
		return nil, bad("kind must be mcp, openapi, sdk, cli, event or webhook")
	}
	if !slices.Contains(risks, in.Risk) {
		return nil, bad("risk must be read, write or destructive")
	}
	if in.Permission != "" && !slices.Contains(authz.AllPermissions, in.Permission) {
		return nil, bad("permission %s is not a platform permission", in.Permission)
	}
	if in.TargetURL != "" {
		u, err := url.Parse(in.TargetURL)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil {
			return nil, bad("target_url must be an http(s) URL without credentials")
		}
	}
	if len(in.InputSchema) == 0 {
		in.InputSchema = json.RawMessage(`{"type":"object"}`)
	}
	var sc schema
	if err := json.Unmarshal(in.InputSchema, &sc); err != nil || sc.Type != "object" {
		return nil, bad("input_schema must be a JSON Schema object with type object")
	}
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO ai_tools (id, tenant_id, cell_id, name, kind, description, risk, permission, target_url, input_schema, created_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, id, tenantID, cellID, in.Name, in.Kind, in.Description, in.Risk, in.Permission, in.TargetURL, in.InputSchema, actor); err != nil {
		if strings.Contains(err.Error(), "ai_tools_tenant_id_name_key") {
			return nil, conflict("tool %s exists", in.Name)
		}
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "ai.tool.registered", "ai_tool:"+id, "success", map[string]any{"name": in.Name, "kind": in.Kind, "risk": in.Risk,
		"permission": in.Permission, "target_url": in.TargetURL}); err != nil {
		return nil, err
	}
	return scanTool(tx.QueryRow(ctx, toolSelect+` WHERE id=$1`, id))
}

// Tools lists tools.
func (s *Service) Tools(ctx context.Context, tx pgx.Tx) ([]Tool, error) {
	rows, err := tx.Query(ctx, toolSelect+` ORDER BY name`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Tool, error) {
		t, err := scanTool(r)
		return *t, err
	})
}

// checkArgs validates arguments against the tool's schema subset.
func checkArgs(sc schema, args map[string]any) []string {
	var errs []string
	for _, k := range sc.Required {
		if _, ok := args[k]; !ok {
			errs = append(errs, "argument "+k+" is required")
		}
	}
	for k, v := range args {
		p, ok := sc.Properties[k]
		if !ok {
			if len(sc.Properties) > 0 {
				errs = append(errs, "argument "+k+" is not declared")
			}
			continue
		}
		okType := true
		switch p.Type {
		case "string":
			_, okType = v.(string)
		case "number", "integer":
			_, okType = v.(float64)
		case "boolean":
			_, okType = v.(bool)
		case "object":
			_, okType = v.(map[string]any)
		case "array":
			_, okType = v.([]any)
		}
		if !okType {
			errs = append(errs, fmt.Sprintf("argument %s must be %s", k, p.Type))
		}
		if len(p.Enum) > 0 && !slices.Contains(p.Enum, v) {
			errs = append(errs, "argument "+k+" is not an allowed value")
		}
	}
	slices.Sort(errs)
	return errs
}

// hostAllowed matches a host against egress rules (exact names or *.domain).
func hostAllowed(host string, rules []string) bool {
	host = strings.ToLower(host)
	for _, r := range rules {
		r = strings.ToLower(r)
		if r == host || (strings.HasPrefix(r, "*.") && strings.HasSuffix(host, r[1:])) {
			return true
		}
	}
	return false
}

// urlRe matches an argument that is an address, in any scheme and case, and also without a
// scheme (//host/path), which many HTTP clients accept. An address mentioned inside a longer
// text is not a destination.
var urlRe = regexp.MustCompile(`(?i)^\s*(?:[a-z][a-z0-9+.-]*:)?//\S+`)

// urlsIn finds URL-valued arguments (at any depth).
func urlsIn(v any, out *[]string) {
	switch x := v.(type) {
	case string:
		if m := urlRe.FindString(x); m != "" {
			*out = append(*out, strings.TrimSpace(m))
		}
	case map[string]any:
		for _, y := range x {
			urlsIn(y, out)
		}
	case []any:
		for _, y := range x {
			urlsIn(y, out)
		}
	}
}

// ---- per-call tool authorization (CAP-AIF-008, CAP-AIF-009, CAP-AIF-010) ----

// ToolCall is one authorization decision and its outcome.
type ToolCall struct {
	ID                string          `json:"id"`
	AgentID           string          `json:"agent_id"`
	Agent             string          `json:"agent"`
	Tool              string          `json:"tool"`
	Risk              string          `json:"risk"`
	Arguments         json.RawMessage `json:"arguments"`
	ArgumentsSHA256   string          `json:"arguments_sha256"`
	ContextRequestID  *string         `json:"context_request_id,omitempty"`
	ContextToolCallID *string         `json:"context_tool_call_id,omitempty"`
	Decision          string          `json:"decision"`
	Reasons           []string        `json:"reasons"`
	Status            string          `json:"status"`
	DecidedBy         *string         `json:"decided_by,omitempty"`
	DecidedAt         *time.Time      `json:"decided_at,omitempty"`
	Result            json.RawMessage `json:"result,omitempty"`
	ResultInjection   []Finding       `json:"result_injection"`
	Tainted           bool            `json:"result_tainted"`
	CreatedAt         time.Time       `json:"created_at"`
}

const callSelect = `SELECT c.id::text, c.agent_id::text, a.name, t.name, t.risk, c.arguments, c.arguments_sha256, c.context_request_id::text, c.context_tool_call_id::text,
	c.decision, c.reasons, c.status, c.decided_by, c.decided_at, c.result, c.result_injection, c.created_at
	FROM ai_tool_calls c JOIN ai_agents a ON a.id=c.agent_id JOIN ai_tools t ON t.id=c.tool_id`

func scanCall(r pgx.Row) (*ToolCall, error) {
	var c ToolCall
	var inj []byte
	if err := r.Scan(&c.ID, &c.AgentID, &c.Agent, &c.Tool, &c.Risk, &c.Arguments, &c.ArgumentsSHA256, &c.ContextRequestID, &c.ContextToolCallID, &c.Decision,
		&c.Reasons, &c.Status, &c.DecidedBy, &c.DecidedAt, &c.Result, &inj, &c.CreatedAt); err != nil {
		return nil, err
	}
	_ = json.Unmarshal(inj, &c.ResultInjection)
	if c.ResultInjection == nil {
		c.ResultInjection = []Finding{}
	}
	c.Tainted = Score(c.ResultInjection) >= InjectionThreshold
	return &c, nil
}

// GetToolCall loads one call.
func (s *Service) GetToolCall(ctx context.Context, tx pgx.Tx, id string) (*ToolCall, error) {
	if !ids.Valid(id) {
		return nil, notFound("tool call")
	}
	c, err := scanCall(tx.QueryRow(ctx, callSelect+` WHERE c.id=$1`, id))
	if err == pgx.ErrNoRows {
		return nil, notFound("tool call")
	}
	return c, err
}

// ToolCalls lists calls, newest first.
func (s *Service) ToolCalls(ctx context.Context, tx pgx.Tx, agentID, status string, before string, limit int) ([]ToolCall, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := tx.Query(ctx, callSelect+` WHERE ($1='' OR c.agent_id::text=$1) AND ($2='' OR c.status=$2) AND ($4='' OR (c.created_at,c.id) < (SELECT created_at,id FROM ai_tool_calls WHERE id=nullif($4,'')::uuid)) ORDER BY c.created_at DESC, c.id DESC LIMIT $3`, agentID, status, limit, before)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (ToolCall, error) {
		c, err := scanCall(r)
		return *c, err
	})
}

// ToolCallInput asks to call a tool.
type ToolCallInput struct {
	Tool              string         `json:"tool"`
	Arguments         map[string]any `json:"arguments"`
	ContextRequestID  string         `json:"context_request_id"`
	ContextToolCallID string         `json:"context_tool_call_id"`
}

// AuthorizeToolCall decides whether the calling agent may call a tool now. Hard rules deny
// (kill switch, inactive agent, tool not granted, permission outside the agent's role and
// scopes, risk above the agent's ceiling, egress outside its allowlist, rate, invalid
// arguments). Otherwise the mode decides: assisted agents need approval for anything that
// is not read-only, supervised agents for destructive calls, and autonomous agents act within
// their ceiling. A call whose context is tainted by likely prompt injection always needs a
// person's approval unless it is read-only. Every decision is recorded and audited.
func (s *Service) AuthorizeToolCall(ctx context.Context, tx pgx.Tx, tenantID, cellID, accountID string, in ToolCallInput) (*ToolCall, error) {
	a, err := s.agentByAccount(ctx, tx, accountID)
	if err != nil {
		return nil, err
	}
	if a == nil {
		return nil, forbidden("only agents request tool calls; people act through the API directly")
	}
	t, err := scanTool(tx.QueryRow(ctx, toolSelect+` WHERE name=$1`, in.Tool))
	if err == pgx.ErrNoRows {
		return nil, notFound("tool " + in.Tool)
	} else if err != nil {
		return nil, err
	}
	if in.Arguments == nil {
		in.Arguments = map[string]any{}
	}
	// Calls of one agent are decided one after another, so the hourly limit holds for calls sent at once.
	if _, err := tx.Exec(ctx, `SELECT 1 FROM ai_agents WHERE id=$1 FOR UPDATE`, a.ID); err != nil {
		return nil, err
	}
	args, _ := json.Marshal(in.Arguments)
	if len(args) > 64<<10 {
		return nil, bad("arguments are limited to 64 KiB")
	}
	sum := sha256.Sum256(args)
	pol, err := s.GetPolicy(ctx, tx)
	if err != nil {
		return nil, err
	}
	var deny, review []string
	if pol.KillSwitch {
		deny = append(deny, "organization kill switch is engaged")
	}
	if r := a.inactive(s.now()); r != "" {
		deny = append(deny, "agent is "+r)
	}
	if !slices.Contains(a.Tools, t.Name) {
		deny = append(deny, "tool "+t.Name+" is not granted to this agent")
	}
	if t.Permission != "" && !authz.Check(authz.Subject{Role: a.Role, Scopes: a.Scopes, Service: true}, t.Permission).Allowed {
		deny = append(deny, "agent's role and scopes do not grant "+t.Permission)
	}
	if riskIx[t.Risk] > riskIx[a.MaxRisk] {
		deny = append(deny, fmt.Sprintf("tool risk %s exceeds the agent's ceiling %s", t.Risk, a.MaxRisk))
	}
	var targets []string
	if t.TargetURL != "" {
		targets = append(targets, t.TargetURL)
	}
	urlsIn(in.Arguments, &targets)
	for _, raw := range targets {
		u, err := url.Parse(raw)
		if err != nil || !hostAllowed(u.Hostname(), a.Egress) {
			host := raw
			if err == nil {
				host = u.Hostname()
			}
			deny = append(deny, "egress to "+host+" is outside the agent's allowlist")
		}
	}
	var sc schema
	_ = json.Unmarshal(t.InputSchema, &sc)
	deny = append(deny, checkArgs(sc, in.Arguments)...)
	if a.ToolCallsPerHour > 0 {
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM ai_tool_calls WHERE agent_id=$1 AND created_at > now() - interval '1 hour'`, a.ID).Scan(&n); err != nil {
			return nil, err
		}
		if n >= a.ToolCallsPerHour {
			deny = append(deny, fmt.Sprintf("rate limit: %d tool calls per hour", a.ToolCallsPerHour))
		}
	}
	// Taint tracking: the model output or tool result this call relies on.
	var ctxReq, ctxCall *string
	if in.ContextRequestID != "" {
		if !ids.Valid(in.ContextRequestID) {
			return nil, bad("context_request_id is not an id")
		}
		var inj []byte
		var agentID *string
		if err := tx.QueryRow(ctx, `SELECT injection, agent_id::text FROM ai_requests WHERE id=$1`, in.ContextRequestID).Scan(&inj, &agentID); err != nil {
			return nil, notFound("context request")
		}
		if agentID == nil || *agentID != a.ID {
			return nil, forbidden("context request belongs to another principal")
		}
		var fs []Finding
		_ = json.Unmarshal(inj, &fs)
		if Score(fs) >= InjectionThreshold {
			review = append(review, "context request contains likely prompt injection")
		}
		ctxReq = &in.ContextRequestID
	}
	if in.ContextToolCallID != "" {
		prev, err := s.GetToolCall(ctx, tx, in.ContextToolCallID)
		if err != nil {
			return nil, err
		}
		if prev.AgentID != a.ID {
			return nil, forbidden("context tool call belongs to another agent")
		}
		if prev.Tainted {
			review = append(review, "context tool result contains likely prompt injection")
		}
		ctxCall = &in.ContextToolCallID
	}
	// The agent names its context itself. What it read a moment ago may steer it whether or not
	// it says so, so recent tainted content counts too.
	if len(review) == 0 {
		src, err := recentTaint(ctx, tx, a.ID)
		if err != nil {
			return nil, err
		}
		if src != "" {
			review = append(review, src+" in the last "+strconv.Itoa(taintMinutes)+" minutes contains likely prompt injection")
		}
	}
	switch {
	case a.Mode == "assisted" && t.Risk != "read":
		review = append(review, "assisted mode: a person reviews every change")
	case a.Mode == "supervised" && t.Risk == "destructive":
		review = append(review, "supervised mode: destructive calls need approval")
	}
	if t.Risk == "read" {
		review = slices.DeleteFunc(review, func(r string) bool { return strings.Contains(r, "prompt injection") })
	}
	decision, status, reasons := "allow", "allowed", []string{}
	switch {
	case len(deny) > 0:
		decision, status, reasons = "deny", "denied", deny
	case len(review) > 0:
		decision, status, reasons = "needs_approval", "pending", review
	default:
		reasons = append(reasons, fmt.Sprintf("%s mode allows %s calls to %s", a.Mode, t.Risk, t.Name))
	}
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO ai_tool_calls (id, tenant_id, cell_id, agent_id, tool_id, arguments, arguments_sha256, context_request_id, context_tool_call_id,
		decision, reasons, status) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`, id, tenantID, cellID, a.ID, t.ID, args, hex.EncodeToString(sum[:]), ctxReq, ctxCall,
		decision, reasons, status); err != nil {
		return nil, err
	}
	outcome := map[string]string{"allow": "success", "needs_approval": "pending", "deny": "denied"}[decision]
	if err := s.audit(ctx, tx, tenantID, cellID, a.actor(), "ai.tool_call."+decision, "ai_tool_call:"+id, outcome, map[string]any{"agent": a.Name, "tool": t.Name,
		"risk": t.Risk, "mode": a.Mode, "reasons": reasons, "arguments_sha256": hex.EncodeToString(sum[:])}); err != nil {
		return nil, err
	}
	return s.GetToolCall(ctx, tx, id)
}

// taintMinutes is how long an agent's later calls are reviewed after it met likely injection.
const taintMinutes = 30

// recentTaint names the newest recent request or tool result of the agent that contains
// likely prompt injection, or returns "".
func recentTaint(ctx context.Context, tx pgx.Tx, agentID string) (string, error) {
	rows, err := tx.Query(ctx, `SELECT src, injection FROM (
			(SELECT 'a model request' AS src, injection, created_at FROM ai_requests WHERE agent_id=$1 AND injection <> '[]' AND created_at > now() - make_interval(mins => $2)
				ORDER BY created_at DESC LIMIT 200)
			UNION ALL
			(SELECT 'a tool result', result_injection, created_at FROM ai_tool_calls WHERE agent_id=$1 AND result_injection <> '[]' AND created_at > now() - make_interval(mins => $2)
				ORDER BY created_at DESC LIMIT 200)) x ORDER BY created_at DESC`, agentID, taintMinutes)
	if err != nil {
		return "", err
	}
	found := ""
	var src string
	var inj []byte
	_, err = pgx.ForEachRow(rows, []any{&src, &inj}, func() error {
		var fs []Finding
		if err := json.Unmarshal(inj, &fs); err != nil {
			return err
		}
		if found == "" && Score(fs) >= InjectionThreshold {
			found = src
		}
		return nil
	})
	return found, err
}

// DecideToolCall approves or rejects a pending call. Only people decide, never an agent.
func (s *Service) DecideToolCall(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, accountID, id string, approve bool, note string) (*ToolCall, error) {
	if a, err := s.agentByAccount(ctx, tx, accountID); err != nil {
		return nil, err
	} else if a != nil {
		return nil, forbidden("agents cannot approve tool calls")
	}
	c, err := s.GetToolCall(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if c.Status != "pending" {
		return nil, conflict("tool call is %s, not pending", c.Status)
	}
	if pol, err := s.GetPolicy(ctx, tx); err != nil {
		return nil, err
	} else if approve && pol.KillSwitch {
		return nil, &Error{423, "the organization kill switch is engaged"}
	}
	st := "rejected"
	if approve {
		st = "approved"
	}
	if tag, err := tx.Exec(ctx, `UPDATE ai_tool_calls SET status=$2, decided_by=$3, decided_at=now(), reasons=CASE WHEN $4<>'' THEN array_append(reasons, $4) ELSE reasons END WHERE id=$1 AND status='pending'`,
		id, st, actor, note); err != nil {
		return nil, err
	} else if tag.RowsAffected() == 0 {
		return nil, conflict("someone else has just decided this tool call")
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "ai.tool_call."+st, "ai_tool_call:"+id, "success", map[string]any{"agent": c.Agent, "tool": c.Tool, "note": note}); err != nil {
		return nil, err
	}
	return s.GetToolCall(ctx, tx, id)
}

// ReportToolResult records the outcome of an allowed or approved call. The result is
// untrusted: it is scanned for prompt injection, and later calls that cite it are reviewed.
func (s *Service) ReportToolResult(ctx context.Context, tx pgx.Tx, tenantID, cellID, accountID, id string, ok bool, result json.RawMessage) (*ToolCall, error) {
	a, err := s.agentByAccount(ctx, tx, accountID)
	if err != nil {
		return nil, err
	}
	c, err := s.GetToolCall(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if a == nil || c.AgentID != a.ID {
		return nil, forbidden("only the calling agent reports a result")
	}
	if c.Status != "allowed" && c.Status != "approved" {
		return nil, conflict("tool call is %s; only allowed or approved calls run", c.Status)
	}
	if len(result) > 256<<10 {
		return nil, bad("results are limited to 256 KiB")
	}
	if len(result) == 0 {
		result = json.RawMessage(`null`)
	}
	if !json.Valid(result) {
		return nil, bad("result must be JSON")
	}
	_, fs := Scan(string(result), "tool:"+c.Tool)
	if fs == nil {
		fs = []Finding{}
	}
	inj, _ := json.Marshal(fs)
	st := "completed"
	if !ok {
		st = "failed"
	}
	if _, err := tx.Exec(ctx, `UPDATE ai_tool_calls SET status=$2, result=$3, result_injection=$4 WHERE id=$1`, id, st, result, inj); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, a.actor(), "ai.tool_call."+st, "ai_tool_call:"+id, map[bool]string{true: "success", false: "failure"}[ok],
		map[string]any{"tool": c.Tool, "injection_score": Score(fs)}); err != nil {
		return nil, err
	}
	return s.GetToolCall(ctx, tx, id)
}
