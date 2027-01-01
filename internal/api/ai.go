package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/ai"
	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/platform/httpx"
)

func (s *Server) aiRead(w http.ResponseWriter, r *http.Request, fn func(t *tenantCtx, tx pgx.Tx) (any, error)) {
	s.opsTx(w, r, authz.AIRead, 200, fn)
}

// ---- gateway ----

func (s *Server) aiChat(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[ai.ChatInput](w, r)
	if !ok {
		return
	}
	t := s.org(w, r, authz.AIUse)
	if t == nil {
		return
	}
	res, err := s.AI.Chat(r.Context(), t.Org.ID, t.Org.CellID, ai.Caller{Actor: t.actor(), Role: t.Org.Role, UserID: t.P.UserID}, in)
	var ae *ai.Error
	if errors.As(err, &ae) && res != nil {
		e := httpx.Errorf(ae.Code, aiErrCode(ae.Code), "%s", ae.Msg)
		b, _ := json.Marshal(res)
		var trace map[string]any
		_ = json.Unmarshal(b, &trace)
		e.Details = map[string]any{"request": trace}
		httpx.Fail(w, r, e)
		return
	}
	if err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, res)
}

func aiErrCode(c int) string {
	if s, ok := map[int]string{413: "too_large", 422: "sensitive_data", 423: "halted", 424: "dependency_unavailable", 429: "rate_limited", 503: "unavailable"}[c]; ok {
		return s
	}
	return errCode(c)
}

func (s *Server) aiScan(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[struct {
		Content string `json:"content"`
		Source  string `json:"source"`
	}](w, r)
	if !ok {
		return
	}
	if t := s.org(w, r, authz.AIRead); t == nil {
		return
	}
	clean, fs := ai.Scan(in.Content, in.Source)
	if fs == nil {
		fs = []ai.Finding{}
	}
	score := ai.Score(fs)
	httpx.JSON(w, 200, map[string]any{"findings": fs, "score": score, "likely_injection": score >= ai.InjectionThreshold, "cleaned": clean})
}

func (s *Server) listAIRequests(w http.ResponseWriter, r *http.Request) {
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	s.aiRead(w, r, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		q := r.URL.Query()
		out, err := s.AI.Requests(r.Context(), tx, ai.RequestFilter{Before: before, Principal: q.Get("principal"), Alias: q.Get("model"), Status: q.Get("status"),
			AgentID: q.Get("agent_id"), Limit: httpx.QueryInt(r, "limit", 100, 1, 500)})
		return map[string]any{"items": orEmpty(out)}, err
	})
}

func (s *Server) getAIRequest(w http.ResponseWriter, r *http.Request) {
	s.aiRead(w, r, func(t *tenantCtx, tx pgx.Tx) (any, error) { return s.AI.GetRequest(r.Context(), tx, r.PathValue("id")) })
}

func (s *Server) aiUsage(w http.ResponseWriter, r *http.Request) {
	s.aiRead(w, r, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		since := time.Now().UTC().AddDate(0, 0, -httpx.QueryInt(r, "days", 30, 1, 366))
		group := r.URL.Query().Get("group")
		if group == "" {
			group = "model"
		}
		out, err := s.AI.Usage(r.Context(), tx, group, since)
		return map[string]any{"group": group, "since": since, "items": orEmpty(out)}, err
	})
}

// ---- endpoints, models, aliases, policy ----

func (s *Server) listAIEndpoints(w http.ResponseWriter, r *http.Request) {
	s.aiRead(w, r, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.AI.Endpoints(r.Context(), tx)
		return map[string]any{"items": out}, err
	})
}

func (s *Server) createAIEndpoint(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[ai.EndpointInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.AIManage, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.AI.CreateEndpoint(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
	})
}

func (s *Server) setAIEndpoint(enabled bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.opsTx(w, r, authz.AIManage, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
			return s.AI.SetEndpointEnabled(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), enabled)
		})
	}
}

func (s *Server) checkAIEndpoint(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.AIManage, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.AI.CheckEndpoint(r.Context(), tx, t.Org.ID, r.PathValue("id"))
	})
}

func (s *Server) listAIModels(w http.ResponseWriter, r *http.Request) {
	s.aiRead(w, r, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.AI.Models(r.Context(), tx)
		return map[string]any{"items": orEmpty(out)}, err
	})
}

func (s *Server) createAIModel(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[ai.ModelInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.AIManage, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.AI.CreateModel(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
	})
}

func (s *Server) deprecateAIModel(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.AIManage, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.AI.DeprecateModel(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"))
	})
}

func (s *Server) listAIAliases(w http.ResponseWriter, r *http.Request) {
	s.aiRead(w, r, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.AI.Aliases(r.Context(), tx)
		return map[string]any{"items": out}, err
	})
}

func (s *Server) putAIAlias(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[ai.AliasInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.AIManage, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.AI.PutAlias(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("alias"), in)
	})
}

func (s *Server) getAIAlias(w http.ResponseWriter, r *http.Request) {
	s.aiRead(w, r, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		a, err := s.AI.GetAlias(r.Context(), tx, r.PathValue("alias"))
		if err != nil {
			return nil, err
		}
		h, err := s.AI.AliasHistory(r.Context(), tx, r.PathValue("alias"))
		return map[string]any{"alias": a, "history": h}, err
	})
}

func (s *Server) rollbackAIAlias(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.AIManage, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.AI.RollbackAlias(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("alias"))
	})
}

func (s *Server) getAIPolicy(w http.ResponseWriter, r *http.Request) {
	s.aiRead(w, r, func(t *tenantCtx, tx pgx.Tx) (any, error) { return s.AI.GetPolicy(r.Context(), tx) })
}

func (s *Server) putAIPolicy(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[struct {
		AllowedRegions  []string `json:"allowed_regions"`
		RedactionMode   string   `json:"redaction_mode"`
		ExtraPatterns   []string `json:"extra_patterns"`
		UserDailyTokens int64    `json:"user_daily_tokens"`
		UserDailyCost   float64  `json:"user_daily_cost"`
		RPM             int      `json:"rpm"`
	}](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.AIManage, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.AI.PutPolicy(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), ai.Policy{AllowedRegions: in.AllowedRegions, RedactionMode: in.RedactionMode,
			ExtraPatterns: in.ExtraPatterns, UserDailyTokens: in.UserDailyTokens, UserDailyCost: in.UserDailyCost, RPM: in.RPM})
	})
}

func (s *Server) aiKillSwitch(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[struct {
		Engaged bool   `json:"engaged"`
		Reason  string `json:"reason"`
	}](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.AIAgents, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.AI.SetKillSwitch(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in.Engaged, in.Reason)
	})
}

// ---- agents ----

func (s *Server) listAIAgents(w http.ResponseWriter, r *http.Request) {
	s.aiRead(w, r, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.AI.Agents(r.Context(), tx)
		return map[string]any{"items": orEmpty(out)}, err
	})
}

func (s *Server) createAIAgent(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[ai.AgentInput](w, r)
	if !ok {
		return
	}
	t := s.org(w, r, authz.AIAgents)
	if t == nil {
		return
	}
	if t.P.Kind != "user" {
		httpx.Fail(w, r, httpx.Errorf(403, "forbidden", "agents are created by people from an interactive session"))
		return
	}
	a, err := s.AI.CreateAgent(r.Context(), t.Org.ID, t.Org.CellID, t.Org.Slug, t.Org.Role, t.P.UserID, t.actor(), in)
	if err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 201, a)
}

func (s *Server) getAIAgent(w http.ResponseWriter, r *http.Request) {
	s.aiRead(w, r, func(t *tenantCtx, tx pgx.Tx) (any, error) { return s.AI.GetAgent(r.Context(), tx, r.PathValue("id")) })
}

func (s *Server) revokeAIAgent(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[struct {
		Reason string `json:"reason"`
	}](w, r)
	if !ok {
		return
	}
	t := s.org(w, r, authz.AIAgents)
	if t == nil {
		return
	}
	a, err := s.AI.RevokeAgent(r.Context(), t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), in.Reason)
	if err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, a)
}

// issueAIAgentToken mints a short-lived token for the agent (at most 24 hours, never past the
// agent's expiry), scoped to the agent's scopes.
func (s *Server) issueAIAgentToken(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[struct {
		TTLMinutes int `json:"ttl_minutes"`
	}](w, r)
	if !ok {
		return
	}
	t := s.org(w, r, authz.AIAgents)
	if t == nil {
		return
	}
	if t.P.Kind != "user" {
		httpx.Fail(w, r, httpx.Errorf(403, "forbidden", "API tokens cannot mint other tokens"))
		return
	}
	var out map[string]any
	err := s.tx(r, t, func(tx pgx.Tx) error {
		acct, scopes, ttl, err := s.AI.AgentAccount(r.Context(), tx, r.PathValue("id"), time.Duration(in.TTLMinutes)*time.Minute)
		if err != nil {
			return err
		}
		plain, tok, err := s.Identity.CreateServiceToken(r.Context(), tx, t.Org.ID, t.Org.CellID, acct, t.P.UserID, "agent session", scopes, ttl)
		if err != nil {
			return err
		}
		out = map[string]any{"token": plain, "meta": tok, "note": "store this token now; it is not shown again"}
		return s.auditTx(r, tx, t, "ai.agent.token_issued", "token:"+tok.ID, map[string]any{"agent_id": r.PathValue("id"), "scopes": scopes, "ttl_seconds": int(ttl.Seconds())})
	})
	if err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 201, out)
}

// ---- tools and tool calls ----

func (s *Server) listAITools(w http.ResponseWriter, r *http.Request) {
	s.aiRead(w, r, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.AI.Tools(r.Context(), tx)
		return map[string]any{"items": orEmpty(out)}, err
	})
}

func (s *Server) createAITool(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[ai.ToolInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.AIManage, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.AI.CreateTool(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
	})
}

func (s *Server) requestAIToolCall(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[ai.ToolCallInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.AITool, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.AI.AuthorizeToolCall(r.Context(), tx, t.Org.ID, t.Org.CellID, t.P.UserID, in)
	})
}

func (s *Server) listAIToolCalls(w http.ResponseWriter, r *http.Request) {
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	s.aiRead(w, r, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.AI.ToolCalls(r.Context(), tx, r.URL.Query().Get("agent_id"), r.URL.Query().Get("status"), before, httpx.QueryInt(r, "limit", 100, 1, 500))
		return map[string]any{"items": orEmpty(out)}, err
	})
}

func (s *Server) getAIToolCall(w http.ResponseWriter, r *http.Request) {
	s.aiRead(w, r, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.AI.GetToolCall(r.Context(), tx, r.PathValue("id"))
	})
}

func (s *Server) decideAIToolCall(approve bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		in, ok := decodeInto[struct {
			Note string `json:"note"`
		}](w, r)
		if !ok {
			return
		}
		s.opsTx(w, r, authz.AIApprove, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
			return s.AI.DecideToolCall(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), t.P.UserID, r.PathValue("id"), approve, in.Note)
		})
	}
}

func (s *Server) reportAIToolResult(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[struct {
		OK     bool            `json:"ok"`
		Result json.RawMessage `json:"result"`
	}](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.AITool, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.AI.ReportToolResult(r.Context(), tx, t.Org.ID, t.Org.CellID, t.P.UserID, r.PathValue("id"), in.OK, in.Result)
	})
}

// listAgentTemplates lists the lifecycle agent templates (CAP-AIF-013).
func (s *Server) listAgentTemplates(w http.ResponseWriter, r *http.Request) {
	s.aiRead(w, r, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return map[string]any{"items": ai.AgentTemplates}, nil
	})
}
