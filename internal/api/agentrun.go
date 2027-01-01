package api

import (
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/agentrun"
	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/platform/logx"
)

// ---- sandboxed agent runs (CAP-AIF-009) ----

func (s *Server) getAgentSandbox(w http.ResponseWriter, r *http.Request) {
	s.aiRead(w, r, func(t *tenantCtx, tx pgx.Tx) (any, error) { return s.AgentRuns.GetSettings(r.Context(), tx) })
}

func (s *Server) putAgentSandbox(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[agentrun.Settings](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.AIManage, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.AgentRuns.PutSettings(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
	})
}

func (s *Server) listAgentRuns(w http.ResponseWriter, r *http.Request) {
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	s.aiRead(w, r, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		runs, err := s.AgentRuns.List(r.Context(), tx, r.PathValue("id"), before)
		return map[string]any{"items": runs}, err
	})
}

func (s *Server) startAgentRun(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[agentrun.Input](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.AIAgents, 202, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.AgentRuns.Start(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), in, logx.RequestID(r.Context()))
	})
}

func (s *Server) getAgentRun(w http.ResponseWriter, r *http.Request) {
	s.aiRead(w, r, func(t *tenantCtx, tx pgx.Tx) (any, error) { return s.AgentRuns.Get(r.Context(), tx, r.PathValue("id")) })
}

// ---- multi-agent workflows (CAP-AIF-012) ----

func (s *Server) listAgentWorkflows(w http.ResponseWriter, r *http.Request) {
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	s.aiRead(w, r, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		items, err := s.AgentRuns.Workflows(r.Context(), tx, before)
		return map[string]any{"items": items}, err
	})
}

func (s *Server) startAgentWorkflow(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[agentrun.WorkflowInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.AIAgents, 202, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.AgentRuns.StartWorkflow(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in, logx.RequestID(r.Context()))
	})
}

func (s *Server) getAgentWorkflow(w http.ResponseWriter, r *http.Request) {
	s.aiRead(w, r, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.AgentRuns.GetWorkflow(r.Context(), tx, r.PathValue("id"))
	})
}

func (s *Server) decideAgentWorkflow(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[struct {
		Approve bool   `json:"approve"`
		Comment string `json:"comment"`
	}](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.AIApprove, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.AgentRuns.Decide(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), in.Approve, in.Comment)
	})
}

func (s *Server) cancelAgentWorkflow(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.AIAgents, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.AgentRuns.Cancel(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"))
	})
}
