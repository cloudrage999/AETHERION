package api

import (
	"net/http"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/ai"
	"github.com/aetherion/aetherion/internal/aieval"
	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/platform/httpx"
)

// ---- model evaluation (CAP-AIC-007) and AI observability (CAP-AIC-008) ----

func (s *Server) listEvalSuites(w http.ResponseWriter, r *http.Request) {
	s.aiRead(w, r, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		items, err := s.AIEval.Suites(r.Context(), tx)
		return map[string]any{"items": items}, err
	})
}

func (s *Server) createEvalSuite(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[aieval.Suite](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.AIManage, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.AIEval.CreateSuite(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
	})
}

func (s *Server) getEvalSuite(w http.ResponseWriter, r *http.Request) {
	s.aiRead(w, r, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.AIEval.GetSuite(r.Context(), tx, r.PathValue("id"))
	})
}

func (s *Server) listEvalRuns(w http.ResponseWriter, r *http.Request) {
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	s.aiRead(w, r, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		items, err := s.AIEval.Runs(r.Context(), tx, r.URL.Query().Get("suite"), before)
		return map[string]any{"items": items}, err
	})
}

func (s *Server) startEvalRun(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[aieval.RunInput](w, r)
	if !ok {
		return
	}
	t := s.org(w, r, authz.AIManage)
	if t == nil {
		return
	}
	if !t.can(authz.AIUse) {
		httpx.Fail(w, r, httpx.ErrForbidden)
		return
	}
	run, err := s.AIEval.Start(r.Context(), t.Org.ID, t.Org.CellID, ai.Caller{Actor: t.actor(), Role: t.Org.Role, UserID: t.P.UserID}, in)
	if err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 202, run)
}

func (s *Server) getEvalRun(w http.ResponseWriter, r *http.Request) {
	s.aiRead(w, r, func(t *tenantCtx, tx pgx.Tx) (any, error) { return s.AIEval.GetRun(r.Context(), tx, r.PathValue("id")) })
}

func (s *Server) aiMonitoring(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := func(k string) float64 { v, _ := strconv.ParseFloat(q.Get(k), 64); return v }
	hours := int(f("since_hours"))
	if hours <= 0 || hours > 24*90 {
		hours = 24
	}
	th := aieval.Thresholds{MaxErrorRate: f("max_error_rate"), MaxP95MS: f("max_p95_ms"), MinPassRate: f("min_pass_rate")}
	s.aiRead(w, r, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		items, err := s.AIEval.Monitor(r.Context(), tx, time.Now().Add(-time.Duration(hours)*time.Hour), th)
		return map[string]any{"since_hours": hours, "items": items}, err
	})
}
