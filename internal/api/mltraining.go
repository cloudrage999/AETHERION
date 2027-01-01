package api

import (
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/mlops"
)

// ---- model training runs, MLOps promotion and the training queue (CAP-AIC-011..013) ----

func (s *Server) listTrainingRuns(w http.ResponseWriter, r *http.Request) {
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.AIRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.MLOps.List(r.Context(), tx, r.URL.Query().Get("status"), before)
		return map[string]any{"items": out}, err
	})
}

func (s *Server) startTrainingRun(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[mlops.Input](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.AIManage, 202, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		run, err := s.MLOps.Start(r.Context(), tx, t.Org.ID, t.Org.CellID, t.P.UserID, t.actor(), in)
		return map[string]any{"run": run}, err
	})
}

func (s *Server) getTrainingRun(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.AIRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		run, err := s.MLOps.Get(r.Context(), tx, r.PathValue("id"))
		return map[string]any{"run": run}, err
	})
}

func (s *Server) cancelTrainingRun(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.AIManage, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		run, err := s.MLOps.Cancel(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"))
		return map[string]any{"run": run}, err
	})
}

func (s *Server) getTrainingSettings(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.AIRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.MLOps.GetSettings(r.Context(), tx)
	})
}

func (s *Server) putTrainingSettings(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[mlops.Settings](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.AIManage, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.MLOps.PutSettings(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
	})
}
