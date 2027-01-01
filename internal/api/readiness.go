package api

import (
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/readiness"
)

// Product and production readiness evaluations (CAP-RPF-011, CAP-S2P-014).

func (s *Server) evaluateReadiness(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[readiness.Input](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.OpsRead, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Readiness.Evaluate(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
	})
}

func (s *Server) listReadiness(w http.ResponseWriter, r *http.Request) {
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.OpsRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Readiness.List(r.Context(), tx, r.URL.Query().Get("service_id"), before)
		return map[string]any{"items": orEmpty(out), "profiles": readiness.Profiles}, err
	})
}

func (s *Server) getReadiness(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.OpsRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Readiness.Get(r.Context(), tx, r.PathValue("id"))
	})
}
