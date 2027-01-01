package api

import (
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/observe"
)

// ---- correlated metrics, logs and traces (CAP-OBS-002) ----

func (s *Server) listCorrelations(w http.ResponseWriter, r *http.Request) {
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.OpsRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Observe.List(r.Context(), tx, r.URL.Query().Get("incident_id"), before)
		return map[string]any{"items": orEmpty(out)}, err
	})
}

func (s *Server) startCorrelation(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[observe.Input](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.OpsRespond, 202, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Observe.Start(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
	})
}

func (s *Server) getCorrelation(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.OpsRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Observe.Get(r.Context(), tx, r.PathValue("id"))
	})
}
