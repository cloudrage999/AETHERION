package api

import (
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/analysis"
	"github.com/aetherion/aetherion/internal/authz"
)

// Data analyses with DuckDB in the build sandbox (CAP-INT-089, CAP-DAT-013, CAP-DAT-014).

func (s *Server) listAnalyses(w http.ResponseWriter, r *http.Request) {
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.DataRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Analyses.List(r.Context(), tx, before)
		return map[string]any{"items": out}, err
	})
}

func (s *Server) startAnalysis(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[analysis.Input](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.DataQuery, 202, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		a, err := s.Analyses.Start(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
		return map[string]any{"analysis": a}, err
	})
}

func (s *Server) getAnalysis(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.DataRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		a, err := s.Analyses.Get(r.Context(), tx, r.PathValue("id"))
		return map[string]any{"analysis": a}, err
	})
}
