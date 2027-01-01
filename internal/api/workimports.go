package api

import (
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/platform/logx"
	"github.com/aetherion/aetherion/internal/workimport"
)

// Work migrations from a forge (CAP-MIG-031).

func (s *Server) listWorkImports(w http.ResponseWriter, r *http.Request) {
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.WorkRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.WorkImports.List(r.Context(), tx, before)
		return map[string]any{"items": out}, err
	})
}

func (s *Server) startWorkImport(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[workimport.Input](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.WorkManage, 202, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		x, err := s.WorkImports.Start(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), logx.RequestID(r.Context()), in)
		return map[string]any{"import": x}, err
	})
}

func (s *Server) getWorkImport(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.WorkRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		x, err := s.WorkImports.Get(r.Context(), tx, r.PathValue("id"))
		return map[string]any{"import": x}, err
	})
}
