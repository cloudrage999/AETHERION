package api

import (
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/cimig"
	"github.com/aetherion/aetherion/internal/platform/logx"
)

// CI/CD pipeline migrations (CAP-MIG-027).

func (s *Server) listCIMigrations(w http.ResponseWriter, r *http.Request) {
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.MigrationRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.CIMigrations.List(r.Context(), tx, before)
		return map[string]any{"items": out}, err
	})
}

func (s *Server) startCIMigration(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[cimig.Input](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.MigrationWrite, 202, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.CIMigrations.Start(r.Context(), tx, t.Org.ID, t.Org.CellID, t.P.UserID, t.actor(), logx.RequestID(r.Context()), in)
	})
}

func (s *Server) getCIMigration(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.MigrationRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.CIMigrations.Get(r.Context(), tx, r.PathValue("id"))
	})
}
