package api

import (
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/dnsmig"
	"github.com/aetherion/aetherion/internal/platform/logx"
)

// DNS zone, endpoint and certificate migrations (CAP-MIG-033).

func (s *Server) listDNSMigrations(w http.ResponseWriter, r *http.Request) {
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.MigrationRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.DNSMigrations.List(r.Context(), tx, before)
		return map[string]any{"items": out}, err
	})
}

func (s *Server) startDNSMigration(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[dnsmig.Input](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.MigrationWrite, 202, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.DNSMigrations.Start(r.Context(), tx, t.Org.ID, t.Org.CellID, t.P.UserID, t.actor(), logx.RequestID(r.Context()), in)
	})
}

func (s *Server) getDNSMigration(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.MigrationRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.DNSMigrations.Get(r.Context(), tx, r.PathValue("id"))
	})
}
