package api

import (
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/migration"
	"github.com/aetherion/aetherion/internal/platform/httpx"
)

// Provider replacement (CAP-MIG-034).

func (s *Server) createReplacement(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[migration.ReplacementInput](w, r)
	if !ok {
		return
	}
	t := s.org(w, r, authz.MigrationWrite)
	if t == nil {
		return
	}
	var out *migration.Replacement
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		out, err = s.Migrations.CreateReplacement(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 201, out)
}

func (s *Server) listReplacements(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.MigrationRead)
	if t == nil {
		return
	}
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	var out []migration.Replacement
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		out, err = s.Migrations.ListReplacements(r.Context(), tx, before)
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, map[string]any{"items": out})
}

func (s *Server) getReplacement(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.MigrationRead)
	if t == nil {
		return
	}
	var out *migration.Replacement
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		out, err = s.Migrations.GetReplacement(r.Context(), tx, r.PathValue("id"))
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, out)
}

func (s *Server) approveReplacement(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.MigrationApprove, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Migrations.ApproveReplacement(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"))
	})
}

func (s *Server) applyReplacement(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.MigrationWrite, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Migrations.ApplyReplacement(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"))
	})
}

func (s *Server) rollbackReplacement(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.MigrationWrite, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		x, skipped, err := s.Migrations.RollbackReplacement(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"))
		return map[string]any{"replacement": x, "skipped": skipped}, err
	})
}
