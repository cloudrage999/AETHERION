package api

import (
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/coexist"
	"github.com/aetherion/aetherion/internal/platform/httpx"
	"github.com/aetherion/aetherion/internal/platform/logx"
)

// Coexistence of source and target databases (CAP-MIG-018).

func (s *Server) listCoexistence(w http.ResponseWriter, r *http.Request) {
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.MigrationRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Coexistence.List(r.Context(), tx, before)
		return map[string]any{"items": out}, err
	})
}

func (s *Server) createCoexistence(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[coexist.Input](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.MigrationWrite, 202, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Coexistence.Create(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), logx.RequestID(r.Context()), in)
	})
}

func (s *Server) getCoexistence(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.MigrationRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Coexistence.Get(r.Context(), tx, r.PathValue("id"))
	})
}

func (s *Server) coexistenceAction(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		in, ok := decodeInto[struct {
			Note string `json:"note"`
		}](w, r)
		if !ok {
			return
		}
		perm := authz.MigrationWrite
		if action == "cutover" {
			perm = authz.MigrationApprove
		}
		if action == "cutover" {
			r = withStandIns(r)
		}
		s.opsTx(w, r, perm, 202, func(t *tenantCtx, tx pgx.Tx) (any, error) {
			if action == "cutover" && !t.can(authz.MigrationApprove) {
				return nil, httpx.Errorf(403, "forbidden", "the cutover needs migration:approve")
			}
			var roles []string
			if action == "cutover" {
				x, err := s.Coexistence.Get(r.Context(), tx, r.PathValue("id"))
				if err != nil {
					return nil, err
				}
				if roles, err = s.decides(r, tx, t, authz.MigrationApprove, x.RequestedBy, "coexistence:"+x.ID); err != nil {
					return nil, err
				}
			}
			return s.Coexistence.Act(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), roles, logx.RequestID(r.Context()), r.PathValue("id"), action, in.Note)
		})
	}
}

func (s *Server) startCoexistence(w http.ResponseWriter, r *http.Request) {
	s.coexistenceAction("start")(w, r)
}
func (s *Server) refreshCoexistence(w http.ResponseWriter, r *http.Request) {
	s.coexistenceAction("status")(w, r)
}
func (s *Server) cutoverCoexistence(w http.ResponseWriter, r *http.Request) {
	s.coexistenceAction("cutover")(w, r)
}
func (s *Server) rollbackCoexistence(w http.ResponseWriter, r *http.Request) {
	s.coexistenceAction("rollback")(w, r)
}
func (s *Server) reassessCoexistence(w http.ResponseWriter, r *http.Request) {
	s.coexistenceAction("assess")(w, r)
}
