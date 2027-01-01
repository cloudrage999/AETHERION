package api

import (
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/chaos"
)

// Fault-injection experiments (CAP-NEX-029). Requesting one is a change to a running system, so
// it needs change:create; deciding needs change:approve and a second person.

func (s *Server) listFaultExperiments(w http.ResponseWriter, r *http.Request) {
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.OpsRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Chaos.List(r.Context(), tx, before)
		return map[string]any{"items": out}, err
	})
}

func (s *Server) createFaultExperiment(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[chaos.Input](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.ChangeCreate, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		e, err := s.Chaos.Create(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), t.P.UserID, in)
		return map[string]any{"experiment": e}, err
	})
}

func (s *Server) getFaultExperiment(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.OpsRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		e, err := s.Chaos.Get(r.Context(), tx, r.PathValue("id"))
		return map[string]any{"experiment": e}, err
	})
}

func (s *Server) decideFaultExperiment(approve bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		in, ok := decodeInto[struct {
			Comment string `json:"comment"`
		}](w, r)
		if !ok {
			return
		}
		s.opsTx(w, r, authz.ChangeApprove, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
			e, err := s.Chaos.Decide(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), t.P.UserID, t.Role, r.PathValue("id"), approve, in.Comment)
			return map[string]any{"experiment": e}, err
		})
	}
}
