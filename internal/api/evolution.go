package api

import (
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/evolution"
)

// Staged evolution paths (CAP-NEX-038, CAP-XPR-004).

func (t *tenantCtx) evoCaller() evolution.Caller {
	return evolution.Caller{Actor: t.actor(), Role: t.Role}
}

func (s *Server) listEvolutionPaths(w http.ResponseWriter, r *http.Request) {
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.MemoryRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Evolution.List(r.Context(), tx, before)
		return map[string]any{"items": out}, err
	})
}

func (s *Server) createEvolutionPath(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[evolution.Input](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.MemoryWrite, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Evolution.Create(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
	})
}

func (s *Server) getEvolutionPath(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.MemoryRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Evolution.Get(r.Context(), tx, r.PathValue("id"))
	})
}

// evolutionStep handles the state-changing steps of a path.
func (s *Server) evolutionStep(step string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		in, ok := decodeInto[struct {
			Criterion    int    `json:"criterion"`
			Note         string `json:"note"`
			Reason       string `json:"reason"`
			Decommission bool   `json:"decommission"`
			Rationale    string `json:"rationale"`
		}](w, r)
		if !ok {
			return
		}
		s.opsTx(w, r, authz.MemoryWrite, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
			ctx, id, c := r.Context(), r.PathValue("id"), t.evoCaller()
			switch step {
			case "start":
				return s.Evolution.Start(ctx, tx, t.Org.ID, t.Org.CellID, c, id)
			case "attest":
				return s.Evolution.Attest(ctx, tx, t.Org.ID, t.Org.CellID, c, id, in.Criterion, in.Note)
			case "advance":
				return s.Evolution.Advance(ctx, tx, t.Org.ID, t.Org.CellID, c, id)
			case "rollback":
				return s.Evolution.Rollback(ctx, tx, t.Org.ID, t.Org.CellID, c, id, in.Reason)
			case "decision":
				return s.Evolution.Decide(ctx, tx, t.Org.ID, t.Org.CellID, c, id, in.Decommission, in.Rationale)
			default:
				return s.Evolution.Abandon(ctx, tx, t.Org.ID, t.Org.CellID, c, id, in.Reason)
			}
		})
	}
}

func (s *Server) startEvolutionPath(w http.ResponseWriter, r *http.Request) {
	s.evolutionStep("start")(w, r)
}
func (s *Server) attestEvolutionCriterion(w http.ResponseWriter, r *http.Request) {
	s.evolutionStep("attest")(w, r)
}
func (s *Server) advanceEvolutionPath(w http.ResponseWriter, r *http.Request) {
	s.evolutionStep("advance")(w, r)
}
func (s *Server) rollbackEvolutionStage(w http.ResponseWriter, r *http.Request) {
	s.evolutionStep("rollback")(w, r)
}
func (s *Server) decideDecommission(w http.ResponseWriter, r *http.Request) {
	s.evolutionStep("decision")(w, r)
}
func (s *Server) abandonEvolutionPath(w http.ResponseWriter, r *http.Request) {
	s.evolutionStep("abandon")(w, r)
}
