package api

import (
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/dr"
)

// Disaster recovery API (CAP-BDR-013/015).

func (s *Server) listDRPlans(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.BackupRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.DR.Plans(r.Context(), tx)
		return map[string]any{"items": out}, err
	})
}

func (s *Server) createDRPlan(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[dr.PlanInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.BackupWrite, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		var owner *string
		if t.P.UserID != "" {
			owner = &t.P.UserID
		}
		p, err := s.DR.CreatePlan(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), owner, in)
		return map[string]any{"plan": p}, err
	})
}

func (s *Server) getDRPlan(w http.ResponseWriter, r *http.Request) {
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.BackupRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		p, err := s.DR.GetPlan(r.Context(), tx, r.PathValue("id"))
		if err != nil {
			return nil, err
		}
		drills, err := s.DR.Drills(r.Context(), tx, p.ID, before, 50)
		return map[string]any{"plan": p, "drills": drills}, err
	})
}

func (s *Server) startDRDrill(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.BackupWrite, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		d, err := s.DR.StartDrill(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"))
		return map[string]any{"drill": d}, err
	})
}

// getDRDrill folds finished restore runs into the drill before answering, so a poll reports
// the outcome as soon as the restores finish, without waiting for the scheduler.
func (s *Server) getDRDrill(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.BackupRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		d, err := s.DR.Refresh(r.Context(), tx, t.Org.ID, t.Org.CellID, r.PathValue("id"))
		return map[string]any{"drill": d}, err
	})
}
