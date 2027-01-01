package api

import (
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/failover"
)

// Failover and failback workflows and rehearsals (CAP-BDR-014, CAP-NEX-030). Steps run as
// ordinary change requests, so creating plans and starting or steering runs needs change:create.

func (s *Server) listFailoverPlans(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.BackupRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Failover.Plans(r.Context(), tx)
		return map[string]any{"items": out}, err
	})
}

func (s *Server) createFailoverPlan(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[failover.PlanInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.ChangeCreate, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		p, err := s.Failover.CreatePlan(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
		return map[string]any{"plan": p}, err
	})
}

func (s *Server) getFailoverPlan(w http.ResponseWriter, r *http.Request) {
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.BackupRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		p, err := s.Failover.GetPlan(r.Context(), tx, r.PathValue("id"))
		if err != nil {
			return nil, err
		}
		runs, err := s.Failover.Runs(r.Context(), tx, p.ID, before, 50)
		return map[string]any{"plan": p, "runs": runs}, err
	})
}

func (s *Server) startFailoverRun(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[failover.StartInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.ChangeCreate, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		run, err := s.Failover.StartRun(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), t.P.UserID, r.PathValue("id"), in)
		return map[string]any{"run": run}, err
	})
}

func (s *Server) getFailoverRun(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.BackupRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		run, err := s.Failover.GetRun(r.Context(), tx, r.PathValue("id"))
		return map[string]any{"run": run}, err
	})
}

func (s *Server) confirmFailoverStep(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[failover.ConfirmInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.ChangeCreate, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		run, err := s.Failover.Confirm(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), in)
		return map[string]any{"run": run}, err
	})
}

func (s *Server) abortFailoverRun(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[struct {
		Reason string `json:"reason"`
	}](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.ChangeCreate, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		run, err := s.Failover.Abort(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), in.Reason)
		return map[string]any{"run": run}, err
	})
}
