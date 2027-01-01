package api

import (
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/finops"
	"github.com/aetherion/aetherion/internal/platform/logx"
)

// Automatic cost remediation for low-risk, pre-approved cases (CAP-FIN-014).

func (s *Server) listRemediationPolicies(w http.ResponseWriter, r *http.Request) {
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.CostRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.FinOps.Policies(r.Context(), tx, before)
		return map[string]any{"items": orEmpty(out), "automatable_kinds": finops.AutoRemediable}, err
	})
}

func (s *Server) proposeRemediationPolicy(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[finops.RemediationPolicy](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.CostWrite, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.FinOps.ProposePolicy(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), t.P.UserID, in)
	})
}

func (s *Server) decideRemediationPolicy(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[struct {
		Decision string `json:"decision"`
		Note     string `json:"note"`
	}](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.CostWrite, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.FinOps.DecidePolicy(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), t.P.UserID, t.Role, r.PathValue("id"), in.Decision, in.Note)
	})
}

// autoRemediate refreshes recommendations and runs active policies now (dry_run=true only
// reports what would happen).
func (s *Server) autoRemediate(w http.ResponseWriter, r *http.Request) {
	dry := r.URL.Query().Get("dry_run") == "true"
	s.opsTx(w, r, authz.CostWrite, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		if _, _, err := s.FinOps.Refresh(r.Context(), tx, t.Org.ID, t.Org.CellID, 14, time.Now().UTC()); err != nil {
			return nil, err
		}
		acts, err := s.FinOps.Remediate(r.Context(), tx, t.Org.ID, t.Org.CellID, logx.RequestID(r.Context()), dry)
		return map[string]any{"dry_run": dry, "actions": orEmpty(acts)}, err
	})
}
