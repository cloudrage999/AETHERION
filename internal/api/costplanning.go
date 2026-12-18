package api

import (
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/finops"
)

// Cost-aware architecture planning and provider comparison (CAP-FIN-010, CAP-FIN-011, CAP-NEX-035).

func (s *Server) listRateCards(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.CostRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.FinOps.RateCards(r.Context(), tx)
		return map[string]any{"items": orEmpty(out)}, err
	})
}

func (s *Server) putRateCard(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[finops.RateCard](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.CostWrite, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.FinOps.PutRateCard(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
	})
}

func (s *Server) listCostPlans(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.CostRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.FinOps.Plans(r.Context(), tx)
		return map[string]any{"items": orEmpty(out)}, err
	})
}

func (s *Server) createCostPlan(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[finops.Plan](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.CostWrite, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.FinOps.CreatePlan(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
	})
}

// getCostPlan returns the plan with a comparison on all rate cards, or on ?rate_cards=a,b.
func (s *Server) getCostPlan(w http.ResponseWriter, r *http.Request) {
	cards := []string{}
	if v := r.URL.Query().Get("rate_cards"); v != "" {
		cards = strings.Split(v, ",")
	}
	s.opsTx(w, r, authz.CostRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.FinOps.GetPlan(r.Context(), tx, r.PathValue("id"), cards, time.Now().UTC())
	})
}

func (s *Server) decideCostPlan(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[struct {
		Alternative string `json:"alternative"`
		RateCardID  string `json:"rate_card_id"`
		Rationale   string `json:"rationale"`
	}](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.CostWrite, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.FinOps.DecidePlan(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), in.Alternative, in.RateCardID, in.Rationale)
	})
}
