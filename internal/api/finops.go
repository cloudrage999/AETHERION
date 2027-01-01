package api

import (
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/finops"
	"github.com/aetherion/aetherion/internal/platform/httpx"
)

// ---- cost data (CAP-FIN-001/002/003) ----

func (s *Server) importCosts(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.CostWrite)
	if t == nil {
		return
	}
	var in finops.Import
	var pre []finops.RowError
	q := r.URL.Query()
	if f := q.Get("format"); f == "focus" || f == "opencost" {
		// Cloud cost exports (FOCUS CSV) and OpenCost allocation responses (CAP-INT-101).
		in = finops.Import{Source: q.Get("source"), Kind: "actual", Currency: q.Get("currency"), Granularity: q.Get("granularity"),
			Confidence: q.Get("confidence"), Format: "csv"}
		if in.Confidence == "" {
			in.Confidence = "high"
		}
		if in.Granularity == "" {
			in.Granularity = "day"
		}
		var recs []finops.Record
		var errs []finops.RowError
		var err error
		if f == "focus" {
			recs, errs, err = finops.ParseFOCUS(io.LimitReader(r.Body, 64<<20), finops.FOCUSOptions{CostColumn: q.Get("cost_column")})
		} else {
			in.Format = "json"
			recs, errs, err = finops.ParseOpenCost(io.LimitReader(r.Body, 64<<20))
		}
		if err != nil {
			httpx.Fail(w, r, mapErr(err))
			return
		}
		in.Records, pre = recs, errs
	} else if ct := r.Header.Get("Content-Type"); strings.HasPrefix(ct, "text/csv") {
		in = finops.Import{Source: q.Get("source"), Kind: q.Get("kind"), Currency: q.Get("currency"), Granularity: q.Get("granularity"),
			Confidence: q.Get("confidence"), Format: "csv"}
		recs, errs, err := finops.ParseCSV(io.LimitReader(r.Body, 16<<20))
		if err != nil {
			httpx.Fail(w, r, mapErr(err))
			return
		}
		in.Records, pre = recs, errs
	} else if err := httpx.Decode(r, &in); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	var res *finops.ImportResult
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		res, err = s.FinOps.Import(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in, pre)
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 201, res)
}

func (s *Server) listCostImports(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.CostRead)
	if t == nil {
		return
	}
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	var out []finops.ImportSummary
	if err := s.tx(r, t, func(tx pgx.Tx) error { var err error; out, err = s.FinOps.Imports(r.Context(), tx, before); return err }); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, map[string]any{"items": orEmpty(out)})
}

func parseRange(r *http.Request) (time.Time, time.Time, error) {
	from, to := finops.Window("monthly", time.Now())
	q := r.URL.Query()
	for k, dst := range map[string]*time.Time{"from": &from, "to": &to} {
		if v := q.Get(k); v != "" {
			t, err := time.Parse("2006-01-02", v)
			if err != nil {
				if t, err = time.Parse(time.RFC3339, v); err != nil {
					return from, to, httpx.Errorf(400, "invalid", "%s must be YYYY-MM-DD or RFC 3339", k)
				}
			}
			*dst = t.UTC()
		}
	}
	return from, to, nil
}

func (s *Server) costReport(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.CostRead)
	if t == nil {
		return
	}
	from, to, err := parseRange(r)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	g := r.URL.Query().Get("group_by")
	if g == "" {
		g = "project"
	}
	var rows []finops.ReportRow
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		rows, err = s.FinOps.Report(r.Context(), tx, g, from, to)
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	// Totals per currency, actual and estimate kept apart.
	totals := map[string]map[string]float64{}
	for _, x := range rows {
		if totals[x.Currency] == nil {
			totals[x.Currency] = map[string]float64{"actual": 0, "estimate": 0}
		}
		totals[x.Currency]["actual"] += x.Actual
		totals[x.Currency]["estimate"] += x.Estimate
	}
	httpx.JSON(w, 200, map[string]any{"group_by": g, "from": from, "to": to, "items": orEmpty(rows), "totals": totals,
		"note": "actual and estimate are never added together; currencies are never converted"})
}

func (s *Server) estimateCost(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.CostRead)
	if t == nil {
		return
	}
	var in struct {
		ProjectID string        `json:"project_id"`
		Items     []finops.Item `json:"items"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if len(in.Items) == 0 || len(in.Items) > 500 {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid", "1-500 items required"))
		return
	}
	var est *finops.Estimate
	var guardErr error
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var project *string
		if in.ProjectID != "" {
			project = &in.ProjectID
		}
		est, guardErr = s.FinOps.CheckProvision(r.Context(), tx, project, in.Items)
		if est == nil {
			return guardErr
		}
		return nil
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, map[string]any{"estimate": est, "would_be_blocked": guardErr != nil})
}

// ---- rate card ----

func (s *Server) listRates(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.CostRead)
	if t == nil {
		return
	}
	var out []finops.Rate
	if err := s.tx(r, t, func(tx pgx.Tx) error { var err error; out, err = s.FinOps.Rates(r.Context(), tx); return err }); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, map[string]any{"items": orEmpty(out)})
}

func (s *Server) putRate(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.CostWrite)
	if t == nil {
		return
	}
	var in finops.Rate
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if _, ok := s.Registry.Describe(in.Provider); !ok {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid", "unknown provider %q", in.Provider))
		return
	}
	var out *finops.Rate
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		if out, err = s.FinOps.PutRate(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in); err != nil {
			return err
		}
		return s.auditTx(r, tx, t, "cost.rate_set", "rate:"+in.Provider+"/"+in.Operation, map[string]any{"monthly": in.Monthly, "currency": in.Currency})
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, out)
}

func (s *Server) deleteRate(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.CostWrite)
	if t == nil {
		return
	}
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		if err := s.FinOps.DeleteRate(r.Context(), tx, id); err != nil {
			return err
		}
		return s.auditTx(r, tx, t, "cost.rate_delete", "rate:"+id, nil)
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	w.WriteHeader(204)
}

// ---- budgets (CAP-FIN-004, RPF-007) ----

func (s *Server) listBudgets(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.CostRead)
	if t == nil {
		return
	}
	var out []finops.Budget
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		out, err = s.FinOps.Budgets(r.Context(), tx, time.Now())
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, map[string]any{"items": orEmpty(out)})
}

func (s *Server) createBudget(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.CostWrite)
	if t == nil {
		return
	}
	var in finops.BudgetInput
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	var b *finops.Budget
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		if b, err = s.FinOps.CreateBudget(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), t.P.UserID, in); err != nil {
			return err
		}
		if err := s.auditTx(r, tx, t, "budget.create", "budget:"+b.ID, map[string]any{"budget": in}); err != nil {
			return err
		}
		_, err = s.FinOps.Evaluate(r.Context(), tx, t.Org.ID, t.Org.CellID, time.Now().UTC())
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 201, b)
}

func (s *Server) getBudget(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.CostRead)
	if t == nil {
		return
	}
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	var b *finops.Budget
	var alerts []finops.Alert
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		if b, err = s.FinOps.GetBudget(r.Context(), tx, id, time.Now()); err != nil {
			return err
		}
		alerts, err = s.FinOps.Alerts(r.Context(), tx, id)
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, map[string]any{"budget": b, "alerts": orEmpty(alerts)})
}

func (s *Server) updateBudget(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.CostWrite)
	if t == nil {
		return
	}
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	var in finops.BudgetInput
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	var b *finops.Budget
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		if b, err = s.FinOps.UpdateBudget(r.Context(), tx, id, in); err != nil {
			return err
		}
		if err := s.auditTx(r, tx, t, "budget.update", "budget:"+id, map[string]any{"budget": in}); err != nil {
			return err
		}
		_, err = s.FinOps.Evaluate(r.Context(), tx, t.Org.ID, t.Org.CellID, time.Now().UTC())
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, b)
}

func (s *Server) archiveBudget(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.CostWrite)
	if t == nil {
		return
	}
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		if err := s.FinOps.ArchiveBudget(r.Context(), tx, id); err != nil {
			return err
		}
		return s.auditTx(r, tx, t, "budget.archive", "budget:"+id, nil)
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	w.WriteHeader(204)
}

func (s *Server) listBudgetAlerts(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.CostRead)
	if t == nil {
		return
	}
	var out []finops.Alert
	if err := s.tx(r, t, func(tx pgx.Tx) error { var err error; out, err = s.FinOps.Alerts(r.Context(), tx, ""); return err }); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, map[string]any{"items": orEmpty(out)})
}

// ---- waste and recommendations (CAP-FIN-008/013) ----

func (s *Server) costWaste(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.CostRead)
	if t == nil {
		return
	}
	idle := httpx.QueryInt(r, "idle_days", 14, 0, 365)
	var out []finops.Finding
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		out, err = s.FinOps.Waste(r.Context(), tx, idle, time.Now().UTC())
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, map[string]any{"items": out, "idle_days": idle})
}

func (s *Server) refreshRecommendations(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.CostWrite)
	if t == nil {
		return
	}
	idle := httpx.QueryInt(r, "idle_days", 14, 0, 365)
	var opened, resolved int
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		if opened, resolved, err = s.FinOps.Refresh(r.Context(), tx, t.Org.ID, t.Org.CellID, idle, time.Now().UTC()); err != nil {
			return err
		}
		return s.auditTx(r, tx, t, "cost.recommendations_refresh", "org:"+t.Org.ID, map[string]any{"opened": opened, "resolved": resolved})
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, map[string]any{"opened": opened, "resolved": resolved})
}

func (s *Server) listRecommendations(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.CostRead)
	if t == nil {
		return
	}
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	st := r.URL.Query().Get("status")
	switch st {
	case "", "open", "accepted", "dismissed", "resolved":
	default:
		httpx.Fail(w, r, httpx.Errorf(400, "invalid", "unknown status"))
		return
	}
	var out []finops.Recommendation
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		out, err = s.FinOps.Recommendations(r.Context(), tx, st, before)
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, map[string]any{"items": orEmpty(out)})
}

func (s *Server) decideRecommendation(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.CostWrite)
	if t == nil {
		return
	}
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	var in struct {
		Decision string `json:"decision"`
		Note     string `json:"note"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	var rec *finops.Recommendation
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		if rec, err = s.FinOps.Decide(r.Context(), tx, id, t.actor(), in.Decision, in.Note); err != nil {
			return err
		}
		return s.auditTx(r, tx, t, "cost.recommendation_"+in.Decision, "recommendation:"+id, map[string]any{"note": in.Note})
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, rec)
}

// ---- resource cost fields (CAP-RES-010) ----

func (s *Server) setResourceCost(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.ResourceWrite)
	if t == nil {
		return
	}
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	var in finops.ResourceCost
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	var out map[string]any
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		if out, err = s.FinOps.SetResourceCost(r.Context(), tx, id, in); err != nil {
			return err
		}
		return s.auditTx(r, tx, t, "resource.cost_update", "resource:"+id, out)
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, out)
}

// aiCostAnalysis reports GPU and AI workload cost (CAP-FIN-012).
func (s *Server) aiCostAnalysis(w http.ResponseWriter, r *http.Request) {
	from, to, err := parseRange(r)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	q := r.URL.Query()
	s.opsTx(w, r, authz.CostRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.FinOps.AnalyzeAI(r.Context(), tx, from, to, q.Get("currency"), q.Get("ai_prices_in_currency") == "true")
	})
}
