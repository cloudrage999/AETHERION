package finops

// Counterfactual engineering (CAP-XPR-001): for a decided architecture plan, what actually
// happened after the decision against the baseline before it, and what the alternatives that
// were not chosen would plausibly have cost. Actual and baseline figures are observed cost
// records and change outcomes; alternative figures are estimates and always labelled so, with
// the assumptions they rest on and a confidence that falls with thin data.

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// CostWindow is observed cost in a period.
type CostWindow struct {
	Start   time.Time `json:"start"`
	End     time.Time `json:"end"`
	Days    float64   `json:"days"`
	Amount  float64   `json:"amount"`
	Records int       `json:"records"`
	// Monthly is Amount scaled to 30 days; nil without records.
	Monthly *float64 `json:"monthly"`
}

// ChangeOutcomes counts a project's changes in a period.
type ChangeOutcomes struct {
	Total       int      `json:"total"`
	Failed      int      `json:"failed"`
	FailureRate *float64 `json:"failure_rate"`
}

// AltEstimate is what one alternative would have cost, priced on the decision's rate card.
type AltEstimate struct {
	Alternative string   `json:"alternative"`
	Chosen      bool     `json:"chosen"`
	Projected   *float64 `json:"projected_monthly"`
	Complete    bool     `json:"complete"`
	Missing     []string `json:"missing_units"`
	// Calibrated applies the chosen alternative's actual/projected ratio to this projection.
	Calibrated *float64 `json:"calibrated_monthly"`
	// VsActual is Calibrated minus the actual monthly cost: positive means the alternative
	// would likely have cost more than what was chosen.
	VsActual *float64 `json:"vs_actual_monthly"`
	Kind     string   `json:"kind"` // observed (the chosen alternative) | estimate
}

// Counterfactual is the analysis of one decided plan.
type Counterfactual struct {
	PlanID        string         `json:"plan_id"`
	Chosen        string         `json:"chosen_alternative"`
	RateCard      string         `json:"rate_card"`
	Currency      string         `json:"currency"`
	DecidedAt     time.Time      `json:"decided_at"`
	Projected     float64        `json:"projected_monthly"`
	Actual        CostWindow         `json:"actual"`
	Baseline      CostWindow         `json:"baseline"`
	BaselineDelta *float64       `json:"actual_vs_baseline_monthly"`
	Calibration   *float64       `json:"calibration"`
	Alternatives  []AltEstimate  `json:"alternatives"`
	ChangesBefore ChangeOutcomes `json:"changes_before"`
	ChangesAfter  ChangeOutcomes `json:"changes_after"`
	Confidence    string         `json:"confidence"` // none | low | moderate
	Assumptions   []string       `json:"assumptions"`
	OtherCurr     []string       `json:"other_currencies,omitempty"`
}

func (s *Service) window(ctx context.Context, tx pgx.Tx, project, currency string, from, to time.Time, other map[string]bool) (CostWindow, error) {
	w := CostWindow{Start: from, End: to, Days: round2(to.Sub(from).Hours() / 24)}
	rows, err := tx.Query(ctx, `SELECT currency, sum(amount)::float8, count(*) FROM cost_records
		WHERE project_id=$1 AND kind='actual' AND period_start >= $2 AND period_start < $3 GROUP BY 1`, project, from, to)
	if err != nil {
		return w, err
	}
	defer rows.Close()
	for rows.Next() {
		var cur string
		var amt float64
		var n int
		if err := rows.Scan(&cur, &amt, &n); err != nil {
			return w, err
		}
		if cur == currency {
			w.Amount, w.Records = round2(amt), n
		} else {
			other[cur] = true
		}
	}
	if w.Records > 0 && w.Days > 0 {
		m := round2(w.Amount / w.Days * 30)
		w.Monthly = &m
	}
	return w, rows.Err()
}

func outcomes(ctx context.Context, tx pgx.Tx, project string, from, to time.Time) (ChangeOutcomes, error) {
	var o ChangeOutcomes
	err := tx.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE status IN ('failed','verification_failed','partially_applied'))
		FROM change_requests WHERE project_id=$1 AND created_at >= $2 AND created_at < $3`, project, from, to).Scan(&o.Total, &o.Failed)
	if o.Total > 0 {
		r := round2(float64(o.Failed) / float64(o.Total))
		o.FailureRate = &r
	}
	return o, err
}

// Counterfactual analyses a decided plan tied to a project. The actual window runs from the
// decision to now (at most windowDays); the baseline is the same length before the decision.
func (s *Service) Counterfactual(ctx context.Context, tx pgx.Tx, id string, windowDays int, now time.Time) (*Counterfactual, error) {
	if windowDays <= 0 {
		windowDays = 30
	}
	if windowDays > 365 {
		return nil, bad("window_days is at most 365")
	}
	p, err := s.GetPlan(ctx, tx, id, nil, now)
	if err != nil {
		return nil, err
	}
	if p.Status != "decided" || p.DecidedAt == nil || p.ChosenCardID == nil {
		return nil, &Error{Code: 409, Msg: "a counterfactual needs a decided plan"}
	}
	if p.ProjectID == nil {
		return nil, bad("the plan is not tied to a project, so there are no actual costs to compare")
	}
	cards, err := s.rateCards(ctx, tx, []string{*p.ChosenCardID})
	if err != nil {
		return nil, err
	}
	if len(cards) != 1 {
		return nil, &Error{Code: 409, Msg: "the decision's rate card no longer exists"}
	}
	card := cards[0]
	dec := *p.DecidedAt
	end := now
	if lim := dec.AddDate(0, 0, windowDays); end.After(lim) {
		end = lim
	}
	span := end.Sub(dec)
	cf := &Counterfactual{PlanID: p.ID, Chosen: *p.ChosenAlt, RateCard: card.Name, Currency: card.Currency, DecidedAt: dec, Projected: *p.ProjectedMonth,
		Alternatives: []AltEstimate{}}
	other := map[string]bool{}
	if cf.Actual, err = s.window(ctx, tx, *p.ProjectID, card.Currency, dec, end, other); err != nil {
		return nil, err
	}
	if cf.Baseline, err = s.window(ctx, tx, *p.ProjectID, card.Currency, dec.Add(-span), dec, other); err != nil {
		return nil, err
	}
	for c := range other {
		cf.OtherCurr = append(cf.OtherCurr, c)
	}
	if cf.ChangesBefore, err = outcomes(ctx, tx, *p.ProjectID, dec.Add(-span), dec); err != nil {
		return nil, err
	}
	if cf.ChangesAfter, err = outcomes(ctx, tx, *p.ProjectID, dec, end); err != nil {
		return nil, err
	}
	if cf.Actual.Monthly != nil && cf.Baseline.Monthly != nil {
		d := round2(*cf.Actual.Monthly - *cf.Baseline.Monthly)
		cf.BaselineDelta = &d
	}
	if cf.Actual.Monthly != nil && cf.Projected > 0 {
		c := round2(*cf.Actual.Monthly / cf.Projected)
		cf.Calibration = &c
	}
	for _, cell := range compare(p.Alternatives, []RateCard{card}).Cells {
		a := AltEstimate{Alternative: cell.Alternative, Chosen: cell.Alternative == cf.Chosen, Complete: cell.Complete, Missing: cell.Missing, Kind: "estimate"}
		if cell.Complete {
			v := cell.Monthly
			a.Projected = &v
			if cf.Calibration != nil {
				c := round2(cell.Monthly * *cf.Calibration)
				a.Calibrated = &c
				d := round2(c - *cf.Actual.Monthly)
				a.VsActual = &d
			}
		}
		if a.Chosen {
			a.Kind = "observed"
			a.Calibrated, a.VsActual = cf.Actual.Monthly, nil
			if a.Calibrated != nil {
				z := 0.0
				a.VsActual = &z
			}
		}
		cf.Alternatives = append(cf.Alternatives, a)
	}
	switch {
	case cf.Actual.Records == 0:
		cf.Confidence = "none"
	case cf.Actual.Days < 14 || cf.Actual.Records < 14:
		cf.Confidence = "low"
	default:
		cf.Confidence = "moderate"
	}
	cf.Assumptions = []string{
		"Alternatives are priced on the decision's rate card (" + card.Name + ", source: " + card.Source + "); other cards and later price changes are not considered.",
		"Calibrated estimates assume the alternatives would have deviated from their projections by the same ratio as the chosen one did; that ratio is observed only for the chosen alternative.",
		"Only actual cost records in " + card.Currency + " attributed to the plan's project count; records in other currencies are listed, not converted.",
		"Change outcomes compare the project's changes in equal windows before and after the decision; they show correlation, not cause.",
	}
	if cf.Actual.Records == 0 {
		cf.Assumptions = append(cf.Assumptions, "No actual cost records exist since the decision, so nothing is calibrated.")
	}
	return cf, nil
}
