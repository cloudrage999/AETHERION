package finops

// Cost-aware architecture planning (CAP-FIN-010), provider comparison (CAP-FIN-011) and
// architecture choices linked to projected and actual cost (CAP-NEX-035).
//
// Prices come only from rate cards that people enter or import, with a source note. AETHERION
// never fetches or invents prices. A unit that a card does not price makes that card's total
// incomplete: it is reported as missing and never counted as zero. Cards in different
// currencies are not ranked against each other.

import (
	"context"
	"errors"
	"math"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/platform/ids"
)

var unitRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_.]{0,63}$`)

// RateCard prices abstract units (for example vcpu.month, memory_gb.month, storage_gb.month,
// postgres.instance_month, egress_gb) for one provider or offer.
type RateCard struct {
	ID        string             `json:"id"`
	Name      string             `json:"name"`
	Provider  string             `json:"provider"`
	Currency  string             `json:"currency"`
	Prices    map[string]float64 `json:"prices"`
	Source    string             `json:"source"`
	ValidFrom *time.Time         `json:"valid_from,omitempty"`
	CreatedBy string             `json:"created_by"`
	CreatedAt time.Time          `json:"created_at"`
}

// PutRateCard creates or replaces a rate card by name.
func (s *Service) PutRateCard(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in RateCard) (*RateCard, error) {
	in.Name, in.Provider = strings.TrimSpace(in.Name), strings.TrimSpace(in.Provider)
	in.Currency = strings.ToUpper(strings.TrimSpace(in.Currency))
	if in.Name == "" || in.Provider == "" {
		return nil, bad("name and provider are required")
	}
	if !currencyRe.MatchString(in.Currency) {
		return nil, bad("currency must be an ISO 4217 code")
	}
	if len(in.Prices) == 0 || len(in.Prices) > 500 {
		return nil, bad("prices must list 1 to 500 units")
	}
	for u, p := range in.Prices {
		if !unitRe.MatchString(u) {
			return nil, bad("unit %q must be lower-case letters, digits, '.' or '_'", u)
		}
		if p < 0 || math.IsNaN(p) || math.IsInf(p, 0) {
			return nil, bad("price for %s must be a non-negative number", u)
		}
	}
	if strings.TrimSpace(in.Source) == "" {
		return nil, bad("source is required: say where the prices come from (price list URL, contract, quote)")
	}
	id := ids.New()
	if err := tx.QueryRow(ctx, `INSERT INTO cost_rate_cards(id,tenant_id,cell_id,name,provider,currency,prices,source,valid_from,created_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
		ON CONFLICT (tenant_id,name) DO UPDATE SET provider=EXCLUDED.provider, currency=EXCLUDED.currency, prices=EXCLUDED.prices, source=EXCLUDED.source,
		  valid_from=EXCLUDED.valid_from, created_by=EXCLUDED.created_by, created_at=now()
		RETURNING id`, id, tenantID, cellID, in.Name, in.Provider, in.Currency, in.Prices, in.Source, in.ValidFrom, actor).Scan(&id); err != nil {
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "cost.rate_card_put", Target: "cost_rate_card:" + id,
		Outcome: "success", Payload: map[string]any{"name": in.Name, "provider": in.Provider, "units": len(in.Prices), "source": in.Source}}); err != nil {
		return nil, err
	}
	cards, err := s.rateCards(ctx, tx, []string{id})
	if err != nil || len(cards) == 0 {
		return nil, err
	}
	return &cards[0], nil
}

func (s *Service) rateCards(ctx context.Context, tx pgx.Tx, only []string) ([]RateCard, error) {
	rows, err := tx.Query(ctx, `SELECT id, name, provider, currency, prices, source, valid_from, created_by, created_at FROM cost_rate_cards
		WHERE COALESCE(cardinality($1::uuid[]), 0) = 0 OR id = ANY($1::uuid[]) ORDER BY name`, only)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (RateCard, error) {
		var c RateCard
		return c, r.Scan(&c.ID, &c.Name, &c.Provider, &c.Currency, &c.Prices, &c.Source, &c.ValidFrom, &c.CreatedBy, &c.CreatedAt)
	})
}

// RateCards lists rate cards.
func (s *Service) RateCards(ctx context.Context, tx pgx.Tx) ([]RateCard, error) {
	return s.rateCards(ctx, tx, nil)
}

// Component is one sized part of an architecture alternative, in units per month.
type Component struct {
	Name     string  `json:"name"`
	Unit     string  `json:"unit"`
	Quantity float64 `json:"quantity"`
}

// Alternative is one candidate architecture.
type Alternative struct {
	Name        string      `json:"name"`
	Description string      `json:"description,omitempty"`
	Components  []Component `json:"components"`
}

// Plan is an architecture decision under evaluation, optionally tied to a project so projected
// cost can be compared with actual cost later.
type Plan struct {
	ID              string        `json:"id"`
	Name            string        `json:"name"`
	ProjectID       *string       `json:"project_id"`
	Alternatives    []Alternative `json:"alternatives"`
	Status          string        `json:"status"` // open | decided
	ChosenAlt       *string       `json:"chosen_alternative,omitempty"`
	ChosenCardID    *string       `json:"chosen_rate_card_id,omitempty"`
	ProjectedMonth  *float64      `json:"projected_monthly,omitempty"`
	ProjectedCur    *string       `json:"projected_currency,omitempty"`
	Rationale       *string       `json:"rationale,omitempty"`
	DecidedBy       *string       `json:"decided_by,omitempty"`
	DecidedAt       *time.Time    `json:"decided_at,omitempty"`
	CreatedBy       string        `json:"created_by"`
	CreatedAt       time.Time     `json:"created_at"`
	Comparison      *Comparison   `json:"comparison,omitempty"`
	ProjectedActual *Variance     `json:"projected_vs_actual,omitempty"`
}

// CreatePlan validates and stores a plan.
func (s *Service) CreatePlan(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in Plan) (*Plan, error) {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" {
		return nil, bad("name is required")
	}
	if len(in.Alternatives) < 1 || len(in.Alternatives) > 10 {
		return nil, bad("give 1 to 10 alternatives")
	}
	seen := map[string]bool{}
	for _, a := range in.Alternatives {
		if a.Name == "" || seen[a.Name] {
			return nil, bad("alternative names must be unique and non-empty")
		}
		seen[a.Name] = true
		if len(a.Components) == 0 || len(a.Components) > 100 {
			return nil, bad("alternative %s needs 1 to 100 components", a.Name)
		}
		for _, c := range a.Components {
			if c.Name == "" || !unitRe.MatchString(c.Unit) || c.Quantity < 0 || math.IsNaN(c.Quantity) || math.IsInf(c.Quantity, 0) {
				return nil, bad("component %q in %s needs a name, a unit and a non-negative quantity", c.Name, a.Name)
			}
		}
	}
	if in.ProjectID != nil {
		var ok bool
		if !ids.Valid(*in.ProjectID) || tx.QueryRow(ctx, `SELECT true FROM projects WHERE id=$1`, *in.ProjectID).Scan(&ok) != nil {
			return nil, bad("project not found")
		}
	}
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO cost_plans(id,tenant_id,cell_id,name,project_id,alternatives,status,created_by) VALUES ($1,$2,$3,$4,$5,$6,'open',$7)`,
		id, tenantID, cellID, in.Name, in.ProjectID, in.Alternatives, actor); err != nil {
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "cost.plan_created", Target: "cost_plan:" + id, Outcome: "success",
		Payload: map[string]any{"name": in.Name, "alternatives": len(in.Alternatives)}}); err != nil {
		return nil, err
	}
	return s.GetPlan(ctx, tx, id, nil, time.Now().UTC())
}

// Cell is one alternative priced on one rate card.
type Cell struct {
	Alternative string             `json:"alternative"`
	RateCardID  string             `json:"rate_card_id"`
	RateCard    string             `json:"rate_card"`
	Provider    string             `json:"provider"`
	Currency    string             `json:"currency"`
	Monthly     float64            `json:"monthly"`
	Complete    bool               `json:"complete"`
	Missing     []string           `json:"missing_units"`
	Breakdown   map[string]float64 `json:"breakdown"`
	Rank        *int               `json:"rank"` // within its currency, complete cells only; 1 = cheapest
}

// Comparison prices every alternative on every selected card.
type Comparison struct {
	Cells    []Cell            `json:"cells"`
	Cheapest map[string]string `json:"cheapest_by_currency"` // currency -> "alternative @ card"
	Note     string            `json:"note"`
}

func compare(alts []Alternative, cards []RateCard) *Comparison {
	cmp := &Comparison{Cells: []Cell{}, Cheapest: map[string]string{},
		Note: "Prices come from the listed rate cards and their sources; incomplete totals are not ranked; currencies are not converted."}
	for _, a := range alts {
		for _, c := range cards {
			cell := Cell{Alternative: a.Name, RateCardID: c.ID, RateCard: c.Name, Provider: c.Provider, Currency: c.Currency, Complete: true, Missing: []string{}, Breakdown: map[string]float64{}}
			for _, comp := range a.Components {
				p, ok := c.Prices[comp.Unit]
				if !ok {
					cell.Complete = false
					if !slices.Contains(cell.Missing, comp.Unit) {
						cell.Missing = append(cell.Missing, comp.Unit)
					}
					continue
				}
				v := round2(p * comp.Quantity)
				cell.Breakdown[comp.Name] = round2(cell.Breakdown[comp.Name] + v)
				cell.Monthly += p * comp.Quantity
			}
			cell.Monthly = round2(cell.Monthly)
			cmp.Cells = append(cmp.Cells, cell)
		}
	}
	byCur := map[string][]int{}
	for i, c := range cmp.Cells {
		if c.Complete {
			byCur[c.Currency] = append(byCur[c.Currency], i)
		}
	}
	for cur, idx := range byCur {
		sort.SliceStable(idx, func(a, b int) bool { return cmp.Cells[idx[a]].Monthly < cmp.Cells[idx[b]].Monthly })
		for r, i := range idx {
			rank := r + 1
			cmp.Cells[i].Rank = &rank
		}
		best := cmp.Cells[idx[0]]
		cmp.Cheapest[cur] = best.Alternative + " @ " + best.RateCard
	}
	return cmp
}

// Variance compares the decided projection with actual cost records of the plan's project.
type Variance struct {
	Currency    string    `json:"currency"`
	Projected   float64   `json:"projected_monthly"`
	Actual30d   float64   `json:"actual_last_30_days"`
	Delta       float64   `json:"delta"`
	DeltaPct    *float64  `json:"delta_pct"`
	Records     int       `json:"records"`
	OtherCurr   []string  `json:"other_currencies,omitempty"`
	Assessment  string    `json:"assessment"` // no_data | within_10pct | over | under
	WindowStart time.Time `json:"window_start"`
}

// GetPlan returns a plan; with cardIDs (empty = all cards) it includes the comparison.
func (s *Service) GetPlan(ctx context.Context, tx pgx.Tx, id string, cardIDs []string, now time.Time) (*Plan, error) {
	if !ids.Valid(id) {
		return nil, &Error{Code: 404, Msg: "plan not found"}
	}
	p := &Plan{}
	err := tx.QueryRow(ctx, `SELECT id, name, project_id::text, alternatives, status, chosen_alternative, chosen_rate_card_id::text, projected_monthly::float8, projected_currency,
		rationale, decided_by, decided_at, created_by, created_at FROM cost_plans WHERE id=$1`, id).
		Scan(&p.ID, &p.Name, &p.ProjectID, &p.Alternatives, &p.Status, &p.ChosenAlt, &p.ChosenCardID, &p.ProjectedMonth, &p.ProjectedCur, &p.Rationale, &p.DecidedBy, &p.DecidedAt, &p.CreatedBy, &p.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, &Error{Code: 404, Msg: "plan not found"}
	}
	if err != nil {
		return nil, err
	}
	if cardIDs != nil {
		for _, c := range cardIDs {
			if !ids.Valid(c) {
				return nil, bad("invalid rate card id %s", c)
			}
		}
		cards, err := s.rateCards(ctx, tx, cardIDs)
		if err != nil {
			return nil, err
		}
		if len(cards) == 0 {
			return nil, bad("no rate cards to compare; add one with PUT /cost-rate-cards")
		}
		p.Comparison = compare(p.Alternatives, cards)
	}
	if p.Status == "decided" && p.ProjectID != nil && p.ProjectedMonth != nil {
		v := &Variance{Currency: *p.ProjectedCur, Projected: *p.ProjectedMonth, WindowStart: now.AddDate(0, 0, -30).Truncate(24 * time.Hour)}
		rows, err := tx.Query(ctx, `SELECT currency, sum(amount)::float8, count(*) FROM cost_records WHERE project_id=$1 AND kind='actual' AND period_start >= $2 GROUP BY 1`,
			*p.ProjectID, v.WindowStart)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var cur string
			var amt float64
			var n int
			if err := rows.Scan(&cur, &amt, &n); err != nil {
				rows.Close()
				return nil, err
			}
			if cur == v.Currency {
				v.Actual30d, v.Records = round2(amt), n
			} else {
				v.OtherCurr = append(v.OtherCurr, cur)
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
		v.Delta = round2(v.Actual30d - v.Projected)
		switch {
		case v.Records == 0:
			v.Assessment = "no_data"
		default:
			if v.Projected > 0 {
				pct := round2(v.Delta / v.Projected * 100)
				v.DeltaPct = &pct
			}
			switch {
			case v.Projected > 0 && math.Abs(v.Delta) <= 0.1*v.Projected:
				v.Assessment = "within_10pct"
			case v.Delta > 0:
				v.Assessment = "over"
			default:
				v.Assessment = "under"
			}
		}
		p.ProjectedActual = v
	}
	return p, nil
}

// Plans lists plans, newest first.
func (s *Service) Plans(ctx context.Context, tx pgx.Tx, before string) ([]Plan, error) {
	rows, err := tx.Query(ctx, `SELECT id FROM cost_plans WHERE ($1='' OR (created_at,id) < (SELECT created_at,id FROM cost_plans WHERE id=nullif($1,'')::uuid)) ORDER BY created_at DESC, id DESC LIMIT 200`, before)
	if err != nil {
		return nil, err
	}
	idl, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	out := []Plan{}
	for _, id := range idl {
		p, err := s.GetPlan(ctx, tx, id, nil, time.Now().UTC())
		if err != nil {
			return nil, err
		}
		out = append(out, *p)
	}
	return out, nil
}

// DecidePlan records the chosen alternative and rate card with a rationale; the projection is
// fixed at decision time so it can be compared with actual cost later.
func (s *Service) DecidePlan(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id, alternative, cardID, rationale string) (*Plan, error) {
	if strings.TrimSpace(rationale) == "" {
		return nil, bad("a rationale is required")
	}
	p, err := s.GetPlan(ctx, tx, id, []string{cardID}, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	if p.Status != "open" {
		return nil, &Error{Code: 409, Msg: "the plan is already decided"}
	}
	var cell *Cell
	for i := range p.Comparison.Cells {
		if p.Comparison.Cells[i].Alternative == alternative && p.Comparison.Cells[i].RateCardID == cardID {
			cell = &p.Comparison.Cells[i]
		}
	}
	if cell == nil {
		return nil, bad("unknown alternative or rate card")
	}
	if !cell.Complete {
		return nil, bad("rate card %s does not price %s; complete it before deciding", cell.RateCard, strings.Join(cell.Missing, ", "))
	}
	if _, err := tx.Exec(ctx, `UPDATE cost_plans SET status='decided', chosen_alternative=$2, chosen_rate_card_id=$3, projected_monthly=$4, projected_currency=$5,
		rationale=$6, decided_by=$7, decided_at=now() WHERE id=$1`, id, alternative, cardID, cell.Monthly, cell.Currency, rationale, actor); err != nil {
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "cost.plan_decided", Target: "cost_plan:" + id, Outcome: "success",
		Payload: map[string]any{"alternative": alternative, "rate_card": cell.RateCard, "projected_monthly": cell.Monthly, "currency": cell.Currency, "rationale": rationale}}); err != nil {
		return nil, err
	}
	return s.GetPlan(ctx, tx, id, nil, time.Now().UTC())
}
