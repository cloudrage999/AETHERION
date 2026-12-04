package finops

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/platform/ids"
)

// Rate is the monthly price of what one provider operation creates.
type Rate struct {
	ID        string    `json:"id"`
	Provider  string    `json:"provider"`
	Operation string    `json:"operation"`
	Monthly   float64   `json:"monthly"`
	Currency  string    `json:"currency"`
	Source    string    `json:"source"`
	UpdatedBy string    `json:"updated_by"`
	UpdatedAt time.Time `json:"updated_at"`
}

// PutRate upserts a rate-card entry.
func (s *Service) PutRate(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, r Rate) (*Rate, error) {
	if r.Provider == "" || r.Operation == "" || len(r.Provider) > 64 || len(r.Operation) > 128 {
		return nil, bad("provider and operation are required")
	}
	if r.Monthly < 0 || r.Monthly > 1e10 {
		return nil, bad("monthly must be non-negative")
	}
	if !currencyRe.MatchString(r.Currency) {
		return nil, bad("currency must be an ISO 4217 code")
	}
	if r.Source == "" {
		r.Source = "manual"
	}
	err := tx.QueryRow(ctx, `INSERT INTO cost_rates(id,tenant_id,cell_id,provider,operation,monthly,currency,source,updated_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
		ON CONFLICT (tenant_id,provider,operation) DO UPDATE SET monthly=EXCLUDED.monthly, currency=EXCLUDED.currency, source=EXCLUDED.source,
			updated_by=EXCLUDED.updated_by, updated_at=now()
		RETURNING id, updated_at`, ids.New(), tenantID, cellID, r.Provider, r.Operation, r.Monthly, r.Currency, r.Source, actor).Scan(&r.ID, &r.UpdatedAt)
	r.UpdatedBy = actor
	return &r, err
}

// Rates lists the rate card.
func (s *Service) Rates(ctx context.Context, tx pgx.Tx) ([]Rate, error) {
	rows, err := tx.Query(ctx, `SELECT id,provider,operation,monthly::float8,currency,source,updated_by,updated_at FROM cost_rates ORDER BY provider, operation`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Rate, error) {
		var x Rate
		err := r.Scan(&x.ID, &x.Provider, &x.Operation, &x.Monthly, &x.Currency, &x.Source, &x.UpdatedBy, &x.UpdatedAt)
		return x, err
	})
}

// DeleteRate removes an entry.
func (s *Service) DeleteRate(ctx context.Context, tx pgx.Tx, id string) error {
	_, err := tx.Exec(ctx, `DELETE FROM cost_rates WHERE id=$1`, id)
	return err
}

// Item is one resource that provisioning would create.
type Item struct {
	Resource  string `json:"resource"`
	Provider  string `json:"provider"`
	Operation string `json:"operation"`
}

// EstimateLine prices one item.
type EstimateLine struct {
	Item
	Monthly  float64 `json:"monthly"`
	Currency string  `json:"currency"`
}

// Estimate is a provisioning estimate. It is an estimate, never an actual.
type Estimate struct {
	Kind     string         `json:"kind"` // always "estimate"
	Monthly  float64        `json:"monthly"`
	Currency string         `json:"currency"`
	Lines    []EstimateLine `json:"lines"`
	Unpriced []Item         `json:"unpriced"`
	Mixed    bool           `json:"mixed_currencies"`
	Budgets  []BudgetCheck  `json:"budgets"`
}

// BudgetCheck reports one budget evaluated against an estimate.
type BudgetCheck struct {
	BudgetID string  `json:"budget_id"`
	Name     string  `json:"name"`
	Amount   float64 `json:"amount"`
	Actual   float64 `json:"actual_spent"`
	Estimate float64 `json:"estimate_added"`
	Enforce  bool    `json:"enforce"`
	Exceeds  bool    `json:"exceeds"`
}

// EstimateItems prices items from the rate card.
func (s *Service) EstimateItems(ctx context.Context, tx pgx.Tx, items []Item) (*Estimate, error) {
	e := &Estimate{Kind: "estimate", Lines: []EstimateLine{}, Unpriced: []Item{}, Budgets: []BudgetCheck{}}
	for _, it := range items {
		var m float64
		var cur string
		err := tx.QueryRow(ctx, `SELECT monthly::float8, currency FROM cost_rates WHERE provider=$1 AND operation=$2`, it.Provider, it.Operation).Scan(&m, &cur)
		if err != nil {
			e.Unpriced = append(e.Unpriced, it)
			continue
		}
		if e.Currency == "" {
			e.Currency = cur
		} else if e.Currency != cur {
			e.Mixed = true
		}
		e.Lines = append(e.Lines, EstimateLine{Item: it, Monthly: m, Currency: cur})
		if cur == e.Currency {
			e.Monthly += m
		}
	}
	e.Monthly = round2(e.Monthly)
	return e, nil
}

// CheckProvision prices what an environment would create and refuses it when an enforcing
// budget for the project or the organisation would be exceeded (CAP-FIN-004). The check
// compares actual spend this period plus the new estimate against the budget; the two are
// reported separately and never stored together.
func (s *Service) CheckProvision(ctx context.Context, tx pgx.Tx, projectID *string, items []Item) (*Estimate, error) {
	e, err := s.EstimateItems(ctx, tx, items)
	if err != nil || e.Monthly == 0 {
		return e, err
	}
	bs, err := s.Budgets(ctx, tx, time.Now())
	if err != nil {
		return nil, err
	}
	var over []string
	for _, b := range bs {
		applies := b.ScopeKind == "org" || (b.ScopeKind == "project" && projectID != nil && b.ScopeID == *projectID)
		if !applies || b.Currency != e.Currency {
			continue
		}
		c := BudgetCheck{BudgetID: b.ID, Name: b.Name, Amount: b.Amount, Actual: b.Spent, Estimate: e.Monthly, Enforce: b.Enforce,
			Exceeds: b.Spent+e.Monthly > b.Amount}
		e.Budgets = append(e.Budgets, c)
		if c.Exceeds && c.Enforce {
			over = append(over, fmt.Sprintf("%s (%.2f spent + %.2f estimated > %.2f %s)", b.Name, b.Spent, e.Monthly, b.Amount, b.Currency))
		}
	}
	if len(over) > 0 {
		return e, &Error{Code: 409, Msg: "over budget: " + strings.Join(over, "; "), Details: map[string]any{"estimate": e}}
	}
	return e, nil
}
