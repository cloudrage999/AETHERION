package finops

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/events"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
)

// Budget is a spending limit over a recurring period for one scope (CAP-FIN-004, RPF-007).
type Budget struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	ScopeKind  string     `json:"scope_kind"`
	ScopeID    string     `json:"scope_id"`
	ScopeLabel string     `json:"scope_label"`
	ParentID   *string    `json:"parent_id,omitempty"`
	Amount     float64    `json:"amount"`
	Currency   string     `json:"currency"`
	Period     string     `json:"period"`
	Thresholds []int32    `json:"thresholds"`
	Enforce    bool       `json:"enforce"`
	CreatedBy  string     `json:"created_by"`
	OwnerID    *string    `json:"owner_id,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
	ArchivedAt *time.Time `json:"archived_at,omitempty"`
	// Computed for the current period.
	PeriodStart time.Time `json:"period_start"`
	PeriodEnd   time.Time `json:"period_end"`
	Spent       float64   `json:"spent"`
	Forecast    float64   `json:"forecast"`
	PercentUsed float64   `json:"percent_used"`
	Allocated   float64   `json:"allocated_to_children"`
	Status      string    `json:"status"` // ok | warning | over
}

// Window returns the period containing now.
func Window(period string, now time.Time) (time.Time, time.Time) {
	now = now.UTC()
	y, m, _ := now.Date()
	switch period {
	case "quarterly":
		q := (int(m) - 1) / 3 * 3
		s := time.Date(y, time.Month(q+1), 1, 0, 0, 0, 0, time.UTC)
		return s, s.AddDate(0, 3, 0)
	case "yearly":
		s := time.Date(y, 1, 1, 0, 0, 0, 0, time.UTC)
		return s, s.AddDate(1, 0, 0)
	default:
		s := time.Date(y, m, 1, 0, 0, 0, 0, time.UTC)
		return s, s.AddDate(0, 1, 0)
	}
}

const budgetCols = `b.id,b.name,b.scope_kind,b.scope_id,b.parent_id::text,b.amount::float8,b.currency,b.period,b.thresholds,b.enforce,b.created_by,b.owner_id::text,b.created_at,b.archived_at,
	COALESCE(CASE b.scope_kind WHEN 'project' THEN (SELECT slug FROM projects WHERE id::text=b.scope_id)
		WHEN 'environment' THEN (SELECT name FROM environments WHERE id::text=b.scope_id)
		WHEN 'connection' THEN (SELECT name FROM connections WHERE id::text=b.scope_id)
		WHEN 'org' THEN 'organisation' ELSE b.scope_id END, b.scope_id),
	COALESCE((SELECT sum(c.amount) FROM budgets c WHERE c.parent_id=b.id AND c.archived_at IS NULL),0)::float8`

func scanBudget(r pgx.Row) (*Budget, error) {
	b := &Budget{}
	err := r.Scan(&b.ID, &b.Name, &b.ScopeKind, &b.ScopeID, &b.ParentID, &b.Amount, &b.Currency, &b.Period, &b.Thresholds, &b.Enforce, &b.CreatedBy,
		&b.OwnerID, &b.CreatedAt, &b.ArchivedAt, &b.ScopeLabel, &b.Allocated)
	return b, err
}

// scopeFilter returns the SQL predicate (over cost_records c) for a budget scope.
func scopeFilter(kind string) string {
	switch kind {
	case "project":
		return `c.project_id::text = $4`
	case "environment":
		return `c.environment_id::text = $4`
	case "connection":
		return `c.connection_id::text = $4`
	case "team":
		return `c.team = $4`
	default:
		return `$4 = $4`
	}
}

// fill computes spend, forecast and status for the current period. Only actuals in the
// budget's currency count; estimates never do.
func (s *Service) fill(ctx context.Context, tx pgx.Tx, b *Budget, now time.Time) error {
	b.PeriodStart, b.PeriodEnd = Window(b.Period, now)
	if err := tx.QueryRow(ctx, `SELECT COALESCE(sum(c.amount),0)::float8 FROM cost_records c WHERE c.kind='actual' AND c.currency=$1
		AND c.period_start >= $2 AND c.period_start < $3 AND `+scopeFilter(b.ScopeKind), b.Currency, b.PeriodStart, b.PeriodEnd, b.ScopeID).Scan(&b.Spent); err != nil {
		return err
	}
	b.Spent = round2(b.Spent)
	elapsed := now.Sub(b.PeriodStart).Hours() / b.PeriodEnd.Sub(b.PeriodStart).Hours()
	if elapsed > 0.05 {
		b.Forecast = round2(b.Spent / min(elapsed, 1))
	} else {
		b.Forecast = b.Spent
	}
	b.PercentUsed = round2(100 * b.Spent / b.Amount)
	switch {
	case b.Spent >= b.Amount:
		b.Status = "over"
	case b.Forecast >= b.Amount || (len(b.Thresholds) > 0 && b.PercentUsed >= float64(slices.Min(b.Thresholds))):
		b.Status = "warning"
	default:
		b.Status = "ok"
	}
	return nil
}

// BudgetInput creates or updates a budget.
type BudgetInput struct {
	Name       string  `json:"name"`
	ScopeKind  string  `json:"scope_kind"`
	ScopeID    string  `json:"scope_id"`
	ParentID   string  `json:"parent_id,omitempty"`
	Amount     float64 `json:"amount"`
	Currency   string  `json:"currency"`
	Period     string  `json:"period"`
	Thresholds []int32 `json:"thresholds"`
	Enforce    bool    `json:"enforce"`
}

func (s *Service) validate(ctx context.Context, tx pgx.Tx, in *BudgetInput, selfID string) error {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len(in.Name) > 100 {
		return bad("name must be 1-100 characters")
	}
	if in.Period == "" {
		in.Period = "monthly"
	}
	if in.Period != "monthly" && in.Period != "quarterly" && in.Period != "yearly" {
		return bad("period must be monthly, quarterly or yearly")
	}
	if !currencyRe.MatchString(in.Currency) {
		return bad("currency must be an ISO 4217 code")
	}
	if in.Amount <= 0 || in.Amount > 1e12 {
		return bad("amount must be positive")
	}
	if len(in.Thresholds) == 0 {
		in.Thresholds = []int32{50, 80, 100}
	}
	for _, t := range in.Thresholds {
		if t < 1 || t > 500 {
			return bad("thresholds are percentages between 1 and 500")
		}
	}
	slices.Sort(in.Thresholds)
	in.Thresholds = slices.Compact(in.Thresholds)
	switch in.ScopeKind {
	case "org":
		in.ScopeID = ""
	case "team":
		if in.ScopeID == "" || len(in.ScopeID) > 100 {
			return bad("team budgets name the team in scope_id")
		}
	case "project", "environment", "connection":
		var ok bool
		if !ids.Valid(in.ScopeID) || tx.QueryRow(ctx, `SELECT true FROM `+in.ScopeKind+`s WHERE id=$1`, in.ScopeID).Scan(&ok) != nil {
			// projects may also be named by slug
			if in.ScopeKind == "project" && tx.QueryRow(ctx, `SELECT id::text FROM projects WHERE slug=$1`, in.ScopeID).Scan(&in.ScopeID) == nil {
				break
			}
			return bad("%s %q not found", in.ScopeKind, in.ScopeID)
		}
	default:
		return bad("scope_kind must be org, project, environment, team or connection")
	}
	if in.ParentID != "" {
		// Allocation from a parent budget (CAP-RPF-007): same currency and period, and the
		// children together never exceed the parent.
		parent, err := s.GetBudget(ctx, tx, in.ParentID, time.Now())
		if err != nil {
			return bad("parent budget not found")
		}
		if parent.ID == selfID || parent.ParentID != nil {
			return bad("allocations are one level deep")
		}
		if parent.Currency != in.Currency || parent.Period != in.Period {
			return bad("an allocation uses its parent's currency (%s) and period (%s)", parent.Currency, parent.Period)
		}
		var others float64
		if err := tx.QueryRow(ctx, `SELECT COALESCE(sum(amount),0)::float8 FROM budgets WHERE parent_id=$1 AND archived_at IS NULL AND id::text <> $2`, parent.ID, selfID).Scan(&others); err != nil {
			return err
		}
		if others+in.Amount > parent.Amount+0.001 {
			return &Error{Code: 409, Msg: fmt.Sprintf("allocations would total %.2f %s, above the parent budget of %.2f", others+in.Amount, in.Currency, parent.Amount),
				Details: map[string]any{"parent_amount": parent.Amount, "already_allocated": others}}
		}
	}
	return nil
}

// CreateBudget stores a budget.
func (s *Service) CreateBudget(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, ownerID string, in BudgetInput) (*Budget, error) {
	if err := s.validate(ctx, tx, &in, ""); err != nil {
		return nil, err
	}
	id := ids.New()
	var parent, owner *string
	if in.ParentID != "" {
		parent = &in.ParentID
	}
	if ownerID != "" {
		owner = &ownerID
	}
	if _, err := tx.Exec(ctx, `INSERT INTO budgets(id,tenant_id,cell_id,name,scope_kind,scope_id,parent_id,amount,currency,period,thresholds,enforce,created_by,owner_id)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`, id, tenantID, cellID, in.Name, in.ScopeKind, in.ScopeID, parent, in.Amount, in.Currency,
		in.Period, in.Thresholds, in.Enforce, actor, owner); err != nil {
		if db.IsUniqueViolation(err) {
			return nil, &Error{Code: 409, Msg: "a budget with that name exists"}
		}
		return nil, err
	}
	return s.GetBudget(ctx, tx, id, time.Now())
}

// UpdateBudget replaces a budget's settings.
func (s *Service) UpdateBudget(ctx context.Context, tx pgx.Tx, id string, in BudgetInput) (*Budget, error) {
	cur, err := s.GetBudget(ctx, tx, id, time.Now())
	if err != nil {
		return nil, err
	}
	if cur.Allocated > in.Amount+0.001 {
		return nil, &Error{Code: 409, Msg: fmt.Sprintf("children already hold %.2f; the budget cannot shrink below that", cur.Allocated)}
	}
	if err := s.validate(ctx, tx, &in, id); err != nil {
		return nil, err
	}
	var parent *string
	if in.ParentID != "" {
		parent = &in.ParentID
	}
	if cur.Allocated > 0 && (in.Currency != cur.Currency || in.Period != cur.Period) {
		return nil, &Error{Code: 409, Msg: "a budget with allocations keeps its currency and period"}
	}
	if _, err := tx.Exec(ctx, `UPDATE budgets SET name=$2,scope_kind=$3,scope_id=$4,parent_id=$5,amount=$6,currency=$7,period=$8,thresholds=$9,enforce=$10 WHERE id=$1`,
		id, in.Name, in.ScopeKind, in.ScopeID, parent, in.Amount, in.Currency, in.Period, in.Thresholds, in.Enforce); err != nil {
		return nil, err
	}
	return s.GetBudget(ctx, tx, id, time.Now())
}

// ArchiveBudget retires a budget (history and alerts stay).
func (s *Service) ArchiveBudget(ctx context.Context, tx pgx.Tx, id string) error {
	var children int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM budgets WHERE parent_id=$1 AND archived_at IS NULL`, id).Scan(&children); err != nil {
		return err
	}
	if children > 0 {
		return &Error{Code: 409, Msg: "archive the allocations under this budget first"}
	}
	tag, err := tx.Exec(ctx, `UPDATE budgets SET archived_at=now() WHERE id=$1 AND archived_at IS NULL`, id)
	if err == nil && tag.RowsAffected() == 0 {
		return db.ErrNotFound
	}
	return err
}

// GetBudget loads one budget with current-period figures.
func (s *Service) GetBudget(ctx context.Context, tx pgx.Tx, id string, now time.Time) (*Budget, error) {
	b, err := scanBudget(tx.QueryRow(ctx, `SELECT `+budgetCols+` FROM budgets b WHERE b.id=$1`, id))
	if err != nil {
		return nil, db.NotFound(err)
	}
	return b, s.fill(ctx, tx, b, now)
}

// Budgets lists live budgets with current-period figures.
func (s *Service) Budgets(ctx context.Context, tx pgx.Tx, now time.Time) ([]Budget, error) {
	rows, err := tx.Query(ctx, `SELECT `+budgetCols+` FROM budgets b WHERE b.archived_at IS NULL ORDER BY b.parent_id NULLS FIRST, b.name`)
	if err != nil {
		return nil, err
	}
	var out []Budget
	for rows.Next() {
		b, err := scanBudget(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, *b)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		if err := s.fill(ctx, tx, &out[i], now); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// Alert is a crossed budget threshold.
type Alert struct {
	BudgetID  string    `json:"budget_id"`
	Budget    string    `json:"budget"`
	Threshold int32     `json:"threshold"`
	Spent     float64   `json:"spent"`
	Amount    float64   `json:"amount"`
	Currency  string    `json:"currency"`
	PeriodKey string    `json:"period_key"`
	FiredAt   time.Time `json:"fired_at"`
}

// Evaluate fires each crossed threshold once per period and publishes
// budget.threshold_crossed (notifications follow from the event).
func (s *Service) Evaluate(ctx context.Context, tx pgx.Tx, tenantID, cellID string, now time.Time) ([]Alert, error) {
	bs, err := s.Budgets(ctx, tx, now)
	if err != nil {
		return nil, err
	}
	var fired []Alert
	for _, b := range bs {
		key := b.PeriodStart.Format("2006-01-02")
		for _, th := range b.Thresholds {
			if b.PercentUsed < float64(th) {
				continue
			}
			tag, err := tx.Exec(ctx, `INSERT INTO budget_alerts(id,tenant_id,cell_id,budget_id,period_key,threshold,spent,amount) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
				ON CONFLICT (budget_id,period_key,threshold) DO NOTHING`, ids.New(), tenantID, cellID, b.ID, key, th, b.Spent, b.Amount)
			if err != nil {
				return nil, err
			}
			if tag.RowsAffected() == 0 {
				continue
			}
			a := Alert{BudgetID: b.ID, Budget: b.Name, Threshold: th, Spent: b.Spent, Amount: b.Amount, Currency: b.Currency, PeriodKey: key, FiredAt: now}
			fired = append(fired, a)
			if _, err := events.Publish(ctx, tx, tenantID, cellID, "budget.threshold_crossed", b.ID, "", map[string]any{"budget_id": b.ID, "name": b.Name,
				"threshold": th, "spent": b.Spent, "amount": b.Amount, "currency": b.Currency, "period": key}); err != nil {
				return nil, err
			}
		}
	}
	return fired, nil
}

// Alerts lists fired alerts, newest first.
func (s *Service) Alerts(ctx context.Context, tx pgx.Tx, budgetID string) ([]Alert, error) {
	rows, err := tx.Query(ctx, `SELECT a.budget_id, b.name, a.threshold, a.spent::float8, a.amount::float8, b.currency, a.period_key, a.fired_at
		FROM budget_alerts a JOIN budgets b ON b.id=a.budget_id WHERE ($1 = '' OR a.budget_id::text=$1) ORDER BY a.fired_at DESC, a.threshold DESC LIMIT 200`, budgetID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Alert, error) {
		var a Alert
		err := r.Scan(&a.BudgetID, &a.Budget, &a.Threshold, &a.Spent, &a.Amount, &a.Currency, &a.PeriodKey, &a.FiredAt)
		return a, err
	})
}
