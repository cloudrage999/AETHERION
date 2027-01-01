package finops

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
)

// Finding is a detected orphan, idle or unattributed cost (CAP-FIN-008).
type Finding struct {
	Kind     string         `json:"kind"` // orphan_cost | unattributed_cost | idle_resource | expired_environment
	Subject  string         `json:"subject"`
	Label    string         `json:"label"`
	Monthly  float64        `json:"monthly"`
	Currency string         `json:"currency"`
	Basis    string         `json:"basis"` // actual | estimate | declared
	Detail   map[string]any `json:"detail"`
}

// Waste detects orphaned and idle spend. idleDays is how long a resource must have been
// without an active allocation to count as idle.
func (s *Service) Waste(ctx context.Context, tx pgx.Tx, idleDays int, now time.Time) ([]Finding, error) {
	since := now.AddDate(0, 0, -30)
	out := []Finding{}
	collect := func(q string, args []any, scan func(pgx.CollectableRow) (Finding, error)) error {
		rows, err := tx.Query(ctx, q, args...)
		if err != nil {
			return err
		}
		fs, err := pgx.CollectRows(rows, scan)
		out = append(out, fs...)
		return err
	}
	// 1. Paying for things discovery no longer sees.
	if err := collect(`SELECT en.id::text, en.name, en.type, en.lifecycle_state, c.currency, sum(c.amount)::float8, max(c.period_end)
		FROM cost_records c JOIN entities en ON en.id=c.entity_id
		WHERE c.kind='actual' AND c.period_start >= $1 AND en.lifecycle_state IN ('missing','deleted')
		GROUP BY 1,2,3,4,5 ORDER BY 6 DESC LIMIT 100`, []any{since}, func(r pgx.CollectableRow) (Finding, error) {
		var f Finding
		var typ, state string
		var last time.Time
		err := r.Scan(&f.Subject, &f.Label, &typ, &state, &f.Currency, &f.Monthly, &last)
		f.Kind, f.Basis, f.Monthly = "orphan_cost", "actual", round2(f.Monthly)
		f.Subject = "entity:" + f.Subject
		f.Detail = map[string]any{"type": typ, "lifecycle_state": state, "last_cost_period_end": last, "window_days": 30}
		return f, err
	}); err != nil {
		return nil, err
	}
	// 2. Spend nobody owns.
	if err := collect(`SELECT c.source, c.currency, sum(c.amount)::float8, count(*)
		FROM cost_records c WHERE c.kind='actual' AND c.period_start >= $1 AND c.attribution='unattributed'
		GROUP BY 1,2 ORDER BY 3 DESC`, []any{since}, func(r pgx.CollectableRow) (Finding, error) {
		var f Finding
		var n int
		err := r.Scan(&f.Label, &f.Currency, &f.Monthly, &n)
		f.Kind, f.Basis, f.Subject, f.Monthly = "unattributed_cost", "actual", "source:"+f.Label, round2(f.Monthly)
		f.Detail = map[string]any{"records": n, "window_days": 30}
		return f, err
	}); err != nil {
		return nil, err
	}
	// 3. Onboarded resources nobody is using.
	if err := collect(`SELECT r.id::text, r.name, r.owner_party, COALESCE(r.monthly_cost,0)::float8, r.cost_currency,
			(SELECT max(a.ended_at) FROM resource_allocations a WHERE a.resource_id=r.id)
		FROM resources r WHERE r.status='available'
		AND NOT EXISTS (SELECT 1 FROM resource_allocations a WHERE a.resource_id=r.id AND a.status IN ('active','requested'))
		AND COALESCE((SELECT max(a.ended_at) FROM resource_allocations a WHERE a.resource_id=r.id), r.created_at) <= $1
		ORDER BY 4 DESC, 2`, []any{now.AddDate(0, 0, -idleDays)}, func(r pgx.CollectableRow) (Finding, error) {
		var f Finding
		var owner string
		var ended *time.Time
		err := r.Scan(&f.Subject, &f.Label, &owner, &f.Monthly, &f.Currency, &ended)
		f.Kind, f.Basis, f.Subject = "idle_resource", "declared", "resource:"+f.Subject
		f.Detail = map[string]any{"owner": owner, "idle_days_threshold": idleDays, "last_allocation_ended": ended}
		return f, err
	}); err != nil {
		return nil, err
	}
	// 4. Environments past their expiry that are still standing.
	if err := collect(`SELECT e.id::text, e.name, e.status, e.expires_at, COALESCE(e.estimated_monthly,0)::float8, e.estimate_currency,
			COALESCE((SELECT sum(c.amount) FROM cost_records c WHERE c.environment_id=e.id AND c.kind='actual' AND c.period_start >= $2),0)::float8
		FROM environments e WHERE e.expires_at < $1 AND e.status IN ('ready','failed','teardown_failed') ORDER BY e.expires_at`, []any{now, since},
		func(r pgx.CollectableRow) (Finding, error) {
			var f Finding
			var status string
			var exp time.Time
			var actual float64
			err := r.Scan(&f.Subject, &f.Label, &status, &exp, &f.Monthly, &f.Currency, &actual)
			f.Kind, f.Basis, f.Subject = "expired_environment", "estimate", "environment:"+f.Subject
			if actual > 0 {
				f.Basis, f.Monthly = "actual", round2(actual)
			}
			f.Detail = map[string]any{"status": status, "expired_at": exp, "estimated_monthly": f.Monthly}
			return f, err
		}); err != nil {
		return nil, err
	}
	return out, nil
}

// Recommendation is an optimisation proposal with evidence, impact, risk, change cost and
// rollback (CAP-FIN-013).
type Recommendation struct {
	ID           string         `json:"id"`
	Kind         string         `json:"kind"`
	Subject      string         `json:"subject"`
	Title        string         `json:"title"`
	Evidence     map[string]any `json:"evidence"`
	Impact       float64        `json:"impact_monthly"`
	Currency     string         `json:"currency"`
	Risk         string         `json:"risk"`
	ChangeCost   string         `json:"change_cost"`
	Rollback     string         `json:"rollback"`
	Action       map[string]any `json:"action"`
	Status       string         `json:"status"`
	DecidedBy    *string        `json:"decided_by,omitempty"`
	DecidedAt    *time.Time     `json:"decided_at,omitempty"`
	DecisionNote *string        `json:"decision_note,omitempty"`
	Remediation  map[string]any `json:"remediation,omitempty"`
	CreatedAt    time.Time      `json:"created_at"`
	UpdatedAt    time.Time      `json:"updated_at"`
}

func recommend(f Finding) Recommendation {
	r := Recommendation{Kind: f.Kind, Subject: f.Subject, Impact: f.Monthly, Currency: f.Currency,
		Evidence: map[string]any{"finding": f, "basis": f.Basis}, Action: map[string]any{}}
	_, id, _ := strings.Cut(f.Subject, ":")
	switch f.Kind {
	case "orphan_cost":
		r.Title = fmt.Sprintf("Stop paying for %s: discovery no longer sees it", f.Label)
		r.Risk, r.ChangeCost = "medium", "low"
		r.Rollback = "Nothing is deleted by this recommendation; confirm with the provider bill, then cancel the billing line. Re-run discovery to restore the entity if it reappears."
		r.Action = map[string]any{"review": "inventory/" + id}
	case "unattributed_cost":
		r.Title = fmt.Sprintf("Attribute %s spend from %s to a project or team", fmtMoney(f.Monthly, f.Currency), f.Label)
		r.Risk, r.ChangeCost = "low", "low"
		r.Rollback = "Attribution is metadata; re-import the corrected rows to change it again."
		r.Action = map[string]any{"method": "POST", "path": "costs/import", "hint": "re-import with project, team or entity_id"}
	case "idle_resource":
		r.Title = fmt.Sprintf("Retire or reallocate idle resource %s", f.Label)
		r.Risk, r.ChangeCost = "medium", "medium"
		r.Rollback = "Retiring keeps the connection and history; onboard the resource again to restore it."
		r.Action = map[string]any{"method": "POST", "path": "resources/" + id + "/retire"}
	case "expired_environment":
		r.Title = fmt.Sprintf("Tear down expired environment %s", f.Label)
		r.Risk, r.ChangeCost = "low", "low"
		r.Rollback = "Teardown is verified and evidenced; reinstall from the same signed blueprint version to restore it."
		r.Action = map[string]any{"method": "POST", "path": "environments/" + id + "/teardown"}
	}
	return r
}

func fmtMoney(v float64, cur string) string {
	if cur == "" {
		return fmt.Sprintf("%.2f", v)
	}
	return fmt.Sprintf("%.2f %s", v, cur)
}

// Refresh regenerates recommendations from current findings: new findings open
// recommendations, open ones whose finding disappeared are resolved, decisions are kept.
func (s *Service) Refresh(ctx context.Context, tx pgx.Tx, tenantID, cellID string, idleDays int, now time.Time) (opened, resolved int, err error) {
	fs, err := s.Waste(ctx, tx, idleDays, now)
	if err != nil {
		return 0, 0, err
	}
	live := map[string]bool{}
	for _, f := range fs {
		r := recommend(f)
		live[r.Kind+"|"+r.Subject] = true
		var inserted bool
		if err := tx.QueryRow(ctx, `INSERT INTO cost_recommendations(id,tenant_id,cell_id,kind,subject,title,evidence,impact,currency,risk,change_cost,rollback,action)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
			ON CONFLICT (tenant_id,kind,subject) WHERE status IN ('open','accepted','remediating') DO UPDATE SET evidence=EXCLUDED.evidence, impact=EXCLUDED.impact,
				currency=EXCLUDED.currency, title=EXCLUDED.title, updated_at=now()
			RETURNING (xmax = 0)`, ids.New(), tenantID, cellID, r.Kind, r.Subject, r.Title, r.Evidence, r.Impact, r.Currency, r.Risk, r.ChangeCost, r.Rollback, r.Action).Scan(&inserted); err != nil {
			return 0, 0, err
		}
		if inserted {
			opened++
		}
	}
	rows, err := tx.Query(ctx, `SELECT id, kind, subject FROM cost_recommendations WHERE status IN ('open','accepted')`)
	if err != nil {
		return 0, 0, err
	}
	var stale []string
	for rows.Next() {
		var id, k, sub string
		if err := rows.Scan(&id, &k, &sub); err != nil {
			rows.Close()
			return 0, 0, err
		}
		if !live[k+"|"+sub] {
			stale = append(stale, id)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, 0, err
	}
	for _, id := range stale {
		if _, err := tx.Exec(ctx, `UPDATE cost_recommendations SET status='resolved', updated_at=now(), decision_note=COALESCE(decision_note,'finding no longer present') WHERE id=$1`, id); err != nil {
			return 0, 0, err
		}
		resolved++
	}
	return opened, resolved, nil
}

const recCols = `id,kind,subject,title,evidence,impact::float8,currency,risk,change_cost,rollback,action,status,decided_by,decided_at,decision_note,remediation,created_at,updated_at`

func scanRec(r pgx.CollectableRow) (Recommendation, error) {
	var x Recommendation
	err := r.Scan(&x.ID, &x.Kind, &x.Subject, &x.Title, &x.Evidence, &x.Impact, &x.Currency, &x.Risk, &x.ChangeCost, &x.Rollback, &x.Action, &x.Status,
		&x.DecidedBy, &x.DecidedAt, &x.DecisionNote, &x.Remediation, &x.CreatedAt, &x.UpdatedAt)
	return x, err
}

// Recommendations lists recommendations by status ("" = open and accepted).
func (s *Service) Recommendations(ctx context.Context, tx pgx.Tx, status, before string) ([]Recommendation, error) {
	rows, err := tx.Query(ctx, `SELECT `+recCols+` FROM cost_recommendations WHERE (($1 = '' AND status IN ('open','accepted','remediating')) OR status=$1)
		AND ($2='' OR (-impact,created_at,id) > (SELECT -impact,created_at,id FROM cost_recommendations WHERE id=nullif($2,'')::uuid)) ORDER BY -impact, created_at, id LIMIT 200`, status, before)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanRec)
}

// Decide accepts or dismisses a recommendation; a reason is required to dismiss.
func (s *Service) Decide(ctx context.Context, tx pgx.Tx, id, actor, decision, note string) (*Recommendation, error) {
	if decision != "accepted" && decision != "dismissed" {
		return nil, bad("decision must be accepted or dismissed")
	}
	if decision == "dismissed" && note == "" {
		return nil, bad("dismissing needs a reason")
	}
	tag, err := tx.Exec(ctx, `UPDATE cost_recommendations SET status=$2, decided_by=$3, decided_at=now(), decision_note=$4, updated_at=now()
		WHERE id=$1 AND status IN ('open','accepted')`, id, decision, actor, note)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		var ok bool
		if tx.QueryRow(ctx, `SELECT true FROM cost_recommendations WHERE id=$1`, id).Scan(&ok) != nil {
			return nil, db.ErrNotFound
		}
		return nil, &Error{Code: 409, Msg: "recommendation is already closed"}
	}
	rows, err := tx.Query(ctx, `SELECT `+recCols+` FROM cost_recommendations WHERE id=$1`, id)
	if err != nil {
		return nil, err
	}
	r, err := pgx.CollectExactlyOneRow(rows, scanRec)
	return &r, err
}
