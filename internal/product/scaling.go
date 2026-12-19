package product

// Scaling and optimization guidance (CAP-S2P-017). Rule-based advice for a running service
// from what the platform measures: SLO traffic (good/total samples), error-budget state,
// incidents, and, when the service came from a product idea, the expected scale and the
// accepted architecture. Every recommendation names the numbers it rests on; nothing here
// needs AI, and nothing is changed automatically.

import (
	"context"
	"fmt"
	"math"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/ops"
)

// Recommendation is one piece of guidance.
type Recommendation struct {
	Key      string         `json:"key"`
	Severity string         `json:"severity"` // act | advise | info
	Title    string         `json:"title"`
	Why      string         `json:"why"`
	Actions  []string       `json:"actions"`
	Basis    map[string]any `json:"basis"`
}

// Traffic summarises the busiest SLO's request counts.
type Traffic struct {
	SLO           string   `json:"slo"`
	LastWeek      int64    `json:"last_week"`
	PreviousWeek  int64    `json:"previous_week"`
	Growth        *float64 `json:"growth,omitempty"` // last week / previous week
	PeakPerMinute int64    `json:"peak_per_minute"`
	AvgPerMinute  float64  `json:"avg_per_minute"` // over minutes with samples
}

// Guidance is the result for one service.
type Guidance struct {
	ServiceID       string           `json:"service_id"`
	Service         string           `json:"service"`
	GeneratedAt     time.Time        `json:"generated_at"`
	Traffic         *Traffic         `json:"traffic,omitempty"`
	SLOs            []ops.SLO        `json:"slos"`
	Incidents30d    int              `json:"incidents_30d"`
	Severe30d       int              `json:"severe_incidents_30d"`
	IdeaID          *string          `json:"idea_id,omitempty"`
	Architecture    string           `json:"architecture,omitempty"`
	ExpectedUsers   string           `json:"expected_users,omitempty"`
	Recommendations []Recommendation `json:"recommendations"`
	Method          string           `json:"method"`
}

var sevOrder = map[string]int{"act": 0, "advise": 1, "info": 2}

// ScalingGuidance evaluates the rules for one operations service.
func (s *Service) ScalingGuidance(ctx context.Context, tx pgx.Tx, serviceID string) (*Guidance, error) {
	sv, err := s.Ops.GetService(ctx, tx, serviceID)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	g := &Guidance{ServiceID: sv.ID, Service: sv.Name, GeneratedAt: now, Recommendations: []Recommendation{},
		Method: "rule-based over the last 14 days of SLO samples, 30 days of incidents and the product idea's answers; thresholds are documented in docs/guides/scaling-guidance.md"}
	if g.SLOs, err = s.Ops.SLOs(ctx, tx, sv.ID); err != nil {
		return nil, err
	}
	add := func(r Recommendation) { g.Recommendations = append(g.Recommendations, r) }

	// Traffic from the SLO with the most events in the last two weeks.
	var best string
	var bestTotal int64
	for _, o := range g.SLOs {
		var n int64
		if err := tx.QueryRow(ctx, `SELECT coalesce(sum(total),0)::bigint FROM slo_samples WHERE slo_id=$1 AND at > $2`, o.ID, now.Add(-14*24*time.Hour)).Scan(&n); err != nil {
			return nil, err
		}
		if n > bestTotal {
			best, bestTotal = o.ID, n
			g.Traffic = &Traffic{SLO: o.Name}
		}
	}
	if g.Traffic != nil {
		t := g.Traffic
		week := now.Add(-7 * 24 * time.Hour)
		var minutes int64
		if err := tx.QueryRow(ctx, `SELECT coalesce(sum(total) FILTER (WHERE at > $2),0)::bigint, coalesce(sum(total) FILTER (WHERE at <= $2 AND at > $3),0)::bigint,
			coalesce(max(total) FILTER (WHERE at > $2),0)::bigint, count(*) FILTER (WHERE at > $2)
			FROM slo_samples WHERE slo_id=$1 AND at > $3`, best, week, now.Add(-14*24*time.Hour)).Scan(&t.LastWeek, &t.PreviousWeek, &t.PeakPerMinute, &minutes); err != nil {
			return nil, err
		}
		if minutes > 0 {
			t.AvgPerMinute = math.Round(float64(t.LastWeek)/float64(minutes)*10) / 10
		}
		if t.PreviousWeek > 0 {
			v := math.Round(float64(t.LastWeek)/float64(t.PreviousWeek)*100) / 100
			t.Growth = &v
		}
		basis := map[string]any{"slo": t.SLO, "last_week": t.LastWeek, "previous_week": t.PreviousWeek, "peak_per_minute": t.PeakPerMinute, "avg_per_minute": t.AvgPerMinute}
		if t.Growth != nil && *t.Growth >= 1.2 {
			weeks := math.Log(2) / math.Log(*t.Growth)
			sev := "advise"
			if weeks <= 4 {
				sev = "act"
			}
			basis["growth"] = *t.Growth
			basis["weeks_to_double"] = math.Round(weeks*10) / 10
			add(Recommendation{Key: "traffic-growth", Severity: sev, Title: "Plan capacity for growing traffic",
				Why: fmt.Sprintf("traffic grew %.2fx week over week; at that rate it doubles in about %.1f weeks", *t.Growth, weeks),
				Actions: []string{fmt.Sprintf("load test at %d requests per minute (2x the current peak) with a k6 benchmark before the next release", 2*t.PeakPerMinute),
					"check the database's connection limit and the slowest queries at that load", "add application instances before the peak, not after the first alert"},
				Basis: basis})
		}
		if t.AvgPerMinute > 0 && float64(t.PeakPerMinute) >= 5*t.AvgPerMinute && t.PeakPerMinute >= 100 {
			add(Recommendation{Key: "spiky-traffic", Severity: "advise", Title: "Absorb traffic spikes",
				Why:     fmt.Sprintf("the busiest minute (%d) was %.1fx the average minute (%.1f)", t.PeakPerMinute, float64(t.PeakPerMinute)/t.AvgPerMinute, t.AvgPerMinute),
				Actions: []string{"scale on request rate or queue depth rather than CPU alone", "move slow, non-interactive work behind a queue", "cache read-heavy responses close to the user"},
				Basis:   basis})
		}
		if t.Growth != nil && *t.Growth <= 0.5 && t.PreviousWeek >= 10000 {
			add(Recommendation{Key: "traffic-drop", Severity: "info", Title: "Traffic fell; review spend",
				Why:     fmt.Sprintf("traffic fell to %.2fx of the previous week", *t.Growth),
				Actions: []string{"if the drop is expected, scale instances down and review the service's budget under Costs", "if not, check the release and incident history for the week"},
				Basis:   basis})
		}
	}

	// Error budgets.
	for _, o := range g.SLOs {
		if o.Status == nil {
			continue
		}
		b := map[string]any{"slo": o.Name, "objective": o.Objective, "state": o.Status.State, "budget_remaining_pct": o.Status.BudgetRemainingPct}
		switch o.Status.State {
		case "exhausted", "fast_burn":
			add(Recommendation{Key: "error-budget-" + o.Name, Severity: "act", Title: "Spend engineering time on reliability before features",
				Why:     fmt.Sprintf("SLO %s is %s", o.Name, o.Status.State),
				Actions: []string{"pause risky releases until the budget recovers", "rehearse the next change on a copy of the environment", "find the top error source in the incident correlation and fix it first"},
				Basis:   b})
		case "burning":
			add(Recommendation{Key: "error-budget-" + o.Name, Severity: "advise", Title: "Error budget is burning",
				Why: fmt.Sprintf("SLO %s is burning faster than it refills", o.Name), Actions: []string{"look at the slow-burn window's errors before they become an incident"}, Basis: b})
		}
	}
	if len(g.SLOs) == 0 || g.Traffic == nil {
		add(Recommendation{Key: "no-sli", Severity: "info", Title: "Measure the service to get specific guidance",
			Why: "no SLO samples were recorded in the last 14 days", Actions: []string{"define an availability SLO and send good/total samples each minute (the operations kit sets one up)"},
			Basis: map[string]any{"slos": len(g.SLOs)}})
	}

	// Incidents.
	if err := tx.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE severity IN ('sev1','sev2')) FROM incidents WHERE service_id=$1 AND started_at > $2`,
		sv.ID, now.Add(-30*24*time.Hour)).Scan(&g.Incidents30d, &g.Severe30d); err != nil {
		return nil, err
	}
	if g.Incidents30d >= 3 || g.Severe30d >= 1 {
		sev := "advise"
		if g.Severe30d >= 2 {
			sev = "act"
		}
		add(Recommendation{Key: "incidents", Severity: sev, Title: "Reduce repeat incidents",
			Why:     fmt.Sprintf("%d incidents in 30 days, %d of them sev1 or sev2", g.Incidents30d, g.Severe30d),
			Actions: []string{"finish the postmortems and track their action items", "run a fault experiment for the most common failure", "check the readiness verdict before the next production release"},
			Basis:   map[string]any{"incidents_30d": g.Incidents30d, "severe_30d": g.Severe30d}})
	}

	// The product's expectations against its architecture.
	var ideaID string
	var answers, decision map[string]any
	err = tx.QueryRow(ctx, `SELECT id::text, answers, coalesce(decision,'{}'::jsonb) FROM product_ideas WHERE service_id=$1 ORDER BY created_at DESC LIMIT 1`, sv.ID).Scan(&ideaID, &answers, &decision)
	if err == nil {
		g.IdeaID = &ideaID
		g.ExpectedUsers, _ = answers["users_expected"].(string)
		g.Architecture, _ = decision["proposal"].(string)
		b := map[string]any{"expected_users": g.ExpectedUsers, "architecture": g.Architecture}
		switch {
		case g.Architecture == "single-node" && (g.ExpectedUsers == "10k_1m" || g.ExpectedUsers == "over_1m"):
			add(Recommendation{Key: "architecture-fit", Severity: "act", Title: "Move off the single node",
				Why:     "the idea expects " + g.ExpectedUsers + " users but runs on the single-node architecture, which has no redundancy",
				Actions: []string{"move to the modular monolith with at least two application instances and a managed or replicated PostgreSQL", "migrate the data with a reviewed migration and cut over in a window"},
				Basis:   b})
		case g.Architecture == "modular-monolith" && g.ExpectedUsers == "over_1m":
			add(Recommendation{Key: "architecture-fit", Severity: "advise", Title: "Prepare to split the busiest module",
				Why:     "beyond a million users one module's load spike affects all of them",
				Actions: []string{"identify the module with the most traffic and give it its own schema first", "introduce a message broker for asynchronous work"},
				Basis:   b})
		}
	} else if err != pgx.ErrNoRows {
		return nil, err
	}
	sort.SliceStable(g.Recommendations, func(i, j int) bool {
		return sevOrder[g.Recommendations[i].Severity] < sevOrder[g.Recommendations[j].Severity]
	})
	return g, nil
}
