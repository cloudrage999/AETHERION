package oracle

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/platform/ids"
)

// ---- capacity (CAP-NEX-023, CAP-FIN-006/007/009) ----

// CapacityItem is a limited resource tracked by a series: disk bytes against volume size,
// connections against max_connections, CPU cores against a quota.
type CapacityItem struct {
	ID           string      `json:"id"`
	Name         string      `json:"name"`
	SeriesID     string      `json:"series_id"`
	Series       string      `json:"series"`
	Unit         string      `json:"unit"`
	Limit        float64     `json:"limit"`
	ThresholdPct float64     `json:"threshold_pct"`
	ResourceID   *string     `json:"resource_id,omitempty"`
	MonthlyCost  *float64    `json:"monthly_cost,omitempty"`
	CreatedAt    time.Time   `json:"created_at"`
	Assessment   *Assessment `json:"assessment,omitempty"`
}

// Assessment is the state and outlook of a capacity item.
type Assessment struct {
	Status         string     `json:"status"` // ok | warning | critical | exhausted | insufficient_data
	Current        *float64   `json:"current,omitempty"`
	UtilizationPct *float64   `json:"utilization_pct,omitempty"`
	P95Pct         *float64   `json:"p95_utilization_pct,omitempty"`
	MeanPct        *float64   `json:"mean_utilization_pct,omitempty"`
	ThresholdAt    *time.Time `json:"threshold_at,omitempty"`
	ThresholdFrom  *time.Time `json:"threshold_earliest,omitempty"`
	ThresholdTo    *time.Time `json:"threshold_latest,omitempty"`
	GrowthPerDay   *float64   `json:"growth_per_day,omitempty"`
	Model          string     `json:"model,omitempty"`
	ModelVersion   string     `json:"model_version,omitempty"`
	BacktestMAPE   *float64   `json:"backtest_mape,omitempty"`
	Samples        int        `json:"samples"`
	// TrackRecord is how earlier forecasts of this series turned out; absent until one is scored.
	TrackRecord *TrackRecord `json:"track_record,omitempty"`
	Limitations []string     `json:"limitations"`
}

// TrackRecord compares past forecasts of one subject with what was then measured.
type TrackRecord struct {
	Scored     int       `json:"scored"`
	MAPE       *float64  `json:"mape,omitempty"`             // average error of the expected value
	InsidePct  *float64  `json:"inside_range_pct,omitempty"` // share of measured values inside the 90% range
	Last       *float64  `json:"last_predicted,omitempty"`   // the newest scored forecast
	LastActual *float64  `json:"last_actual,omitempty"`      // and what was measured
	LastAt     time.Time `json:"last_at"`                    // when it was for
	LastMadeAt time.Time `json:"last_made_at"`               // and when it was made
}

// trackRecord reads the last 90 days of scored forecasts of a subject; nil when there are none.
func trackRecord(ctx context.Context, tx pgx.Tx, subject string, now time.Time) (*TrackRecord, error) {
	t := &TrackRecord{}
	var mape, inside *float64
	since := now.AddDate(0, 0, -90)
	if err := tx.QueryRow(ctx, `SELECT count(*), avg(abs_pct_error) FILTER (WHERE actual <> 0), avg(CASE WHEN inside THEN 100.0 ELSE 0 END)::float8
		FROM or_forecasts WHERE subject=$1 AND actual IS NOT NULL AND target_at >= $2`, subject, since).Scan(&t.Scored, &mape, &inside); err != nil {
		return nil, err
	}
	if t.Scored == 0 {
		return nil, nil
	}
	if mape != nil {
		t.MAPE = ptr(*mape)
	}
	t.InsidePct = ptr(*inside)
	var p, a float64
	if err := tx.QueryRow(ctx, `SELECT predicted, actual, target_at, made_at FROM or_forecasts WHERE subject=$1 AND actual IS NOT NULL AND target_at >= $2 ORDER BY target_at DESC, id DESC LIMIT 1`,
		subject, since).Scan(&p, &a, &t.LastAt, &t.LastMadeAt); err != nil {
		return nil, err
	}
	t.Last, t.LastActual = ptr(p), ptr(a)
	return t, nil
}

// CapacityInput creates an item.
type CapacityInput struct {
	Name         string   `json:"name"`
	SeriesID     string   `json:"series_id"`
	Limit        float64  `json:"limit"`
	ThresholdPct float64  `json:"threshold_pct"`
	ResourceID   *string  `json:"resource_id"`
	MonthlyCost  *float64 `json:"monthly_cost"`
}

// CreateCapacity adds an item.
func (s *Service) CreateCapacity(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in CapacityInput) (*CapacityItem, error) {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" {
		return nil, bad("name is required")
	}
	if _, err := s.GetSeries(ctx, tx, in.SeriesID); err != nil {
		return nil, bad("series not found")
	}
	if in.Limit <= 0 || math.IsInf(in.Limit, 0) {
		return nil, bad("limit must be positive")
	}
	if in.ThresholdPct == 0 {
		in.ThresholdPct = 90
	}
	if in.ThresholdPct <= 0 || in.ThresholdPct > 100 {
		return nil, bad("threshold_pct must be 1 to 100")
	}
	if in.ResourceID != nil && !ids.Valid(*in.ResourceID) {
		return nil, bad("resource_id is not valid")
	}
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO cap_items (id, tenant_id, cell_id, name, series_id, limit_value, threshold_pct, resource_id, monthly_cost, created_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
		id, tenantID, cellID, in.Name, in.SeriesID, in.Limit, in.ThresholdPct, in.ResourceID, in.MonthlyCost, actor); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "capacity.item_created", "capacity:"+id, map[string]any{"name": in.Name, "limit": in.Limit}); err != nil {
		return nil, err
	}
	return s.GetCapacity(ctx, tx, tenantID, cellID, id)
}

const capCols = `c.id, c.name, c.series_id, s.name, s.unit, c.limit_value, c.threshold_pct, c.resource_id, c.monthly_cost::float8, c.created_at FROM cap_items c JOIN mt_series s ON s.id=c.series_id`

func scanCap(r pgx.Row) (*CapacityItem, error) {
	c := &CapacityItem{}
	return c, r.Scan(&c.ID, &c.Name, &c.SeriesID, &c.Series, &c.Unit, &c.Limit, &c.ThresholdPct, &c.ResourceID, &c.MonthlyCost, &c.CreatedAt)
}

// GetCapacity returns an item with a fresh assessment.
func (s *Service) GetCapacity(ctx context.Context, tx pgx.Tx, tenantID, cellID, id string) (*CapacityItem, error) {
	if !ids.Valid(id) {
		return nil, notFound("capacity item")
	}
	c, err := scanCap(tx.QueryRow(ctx, `SELECT `+capCols+` WHERE c.id=$1`, id))
	if err == pgx.ErrNoRows {
		return nil, notFound("capacity item")
	}
	if err != nil {
		return nil, err
	}
	c.Assessment, err = s.assess(ctx, tx, tenantID, cellID, c, true)
	return c, err
}

// CapacityItems lists items with assessments.
func (s *Service) CapacityItems(ctx context.Context, tx pgx.Tx, tenantID, cellID string) ([]CapacityItem, error) {
	return s.capacityItems(ctx, tx, tenantID, cellID, false)
}

func (s *Service) capacityItems(ctx context.Context, tx pgx.Tx, tenantID, cellID string, record bool) ([]CapacityItem, error) {
	rows, err := tx.Query(ctx, `SELECT `+capCols+` ORDER BY c.name`)
	if err != nil {
		return nil, err
	}
	var out []CapacityItem
	for rows.Next() {
		c, err := scanCap(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, *c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		a, err := s.assess(ctx, tx, tenantID, cellID, &out[i], record)
		if err != nil {
			return nil, err
		}
		out[i].Assessment = a
	}
	if out == nil {
		out = []CapacityItem{}
	}
	return out, nil
}

func ptr(v float64) *float64 { r := round(v, 2); return &r }

// Horizon is how far ahead capacity forecasts look.
const Horizon = 180 * 24 * time.Hour

func (s *Service) assess(ctx context.Context, tx pgx.Tx, tenantID, cellID string, c *CapacityItem, record bool) (*Assessment, error) {
	now := s.now()
	pts, err := s.Samples(ctx, tx, c.SeriesID, now.Add(-30*24*time.Hour), now)
	if err != nil {
		return nil, err
	}
	a := &Assessment{Samples: len(pts), Limitations: []string{"forecasts extrapolate the last 30 days; planned launches, migrations or seasonality are not known to the model"}}
	if a.TrackRecord, err = trackRecord(ctx, tx, "series:"+c.SeriesID, now); err != nil {
		return nil, err
	}
	if len(pts) == 0 {
		a.Status = "insufficient_data"
		a.Limitations = append(a.Limitations, "no samples in the last 30 days")
		return a, nil
	}
	cur := pts[len(pts)-1].V
	a.Current = ptr(cur)
	a.UtilizationPct = ptr(100 * cur / c.Limit)
	vals := make([]float64, len(pts))
	var sum float64
	for i, p := range pts {
		vals[i] = 100 * p.V / c.Limit
		sum += vals[i]
	}
	a.P95Pct = ptr(percentile(vals, 95))
	a.MeanPct = ptr(sum / float64(len(vals)))
	threshold := c.Limit * c.ThresholdPct / 100
	if cur >= threshold {
		a.Status = "exhausted"
		return a, nil
	}
	f, err := Best(pts)
	if err != nil {
		a.Status = "insufficient_data"
		a.Limitations = append(a.Limitations, err.Error())
		return a, nil
	}
	a.Model, a.ModelVersion, a.BacktestMAPE, a.GrowthPerDay = f.Model, f.Version, ptr(f.MAPE), ptr(f.Slope)
	a.ThresholdAt, a.ThresholdFrom, a.ThresholdTo = f.Exhaustion(threshold, now, Horizon)
	switch {
	case a.ThresholdFrom != nil && a.ThresholdFrom.Before(now.Add(7*24*time.Hour)):
		a.Status = "critical"
	case a.ThresholdFrom != nil && a.ThresholdFrom.Before(now.Add(30*24*time.Hour)):
		a.Status = "warning"
	default:
		a.Status = "ok"
	}
	if a.ThresholdAt == nil && a.ThresholdFrom != nil {
		a.Limitations = append(a.Limitations, "the expected trend stays below the threshold for 180 days, but the prediction range reaches it")
	}
	if f.MAPE > 20 {
		a.Limitations = append(a.Limitations, fmt.Sprintf("the model missed its holdout by %.0f%% on average; treat dates as rough", f.MAPE))
	}
	if record {
		if err := s.recordForecast(ctx, tx, tenantID, cellID, "series:"+c.SeriesID, f, now.Add(7*24*time.Hour)); err != nil {
			return nil, err
		}
	}
	return a, nil
}

func (s *Service) recordForecast(ctx context.Context, tx pgx.Tx, tenantID, cellID, subject string, f *Fit, target time.Time) error {
	// One open forecast per subject and day keeps repeated page loads from skewing calibration.
	var n int
	_ = tx.QueryRow(ctx, `SELECT count(*) FROM or_forecasts WHERE subject=$1 AND evaluated_at IS NULL AND made_at > $2`, subject, s.now().Add(-24*time.Hour)).Scan(&n)
	if n > 0 {
		return nil
	}
	v, lo, hi := f.Predict(target)
	_, err := tx.Exec(ctx, `INSERT INTO or_forecasts (id, tenant_id, cell_id, subject, model, model_version, made_at, target_at, predicted, lower_bound, upper_bound) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
		ids.New(), tenantID, cellID, subject, f.Model, f.Version, s.now(), target, v, lo, hi)
	return err
}

// Rightsizing is a recommendation to lower an over-provisioned limit (CAP-FIN-007).
type Rightsizing struct {
	ItemID           string   `json:"item_id"`
	Name             string   `json:"name"`
	Limit            float64  `json:"limit"`
	P95Pct           float64  `json:"p95_utilization_pct"`
	SuggestedLimit   float64  `json:"suggested_limit"`
	EstMonthlySaving *float64 `json:"estimated_monthly_saving,omitempty"`
	Reason           string   `json:"reason"`
	Confidence       string   `json:"confidence"`
}

// RightsizingReport lists items whose 30-day p95 utilization is under 40% and which are not
// trending toward their threshold. Suggestions keep 30% headroom over p95 below the threshold.
func (s *Service) RightsizingReport(ctx context.Context, tx pgx.Tx, tenantID, cellID string) ([]Rightsizing, error) {
	items, err := s.CapacityItems(ctx, tx, tenantID, cellID)
	if err != nil {
		return nil, err
	}
	out := []Rightsizing{}
	for _, c := range items {
		a := c.Assessment
		if a == nil || a.P95Pct == nil || a.Status != "ok" || *a.P95Pct >= 40 || a.ThresholdFrom != nil {
			continue
		}
		p95 := *a.P95Pct / 100 * c.Limit
		sug := round(p95*1.3/(c.ThresholdPct/100), 2)
		if sug >= c.Limit {
			continue
		}
		r := Rightsizing{ItemID: c.ID, Name: c.Name, Limit: c.Limit, P95Pct: *a.P95Pct, SuggestedLimit: sug, Confidence: "medium",
			Reason: fmt.Sprintf("30-day p95 is %.1f%% of the limit and the trend does not reach %.0f%% within 180 days", *a.P95Pct, c.ThresholdPct)}
		if a.Samples < 24*7 {
			r.Confidence = "low"
		}
		if c.MonthlyCost != nil {
			r.EstMonthlySaving = ptr(*c.MonthlyCost * (1 - sug/c.Limit))
		}
		out = append(out, r)
	}
	return out, nil
}

// ---- cost forecast (CAP-NEX-026) ----

// CostForecast projects monthly spend from daily actuals.
type CostForecast struct {
	Currency     string          `json:"currency"`
	Model        string          `json:"model,omitempty"`
	ModelVersion string          `json:"model_version,omitempty"`
	BacktestMAPE *float64        `json:"backtest_mape,omitempty"`
	DailyNow     *float64        `json:"daily_now,omitempty"`
	GrowthPerDay *float64        `json:"growth_per_day,omitempty"`
	Months       []MonthForecast `json:"months"`
	Days         int             `json:"history_days"`
	TrackRecord  *TrackRecord    `json:"track_record,omitempty"`
	Limitations  []string        `json:"limitations"`
}

// MonthForecast is one projected month.
type MonthForecast struct {
	Month    string  `json:"month"`
	Expected float64 `json:"expected"`
	Low      float64 `json:"low"`
	High     float64 `json:"high"`
}

// ForecastCost uses actual cost records only (never estimates), optionally for one project.
func (s *Service) ForecastCost(ctx context.Context, tx pgx.Tx, tenantID, cellID, projectID string, months int) ([]CostForecast, error) {
	if months < 1 || months > 12 {
		months = 3
	}
	now := s.now()
	rows, err := tx.Query(ctx, `SELECT currency, date_trunc('day', period_start) d, sum(amount)::float8 FROM cost_records
		WHERE kind='actual' AND granularity IN ('day','hour') AND period_start >= $1 AND ($2='' OR project_id::text=$2) GROUP BY 1,2 ORDER BY 1,2`, now.AddDate(0, 0, -120), projectID)
	if err != nil {
		return nil, err
	}
	byCur := map[string][]Point{}
	var order []string
	for rows.Next() {
		var cur string
		var p Point
		if err := rows.Scan(&cur, &p.T, &p.V); err != nil {
			rows.Close()
			return nil, err
		}
		if _, ok := byCur[cur]; !ok {
			order = append(order, cur)
		}
		byCur[cur] = append(byCur[cur], p)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := []CostForecast{}
	for _, cur := range order {
		pts := byCur[cur]
		cf := CostForecast{Currency: cur, Days: len(pts), Months: []MonthForecast{},
			Limitations: []string{"based on daily actuals of the last 120 days; price changes, commitments and new workloads are not known", "monthly or invoice-level imports are not used"}}
		if cf.TrackRecord, err = trackRecord(ctx, tx, "cost:"+cur+":"+projectID, now); err != nil {
			return nil, err
		}
		f, err := Best(pts)
		if err != nil {
			cf.Limitations = append(cf.Limitations, err.Error())
			out = append(out, cf)
			continue
		}
		cf.Model, cf.ModelVersion, cf.BacktestMAPE, cf.GrowthPerDay = f.Model, f.Version, ptr(f.MAPE), ptr(f.Slope)
		d, _, _ := f.Predict(now)
		cf.DailyNow = ptr(math.Max(d, 0))
		start := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC).AddDate(0, 1, 0)
		for m := 0; m < months; m++ {
			ms := start.AddDate(0, m, 0)
			me := ms.AddDate(0, 1, 0)
			var e, lo, hi float64
			for day := ms; day.Before(me); day = day.AddDate(0, 0, 1) {
				v, l, h := f.Predict(day.Add(12 * time.Hour))
				e, lo, hi = e+math.Max(v, 0), lo+math.Max(l, 0), hi+math.Max(h, 0)
			}
			cf.Months = append(cf.Months, MonthForecast{Month: ms.Format("2006-01"), Expected: round(e, 2), Low: round(lo, 2), High: round(hi, 2)})
		}
		if err := s.recordForecast(ctx, tx, tenantID, cellID, "cost:"+cur+":"+projectID, f, now.Add(14*24*time.Hour).Truncate(24*time.Hour).Add(12*time.Hour)); err != nil {
			return nil, err
		}
		out = append(out, cf)
	}
	return out, nil
}

// ---- deployment risk from internal outcomes (CAP-NEX-025, CAP-XPR-003) ----

// Rate is an observed failure rate with a 90% Wilson interval.
type Rate struct {
	Scope    string  `json:"scope"`
	Failures int     `json:"failures"`
	Total    int     `json:"total"`
	Rate     float64 `json:"rate"`
	Low      float64 `json:"low"`
	High     float64 `json:"high"`
}

func rate(scope string, k, n int) Rate {
	lo, hi := Wilson(k, n)
	r := Rate{Scope: scope, Failures: k, Total: n, Low: round(lo, 3), High: round(hi, 3)}
	if n > 0 {
		r.Rate = round(float64(k)/float64(n), 3)
	}
	return r
}

// Risk is a deployment risk estimate.
type Risk struct {
	ServiceID    string   `json:"service_id"`
	Stage        string   `json:"stage"`
	Level        string   `json:"level"` // low | medium | high | unknown
	Service      Rate     `json:"service"`
	Organization Rate     `json:"organization"`
	Comparison   string   `json:"comparison"`
	Evidence     []string `json:"evidence"` // failed deployment ids
	ModelVersion string   `json:"model_version"`
	Confidence   string   `json:"confidence"`
	Limitations  []string `json:"limitations"`
}

// DeploymentRisk estimates the chance that a deployment of a service to a stage fails, from
// the last 180 days of finished deployments. It only says a service differs from the rest
// of the organization when the intervals do not overlap.
func (s *Service) DeploymentRisk(ctx context.Context, tx pgx.Tx, serviceID, stage string) (*Risk, error) {
	if !ids.Valid(serviceID) {
		return nil, bad("service_id is required")
	}
	since := s.now().AddDate(0, 0, -180)
	var sk, sn, ok, on int
	if err := tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE status IN ('failed','rolled_back') AND rollback_of IS NULL), count(*) FILTER (WHERE rollback_of IS NULL)
		FROM dl_deployments WHERE service_id=$1 AND ($2='' OR stage=$2) AND status IN ('succeeded','failed','rolled_back') AND created_at >= $3`, serviceID, stage, since).Scan(&sk, &sn); err != nil {
		return nil, err
	}
	if err := tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE status IN ('failed','rolled_back') AND rollback_of IS NULL), count(*) FILTER (WHERE rollback_of IS NULL)
		FROM dl_deployments WHERE service_id<>$3 AND ($1='' OR stage=$1) AND status IN ('succeeded','failed','rolled_back') AND created_at >= $2`, stage, since, serviceID).Scan(&ok, &on); err != nil {
		return nil, err
	}
	r := &Risk{ServiceID: serviceID, Stage: stage, Service: rate("service", sk, sn), Organization: rate("rest_of_organization", ok, on), ModelVersion: "wilson-1", Evidence: []string{},
		Limitations: []string{"uses only finished deployments recorded in AETHERION in the last 180 days", "does not yet weigh change size, test flakiness or time of day"}}
	rows, err := tx.Query(ctx, `SELECT id::text FROM dl_deployments WHERE service_id=$1 AND ($2='' OR stage=$2) AND status IN ('failed','rolled_back') AND rollback_of IS NULL AND created_at >= $3 ORDER BY created_at DESC LIMIT 20`, serviceID, stage, since)
	if err != nil {
		return nil, err
	}
	r.Evidence, err = pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	use := r.Service
	switch {
	case sn >= 10:
		r.Confidence = "medium"
		if sn >= 30 {
			r.Confidence = "high"
		}
	case on >= 10:
		use = r.Organization
		r.Confidence = "low"
		r.Limitations = append(r.Limitations, fmt.Sprintf("only %d deployments of this service; the rate of the rest of the organization is used", sn))
	default:
		r.Level, r.Confidence, r.Comparison = "unknown", "none", "not enough deployments to estimate"
		return r, nil
	}
	switch {
	case use.Low >= 0.2:
		r.Level = "high"
	case use.High <= 0.15:
		r.Level = "low"
	default:
		r.Level = "medium"
	}
	switch {
	case sn < 10 || on < 10:
		r.Comparison = "not enough data to compare with the organization"
	case r.Service.Low > r.Organization.High:
		r.Comparison = "fails more often than the rest of the organization"
	case r.Service.High < r.Organization.Low:
		r.Comparison = "fails less often than the rest of the organization"
	default:
		r.Comparison = "no meaningful difference from the organization (intervals overlap)"
	}
	return r, nil
}

// ---- backtesting and calibration (CAP-NEX-027) ----

// Evaluate scores forecasts whose target time has passed against the actual value.
func (s *Service) Evaluate(ctx context.Context, tx pgx.Tx) (int, error) {
	rows, err := tx.Query(ctx, `SELECT id::text, subject, target_at, predicted, lower_bound, upper_bound FROM or_forecasts WHERE evaluated_at IS NULL AND target_at <= $1 LIMIT 1000`, s.now())
	if err != nil {
		return 0, err
	}
	type fc struct {
		id, subject  string
		at           time.Time
		pred, lo, hi float64
	}
	list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (fc, error) {
		var x fc
		return x, r.Scan(&x.id, &x.subject, &x.at, &x.pred, &x.lo, &x.hi)
	})
	if err != nil {
		return 0, err
	}
	n := 0
	for _, f := range list {
		var actual *float64
		parts := strings.SplitN(f.subject, ":", 3)
		switch parts[0] {
		case "series":
			_ = tx.QueryRow(ctx, `SELECT value FROM mt_samples WHERE series_id::text=$1 AND ts BETWEEN $2 AND $3 ORDER BY abs(extract(epoch FROM ts - $4)) LIMIT 1`,
				parts[1], f.at.Add(-6*time.Hour), f.at.Add(6*time.Hour), f.at).Scan(&actual)
		case "cost":
			proj := ""
			if len(parts) == 3 {
				proj = parts[2]
			}
			_ = tx.QueryRow(ctx, `SELECT sum(amount)::float8 FROM cost_records WHERE kind='actual' AND currency=$1 AND date_trunc('day', period_start)=date_trunc('day', $2::timestamptz) AND ($3='' OR project_id::text=$3)`,
				parts[1], f.at, proj).Scan(&actual)
		}
		if actual == nil {
			if s.now().Sub(f.at) > 3*24*time.Hour { // no data arrived: close it as unscorable
				if _, err := tx.Exec(ctx, `UPDATE or_forecasts SET evaluated_at=now() WHERE id=$1`, f.id); err != nil {
					return n, err
				}
			}
			continue
		}
		ape := 0.0
		if *actual != 0 {
			ape = math.Abs((*actual-f.pred) / *actual) * 100
		}
		if _, err := tx.Exec(ctx, `UPDATE or_forecasts SET actual=$2, evaluated_at=now(), inside=$3, abs_pct_error=$4 WHERE id=$1`, f.id, *actual, *actual >= f.lo && *actual <= f.hi, ape); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

// Calibration summarizes how forecasts of each model version turned out.
type Calibration struct {
	ModelVersion string   `json:"model_version"`
	Kind         string   `json:"kind"`
	Evaluated    int      `json:"evaluated"`
	Pending      int      `json:"pending"`
	CoveragePct  *float64 `json:"range_coverage_pct,omitempty"` // share of actuals inside the 90% range
	MAPE         *float64 `json:"mape,omitempty"`
	Verdict      string   `json:"verdict"`
}

// CalibrationReport groups forecasts by model version and subject kind.
func (s *Service) CalibrationReport(ctx context.Context, tx pgx.Tx) ([]Calibration, error) {
	rows, err := tx.Query(ctx, `SELECT model_version, split_part(subject, ':', 1),
		count(*) FILTER (WHERE actual IS NOT NULL), count(*) FILTER (WHERE evaluated_at IS NULL),
		avg(CASE WHEN inside THEN 100.0 ELSE 0 END) FILTER (WHERE actual IS NOT NULL), avg(abs_pct_error) FILTER (WHERE actual IS NOT NULL)
		FROM or_forecasts GROUP BY 1,2 ORDER BY 1,2`)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Calibration, error) {
		var c Calibration
		var cov, mape *float64
		err := r.Scan(&c.ModelVersion, &c.Kind, &c.Evaluated, &c.Pending, &cov, &mape)
		if cov != nil {
			c.CoveragePct = ptr(*cov)
		}
		if mape != nil {
			c.MAPE = ptr(*mape)
		}
		switch {
		case c.Evaluated < 10:
			c.Verdict = "not enough evaluated forecasts yet"
		case *c.CoveragePct < 75:
			c.Verdict = "overconfident: ranges are too narrow"
		case *c.CoveragePct > 98:
			c.Verdict = "ranges may be wider than needed"
		default:
			c.Verdict = "calibrated"
		}
		return c, err
	})
	if out == nil {
		out = []Calibration{}
	}
	return out, err
}

// Record makes today's forecasts for every organization, so there is something to score later
// even when nobody opens the forecasts page. recordForecast keeps one a day per subject.
func (s *Service) Record(ctx context.Context) error {
	type org struct{ id, cell string }
	var orgs []org
	if err := s.DB.System(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id::text, cell_id FROM organizations o WHERE EXISTS (SELECT 1 FROM cap_items c WHERE c.tenant_id=o.id)
			OR EXISTS (SELECT 1 FROM cost_records r WHERE r.tenant_id=o.id AND r.kind='actual' AND r.period_start >= $1)`, s.now().AddDate(0, 0, -120))
		if err != nil {
			return err
		}
		orgs, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (org, error) {
			var o org
			return o, r.Scan(&o.id, &o.cell)
		})
		return err
	}); err != nil {
		return err
	}
	var errs []error
	for _, o := range orgs {
		if err := s.DB.InTenant(ctx, o.id, func(tx pgx.Tx) error {
			// Another control-plane replica may be doing the same.
			var mine bool
			if err := tx.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock(hashtextextended('oracle-record:'||$1, 0))`, o.id).Scan(&mine); err != nil || !mine {
				return err
			}
			if _, err := s.capacityItems(ctx, tx, o.id, o.cell, true); err != nil {
				return err
			}
			_, err := s.ForecastCost(ctx, tx, o.id, o.cell, "", 1)
			return err
		}); err != nil {
			errs = append(errs, fmt.Errorf("organization %s: %w", o.id, err))
		}
	}
	return errors.Join(errs...)
}

// Tick evaluates due forecasts for every organization.
func (s *Service) Tick(ctx context.Context) (int, error) {
	var tenants []string
	if err := s.DB.System(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT DISTINCT tenant_id::text FROM or_forecasts WHERE evaluated_at IS NULL AND target_at <= $1`, s.now())
		if err != nil {
			return err
		}
		tenants, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	}); err != nil {
		return 0, err
	}
	total := 0
	var errs []error
	for _, t := range tenants {
		n := 0
		if err := s.DB.InTenant(ctx, t, func(tx pgx.Tx) (err error) {
			n, err = s.Evaluate(ctx, tx)
			return err
		}); err != nil { // one organization's failure does not stop the others
			errs = append(errs, fmt.Errorf("organization %s: %w", t, err))
			continue
		}
		total += n
	}
	return total, errors.Join(errs...)
}

// RunScheduler runs Tick every interval until ctx ends.
func (s *Service) RunScheduler(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	var recorded time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if _, err := s.Tick(ctx); err != nil && s.Log != nil {
				s.Log.Warn("oracle tick failed", "err", err)
			}
			if time.Since(recorded) >= time.Hour {
				recorded = time.Now()
				if err := s.Record(ctx); err != nil && s.Log != nil {
					s.Log.Warn("recording forecasts failed", "err", err)
				}
			}
		}
	}
}
