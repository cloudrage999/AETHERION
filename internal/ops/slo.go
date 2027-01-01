package ops

import (
	"context"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
)

// ---- SLOs and error budgets (CAP-OBS-004) ----

// Burn-rate thresholds (multiwindow, multi-burn-rate alerting as in the SRE workbook): a fast
// burn spends 2% of a 30-day budget in an hour; a slow burn 5% in six hours.
const (
	FastBurn = 14.4
	SlowBurn = 6.0
)

// SLO is a service level objective over a rolling window, fed by good/total samples.
type SLO struct {
	ID         string     `json:"id"`
	ServiceID  string     `json:"service_id"`
	Service    string     `json:"service"`
	Name       string     `json:"name"`
	SLI        string     `json:"sli"`
	Objective  float64    `json:"objective"`
	WindowDays int        `json:"window_days"`
	Alerting   bool       `json:"alerting"`
	CreatedBy  string     `json:"created_by"`
	CreatedAt  time.Time  `json:"created_at"`
	Status     *SLOStatus `json:"status,omitempty"`
}

// SLOInput creates an SLO.
type SLOInput struct {
	ServiceID  string  `json:"service_id"`
	Name       string  `json:"name"`
	SLI        string  `json:"sli"`
	Objective  float64 `json:"objective"`
	WindowDays int     `json:"window_days"`
	Alerting   *bool   `json:"alerting"`
}

// SLOStatus is the computed state of an SLO now.
type SLOStatus struct {
	State              string              `json:"state"` // ok | burning | fast_burn | exhausted | no_data
	Good               int64               `json:"good"`
	Total              int64               `json:"total"`
	Attainment         *float64            `json:"attainment,omitempty"`
	BudgetRemainingPct *float64            `json:"budget_remaining_pct,omitempty"`
	BurnRates          map[string]*float64 `json:"burn_rates"`
	From               time.Time           `json:"from"`
	To                 time.Time           `json:"to"`
}

// Sample is the good and total event count for one minute.
type Sample struct {
	At    time.Time `json:"at"`
	Good  int64     `json:"good"`
	Total int64     `json:"total"`
}

// CreateSLO defines an SLO on a service.
func (s *Service) CreateSLO(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in SLOInput) (*SLO, error) {
	if !nameRe.MatchString(in.Name) {
		return nil, bad("name must be 2-63 lowercase letters, digits or dashes")
	}
	if _, err := s.GetService(ctx, tx, in.ServiceID); err != nil {
		return nil, bad("service not found")
	}
	in.SLI = strings.TrimSpace(in.SLI)
	if in.SLI == "" || len(in.SLI) > 500 {
		return nil, bad("sli must describe what counts as a good event (at most 500 characters)")
	}
	if in.Objective <= 0 || in.Objective >= 100 {
		return nil, bad("objective must be a percentage between 0 and 100 (exclusive)")
	}
	if in.WindowDays == 0 {
		in.WindowDays = 28
	}
	if in.WindowDays < 1 || in.WindowDays > 90 {
		return nil, bad("window_days must be 1-90")
	}
	alerting := in.Alerting == nil || *in.Alerting
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO slos(id,tenant_id,cell_id,service_id,name,sli,objective,window_days,alerting,created_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
		id, tenantID, cellID, in.ServiceID, in.Name, in.SLI, in.Objective, in.WindowDays, alerting, actor); err != nil {
		if db.IsUniqueViolation(err) {
			return nil, conflict("the service already has an SLO named %s", in.Name)
		}
		return nil, err
	}
	if err := record(ctx, tx, tenantID, cellID, actor, "slo.created", "slo:"+id, map[string]any{"service_id": in.ServiceID, "objective": in.Objective, "window_days": in.WindowDays}); err != nil {
		return nil, err
	}
	return s.GetSLO(ctx, tx, id)
}

const sloCols = `o.id,o.service_id,sv.name,o.name,o.sli,o.objective::float8,o.window_days,o.alerting,o.created_by,o.created_at`

func scanSLO(row pgx.Row) (*SLO, error) {
	o := &SLO{}
	err := row.Scan(&o.ID, &o.ServiceID, &o.Service, &o.Name, &o.SLI, &o.Objective, &o.WindowDays, &o.Alerting, &o.CreatedBy, &o.CreatedAt)
	return o, err
}

// GetSLO loads an SLO with its current status.
func (s *Service) GetSLO(ctx context.Context, tx pgx.Tx, id string) (*SLO, error) {
	if !ids.Valid(id) {
		return nil, db.ErrNotFound
	}
	o, err := scanSLO(tx.QueryRow(ctx, `SELECT `+sloCols+` FROM slos o JOIN ops_services sv ON sv.id=o.service_id WHERE o.id=$1`, id))
	if err != nil {
		return nil, db.NotFound(err)
	}
	o.Status, err = s.sloStatus(ctx, tx, o)
	return o, err
}

// SLOs lists SLOs (optionally of one service) with status.
func (s *Service) SLOs(ctx context.Context, tx pgx.Tx, serviceID string) ([]SLO, error) {
	rows, err := tx.Query(ctx, `SELECT `+sloCols+` FROM slos o JOIN ops_services sv ON sv.id=o.service_id WHERE ($1='' OR o.service_id::text=$1) ORDER BY sv.name, o.name`, serviceID)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (SLO, error) { o, err := scanSLO(r); return *o, err })
	if err != nil {
		return nil, err
	}
	for i := range out {
		if out[i].Status, err = s.sloStatus(ctx, tx, &out[i]); err != nil {
			return nil, err
		}
	}
	if out == nil {
		out = []SLO{}
	}
	return out, nil
}

func (s *Service) sloStatus(ctx context.Context, tx pgx.Tx, o *SLO) (*SLOStatus, error) {
	now := s.now()
	st := &SLOStatus{From: now.Add(-time.Duration(o.WindowDays) * 24 * time.Hour), To: now, BurnRates: map[string]*float64{}}
	budget := 1 - o.Objective/100
	windows := []struct {
		k string
		d time.Duration
	}{{"window", time.Duration(o.WindowDays) * 24 * time.Hour}, {"6h", 6 * time.Hour}, {"1h", time.Hour}, {"30m", 30 * time.Minute}, {"5m", 5 * time.Minute}}
	for _, w := range windows {
		var good, total int64
		if err := tx.QueryRow(ctx, `SELECT coalesce(sum(good),0)::bigint, coalesce(sum(total),0)::bigint FROM slo_samples WHERE slo_id=$1 AND at > $2 AND at <= $3`,
			o.ID, now.Add(-w.d), now).Scan(&good, &total); err != nil {
			return nil, err
		}
		if w.k == "window" {
			st.Good, st.Total = good, total
			continue
		}
		if total > 0 {
			v := math.Round(float64(total-good)/float64(total)/budget*100) / 100
			st.BurnRates[w.k] = &v
		} else {
			st.BurnRates[w.k] = nil
		}
	}
	if st.Total == 0 {
		st.State = "no_data"
		return st, nil
	}
	att := float64(st.Good) / float64(st.Total) * 100
	errFrac := float64(st.Total-st.Good) / float64(st.Total)
	rem := (1 - errFrac/budget) * 100
	att, rem = math.Round(att*10000)/10000, math.Round(rem*100)/100
	st.Attainment, st.BudgetRemainingPct = &att, &rem
	gt := func(k string, th float64) bool { v := st.BurnRates[k]; return v != nil && *v >= th }
	switch {
	case rem <= 0:
		st.State = "exhausted"
	case gt("1h", FastBurn) && gt("5m", FastBurn):
		st.State = "fast_burn"
	case gt("6h", SlowBurn) && gt("30m", SlowBurn):
		st.State = "burning"
	default:
		st.State = "ok"
	}
	return st, nil
}

// AddSamples records per-minute good/total counts (a minute's value is replaced, so retries
// are idempotent), then evaluates burn-rate alerts.
func (s *Service) AddSamples(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, sloID string, samples []Sample) (*SLO, int, error) {
	o, err := s.GetSLO(ctx, tx, sloID)
	if err != nil {
		return nil, 0, err
	}
	if len(samples) == 0 || len(samples) > 5000 {
		return nil, 0, bad("send 1-5000 samples")
	}
	now := s.now()
	for i, sm := range samples {
		if sm.Total < 0 || sm.Good < 0 || sm.Good > sm.Total {
			return nil, 0, bad("sample %d: need 0 <= good <= total", i)
		}
		if sm.At.After(now.Add(5*time.Minute)) || sm.At.Before(now.Add(-90*24*time.Hour)) {
			return nil, 0, bad("sample %d: time must be within the last 90 days", i)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO slo_samples(tenant_id,cell_id,slo_id,at,good,total) VALUES ($1,$2,$3,$4,$5,$6)
			ON CONFLICT (slo_id,at) DO UPDATE SET good=EXCLUDED.good,total=EXCLUDED.total`, tenantID, cellID, sloID, sm.At.UTC().Truncate(time.Minute), sm.Good, sm.Total); err != nil {
			return nil, 0, err
		}
	}
	if err := s.evaluateSLO(ctx, tx, tenantID, cellID, o); err != nil {
		return nil, 0, err
	}
	o, err = s.GetSLO(ctx, tx, sloID)
	return o, len(samples), err
}

// evaluateSLO fires or resolves the SLO's burn-rate alerts through the normal alert pipeline,
// so routing rules decide whether a burn pages anyone.
func (s *Service) evaluateSLO(ctx context.Context, tx pgx.Tx, tenantID, cellID string, o *SLO) error {
	if !o.Alerting {
		return nil
	}
	st, err := s.sloStatus(ctx, tx, o)
	if err != nil {
		return err
	}
	labels := map[string]string{"service": o.Service, "slo": o.Name, "kind": "slo_burn"}
	fire := map[string]bool{"fast": st.State == "fast_burn" || st.State == "exhausted", "slow": st.State == "burning"}
	for _, k := range []string{"fast", "slow"} {
		in := AlertInput{Fingerprint: "slo:" + o.ID + ":" + k, Source: "slo", Service: o.Service, Labels: labels,
			Title: fmt.Sprintf("SLO %s/%s: %s error-budget burn", o.Service, o.Name, k)}
		if fire[k] {
			in.Severity = map[string]string{"fast": "critical", "slow": "warning"}[k]
			in.Summary = fmt.Sprintf("State %s; burn rates %s; budget remaining %s", st.State, burnText(st.BurnRates), pctText(st.BudgetRemainingPct))
		} else {
			var open bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM alerts WHERE fingerprint=$1 AND status<>'resolved')`, in.Fingerprint).Scan(&open); err != nil {
				return err
			}
			if !open {
				continue
			}
			in.Status = "resolved"
		}
		if _, err := s.Ingest(ctx, tx, tenantID, cellID, "system:slo", in); err != nil {
			return err
		}
	}
	return nil
}

func burnText(m map[string]*float64) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		if m[k] != nil {
			parts = append(parts, fmt.Sprintf("%s=%.1fx", k, *m[k]))
		}
	}
	return strings.Join(parts, " ")
}

func pctText(p *float64) string {
	if p == nil {
		return "unknown"
	}
	return fmt.Sprintf("%.1f%%", *p)
}

// ---- unified service health (CAP-OBS-001) ----

// SLOBrief is an SLO's state inside a health row.
type SLOBrief struct {
	Name       string   `json:"name"`
	State      string   `json:"state"`
	Attainment *float64 `json:"attainment,omitempty"`
}

// ServiceHealth is one service's health and the signals behind it.
type ServiceHealth struct {
	ServiceID     string     `json:"service_id"`
	Name          string     `json:"name"`
	Title         string     `json:"title"`
	Tier          int        `json:"tier"`
	State         string     `json:"state"` // healthy | degraded | down | unknown
	Signals       []string   `json:"signals"`
	OpenIncidents int        `json:"open_incidents"`
	FiringAlerts  int        `json:"firing_alerts"`
	SLOs          []SLOBrief `json:"slos"`
}

// Health computes every service's health from open incidents, firing alerts and SLO state.
// A service with no SLO data, alerts or incidents ever recorded is unknown, not healthy.
func (s *Service) Health(ctx context.Context, tx pgx.Tx) ([]ServiceHealth, error) {
	svcs, err := s.Services(ctx, tx)
	if err != nil {
		return nil, err
	}
	slos, err := s.SLOs(ctx, tx, "")
	if err != nil {
		return nil, err
	}
	out := []ServiceHealth{}
	for _, sv := range svcs {
		h := ServiceHealth{ServiceID: sv.ID, Name: sv.Name, Title: sv.Title, Tier: sv.Tier, State: "healthy", Signals: []string{}, SLOs: []SLOBrief{}}
		rank := map[string]int{"healthy": 0, "degraded": 1, "down": 2}
		raise := func(st, why string) {
			if rank[st] > rank[h.State] {
				h.State = st
			}
			h.Signals = append(h.Signals, why)
		}
		rows, err := tx.Query(ctx, `SELECT number,severity,status,impact FROM incidents WHERE service_id=$1 AND status IN ('triggered','acknowledged','mitigated') ORDER BY number`, sv.ID)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var n int
			var sev, st, imp string
			if err := rows.Scan(&n, &sev, &st, &imp); err != nil {
				rows.Close()
				return nil, err
			}
			h.OpenIncidents++
			why := fmt.Sprintf("Incident #%d (%s, %s, %s)", n, sev, imp, st)
			if imp == "outage" && st != "mitigated" {
				raise("down", why)
			} else {
				raise("degraded", why)
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
		rows, err = tx.Query(ctx, `SELECT severity, count(*) FROM alerts WHERE service_id=$1 AND status='firing' GROUP BY severity`, sv.ID)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var sev string
			var n int
			if err := rows.Scan(&sev, &n); err != nil {
				rows.Close()
				return nil, err
			}
			h.FiringAlerts += n
			why := fmt.Sprintf("%d firing %s alert(s)", n, sev)
			if sev == "critical" || sev == "high" {
				raise("degraded", why)
			} else {
				h.Signals = append(h.Signals, why)
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
		hasData := false
		for _, o := range slos {
			if o.ServiceID != sv.ID {
				continue
			}
			h.SLOs = append(h.SLOs, SLOBrief{Name: o.Name, State: o.Status.State, Attainment: o.Status.Attainment})
			switch o.Status.State {
			case "no_data":
				continue
			case "exhausted", "fast_burn":
				raise("degraded", "SLO "+o.Name+" "+strings.ReplaceAll(o.Status.State, "_", " "))
			case "burning":
				h.Signals = append(h.Signals, "SLO "+o.Name+" burning error budget")
			}
			hasData = true
		}
		if h.State == "healthy" && !hasData {
			var ever bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM alerts WHERE service_id=$1) OR EXISTS(SELECT 1 FROM incidents WHERE service_id=$1)`, sv.ID).Scan(&ever); err != nil {
				return nil, err
			}
			if !ever {
				h.State = "unknown"
				h.Signals = append(h.Signals, "No telemetry: no SLO data, alerts or incidents recorded")
			}
		}
		out = append(out, h)
	}
	return out, nil
}

// ---- SLA tracking (CAP-OBS-005) ----

// SLAMonth is one calendar month of SLA attainment.
type SLAMonth struct {
	Month           string  `json:"month"`
	Minutes         float64 `json:"minutes"`
	DowntimeMinutes float64 `json:"downtime_minutes"`
	Attainment      float64 `json:"attainment"`
	Met             *bool   `json:"met,omitempty"`
	Partial         bool    `json:"partial"`
	Incidents       []int   `json:"incidents"`
}

// SLAReport is a service's SLA attainment by month.
type SLAReport struct {
	ServiceID   string     `json:"service_id"`
	Service     string     `json:"service"`
	Target      *float64   `json:"target,omitempty"`
	Months      []SLAMonth `json:"months"`
	Assumptions []string   `json:"assumptions"`
}

type span struct{ a, b time.Time }

func mergeSpans(in []span) []span {
	sort.Slice(in, func(i, j int) bool { return in[i].a.Before(in[j].a) })
	var out []span
	for _, s := range in {
		if n := len(out); n > 0 && !s.a.After(out[n-1].b) {
			if s.b.After(out[n-1].b) {
				out[n-1].b = s.b
			}
			continue
		}
		out = append(out, s)
	}
	return out
}

// SLA reports monthly availability for the last months (current month partial) from outage
// incidents: downtime runs from incident start to mitigation (else resolution, else now);
// overlapping incidents are counted once.
func (s *Service) SLA(ctx context.Context, tx pgx.Tx, serviceID string, months int) (*SLAReport, error) {
	sv, err := s.GetService(ctx, tx, serviceID)
	if err != nil {
		return nil, err
	}
	if months < 1 || months > 24 {
		months = 3
	}
	now := s.now()
	r := &SLAReport{ServiceID: sv.ID, Service: sv.Name, Target: sv.SLATarget, Months: []SLAMonth{}, Assumptions: []string{
		"Only incidents with impact \"outage\" count as downtime; degraded service is reported by SLOs, not the SLA.",
		"Downtime ends at mitigation, else resolution; open outages count up to now.",
		"Months are UTC calendar months; the current month is measured up to now.",
	}}
	first := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC).AddDate(0, -(months - 1), 0)
	rows, err := tx.Query(ctx, `SELECT number, started_at, coalesce(mitigated_at, resolved_at, $3) FROM incidents
		WHERE service_id=$1 AND impact='outage' AND coalesce(mitigated_at, resolved_at, $3) > $2 ORDER BY started_at`, serviceID, first, now)
	if err != nil {
		return nil, err
	}
	type inc struct {
		n int
		s span
	}
	var incs []inc
	for rows.Next() {
		var x inc
		if err := rows.Scan(&x.n, &x.s.a, &x.s.b); err != nil {
			rows.Close()
			return nil, err
		}
		incs = append(incs, x)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for m := 0; m < months; m++ {
		a := first.AddDate(0, m, 0)
		b := a.AddDate(0, 1, 0)
		mo := SLAMonth{Month: a.Format("2006-01"), Incidents: []int{}}
		if b.After(now) {
			b, mo.Partial = now, true
		}
		var spans []span
		for _, x := range incs {
			lo, hi := x.s.a, x.s.b
			if lo.Before(a) {
				lo = a
			}
			if hi.After(b) {
				hi = b
			}
			if hi.After(lo) {
				spans = append(spans, span{lo, hi})
				mo.Incidents = append(mo.Incidents, x.n)
			}
		}
		for _, sp := range mergeSpans(spans) {
			mo.DowntimeMinutes += sp.b.Sub(sp.a).Minutes()
		}
		mo.Minutes = math.Round(b.Sub(a).Minutes()*100) / 100
		mo.DowntimeMinutes = math.Round(mo.DowntimeMinutes*100) / 100
		mo.Attainment = 100
		if mo.Minutes > 0 {
			mo.Attainment = math.Round((1-mo.DowntimeMinutes/mo.Minutes)*100*10000) / 10000
		}
		if sv.SLATarget != nil {
			met := mo.Attainment >= *sv.SLATarget
			mo.Met = &met
		}
		r.Months = append(r.Months, mo)
	}
	return r, nil
}
