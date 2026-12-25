// Package brokerage is the internal resource catalog and broker. Offerings carry the facts
// needed to compare them (price with its source and age, capacity, SLA and measured
// performance, residency and security, reliability and quotas, contract and exit terms).
// Comparisons are deterministic and explain every score. Acquisition requests say plainly who
// does what: AETHERION never purchases anything by itself.
package brokerage

import (
	"fmt"
	"math"
	"slices"
	"sort"
	"strings"
	"time"
)

// Offering is one catalog entry.
type Offering struct {
	ID                    string         `json:"id"`
	Name                  string         `json:"name"`
	Category              string         `json:"category"`
	ProviderName          string         `json:"provider_name"`
	Source                string         `json:"source"` // internal | provider_api | customer_account | contract
	ResourceID            *string        `json:"resource_id,omitempty"`
	Provision             *Provision     `json:"provision,omitempty"` // provider_api offerings (CAP-BRK-008)
	Regions               []string       `json:"regions"`
	Unit                  string         `json:"unit"` // hour | month | gb_month | mtok | unit
	Price                 float64        `json:"price"`
	Currency              string         `json:"currency"`
	BillingModel          string         `json:"billing_model"`
	CommitmentMonths      int            `json:"commitment_months"`
	PriceSource           string         `json:"price_source"`
	PriceAsOf             time.Time      `json:"price_as_of"`
	SourceURL             string         `json:"source_url"`
	CapacityAvailable     *float64       `json:"capacity_available,omitempty"`
	Availability          string         `json:"availability"`
	SLAPercent            *float64       `json:"sla_percent,omitempty"`
	BenchmarkName         string         `json:"benchmark_name"`
	BenchmarkScore        *float64       `json:"benchmark_score,omitempty"`
	LatencyMS             *float64       `json:"latency_ms,omitempty"`
	Residency             []string       `json:"residency"`
	Certifications        []string       `json:"certifications"`
	EncryptionAtRest      bool           `json:"encryption_at_rest"`
	CustomerManagedKeys   bool           `json:"customer_managed_keys"`
	Dedicated             bool           `json:"dedicated"`
	Uptime90d             *float64       `json:"uptime_90d,omitempty"`
	Incidents90d          *int           `json:"incidents_90d,omitempty"`
	Quotas                map[string]any `json:"quotas"`
	MinTermMonths         int            `json:"min_term_months"`
	TerminationNoticeDays int            `json:"termination_notice_days"`
	EgressPerGB           float64        `json:"egress_per_gb"`
	ExportFormats         []string       `json:"export_formats"`
	OpenStandards         bool           `json:"open_standards"`
	Restrictions          string         `json:"restrictions"`
	Status                string         `json:"status"`
	CreatedBy             string         `json:"created_by"`
	CreatedAt             time.Time      `json:"created_at"`
	UpdatedAt             time.Time      `json:"updated_at"`
}

// Requirements describe what is needed.
type Requirements struct {
	Category            string   `json:"category"`
	Quantity            float64  `json:"quantity"`        // units of the offering's unit (instances, GB, million tokens)
	HoursPerMonth       float64  `json:"hours_per_month"` // for hourly prices (default 730)
	Region              string   `json:"region"`
	Residency           string   `json:"residency"`
	Certifications      []string `json:"certifications"`
	MinSLA              float64  `json:"min_sla"`
	MaxMonthly          float64  `json:"max_monthly"`
	Currency            string   `json:"currency"`
	EncryptionAtRest    bool     `json:"encryption_at_rest"`
	CustomerManagedKeys bool     `json:"customer_managed_keys"`
	Dedicated           bool     `json:"dedicated"`
	MaxTermMonths       *int     `json:"max_term_months"`
	HorizonMonths       int      `json:"horizon_months"` // TCO horizon (default 36)
	ExitDataGB          float64  `json:"exit_data_gb"`   // data to move out at the end
	Weights             Weights  `json:"weights"`
}

// Weights balance the scores (normalized to sum to 1).
type Weights struct {
	Price       float64 `json:"price"`
	Performance float64 `json:"performance"`
	Reliability float64 `json:"reliability"`
	Portability float64 `json:"portability"`
}

// Scores are 0-100 per dimension; Total is the weighted sum.
type Scores struct {
	Price       float64 `json:"price"`
	Performance float64 `json:"performance"`
	Reliability float64 `json:"reliability"`
	Portability float64 `json:"portability"`
	Total       float64 `json:"total"`
}

// Row is one offering in a comparison.
type Row struct {
	Offering   Offering `json:"offering"`
	Eligible   bool     `json:"eligible"`
	Violations []string `json:"violations"`
	Warnings   []string `json:"warnings"`
	Monthly    float64  `json:"monthly_estimate"`
	TCO        float64  `json:"tco"`
	ExitCost   float64  `json:"exit_cost"`
	Scores     Scores   `json:"scores"`
	Explain    []string `json:"explanation"`
	Rank       int      `json:"rank,omitempty"`
}

// Comparison is the result.
type Comparison struct {
	Requirements Requirements `json:"requirements"`
	Currency     string       `json:"currency"`
	Rows         []Row        `json:"rows"`
	Recommended  *string      `json:"recommended,omitempty"`
	Note         string       `json:"note"`
}

func round2(f float64) float64 { return math.Round(f*100) / 100 }

// MonthlyCost estimates the monthly cost for a quantity.
func MonthlyCost(o Offering, qty, hours float64) float64 {
	if hours <= 0 {
		hours = 730
	}
	if qty <= 0 {
		qty = 1
	}
	if o.Unit == "hour" {
		return round2(o.Price * hours * qty)
	}
	return round2(o.Price * qty)
}

// Portability scores exit friction from 100 down, listing each penalty.
func Portability(o Offering) (float64, []string) {
	score := 100.0
	var why []string
	pen := func(p float64, w string) { score -= p; why = append(why, fmt.Sprintf("-%g %s", p, w)) }
	if !o.OpenStandards {
		pen(30, "proprietary interfaces")
	}
	if len(o.ExportFormats) == 0 {
		pen(25, "no stated data export format")
	}
	if o.MinTermMonths > 12 {
		pen(20, fmt.Sprintf("minimum term %d months", o.MinTermMonths))
	} else if o.MinTermMonths > 0 {
		pen(10, fmt.Sprintf("minimum term %d months", o.MinTermMonths))
	}
	if o.TerminationNoticeDays > 30 {
		pen(10, fmt.Sprintf("%d days termination notice", o.TerminationNoticeDays))
	}
	if o.EgressPerGB > 0.05 {
		pen(15, fmt.Sprintf("egress %.3f per GB", o.EgressPerGB))
	}
	return math.Max(score, 0), why
}

// Compare evaluates offerings against requirements. Offerings in another currency than the
// requested one are listed but never ranked: prices are not converted.
func Compare(offerings []Offering, req Requirements, now time.Time, staleDays int) *Comparison {
	if req.HorizonMonths <= 0 {
		req.HorizonMonths = 36
	}
	if req.Quantity <= 0 {
		req.Quantity = 1
	}
	w := req.Weights
	if w.Price+w.Performance+w.Reliability+w.Portability <= 0 {
		w = Weights{Price: 0.4, Performance: 0.2, Reliability: 0.2, Portability: 0.2}
	}
	sum := w.Price + w.Performance + w.Reliability + w.Portability
	w = Weights{w.Price / sum, w.Performance / sum, w.Reliability / sum, w.Portability / sum}
	req.Weights = w
	cur := strings.ToUpper(req.Currency)
	if cur == "" {
		counts := map[string]int{}
		for _, o := range offerings {
			if o.Category == req.Category || req.Category == "" {
				counts[o.Currency]++
			}
		}
		best := 0
		for c, n := range counts {
			if n > best || (n == best && c < cur) {
				cur, best = c, n
			}
		}
	}
	if staleDays <= 0 {
		staleDays = 30
	}
	out := &Comparison{Requirements: req, Currency: cur,
		Note: "Estimates use catalog prices as recorded, with their source and age; AETHERION does not fetch live prices or convert currencies, and nothing here is a purchase."}
	var rows []Row
	for _, o := range offerings {
		if o.Status != "active" || (req.Category != "" && o.Category != req.Category) {
			continue
		}
		r := Row{Offering: o, Violations: []string{}, Warnings: []string{}, Explain: []string{}}
		v := func(f string, a ...any) { r.Violations = append(r.Violations, fmt.Sprintf(f, a...)) }
		warn := func(f string, a ...any) { r.Warnings = append(r.Warnings, fmt.Sprintf(f, a...)) }
		r.Monthly = MonthlyCost(o, req.Quantity, req.HoursPerMonth)
		r.ExitCost = round2(o.EgressPerGB * req.ExitDataGB)
		months := math.Max(float64(req.HorizonMonths), float64(o.MinTermMonths))
		r.TCO = round2(r.Monthly*months + r.ExitCost)
		if o.Currency != cur {
			v("priced in %s; not comparable with %s (no conversion)", o.Currency, cur)
		}
		if req.Region != "" && !slices.Contains(o.Regions, strings.ToLower(req.Region)) {
			v("not offered in region %s", req.Region)
		}
		if req.Residency != "" && !slices.Contains(o.Residency, strings.ToLower(req.Residency)) {
			v("data residency %s not guaranteed", req.Residency)
		}
		for _, c := range req.Certifications {
			if !slices.Contains(o.Certifications, strings.ToLower(c)) {
				v("missing certification %s", c)
			}
		}
		if req.MinSLA > 0 {
			if o.SLAPercent == nil {
				v("no SLA stated (need %.2f%%)", req.MinSLA)
			} else if *o.SLAPercent < req.MinSLA {
				v("SLA %.2f%% below %.2f%%", *o.SLAPercent, req.MinSLA)
			}
		}
		if req.MaxMonthly > 0 && r.Monthly > req.MaxMonthly {
			v("estimated %.2f per month exceeds the budget of %.2f", r.Monthly, req.MaxMonthly)
		}
		if req.EncryptionAtRest && !o.EncryptionAtRest {
			v("no encryption at rest")
		}
		if req.CustomerManagedKeys && !o.CustomerManagedKeys {
			v("no customer-managed keys")
		}
		if req.Dedicated && !o.Dedicated {
			v("not dedicated tenancy")
		}
		if req.MaxTermMonths != nil && o.MinTermMonths > *req.MaxTermMonths {
			v("minimum term %d months exceeds %d", o.MinTermMonths, *req.MaxTermMonths)
		}
		switch o.Availability {
		case "unavailable":
			v("currently unavailable")
		case "waitlist":
			warn("waitlist: capacity is not immediately available")
		case "limited":
			warn("limited availability")
		}
		if o.CapacityAvailable != nil && req.Quantity > *o.CapacityAvailable {
			v("needs %g, only %g available", req.Quantity, *o.CapacityAvailable)
		}
		if age := now.Sub(o.PriceAsOf); age > time.Duration(staleDays)*24*time.Hour {
			warn("price is %d days old (source: %s)", int(age.Hours()/24), o.PriceSource)
		}
		if o.PriceSource == "manual" {
			warn("price entered manually; verify before committing")
		}
		if o.BenchmarkScore == nil {
			warn("no measured performance")
		}
		if o.Uptime90d == nil {
			warn("no measured uptime; reliability uses the stated SLA")
		}
		r.Eligible = len(r.Violations) == 0
		rows = append(rows, r)
	}
	// Scores among eligible rows.
	minMonthly, maxBench := math.Inf(1), 0.0
	for _, r := range rows {
		if !r.Eligible {
			continue
		}
		minMonthly = math.Min(minMonthly, r.Monthly)
		if r.Offering.BenchmarkScore != nil {
			maxBench = math.Max(maxBench, *r.Offering.BenchmarkScore)
		}
	}
	for i := range rows {
		r := &rows[i]
		o := r.Offering
		switch {
		case r.Monthly <= 0:
			r.Scores.Price = 100
		case minMonthly > 0 && !math.IsInf(minMonthly, 1):
			r.Scores.Price = clamp(100 * minMonthly / r.Monthly) // cheaper ineligible rows cap at 100
		case minMonthly == 0:
			r.Scores.Price = 0
		}
		r.Explain = append(r.Explain, fmt.Sprintf("price %.0f: %.2f %s/month estimated (%s, %s)", r.Scores.Price, r.Monthly, o.Currency, o.BillingModel, unitText(o, req)))
		if o.BenchmarkScore != nil && maxBench > 0 {
			r.Scores.Performance = 100 * *o.BenchmarkScore / maxBench
			r.Explain = append(r.Explain, fmt.Sprintf("performance %.0f: %s %g (best %g)", r.Scores.Performance, o.BenchmarkName, *o.BenchmarkScore, maxBench))
		} else {
			r.Explain = append(r.Explain, "performance 0: no measured benchmark")
		}
		rel := 0.0
		src := "no SLA or uptime data"
		if o.Uptime90d != nil {
			rel, src = clamp((*o.Uptime90d-99)*100), fmt.Sprintf("measured uptime %.3f%% over 90 days", *o.Uptime90d)
		} else if o.SLAPercent != nil {
			rel, src = clamp((*o.SLAPercent-99)*100)*0.8, fmt.Sprintf("stated SLA %.3f%% (discounted: not measured)", *o.SLAPercent)
		}
		if o.Incidents90d != nil && *o.Incidents90d > 0 {
			rel = math.Max(rel-float64(*o.Incidents90d)*5, 0)
			src += fmt.Sprintf(", %d incidents", *o.Incidents90d)
		}
		r.Scores.Reliability = rel
		r.Explain = append(r.Explain, fmt.Sprintf("reliability %.0f: %s", rel, src))
		p, why := Portability(o)
		r.Scores.Portability = p
		if len(why) == 0 {
			why = []string{"open standards, export formats, short term"}
		}
		r.Explain = append(r.Explain, fmt.Sprintf("portability %.0f: %s; exit cost %.2f", p, strings.Join(why, ", "), r.ExitCost))
		r.Scores.Total = w.Price*r.Scores.Price + w.Performance*r.Scores.Performance + w.Reliability*r.Scores.Reliability + w.Portability*r.Scores.Portability
		r.Scores = Scores{round2(r.Scores.Price), round2(r.Scores.Performance), round2(r.Scores.Reliability), round2(r.Scores.Portability), round2(r.Scores.Total)}
	}
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].Eligible != rows[j].Eligible {
			return rows[i].Eligible
		}
		if rows[i].Scores.Total != rows[j].Scores.Total {
			return rows[i].Scores.Total > rows[j].Scores.Total
		}
		return rows[i].Offering.Name < rows[j].Offering.Name
	})
	rank := 0
	for i := range rows {
		if rows[i].Eligible {
			rank++
			rows[i].Rank = rank
		}
	}
	if len(rows) > 0 && rows[0].Eligible {
		id := rows[0].Offering.ID
		out.Recommended = &id
	}
	if rows == nil {
		rows = []Row{}
	}
	out.Rows = rows
	return out
}

func clamp(f float64) float64 { return math.Max(0, math.Min(100, f)) }

func unitText(o Offering, req Requirements) string {
	switch o.Unit {
	case "hour":
		h := req.HoursPerMonth
		if h <= 0 {
			h = 730
		}
		return fmt.Sprintf("%g × %g h × %g per hour", req.Quantity, h, o.Price)
	case "gb_month":
		return fmt.Sprintf("%g GB × %g per GB-month", req.Quantity, o.Price)
	case "mtok":
		return fmt.Sprintf("%g M tokens × %g per M", req.Quantity, o.Price)
	}
	return fmt.Sprintf("%g × %g per %s", req.Quantity, o.Price, o.Unit)
}
