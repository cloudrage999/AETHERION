package benchmark

import (
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"sort"

	"github.com/aetherion/aetherion/pkg/provider/bench"
)

// Comparison of a run against earlier comparable runs of the same benchmark (CAP-NEX-032).
type Comparison struct {
	Verdict   string    `json:"verdict"` // regression | improvement | no_change | insufficient_baseline | first_run
	Baseline  *Baseline `json:"baseline,omitempty"`
	Threshold float64   `json:"threshold_pct"`
	P95Pct    *float64  `json:"p95_change_pct,omitempty"`
	ThrPct    *float64  `json:"throughput_change_pct,omitempty"`
	Findings  []string  `json:"findings"`
	Excluded  []Exclude `json:"excluded,omitempty"`
}

// Baseline summarizes the comparable runs a verdict is based on.
type Baseline struct {
	Runs         []string `json:"runs"`
	P95          float64  `json:"p95_ms"`
	Throughput   float64  `json:"throughput_per_s"`
	MaxErrorRate float64  `json:"max_error_rate"`
	NoisePct     float64  `json:"noise_pct"`
}

// Exclude is an earlier run left out because its conditions differ.
type Exclude struct {
	RunID       string   `json:"run_id"`
	Differences []string `json:"differences"`
}

// Prior is an earlier successful run.
type Prior struct {
	ID     string
	Result *bench.Result
}

const minBaseline = 3

// fingerprint lists the conditions two runs must share to be compared.
func fingerprint(c bench.Conditions, withTarget bool) map[string]string {
	p, _ := json.Marshal(c.Params)
	f := map[string]string{
		"load generator CPU": c.Host.CPUModel, "load generator CPUs": fmt.Sprint(c.Host.CPUs), "load generator arch": c.Host.OS + "/" + c.Host.Arch,
		"workload": c.Workload, "params": string(p), "concurrency": fmt.Sprint(c.Concurrency), "rate": fmt.Sprint(c.RatePerS),
		"duration": fmt.Sprint(c.DurationS), "warmup": fmt.Sprint(c.WarmupS),
	}
	if withTarget {
		f["target"], f["target version"] = c.Target, c.TargetVersion
	}
	return f
}

// Differences names the conditions that differ between two runs.
func Differences(a, b bench.Conditions, withTarget bool) []string {
	fa, fb := fingerprint(a, withTarget), fingerprint(b, withTarget)
	var out []string
	for k, v := range fa {
		if fb[k] != v {
			out = append(out, fmt.Sprintf("%s: %q vs %q", k, v, fb[k]))
		}
	}
	sort.Strings(out)
	return out
}

func median(v []float64) float64 {
	s := slices.Clone(v)
	slices.Sort(s)
	n := len(s)
	if n%2 == 1 {
		return s[n/2]
	}
	return (s[n/2-1] + s[n/2]) / 2
}

func pct(cur, base float64) *float64 {
	if base == 0 {
		return nil
	}
	v := math.Round((cur-base)/base*1000) / 10
	return &v
}

// Compare decides whether cur regressed against up to five recent comparable prior runs
// (newest first). The threshold is the benchmark's tolerance or the baseline's own spread,
// whichever is larger, so noise is not reported as a regression.
func Compare(cur *bench.Result, prior []Prior, tolerancePct int) Comparison {
	c := Comparison{Threshold: float64(tolerancePct), Findings: []string{}}
	var base []Prior
	for _, p := range prior {
		if d := Differences(cur.Conditions, p.Result.Conditions, true); len(d) > 0 {
			c.Excluded = append(c.Excluded, Exclude{RunID: p.ID, Differences: d})
			continue
		}
		if len(base) < 5 {
			base = append(base, p)
		}
	}
	if len(prior) == 0 {
		c.Verdict = "first_run"
		c.Findings = append(c.Findings, "no earlier run to compare with")
		return c
	}
	if len(base) == 0 {
		c.Verdict = "insufficient_baseline"
		c.Findings = append(c.Findings, "no earlier run has the same conditions")
		return c
	}
	var p95s, thrs []float64
	b := &Baseline{}
	for _, p := range base {
		b.Runs = append(b.Runs, p.ID)
		p95s = append(p95s, p.Result.LatencyMS.P95)
		thrs = append(thrs, p.Result.Throughput)
		b.MaxErrorRate = max(b.MaxErrorRate, p.Result.ErrorRate)
	}
	b.P95, b.Throughput = median(p95s), median(thrs)
	if b.P95 > 0 {
		b.NoisePct = math.Round((slices.Max(p95s)-slices.Min(p95s))/b.P95*1000) / 10
	}
	c.Baseline = b
	c.Threshold = max(c.Threshold, b.NoisePct)
	c.P95Pct, c.ThrPct = pct(cur.LatencyMS.P95, b.P95), pct(cur.Throughput, b.Throughput)
	if len(base) < minBaseline {
		c.Verdict = "insufficient_baseline"
		c.Findings = append(c.Findings, fmt.Sprintf("%d comparable earlier runs; a verdict needs %d", len(base), minBaseline))
		return c
	}
	th := c.Threshold / 100
	regress := false
	if cur.LatencyMS.P95 > b.P95*(1+th) {
		regress = true
		c.Findings = append(c.Findings, fmt.Sprintf("p95 %.3f ms vs baseline %.3f ms (+%.1f%%, threshold %.1f%%)", cur.LatencyMS.P95, b.P95, *c.P95Pct, c.Threshold))
	}
	if cur.Conditions.RatePerS == 0 && cur.Throughput < b.Throughput*(1-th) {
		regress = true
		c.Findings = append(c.Findings, fmt.Sprintf("throughput %.1f/s vs baseline %.1f/s (%.1f%%)", cur.Throughput, b.Throughput, *c.ThrPct))
	}
	if cur.ErrorRate > b.MaxErrorRate+0.01 {
		regress = true
		c.Findings = append(c.Findings, fmt.Sprintf("error rate %.2f%% vs at most %.2f%% before", cur.ErrorRate*100, b.MaxErrorRate*100))
	}
	switch {
	case regress:
		c.Verdict = "regression"
	case cur.LatencyMS.P95 < b.P95*(1-th):
		c.Verdict = "improvement"
		c.Findings = append(c.Findings, fmt.Sprintf("p95 %.3f ms vs baseline %.3f ms (%.1f%%)", cur.LatencyMS.P95, b.P95, *c.P95Pct))
	default:
		c.Verdict = "no_change"
		c.Findings = append(c.Findings, fmt.Sprintf("within %.1f%% of the baseline", c.Threshold))
	}
	return c
}

// Side is one run in an architecture comparison.
type Side struct {
	RunID         string            `json:"run_id"`
	Benchmark     string            `json:"benchmark"`
	Target        string            `json:"target"`
	TargetVersion string            `json:"target_version"`
	LatencyMS     bench.Percentiles `json:"latency_ms"`
	Throughput    float64           `json:"throughput_per_s"`
	ErrorRate     float64           `json:"error_rate"`
}

// Versus compares two runs, typically the same workload against two architectures.
type Versus struct {
	A           Side     `json:"a"`
	B           Side     `json:"b"`
	Comparable  bool     `json:"comparable"`
	Differences []string `json:"differences"`
	P95Ratio    float64  `json:"p95_ratio_b_over_a"`
	ThrRatio    float64  `json:"throughput_ratio_b_over_a"`
	Statement   string   `json:"statement"`
}

// CompareRuns puts two runs side by side. They are comparable when everything but the target
// is the same: the same load generator, workload, parameters, concurrency, rate and duration.
func CompareRuns(a, b Side, ra, rb *bench.Result) Versus {
	v := Versus{A: a, B: b, Differences: Differences(ra.Conditions, rb.Conditions, false)}
	if v.Differences == nil {
		v.Differences = []string{}
	}
	v.Comparable = len(v.Differences) == 0
	if a.LatencyMS.P95 > 0 {
		v.P95Ratio = math.Round(b.LatencyMS.P95/a.LatencyMS.P95*100) / 100
	}
	if a.Throughput > 0 {
		v.ThrRatio = math.Round(b.Throughput/a.Throughput*100) / 100
	}
	switch {
	case !v.Comparable:
		v.Statement = "not comparable: the runs differ in more than the target (" + fmt.Sprint(len(v.Differences)) + " conditions)"
	case ra.ErrorRate > 0.01 || rb.ErrorRate > 0.01:
		v.Statement = fmt.Sprintf("comparable conditions, but error rates of %.1f%% and %.1f%% make latency figures unreliable", ra.ErrorRate*100, rb.ErrorRate*100)
	default:
		v.Statement = fmt.Sprintf("same workload and load generator: B's p95 is %.2fx A's and its throughput %.2fx; a single run each, so differences under about 10%% are within normal run-to-run noise", v.P95Ratio, v.ThrRatio)
	}
	return v
}
