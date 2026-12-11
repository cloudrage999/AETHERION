package benchmark

import (
	"strings"
	"testing"

	"github.com/aetherion/aetherion/pkg/provider/bench"
)

func res(p95, thr, errRate float64, mut func(*bench.Conditions)) *bench.Result {
	c := bench.Conditions{Host: bench.Host{CPUModel: "x", CPUs: 4, OS: "linux", Arch: "amd64"}, Target: "pg", TargetVersion: "16", Workload: "select1", Concurrency: 4, DurationS: 10}
	if mut != nil {
		mut(&c)
	}
	return &bench.Result{Conditions: c, LatencyMS: bench.Percentiles{P95: p95}, Throughput: thr, ErrorRate: errRate}
}

func priors(rs ...*bench.Result) []Prior {
	var out []Prior
	for i, r := range rs {
		out = append(out, Prior{ID: string(rune('a' + i)), Result: r})
	}
	return out
}

func TestCompare(t *testing.T) {
	base := priors(res(10, 1000, 0, nil), res(10.5, 980, 0, nil), res(9.8, 1010, 0, nil))
	if c := Compare(res(10, 1000, 0, nil), nil, 10); c.Verdict != "first_run" {
		t.Fatal(c.Verdict)
	}
	if c := Compare(res(10, 1000, 0, nil), base[:2], 10); c.Verdict != "insufficient_baseline" || c.Baseline == nil {
		t.Fatalf("%+v", c)
	}
	if c := Compare(res(10.3, 990, 0, nil), base, 10); c.Verdict != "no_change" {
		t.Fatalf("%+v", c)
	}
	c := Compare(res(13, 1000, 0, nil), base, 10)
	if c.Verdict != "regression" || *c.P95Pct != 30 || !strings.Contains(c.Findings[0], "p95") {
		t.Fatalf("p95 regression: %+v", c)
	}
	if c := Compare(res(10, 700, 0, nil), base, 10); c.Verdict != "regression" {
		t.Fatalf("throughput regression: %+v", c)
	}
	if c := Compare(res(10, 1000, 0.05, nil), base, 10); c.Verdict != "regression" {
		t.Fatalf("error regression: %+v", c)
	}
	if c := Compare(res(7, 1100, 0, nil), base, 10); c.Verdict != "improvement" {
		t.Fatalf("%+v", c)
	}
	// A noisy baseline raises the threshold: 30% slower is within a 50% spread.
	noisy := priors(res(8, 1000, 0, nil), res(13, 1000, 0, nil), res(10, 1000, 0, nil))
	if c := Compare(res(13, 1000, 0, nil), noisy, 10); c.Verdict != "no_change" || c.Threshold != 50 {
		t.Fatalf("noise: %+v", c)
	}
	// A run on another load generator or target version is not compared.
	mixed := append(priors(res(5, 2000, 0, func(c *bench.Conditions) { c.TargetVersion = "17" })), base...)
	c = Compare(res(13, 1000, 0, nil), mixed, 10)
	if len(c.Excluded) != 1 || !strings.Contains(c.Excluded[0].Differences[0], "target version") || c.Verdict != "regression" {
		t.Fatalf("exclusion: %+v", c)
	}
	// Open-loop throughput is set by the rate, not the target.
	open := func(c *bench.Conditions) { c.RatePerS = 100 }
	ob := priors(res(10, 100, 0, open), res(10, 100, 0, open), res(10, 100, 0, open))
	if c := Compare(res(10, 60, 0, open), ob, 10); c.Verdict != "no_change" {
		t.Fatalf("open loop: %+v", c)
	}
}

func TestCompareRuns(t *testing.T) {
	a, b := res(10, 1000, 0, nil), res(20, 500, 0, func(c *bench.Conditions) { c.Target, c.TargetVersion = "mysql", "8" })
	v := CompareRuns(Side{LatencyMS: a.LatencyMS, Throughput: a.Throughput}, Side{LatencyMS: b.LatencyMS, Throughput: b.Throughput}, a, b)
	if !v.Comparable || v.P95Ratio != 2 || v.ThrRatio != 0.5 || !strings.Contains(v.Statement, "2.00x") {
		t.Fatalf("%+v", v)
	}
	c := res(20, 500, 0, func(c *bench.Conditions) { c.Concurrency = 8 })
	if v := CompareRuns(Side{}, Side{}, a, c); v.Comparable || !strings.HasPrefix(v.Statement, "not comparable") {
		t.Fatalf("%+v", v)
	}
}
