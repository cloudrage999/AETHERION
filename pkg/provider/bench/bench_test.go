package bench

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestSummarize(t *testing.T) {
	var lat []float64
	for i := 1; i <= 100; i++ {
		lat = append(lat, float64(i))
	}
	p := Summarize(lat)
	if p.P50 != 50 || p.P95 != 95 || p.P99 != 99 || p.Max != 100 || p.Mean != 50.5 {
		t.Fatalf("%+v", p)
	}
	if (Summarize(nil) != Percentiles{}) {
		t.Fatal("empty")
	}
}

func TestValidate(t *testing.T) {
	for _, r := range []Request{{DurationS: 301}, {Concurrency: 65}, {RatePerS: 5001}, {WarmupS: 61}} {
		if r.Validate() == nil {
			t.Fatalf("%+v must be refused", r)
		}
	}
	r := Request{}
	if r.Validate() != nil || r.DurationS != 10 || r.Concurrency != 4 {
		t.Fatalf("defaults: %+v", r)
	}
}

func TestClosedLoop(t *testing.T) {
	var n atomic.Int64
	res, err := Run(context.Background(), Request{Workload: "sleep", DurationS: 1, Concurrency: 4}, "fake", "1.0", func(ctx context.Context) error {
		if n.Add(1)%10 == 0 {
			return errors.New("every tenth fails")
		}
		time.Sleep(2 * time.Millisecond)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Operations < 100 || res.Errors == 0 || res.ErrorRate < 0.05 || res.ErrorRate > 0.15 || res.LatencyMS.P50 < 2 || len(res.ErrorSamples) != 1 {
		t.Fatalf("%+v", res)
	}
	if res.Conditions.Host.CPUs == 0 || res.Conditions.Target != "fake" || res.Conditions.TargetVersion != "1.0" {
		t.Fatalf("conditions: %+v", res.Conditions)
	}
}

// A stalled target in an open loop shows up as latency from the scheduled start, and as
// missed starts once every slot is taken.
func TestOpenLoop(t *testing.T) {
	res, err := Run(context.Background(), Request{DurationS: 1, Concurrency: 2, RatePerS: 100}, "fake", "", func(ctx context.Context) error {
		time.Sleep(50 * time.Millisecond)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Missed == 0 || len(res.Notes) == 0 || res.Operations > 60 {
		t.Fatalf("%+v", res)
	}
	fast, _ := Run(context.Background(), Request{DurationS: 1, Concurrency: 8, RatePerS: 100}, "fake", "", func(ctx context.Context) error { return nil })
	if fast.Missed != 0 || fast.Operations < 80 || fast.Operations > 110 {
		t.Fatalf("rate not held: %+v", fast)
	}
}

func TestHostWorkloads(t *testing.T) {
	for _, w := range HostWorkloads {
		res, err := RunHost(context.Background(), Request{Workload: w.Name, DurationS: 1, Concurrency: 2}, t.TempDir())
		if err != nil {
			t.Fatalf("%s: %v", w.Name, err)
		}
		if res.Operations == 0 || res.Errors != 0 || res.Metrics["mb_per_s"] <= 0 {
			t.Fatalf("%s: %+v", w.Name, res)
		}
	}
	if _, err := RunHost(context.Background(), Request{Workload: "gpu"}, ""); err == nil {
		t.Fatal("unknown workload")
	}
}
