// Package bench is the measurement harness behind ENGINEERING BENCHMARK (CAP-NEX-031,
// CAP-REL-003). Providers supply one operation; the harness runs it for a fixed duration at a
// fixed concurrency (closed loop) or a fixed arrival rate (open loop), and reports latency
// percentiles, throughput, errors and the conditions of the run: the worker's hardware and
// software, the target's version, the workload and the resources the run used.
package bench

import (
	"github.com/aetherion/aetherion/pkg/clip"

	"bufio"
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
)

// Request describes one benchmark run.
type Request struct {
	Workload    string         `json:"workload"`
	Params      map[string]any `json:"params,omitempty"`
	DurationS   int            `json:"duration_s"`
	WarmupS     int            `json:"warmup_s"`
	Concurrency int            `json:"concurrency"`
	// RatePerS > 0 runs an open loop: operations start on schedule whether or not earlier ones
	// finished (up to Concurrency in flight), and latency is measured from the scheduled start,
	// so a stalled target is not hidden by coordinated omission.
	RatePerS int `json:"rate_per_s,omitempty"`
}

// Limits are the hard caps every run is held to.
const (
	MaxDuration    = 300
	MaxWarmup      = 60
	MaxConcurrency = 64
	MaxRate        = 5000
	maxSamples     = 2_000_000
)

// Validate checks a request against the hard caps and fills defaults.
func (r *Request) Validate() error {
	if r.DurationS == 0 {
		r.DurationS = 10
	}
	if r.Concurrency == 0 {
		r.Concurrency = 4
	}
	switch {
	case r.DurationS < 1 || r.DurationS > MaxDuration:
		return fmt.Errorf("duration_s must be 1-%d", MaxDuration)
	case r.WarmupS < 0 || r.WarmupS > MaxWarmup:
		return fmt.Errorf("warmup_s must be 0-%d", MaxWarmup)
	case r.Concurrency < 1 || r.Concurrency > MaxConcurrency:
		return fmt.Errorf("concurrency must be 1-%d", MaxConcurrency)
	case r.RatePerS < 0 || r.RatePerS > MaxRate:
		return fmt.Errorf("rate_per_s must be 0-%d", MaxRate)
	}
	return nil
}

// Percentiles are latencies in milliseconds.
type Percentiles struct {
	P50  float64 `json:"p50"`
	P90  float64 `json:"p90"`
	P95  float64 `json:"p95"`
	P99  float64 `json:"p99"`
	Max  float64 `json:"max"`
	Mean float64 `json:"mean"`
}

// Host describes the machine that generated the load.
type Host struct {
	OS         string `json:"os"`
	Arch       string `json:"arch"`
	CPUs       int    `json:"cpus"`
	CPUModel   string `json:"cpu_model,omitempty"`
	MemTotalMB int64  `json:"mem_total_mb,omitempty"`
	Kernel     string `json:"kernel,omitempty"`
	GoVersion  string `json:"go_version"`
	Hostname   string `json:"hostname,omitempty"`
}

// Resources is what the run cost the worker process.
type Resources struct {
	UserCPUSeconds float64 `json:"user_cpu_s"`
	SysCPUSeconds  float64 `json:"sys_cpu_s"`
	MaxRSSMB       float64 `json:"max_rss_mb"`
}

// Conditions are everything needed to reproduce or compare a run.
type Conditions struct {
	Host          Host              `json:"host"`
	Target        string            `json:"target"`
	TargetVersion string            `json:"target_version,omitempty"`
	Workload      string            `json:"workload"`
	Params        map[string]any    `json:"params,omitempty"`
	DurationS     int               `json:"duration_s"`
	WarmupS       int               `json:"warmup_s"`
	Concurrency   int               `json:"concurrency"`
	RatePerS      int               `json:"rate_per_s,omitempty"`
	Versions      map[string]string `json:"versions,omitempty"`
}

// Result is one benchmark report.
type Result struct {
	Conditions   Conditions         `json:"conditions"`
	StartedAt    time.Time          `json:"started_at"`
	FinishedAt   time.Time          `json:"finished_at"`
	Operations   int64              `json:"operations"`
	Errors       int64              `json:"errors"`
	ErrorRate    float64            `json:"error_rate"`
	ErrorSamples []string           `json:"error_samples,omitempty"`
	Throughput   float64            `json:"throughput_per_s"`
	LatencyMS    Percentiles        `json:"latency_ms"`
	Metrics      map[string]float64 `json:"metrics,omitempty"` // workload-specific, e.g. MB/s
	Sampled      bool               `json:"sampled,omitempty"` // latencies were reservoir-sampled
	Resources    Resources          `json:"resources"`
	Notes        []string           `json:"notes,omitempty"`
	// Missed counts open-loop operations that could not start because Concurrency were in flight.
	Missed int64 `json:"missed,omitempty"`
}

// Op is one operation; it returns an error when the operation failed.
type Op func(ctx context.Context) error

type recorder struct {
	mu      sync.Mutex
	lat     []float64
	seen    int64
	errs    int64
	samples []string
	rnd     uint64
}

func (r *recorder) add(d time.Duration, err error) {
	ms := float64(d.Nanoseconds()) / 1e6
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seen++
	if err != nil {
		r.errs++
		if len(r.samples) < 5 {
			msg := err.Error()
			if len(msg) > 200 {
				msg = clip.Text(msg, 200)
			}
			if !slices.Contains(r.samples, msg) {
				r.samples = append(r.samples, msg)
			}
		}
		return
	}
	if len(r.lat) < maxSamples {
		r.lat = append(r.lat, ms)
		return
	}
	// Reservoir sampling keeps an unbiased sample once the cap is reached.
	r.rnd = r.rnd*6364136223846793005 + 1442695040888963407
	if i := r.rnd % uint64(r.seen); i < maxSamples {
		r.lat[i] = ms
	}
}

// Run executes op under req and returns the report. target and version describe what was measured.
func Run(ctx context.Context, req Request, target, version string, op Op) (*Result, error) {
	if err := req.Validate(); err != nil {
		return nil, err
	}
	if req.WarmupS > 0 {
		wctx, cancel := context.WithTimeout(ctx, time.Duration(req.WarmupS)*time.Second)
		closedLoop(wctx, req.Concurrency, op, &recorder{})
		cancel()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	before := usage()
	rec := &recorder{}
	start := time.Now()
	rctx, cancel := context.WithTimeout(ctx, time.Duration(req.DurationS)*time.Second)
	var missed int64
	if req.RatePerS > 0 {
		missed = openLoop(rctx, req.Concurrency, req.RatePerS, op, rec)
	} else {
		closedLoop(rctx, req.Concurrency, op, rec)
	}
	cancel()
	end := time.Now()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	after := usage()
	res := &Result{StartedAt: start.UTC(), FinishedAt: end.UTC(), Operations: rec.seen, Errors: rec.errs, ErrorSamples: rec.samples, Missed: missed,
		Sampled: rec.seen-rec.errs > int64(len(rec.lat)),
		Conditions: Conditions{Host: HostInfo(), Target: target, TargetVersion: version, Workload: req.Workload, Params: req.Params,
			DurationS: req.DurationS, WarmupS: req.WarmupS, Concurrency: req.Concurrency, RatePerS: req.RatePerS},
		Resources: Resources{UserCPUSeconds: after.UserCPUSeconds - before.UserCPUSeconds, SysCPUSeconds: after.SysCPUSeconds - before.SysCPUSeconds, MaxRSSMB: after.MaxRSSMB}}
	if rec.seen > 0 {
		res.ErrorRate = float64(rec.errs) / float64(rec.seen)
	}
	res.Throughput = float64(rec.seen-rec.errs) / end.Sub(start).Seconds()
	res.LatencyMS = Summarize(rec.lat)
	if missed > 0 {
		res.Notes = append(res.Notes, fmt.Sprintf("%d scheduled operations could not start because %d were already in flight: the target could not sustain the rate", missed, req.Concurrency))
	}
	return res, nil
}

// Summarize computes percentiles (nearest rank) of latencies in milliseconds.
func Summarize(lat []float64) Percentiles {
	if len(lat) == 0 {
		return Percentiles{}
	}
	s := slices.Clone(lat)
	slices.Sort(s)
	q := func(p float64) float64 {
		i := int(math.Ceil(p*float64(len(s)))) - 1
		return round(s[max(0, min(i, len(s)-1))])
	}
	sum := 0.0
	for _, v := range s {
		sum += v
	}
	return Percentiles{P50: q(0.50), P90: q(0.90), P95: q(0.95), P99: q(0.99), Max: round(s[len(s)-1]), Mean: round(sum / float64(len(s)))}
}

func round(v float64) float64 { return math.Round(v*1000) / 1000 }

func closedLoop(ctx context.Context, n int, op Op, rec *recorder) {
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil {
				t := time.Now()
				err := op(ctx)
				if ctx.Err() != nil && (errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled)) {
					return // cut off by the end of the run, not a target error
				}
				rec.add(time.Since(t), err)
			}
		}()
	}
	wg.Wait()
}

func openLoop(ctx context.Context, n, rate int, op Op, rec *recorder) int64 {
	slots := make(chan struct{}, n)
	var wg sync.WaitGroup
	var missed int64
	interval := time.Second / time.Duration(rate)
	next := time.Now()
	for {
		next = next.Add(interval)
		select {
		case <-ctx.Done():
			wg.Wait()
			return missed
		case <-time.After(time.Until(next)):
		}
		select {
		case slots <- struct{}{}:
		default:
			missed++
			continue
		}
		wg.Add(1)
		go func(scheduled time.Time) {
			defer func() { <-slots; wg.Done() }()
			err := op(ctx)
			if ctx.Err() != nil && (errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled)) {
				return
			}
			rec.add(time.Since(scheduled), err)
		}(next)
	}
}

// HostInfo describes the machine running the benchmark.
func HostInfo() Host {
	h := Host{OS: runtime.GOOS, Arch: runtime.GOARCH, CPUs: runtime.NumCPU(), GoVersion: runtime.Version()}
	h.Hostname, _ = os.Hostname()
	if f, err := os.Open("/proc/cpuinfo"); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			if k, v, ok := strings.Cut(sc.Text(), ":"); ok && strings.TrimSpace(k) == "model name" {
				h.CPUModel = strings.TrimSpace(v)
				break
			}
		}
		f.Close()
	}
	if b, err := os.ReadFile("/proc/meminfo"); err == nil {
		var kb int64
		if _, err := fmt.Sscanf(string(b), "MemTotal: %d kB", &kb); err == nil {
			h.MemTotalMB = kb / 1024
		}
	}
	if b, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		h.Kernel = strings.TrimSpace(string(b))
	}
	return h
}
