// Package benchmark is ENGINEERING BENCHMARK (CAP-NEX-031, CAP-NEX-032, CAP-REL-003): named
// benchmarks over connections (API, database, broker, network) or the worker host (CPU,
// memory, storage), run by the worker within hard caps, each run reported with its full
// conditions and compared against earlier runs with the same conditions.
package benchmark

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/discovery"
	"github.com/aetherion/aetherion/internal/jobs"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/internal/providers"
	"github.com/aetherion/aetherion/internal/workflow"
	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/bench"
)

// Error is a typed failure with an HTTP-like status.
type Error struct {
	Code int
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

func bad(f string, a ...any) error { return &Error{400, fmt.Sprintf(f, a...)} }

var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}$`)

// Service wires benchmarks.
type Service struct {
	DB       *db.DB
	Engine   *workflow.Engine
	Registry *providers.Registry
}

// Benchmark is a named, repeatable measurement.
type Benchmark struct {
	ID           string        `json:"id"`
	Name         string        `json:"name"`
	Description  string        `json:"description"`
	ConnectionID *string       `json:"connection_id"`
	Connection   string        `json:"connection,omitempty"`
	Provider     string        `json:"provider"`
	Kind         string        `json:"kind"`
	Request      bench.Request `json:"request"`
	TolerancePct int           `json:"tolerance_pct"`
	CreatedBy    string        `json:"created_by"`
	CreatedAt    time.Time     `json:"created_at"`
	Runs         []Run         `json:"runs,omitempty"`
}

// Run is one execution.
type Run struct {
	ID          string        `json:"id"`
	BenchmarkID string        `json:"benchmark_id"`
	Status      string        `json:"status"`
	Result      *bench.Result `json:"result,omitempty"`
	Comparison  *Comparison   `json:"comparison,omitempty"`
	Error       *string       `json:"error,omitempty"`
	RequestedBy string        `json:"requested_by"`
	CreatedAt   time.Time     `json:"created_at"`
	FinishedAt  *time.Time    `json:"finished_at,omitempty"`
}

// Workloads lists every benchmark workload: per installed provider, and of the worker host.
func (s *Service) Workloads() map[string][]provider.BenchWorkload {
	out := map[string][]provider.BenchWorkload{"host": {}}
	for _, w := range bench.HostWorkloads {
		out["host"] = append(out["host"], provider.BenchWorkload{Name: w.Name, Kind: w.Kind, Description: w.Description})
	}
	for _, caps := range s.Registry.All() {
		name := caps.Name
		p, _ := s.Registry.Get(name)
		if b, ok := p.(provider.Benchmarker); ok {
			out[name] = b.BenchWorkloads()
		}
	}
	return out
}

func (s *Service) workload(providerName, name string) (provider.BenchWorkload, bool) {
	for _, w := range s.Workloads()[providerName] {
		if w.Name == name {
			return w, true
		}
	}
	return provider.BenchWorkload{}, false
}

// Input creates a benchmark.
type Input struct {
	Name         string        `json:"name"`
	Description  string        `json:"description"`
	ConnectionID *string       `json:"connection_id"`
	Request      bench.Request `json:"request"`
	TolerancePct int           `json:"tolerance_pct"`
}

// Create validates and stores a benchmark.
func (s *Service) Create(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in Input) (*Benchmark, error) {
	if !nameRe.MatchString(in.Name) {
		return nil, bad("name must be 2-63 lowercase letters, digits or dashes")
	}
	if len(in.Description) > 2000 {
		return nil, bad("description is too long")
	}
	if in.TolerancePct == 0 {
		in.TolerancePct = 10
	}
	if in.TolerancePct < 1 || in.TolerancePct > 100 {
		return nil, bad("tolerance_pct must be 1-100")
	}
	if err := in.Request.Validate(); err != nil {
		return nil, bad("%v", err)
	}
	prov := "host"
	if in.ConnectionID != nil {
		c, err := s.conn(ctx, tx, *in.ConnectionID)
		if err != nil {
			return nil, err
		}
		prov = c.Provider
	}
	w, ok := s.workload(prov, in.Request.Workload)
	if !ok {
		var names []string
		for _, x := range s.Workloads()[prov] {
			names = append(names, x.Name)
		}
		if len(names) == 0 {
			return nil, bad("provider %s has no benchmarks", prov)
		}
		return nil, bad("workload %q is not one of %s for %s", in.Request.Workload, strings.Join(names, ", "), prov)
	}
	if w.OpenLoopOnly && in.Request.RatePerS == 0 {
		return nil, bad("workload %s needs rate_per_s", w.Name)
	}
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO benchmarks (id,tenant_id,cell_id,name,description,connection_id,request,tolerance_pct,created_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		id, tenantID, cellID, in.Name, in.Description, in.ConnectionID, in.Request, in.TolerancePct, actor); err != nil {
		if db.IsUniqueViolation(err) {
			return nil, &Error{409, "a benchmark named " + in.Name + " exists"}
		}
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "benchmark.created", Target: "benchmark:" + id, Outcome: "success",
		Payload: map[string]any{"name": in.Name, "provider": prov, "workload": in.Request.Workload, "writes": w.Writes}}); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, id)
}

func (s *Service) conn(ctx context.Context, tx pgx.Tx, id string) (*discovery.Connection, error) {
	if !ids.Valid(id) {
		return nil, bad("connection_id is not valid")
	}
	c, err := (&discovery.Service{Registry: s.Registry}).Get(ctx, tx, id)
	if err != nil {
		return nil, bad("connection not found")
	}
	return c, nil
}

const benchCols = `b.id::text, b.name, b.description, b.connection_id::text, coalesce(c.name,''), coalesce(c.provider,'host'), b.request, b.tolerance_pct, b.created_by, b.created_at`

func scanBench(r pgx.Row) (*Benchmark, error) {
	var b Benchmark
	if err := r.Scan(&b.ID, &b.Name, &b.Description, &b.ConnectionID, &b.Connection, &b.Provider, &b.Request, &b.TolerancePct, &b.CreatedBy, &b.CreatedAt); err != nil {
		return nil, err
	}
	return &b, nil
}

func (s *Service) kind(b *Benchmark) {
	if w, ok := s.workload(b.Provider, b.Request.Workload); ok {
		b.Kind = w.Kind
	}
}

// List lists benchmarks with their latest run.
func (s *Service) List(ctx context.Context, tx pgx.Tx) ([]Benchmark, error) {
	rows, err := tx.Query(ctx, `SELECT `+benchCols+` FROM benchmarks b LEFT JOIN connections c ON c.id=b.connection_id ORDER BY b.name`)
	if err != nil {
		return nil, err
	}
	var out []Benchmark
	for rows.Next() {
		b, err := scanBench(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		s.kind(b)
		out = append(out, *b)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		runs, err := s.runs(ctx, tx, out[i].ID, 1)
		if err != nil {
			return nil, err
		}
		out[i].Runs = runs
	}
	return out, nil
}

// Get reads a benchmark with its last 20 runs.
func (s *Service) Get(ctx context.Context, tx pgx.Tx, id string) (*Benchmark, error) {
	b, err := scanBench(tx.QueryRow(ctx, `SELECT `+benchCols+` FROM benchmarks b LEFT JOIN connections c ON c.id=b.connection_id WHERE b.id=$1`, id))
	if err != nil {
		return nil, db.NotFound(err)
	}
	s.kind(b)
	b.Runs, err = s.runs(ctx, tx, id, 20)
	return b, err
}

// Delete removes a benchmark and its runs.
func (s *Service) Delete(ctx context.Context, tx pgx.Tx, id string) error {
	tag, err := tx.Exec(ctx, `DELETE FROM benchmarks WHERE id=$1`, id)
	if err == nil && tag.RowsAffected() == 0 {
		return db.ErrNotFound
	}
	return err
}

const runCols = `id::text, benchmark_id::text, status, result, comparison, error, requested_by, created_at, finished_at`

func scanRun(r pgx.Row) (*Run, error) {
	var x Run
	var res, cmp []byte
	if err := r.Scan(&x.ID, &x.BenchmarkID, &x.Status, &res, &cmp, &x.Error, &x.RequestedBy, &x.CreatedAt, &x.FinishedAt); err != nil {
		return nil, err
	}
	if len(res) > 0 {
		x.Result = &bench.Result{}
		if err := json.Unmarshal(res, x.Result); err != nil {
			return nil, err
		}
	}
	if len(cmp) > 0 {
		x.Comparison = &Comparison{}
		if err := json.Unmarshal(cmp, x.Comparison); err != nil {
			return nil, err
		}
	}
	return &x, nil
}

func (s *Service) runs(ctx context.Context, tx pgx.Tx, benchID string, limit int) ([]Run, error) {
	rows, err := tx.Query(ctx, `SELECT `+runCols+` FROM bench_runs WHERE benchmark_id=$1 ORDER BY created_at DESC LIMIT $2`, benchID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Run{}
	for rows.Next() {
		r, err := scanRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	return out, rows.Err()
}

// GetRun reads one run.
func (s *Service) GetRun(ctx context.Context, tx pgx.Tx, id string) (*Run, error) {
	r, err := scanRun(tx.QueryRow(ctx, `SELECT `+runCols+` FROM bench_runs WHERE id=$1`, id))
	return r, db.NotFound(err)
}

// ErrProduction refuses a run against a production connection without explicit confirmation.
var ErrProduction = errors.New("the connection is production: confirm_production and change approval rights are required")

// Start queues a run. canProduction says the caller confirmed and may load production.
func (s *Service) Start(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id string, canProduction bool, corrID string) (*Run, error) {
	b, err := s.Get(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	in := jobs.BenchInput{Request: b.Request}
	if b.ConnectionID != nil {
		c, err := s.conn(ctx, tx, *b.ConnectionID)
		if err != nil {
			return nil, err
		}
		if c.Status == "retired" {
			return nil, &Error{409, "connection is retired"}
		}
		if c.Tier == "production" && !canProduction {
			return nil, &Error{403, ErrProduction.Error()}
		}
		ref := c.Ref()
		in.Connection = &ref
	}
	runID := ids.New()
	in.RunID = runID
	wfRun, err := s.Engine.StartRun(ctx, tx, tenantID, cellID, "bench.run", "benchmark:"+b.ID, corrID, actor)
	if err != nil {
		return nil, err
	}
	jobID, err := s.Engine.Enqueue(ctx, tx, workflow.Spec{TenantID: tenantID, CellID: cellID, RunID: wfRun, Pool: jobs.PoolData, Kind: jobs.KindBenchRun,
		Key: "bench:" + runID, Input: in, MaxAttempts: 1})
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO bench_runs (id,tenant_id,cell_id,benchmark_id,job_id,requested_by) VALUES ($1,$2,$3,$4,$5,$6)`,
		runID, tenantID, cellID, b.ID, jobID, actor); err != nil {
		if db.IsUniqueViolation(err) {
			return nil, &Error{409, "a run of this benchmark is already queued"}
		}
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "benchmark.run.requested", Target: "benchmark:" + b.ID, Outcome: "success",
		Payload: map[string]any{"run_id": runID, "workload": b.Request.Workload, "duration_s": b.Request.DurationS, "concurrency": b.Request.Concurrency, "rate_per_s": b.Request.RatePerS}}); err != nil {
		return nil, err
	}
	return s.GetRun(ctx, tx, runID)
}

// Register installs the job handlers.
func (s *Service) Register() {
	s.Engine.Register(jobs.KindBenchRun, workflow.Handler{OnSuccess: s.onRun, OnFailure: s.onRunFailed})
}

func (s *Service) onRun(ctx context.Context, tx pgx.Tx, job *workflow.Job, result json.RawMessage) error {
	var in jobs.BenchInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return err
	}
	var res bench.Result
	if err := json.Unmarshal(result, &res); err != nil {
		return err
	}
	var benchID string
	var tol int
	if err := tx.QueryRow(ctx, `SELECT r.benchmark_id::text, b.tolerance_pct FROM bench_runs r JOIN benchmarks b ON b.id=r.benchmark_id WHERE r.id=$1`, in.RunID).Scan(&benchID, &tol); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `SELECT id::text, result FROM bench_runs WHERE benchmark_id=$1 AND status='succeeded' AND id<>$2 ORDER BY created_at DESC LIMIT 20`, benchID, in.RunID)
	if err != nil {
		return err
	}
	var prior []Prior
	for rows.Next() {
		var p Prior
		var raw []byte
		if err := rows.Scan(&p.ID, &raw); err != nil {
			rows.Close()
			return err
		}
		p.Result = &bench.Result{}
		if json.Unmarshal(raw, p.Result) == nil {
			prior = append(prior, p)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	cmp := Compare(&res, prior, tol)
	if _, err := tx.Exec(ctx, `UPDATE bench_runs SET status='succeeded', result=$2, comparison=$3, finished_at=now() WHERE id=$1`, in.RunID, result, cmp); err != nil {
		return err
	}
	outcome := "success"
	if cmp.Verdict == "regression" {
		outcome = "failure"
	}
	if _, err := audit.Append(ctx, tx, job.TenantID, job.CellID, audit.Entry{Actor: "worker", ActorKind: "worker", Action: "benchmark.run.completed", Target: "benchmark:" + benchID, Outcome: outcome,
		Payload: map[string]any{"run_id": in.RunID, "verdict": cmp.Verdict, "p95_ms": res.LatencyMS.P95, "throughput_per_s": res.Throughput, "error_rate": res.ErrorRate}}); err != nil {
		return err
	}
	return s.Engine.FinishRun(ctx, tx, job.RunID, "succeeded", "")
}

func (s *Service) onRunFailed(ctx context.Context, tx pgx.Tx, job *workflow.Job, class, msg string) error {
	var in jobs.BenchInput
	_ = json.Unmarshal(job.Input, &in)
	if _, err := tx.Exec(ctx, `UPDATE bench_runs SET status='failed', error=$2, finished_at=now() WHERE id=$1`, in.RunID, msg); err != nil {
		return err
	}
	return s.Engine.FinishRun(ctx, tx, job.RunID, "failed", msg)
}

// CompareRunIDs compares two succeeded runs, typically of two architectures.
func (s *Service) CompareRunIDs(ctx context.Context, tx pgx.Tx, a, b string) (*Versus, error) {
	side := func(id string) (Side, *bench.Result, error) {
		if !ids.Valid(id) {
			return Side{}, nil, bad("run ids are required")
		}
		r, err := s.GetRun(ctx, tx, id)
		if err != nil {
			return Side{}, nil, err
		}
		if r.Result == nil {
			return Side{}, nil, bad("run %s has no result", id)
		}
		var name string
		_ = tx.QueryRow(ctx, `SELECT name FROM benchmarks WHERE id=$1`, r.BenchmarkID).Scan(&name)
		return Side{RunID: r.ID, Benchmark: name, Target: r.Result.Conditions.Target, TargetVersion: r.Result.Conditions.TargetVersion,
			LatencyMS: r.Result.LatencyMS, Throughput: r.Result.Throughput, ErrorRate: r.Result.ErrorRate}, r.Result, nil
	}
	sa, ra, err := side(a)
	if err != nil {
		return nil, err
	}
	sb, rb, err := side(b)
	if err != nil {
		return nil, err
	}
	v := CompareRuns(sa, sb, ra, rb)
	return &v, nil
}

// Report renders a run as a reproducible Markdown report (CAP-REL-003).
func (s *Service) Report(ctx context.Context, tx pgx.Tx, runID string) (string, error) {
	r, err := s.GetRun(ctx, tx, runID)
	if err != nil {
		return "", err
	}
	b, err := s.Get(ctx, tx, r.BenchmarkID)
	if err != nil {
		return "", err
	}
	if r.Result == nil {
		return "", bad("run %s has no result (%s)", runID, r.Status)
	}
	return render(b, r), nil
}

func render(b *Benchmark, r *Run) string {
	x := r.Result
	c := x.Conditions
	var sb strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&sb, f+"\n", a...) }
	w("# Benchmark report: %s", b.Name)
	w("")
	w("Run `%s`, %s to %s (UTC). Requested by %s.", r.ID, x.StartedAt.Format(time.RFC3339), x.FinishedAt.Format(time.RFC3339), r.RequestedBy)
	if b.Description != "" {
		w("")
		w("%s", b.Description)
	}
	w("")
	w("## Results")
	w("")
	w("| Metric | Value |")
	w("|---|---|")
	w("| Operations | %d |", x.Operations)
	w("| Errors | %d (%.2f%%) |", x.Errors, x.ErrorRate*100)
	w("| Throughput | %.1f per second |", x.Throughput)
	l := x.LatencyMS
	w("| Latency p50 / p90 / p95 / p99 | %.3f / %.3f / %.3f / %.3f ms |", l.P50, l.P90, l.P95, l.P99)
	w("| Latency mean / max | %.3f / %.3f ms |", l.Mean, l.Max)
	keys := make([]string, 0, len(x.Metrics))
	for k := range x.Metrics {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		w("| %s | %.2f |", k, x.Metrics[k])
	}
	if x.Missed > 0 {
		w("| Scheduled starts missed | %d |", x.Missed)
	}
	if len(x.ErrorSamples) > 0 {
		w("")
		w("Error samples:")
		for _, e := range x.ErrorSamples {
			w("- `%s`", e)
		}
	}
	w("")
	w("## Conditions")
	w("")
	w("| Condition | Value |")
	w("|---|---|")
	w("| Target | %s |", c.Target)
	w("| Target version | %s |", orDash(c.TargetVersion))
	w("| Workload | %s (%s) |", c.Workload, orDash(b.Kind))
	p, _ := json.Marshal(c.Params)
	w("| Parameters | `%s` |", p)
	loop := "closed loop"
	if c.RatePerS > 0 {
		loop = fmt.Sprintf("open loop at %d per second", c.RatePerS)
	}
	w("| Load | %s, concurrency %d |", loop, c.Concurrency)
	w("| Duration | %d s after %d s warm-up |", c.DurationS, c.WarmupS)
	h := c.Host
	w("| Load generator | %s, %d CPUs (%s), %d MB RAM, %s/%s, kernel %s, %s |", orDash(h.Hostname), h.CPUs, orDash(h.CPUModel), h.MemTotalMB, h.OS, h.Arch, orDash(h.Kernel), h.GoVersion)
	w("| Load generator cost | %.2f s user CPU, %.2f s system CPU, %.0f MB peak RSS |", x.Resources.UserCPUSeconds, x.Resources.SysCPUSeconds, x.Resources.MaxRSSMB)
	if x.Sampled {
		w("| Latency sampling | reservoir sample of 2,000,000 operations |")
	}
	if len(x.Notes) > 0 {
		w("")
		for _, n := range x.Notes {
			w("- %s", n)
		}
	}
	if cmp := r.Comparison; cmp != nil {
		w("")
		w("## Comparison with earlier runs")
		w("")
		w("Verdict: **%s** (threshold %.1f%%).", strings.ReplaceAll(cmp.Verdict, "_", " "), cmp.Threshold)
		if cmp.Baseline != nil {
			w("Baseline: median of %d comparable runs, p95 %.3f ms, throughput %.1f/s, run-to-run spread %.1f%%.", len(cmp.Baseline.Runs), cmp.Baseline.P95, cmp.Baseline.Throughput, cmp.Baseline.NoisePct)
		}
		for _, f := range cmp.Findings {
			w("- %s", f)
		}
		if len(cmp.Excluded) > 0 {
			w("")
			w("%d earlier runs were not compared because their conditions differ.", len(cmp.Excluded))
		}
	}
	req, _ := json.Marshal(b.Request)
	w("")
	w("## Reproduce")
	w("")
	w("The benchmark definition, which a new run uses unchanged:")
	w("")
	w("```json")
	w("%s", req)
	w("```")
	w("")
	w("`POST /api/v1/orgs/{org}/benchmarks/%s/runs` runs it again. A rerun is comparable when the load generator, target version and every condition above are the same.", b.ID)
	return sb.String()
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
