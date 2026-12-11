# Engineering benchmarks

A benchmark is a named, repeatable measurement (CAP-NEX-031). Runs happen on a worker, are
reported with every condition that affects the numbers (CAP-REL-003), and each run is compared
with earlier runs that had the same conditions (CAP-NEX-032).

## Workloads

`GET /api/v1/orgs/{org}/benchmarks/workloads` lists them.

| Provider | Workload | Kind | What one operation is |
|---|---|---|---|
| `host` (no connection) | `cpu_sha256` | cpu | SHA-256 of 1 MiB on the worker; reports MB/s |
| | `memory_copy` | memory | copy of a 16 MiB buffer; reports MB/s |
| | `disk_fsync` | storage | 4 KiB write plus fsync in a scratch directory that is removed |
| | `disk_write` | storage | 1 MiB write plus fsync; reports MB/s |
| `postgresql` | `select1` | database | `SELECT 1` over a pool with one connection per concurrent worker |
| | `query` | database | your statement in a `READ ONLY` transaction (writes fail; checked once before the run) |
| `kafka` | `metadata` | broker | a metadata request |
| | `produce` | broker | synchronous produce with acks=all, **only to topics named `bench-*`** |
| `k6` | `http_get` | api | GET or HEAD on one path, at a fixed rate within the connection's `max_rps` |
| `ssh` | `ssh_roundtrip` | network | keepalive request on an established connection |
| | `ssh_handshake` | network | full handshake and authentication, at most 10 per second |

There is no bare TCP-connect workload against SSH servers: OpenSSH penalizes sources that
connect without authenticating, so it would lock the worker out.

## Define and run

```json
POST /api/v1/orgs/acme/benchmarks
{"name": "orders-db-select1", "connection_id": "…",
 "request": {"workload": "select1", "duration_s": 30, "warmup_s": 5, "concurrency": 8},
 "tolerance_pct": 10}
```

- `duration_s` 1 to 300, `warmup_s` 0 to 60, `concurrency` 1 to 64.
- Without `rate_per_s` the run is a closed loop: `concurrency` workers repeat the operation.
  With it the run is an open loop: operations start on schedule, at most `concurrency` in
  flight, latency is measured from the scheduled start (so a stall is not hidden), and starts
  that could not happen are reported as `missed`.
- `POST /benchmarks/{id}/runs` queues a run (one at a time per benchmark). A connection with
  tier `production` needs `{"confirm_production": true}` and change approval rights.
- Definitions need `quality:write`; reading needs `quality:read`. Creating and running are audited.

## What a run reports

Operations, errors with the error rate and up to five distinct samples, throughput, latency
p50/p90/p95/p99/mean/max (nearest rank; a reservoir sample past two million operations), any
workload metric such as MB/s, and the conditions: the load generator (host name, CPU model and
count, memory, OS, kernel, Go version), the target and its version as the target reports it,
the workload and its parameters, concurrency, rate, duration and warm-up, and what the run
cost the worker in CPU time and memory.

`GET /benchmarks/runs/{id}/report` returns the same as a Markdown report with the benchmark
definition needed to run it again.

## Regression detection

Each run is compared with up to five recent successful runs of the same benchmark whose
conditions are identical (same load generator hardware, target version, workload, parameters,
concurrency, rate and duration). Runs with other conditions are listed as excluded, with the
differences. The threshold is the benchmark's `tolerance_pct` or the baseline's own p95 spread,
whichever is larger, so ordinary noise is not called a regression.

| Verdict | When |
|---|---|
| `first_run` | nothing to compare with |
| `insufficient_baseline` | fewer than three comparable runs (the changes are still shown) |
| `regression` | p95 above the baseline median by more than the threshold, closed-loop throughput below it by more than the threshold, or an error rate more than one point above the worst baseline run |
| `improvement` | p95 below the baseline median by more than the threshold |
| `no_change` | otherwise |

A regression is recorded in the audit log as a failed `benchmark.run.completed`.

## Comparing architectures

`GET /benchmarks/compare?a={run}&b={run}` puts two runs side by side with p95 and throughput
ratios. They count as comparable only when nothing but the target differs; otherwise the
answer says which conditions differ. One run each is a single sample, and the statement says
that differences under about 10% are within run-to-run noise.

## Limits

- Load comes from one worker; there is no distributed load generation.
- Worker-host results describe the worker (container overlays and caches affect storage numbers).
- Benchmarks are API-only; the console has no page for them yet.

Tests: `pkg/provider/bench/bench_test.go`, `internal/benchmark/compare_test.go`,
`internal/api/benchmark_e2e_test.go#TestBenchmarks`, and live provider tests in
`providers/{kafka,k6,ssh}/bench_test.go`.
