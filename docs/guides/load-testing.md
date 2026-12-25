# Load testing (k6)

Two ways in, both tested against real k6 0.54 runs (`internal/api/loadtest_e2e_test.go#TestLoadTests`).

## Load tests as changes (CAP-INT-097)

A `k6` connection names one HTTP service and the ceilings an operator accepts for it:

```json
{"provider": "k6", "config": {"base_url": "https://shop-api.staging.internal", "max_rps": 50, "max_duration_s": 300}}
```

The optional secret is a bearer token sent to the service. A load test is the change
`k6.load_test` with `path`, `rate` (requests per second), `duration_s`, `expected_status`,
`p95_ms` and `max_error_rate`:

- **The plan is exact:** it states the URL, the rate, the duration and the total number of
  requests. Rates or durations above the connection's ceilings (hard caps 2000/s, one hour) are
  refused before anything runs, and the usual policy and approvals apply (production needs approval).
- **No user JavaScript.** The worker runs k6 with a fixed script AETHERION ships; the test's
  values reach it through the environment. Only GET and HEAD are allowed, so a load test never
  writes to the service. k6 runs with a minimal environment and a scratch directory that is removed.
- **Thresholds decide.** p95 latency, failed-request rate and the expected-status check are k6
  thresholds. A crossed threshold fails the change with the measured values; a pass records them.
- **Verification** checks the service still answers with the expected status after the test.

Load is generated from a single worker; distributed or cloud execution is not supported.

## Results from your own pipelines (CAP-CQS-016)

Run k6 however you like and upload its summary:

```bash
k6 run --summary-export summary.json loadtest.js
curl -X POST "$AETH_URL/api/v1/orgs/acme/quality/load-tests?repo=$REPO&commit=$SHA&name=checkout" \
     -H "Authorization: Bearer $AETH_TOKEN" --data-binary @summary.json
```

Each result stores requests, rate, p95/p99/average latency, error rate, which thresholds were
crossed, and the p95 change against the previous run of the same test in the same repository.
The raw summary is kept as evidence. The organization's quality gate can require a passing load
test for the commit (`require_load_test`) and cap the p95 regression (`max_p95_regression_pct`);
deployments that check the quality gate are blocked accordingly.

## CPU profiles from Linux perf (CAP-INT-076)

Upload a CPU profile for a commit; AETHERION keeps the hottest functions and the heaviest
stacks, and compares the profile with the previous one of the same name from another commit.

```sh
perf record -F 999 -g -- ./solver --bench
perf script > solver.perf.txt
curl -X POST --data-binary @solver.perf.txt -H "Authorization: Bearer $TOKEN" \
  "$AETHER/api/v1/orgs/acme/quality/profiles?repo=$REPO&commit=$SHA&name=solver"
```

* Formats: `perf-script` (the default; `perf script` text with or without call graphs) and
  `folded` (`a;b;c 42` lines from stackcollapse tools). pprof is not read.
* The result lists up to 50 functions by self samples with self and total shares, the up to
  2000 heaviest stacks (root first, the command name first for perf), and `changes`: the
  functions whose self share moved by at least 5 percentage points against the baseline.
* `GET /quality/profiles/{id}` returns the stacks for a flame graph; the raw upload is kept
  as evidence.
* Symbols are what `perf script` printed: build with frame pointers (or use `--call-graph
  dwarf`) and keep symbols, or stacks will be shallow and show `[unknown]`.

Tested with real `perf` 6.8 output (`pkg/profile` `TestPerfScript` on a recorded fixture and
`TestLivePerf`, which records a fresh profile in the `scripts/test-targets.sh perf`
container) and end to end in `TestCPUProfiles`.
