# Model evaluation and AI observability

AI stays optional. These features only call a model when someone starts an evaluation, and
only through the [AI gateway](ai-gateway.md), so routing, redaction, classification limits,
rate limits, budgets and fallbacks apply to evaluation requests exactly as to any other, and
each one appears in the request trace.

## Evaluation suites (CAP-AIC-007)

A suite is a named list of up to 200 cases. Each case has a prompt (and optional system
message) and an expectation:

| `expect.type` | Passes when |
|---|---|
| `exact` | the trimmed output equals `value` |
| `contains` / `not_contains` | the output contains / does not contain `value` (case-insensitive) |
| `regex` | the trimmed output matches `value` (validated when the suite is created) |
| `json_field` | the outermost JSON object in the output (prose and code fences allowed) has `field` equal to `value` |

```http
POST /api/v1/orgs/{org}/ai/eval-suites
{"name": "triage", "classification": "internal", "cases": [
  {"id": "risk", "prompt": "Classify the risk of dropping table orders. Answer JSON {\"risk\": ...}", "expect": {"type": "json_field", "field": "risk", "value": "high"}}]}
```

## Runs

`POST /ai/evals` with `{"suite": "triage", "models": ["fast", "smart"], "baseline": "<run id>"}`
runs every case against up to four gateway aliases at temperature 0. The run reports, per
model: cases, passes, pass rate, errors, latency p50/p95, tokens and cost, and the model
versions that answered. With a `baseline` (a completed run of the same suite), a model
**regresses** when its pass rate drops or a case that passed before now fails; those cases
are listed. Outputs are not stored unless `store_outputs` is set (then the first 2 KiB),
matching the gateway's rule that request content is not kept. A run stops if the gateway
refuses with a quota or halt decision.

Starting a run needs `ai:manage` and `ai:use`; the requests are made as the person who
started it, against their budget.

## Monitoring (CAP-AIC-008)

`GET /ai/monitoring?since_hours=24&max_error_rate=0.05&max_p95_ms=10000&min_pass_rate=0.9`
reads the gateway's request traces and returns, per alias: requests, succeeded, failed and
refused counts, error rate, latency p50/p95/p99, tokens, cost, the share of requests that
needed a fallback, the share with prompt-injection findings, redaction counts, an hourly
series, and the latest completed evaluation's pass rate. A model is `degraded` when a
threshold is crossed (the reasons are listed), `idle` when it served nothing in the window.

## Limits

* Scoring is deterministic (string, regex and JSON checks). There is no model-graded scoring
  and no statistical significance test between runs.
* The tests use local servers that speak the OpenAI and Anthropic wire formats with fixed
  answers, so the expected scores are known; no hosted or local model was evaluated.
* Monitoring is a report on demand; it does not page anyone. Feed it to an alerting rule if
  you need notifications.
