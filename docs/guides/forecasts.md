# Forecasts: capacity, cost and deployment risk

AETHERION forecasts from your own data: metric series pulled from a Prometheus-compatible
API or pushed by you, cost records you imported, and deployment outcomes it recorded.
Nothing here is AI. Each answer carries the model that produced it, a 90% range and the
limits of the method, and every forecast is scored later against what actually happened.

## Metric series

```sh
aeth metrics source add prod-prom https://prometheus.internal:9090 --token-ref vault:kv/prom#token
aeth metrics add disk-used-gb --unit GB --source SOURCE_ID --query 'sum(node_filesystem_size_bytes - node_filesystem_avail_bytes) / 1e9' --step 3600
aeth metrics pull SOURCE_ID            # also runs on the 15-minute scheduler; fetches only new points
aeth metrics push SERIES_ID samples.json
```

A PromQL query must return exactly one series; aggregate with `sum(...)` or `max(...)`.
VictoriaMetrics uses the same `query_range` API (kind `victoriametrics`). It has only been
tested against a Prometheus-compatible fake, not a real VictoriaMetrics.

## Capacity exhaustion (CAP-NEX-023, FIN-006, FIN-009)

```sh
aeth capacity add data-volume SERIES_ID 500 --threshold 85
aeth capacity
```

Two models are fitted, ordinary least squares and Holt's linear trend. The last 20% of the
history is held out and the model with the lower holdout error (MAPE) is used. The 90% range is
then checked against the history: the model is refitted on growing parts of it, and the range is
widened until it would have held what came next. Further out than the history can show, it grows
with the square root of time. Usage that drifts gets a wide range for that reason. The status is
`critical` under 7 days to the threshold, `warning` under 30, `exhausted` once crossed and
`insufficient_data` below 24 samples. Earliest and latest dates come from where the 90%
prediction range crosses the threshold.

## Rightsizing (CAP-FIN-007)

`aeth capacity rightsizing` lists items whose 30-day p95 utilization is below 40% and that
are not growing toward their threshold. The suggested limit keeps 30% headroom above p95,
below the threshold. When an item has a monthly cost, the saving is estimated pro rata.

## Regression detection (CAP-NEX-024)

`aeth metrics regression SERIES_ID --baseline-hours 168 --recent-hours 24` compares two
windows with Welch's t-test. A change counts as significant only when |t| > 3.3, which keeps
false alarms rare on noisy latency data.

## Cost growth (CAP-NEX-026)

`aeth forecast cost --months 3` sums daily actual costs of the last 120 days per currency,
fits the same models and returns monthly totals with a low and high bound.

## Deployment risk (CAP-NEX-025, XPR-003)

`aeth forecast risk SERVICE_ID --stage production` uses finished deployments of the last
180 days. Failure rates come with Wilson 90% intervals. The level is `high` when the lower
bound is at least 20%, `low` when the upper bound is at most 15%, otherwise `medium`, and
`unknown` below 10 deployments. The service is compared with the rest of the organization
only when the two intervals do not overlap; otherwise the answer says there is no meaningful
difference. Failed deployment ids are returned as evidence. Change size, flaky tests and
time of day are not weighed yet, and migration risk is not modelled.

## Backtesting and calibration (CAP-NEX-027)

Capacity checks record a 7-day forecast (one per item per day) and cost forecasts record each
month. The scheduler scores due forecasts against actual samples or costs: inside the range
or not, and the absolute percentage error. `aeth forecast calibration` shows coverage and
MAPE per kind and model; a well-calibrated 90% range holds about 90% of actuals. Forecasts
whose actuals never arrive are closed as unscorable after 3 days.

## How past forecasts turned out
The control plane makes a forecast for every tracked capacity item and for the organization's daily
cost once a day, whether or not anyone opens the page, and compares it with what was measured when
its date comes. Each capacity item and cost forecast then carries a `track_record` for the last 90
days: how many forecasts were checked, the average error, the share that fell inside the 90% range,
and the newest pair of predicted and measured values. It is absent until the first one is checked:
seven days for capacity, fourteen for cost. A forecast whose measurement never arrives is closed
after three days and is not counted.
