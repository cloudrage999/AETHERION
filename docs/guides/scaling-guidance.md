# Scaling and optimization guidance

`GET /api/v1/orgs/{org}/ops/services/{id}/scaling-guidance` returns advice for a running
service, built from what the platform already measures. It is rule-based (no AI), changes
nothing, and every recommendation carries the numbers it rests on (`basis`).

## Inputs

- **Traffic**: the service's SLO with the most events in the last 14 days. From its per-minute
  good/total samples: events last week and the week before, growth, the busiest minute, and
  the average over minutes that have samples.
- **Error budgets**: the state of every SLO of the service.
- **Incidents** opened for the service in the last 30 days, and how many were sev1 or sev2.
- **The product idea**, when the service came from one: the expected users and the accepted
  architecture ([idea to architecture](idea-to-architecture.md)).

## Rules

| Key | Severity | When |
|---|---|---|
| `traffic-growth` | act if traffic doubles within 4 weeks at the current rate, else advise | last week ≥ 1.2x the week before. Suggests a load test at 2x the current peak. |
| `spiky-traffic` | advise | busiest minute ≥ 5x the average minute and ≥ 100 events |
| `traffic-drop` | info | last week ≤ 0.5x a previous week of at least 10,000 events |
| `error-budget-<slo>` | act when exhausted or fast burning; advise when burning | SLO state |
| `incidents` | act with 2+ sev1/sev2, else advise | 3+ incidents or any sev1/sev2 in 30 days |
| `architecture-fit` | act | a single-node product expecting 10k+ users |
| `architecture-fit` | advise | a modular monolith expecting over a million users |
| `no-sli` | info | no SLO samples in 14 days |

Recommendations are ordered act, advise, info.

## Limits

Only SLO event counts are used as traffic. Latency, CPU and memory metrics from Prometheus are
not read yet, so the guidance cannot say which resource saturates first. Costs are not
considered.

## Tested

`internal/api/product_e2e_test.go#TestIdeaToArchitecture`: guidance with no samples, then
with two weeks of samples where traffic tripled, a spike and a sev2 incident.
