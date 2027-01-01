# Incidents and reliability

AETHERION's operations module covers the path from a signal to a closed, evidenced incident.
Everything is computed from recorded facts. Correlations carry a confidence and their evidence,
and are never presented as a root cause. Paging is delivered as in-product notifications; no
external pager is called.

In the console, **Incidents & Reliability** shows what is happening, and **On-call & Runbooks**
sets up who is paged: schedules, escalation, alert rules, runbooks and follow-up tasks. A
runbook is started from an open incident and its steps are ticked off there.

## Services and the dependency map (CAP-OBS-003)

An operated service (`POST /ops/services`) has a tier, a team, an owner, an optional inventory
entity, an escalation policy and an optional SLA target. The map (`GET /ops/service-map`) joins:

- **declared** edges that owners record (`POST /ops/services/{id}/dependencies`). Cycles are
  rejected.
- **graph** edges, derived when one service's entity reaches another's through inventory
  `depends_on` relationships. Confidence is the product along the best path, up to depth 6.

## Health (CAP-OBS-001)

`GET /ops/health` rates each service from what was recorded:

- **down**: an open outage incident that is not yet mitigated.
- **degraded**: any other open incident, a firing critical or high alert, or an SLO in fast
  burn or with its budget exhausted.
- **unknown**: no SLO data, alerts or incidents have ever been recorded. A service with no
  telemetry is never reported as healthy.

## Alerts: ingestion, deduplication and routing (CAP-OBS-006/011)

You can send alerts three ways:

- `POST /alerts` with `{"alerts":[...]}`.
- Point Prometheus Alertmanager's webhook at `POST /alerts/alertmanager`.
- Let AETHERION raise them itself. Failed backups, restore tests, discoveries, changes and
  migration runs open alerts, and the matching success resolves them.

A repeat of an open alert, matched by fingerprint, only raises its count. Rules are evaluated
in priority order, and the first match wins. A rule can:

- assign a service and an escalation policy.
- open an incident. A new alert from the same rule and service joins the open incident instead.
- create a follow-up task.
- start a runbook.
- suppress the alert.

## Incidents, on-call and escalation (CAP-OBS-007/008)

When an incident opens, level 1 of its escalation policy is paged. The policy is the incident's
own, else its service's; with no policy, the service owner is paged.

- Schedule targets resolve to whoever is on call at that moment. Rotations hand off every N hours
  from an anchor, and overrides layer on top.
- If nobody acknowledges before the level's delay, the ticker (`AETHER_OPS_TICK_SECONDS`) pages
  the next level. The policy repeats as configured, and the timeline records when escalation is
  exhausted.
- Acknowledging stops escalation and makes the acknowledger the commander.

Every page, status change, note, runbook step and action is written to the immutable timeline.

## Change correlation (CAP-OBS-009/013)

`GET /incidents/{id}/correlation` looks back 24 hours by default and ranks:

- changes to the service's entity or to anything it depends on.
- changes on the same connection, with a low confidence.
- incidents and alerts on upstream services.

Each hypothesis lists its evidence and the evidence against it. Unknowns are listed explicitly,
for example a service not linked to an entity, or changes in the window with no known link.

## Runbooks (CAP-OBS-012)

Runbooks are versioned by content. Saving changed steps creates the next version, and saving
identical content returns the current one. An execution keeps the version it started with.
Skipping a step requires a reason.

## Postmortems and actions (CAP-OBS-010)

- A postmortem can start once the incident is mitigated. It is seeded with the key timeline
  entries and a factual impact statement.
- It moves draft → in review → published. The author cannot publish it; another person must.
- Published postmortems are immutable.
- Actions are tracked tasks with an owner and a due date; `GET /ops-tasks?overdue=true` lists the
  overdue ones.
- Sev1 and sev2 incidents cannot close without a published postmortem.

## Evidence on close (CAP-OBS-014)

Closing a resolved incident stores a hashed `incident_record` evidence bundle with these items:

- incident
- timeline
- alerts
- actions
- runbook executions
- postmortem
- correlation

## SLOs and SLAs (CAP-OBS-004/005)

**SLOs** take per-minute good/total samples at `POST /slos/{id}/samples`. A minute's value is
replaced on retry.

- Attainment and error budget are computed over the rolling window.
- Burn-rate alerts use the multiwindow method. A fast burn (1h and 5m at 14.4x, or budget
  exhausted) raises a critical alert. A slow burn (6h and 30m at 6x) raises a warning.
- Burn alerts go through the normal routing rules.

**SLA** attainment (`GET /ops/services/{id}/sla`) is computed per UTC calendar month:

- Only outage incidents count as downtime, from start to mitigation (else resolution).
- Overlapping incidents are counted once.
- The current month is reported as partial.
