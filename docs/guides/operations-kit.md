# Operations kit: observability and backups for a product

`POST /api/v1/orgs/{org}/ops/services/{id}/operations-kit` sets up what a product needs to be
operated (CAP-S2P-016). It creates only what is missing and reports each item as `exists`,
`created` (or `create` in a dry run) or `requested` (for change requests).

```json
{"slos": [{"name": "availability", "sli": "non-5xx share of API requests", "objective": 99.9}],
 "backup": {"connection_id": "…", "schemas": ["shop"], "interval_hours": 12, "retention_days": 7, "rto_minutes": 30},
 "dashboard": {"connection_id": "…"},
 "dry_run": false}
```

| Item | Made when missing |
|---|---|
| escalation policy `<service>-oncall` | pages the service owner (the service needs one), repeats twice; linked to the service |
| runbook `<service>-recovery` | generic recovery steps to replace with the service's own |
| alert rule `<service>-critical` | high-severity alerts open a sev2 incident with the runbook |
| SLOs | the ones asked for (default: availability 99.5%) |
| backup policy `<service>-db` | with `backup`: every backup is restore-verified |
| DR plan `<service>` | with `backup`: RPO defaults to the interval, RTO 60 minutes, drill every 30 days |
| Grafana dashboard `aeth-<service>` | with `dashboard`: a `grafana.upsert_dashboard` change request, so policy, approval and evidence apply |

Permissions: `ops:configure`, plus `backup:write` for `backup` and `change:create` for
`dashboard`. The kit grants nothing the caller could not do one item at a time.

The kit makes plans, not results: readiness needs a verified backup and a passed DR drill, so
run the backup policy and a drill afterwards. The dashboard holds the service's description and
SLO objectives; it does not invent metric queries for a service whose metrics it does not know.

Tested in `internal/api/opskit_e2e_test.go#TestOperationsKit` against real PostgreSQL and Grafana:
dry run, apply, the dashboard change approved by a second admin and read back from Grafana, a
real verified backup and DR drill after which readiness's operations and recovery checks pass,
and a second run that keeps everything.
