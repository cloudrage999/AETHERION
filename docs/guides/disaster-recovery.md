# Disaster recovery plans and drills

A **DR plan** says which backup policies together make a recoverable system and what
recovery targets it must meet:

- **RPO** (recovery point objective): the largest acceptable data loss, in minutes.
- **RTO** (recovery time objective): the longest acceptable restore time, in minutes.
- **Drill interval**: how often a passing drill is expected (default 90 days).
- An optional **recovery runbook** (see [incidents and reliability](incidents-and-reliability.md)).

```sh
aeth dr create shop --policies <policy-id> --rpo 60 --rto 30 --runbook <runbook-id> --every 30
aeth dr drill <plan-id> --wait
aeth dr plans
```

## What a drill does

For every policy in the plan, the drill takes the newest backup that is `completed` or
`verified` and starts an isolated restore test into scratch schemas. This is the same path
as the automated restore test, so **nothing is ever restored over live data**. The worker
drops the scratch schemas afterwards.

For each policy the drill records:

| Measure | How it is measured |
|---|---|
| Recovery point achieved | Age of the restored backup when the drill started |
| Recovery time achieved | Duration of the restore run |
| Integrity | Restored row counts and checksums compared with the backup manifest |

A drill **passes** only when every restore succeeded and matched the manifest, and both
targets were met for every policy. A policy without a restorable backup, a mismatch, a
failed restore or a missed target fails the drill. Nothing is rounded up to success.

## Evidence and alerts

- Each finished drill stores a hashed `dr_drill` evidence bundle. It holds the plan, the
  per-policy results, the outcome and the exact runbook version the drill exercised.
- Drill start and outcome are written to the audit chain.
- A failed drill raises a `high` alert with fingerprint `dr:<plan>`. The next passing drill
  resolves it.
- The scheduler raises a `warning` alert (`dr-overdue:<plan>`) when there has been no passing
  drill within the plan's interval.

## Limits

- A drill measures restore into the same datastore connection. It does not perform a
  cross-region or cross-provider failover. Recovery time on a different target can differ.
- RTO covers data restore only, not application repointing. Use the runbook steps to time
  and record those.

API: `GET/POST /orgs/{org}/dr/plans`, `GET /orgs/{org}/dr/plans/{id}`,
`POST /orgs/{org}/dr/plans/{id}/drills`, `GET /orgs/{org}/dr/drills/{id}`.
Permissions: `backup:read` to view, `backup:write` to create plans and run drills.
