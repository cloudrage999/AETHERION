# Failover, failback and failover rehearsals

Capabilities: CAP-BDR-014 (failover and failback workflows) and CAP-NEX-030 (failover rehearsal
and RTO/RPO validation).

The **Failover** page writes plans, starts a rehearsal or a real failover after you type the
plan's name, takes the confirmation of manual steps and shows the measured times.

A **failover plan** lists ordered steps for two directions, `failover` and `failback`, with a
recovery time target (`rto_target_s`) and an optional recovery point target (`rpo_target_bytes`).

- An **automated step** names a connection, a provider operation and its parameters. Each one runs
  as an ordinary change request with origin `failover`: it is planned, checked by policy, held for
  approval when policy asks (promotion is critical risk, so a second admin or owner approves it),
  executed by a worker and verified independently. A run never bypasses any of this.
- A parameter can use a fact that an earlier step's **independent verification** observed, written
  `$step.fact`. For PostgreSQL, the fence step reports the fenced primary's final WAL position,
  so the promote step uses `"expect_lsn": "$fence.wal_lsn"`.
- A **manual step** has instructions only, for example re-seeding the former primary as a standby.
  The run waits (`waiting_confirmation`) until a person confirms that exact step by name.

A step that does not succeed stops the run with `failed`. A run is never rolled back
automatically, because undoing half a failover is itself a failover; the run's evidence lists
exactly which steps were applied. One run per plan can be in progress at a time. Runs are started
by a signed-in person (not an API token), who becomes the requester of every step change, so the
usual rule that a requester cannot approve their own change applies.

## PostgreSQL operations

| Operation | What it does | Verified by |
|---|---|---|
| `postgres.set_read_only` | `ALTER SYSTEM SET default_transaction_read_only`, reload, and (by default) end other client sessions so no write transaction stays open | a write probe on a new session; reports `wal_lsn`, the server's final flushed WAL position |
| `postgres.promote` | `pg_promote()` on a streaming standby, after it has replayed `expect_lsn` (waiting up to `wait_s`) | `pg_is_in_recovery()` is false and a write probe succeeds; reports `wal_lsn` and the new `timeline` |

Promotion refuses to lose data silently. Without `expect_lsn`, or when the standby has not replayed
it in time, planning fails with the number of bytes missing, unless the plan sets
`allow_data_loss: true`. The bytes still missing at promotion are recorded as the step's
`rpo_bytes`.

Both need a superuser login. A session that sets `default_transaction_read_only = off` itself can
still write until it ends; ending sessions when fencing closes that window. Unfencing a former
primary while another server is primary causes split brain: re-seed it as a standby first.

## Measuring RTO and RPO

When a run ends, AETHERION records:

- **RTO achieved**: from the start of the run until the step marked `restores_service` (or the last
  step) was verified. It includes time spent waiting for approvals and confirmations, because that
  is part of a real recovery.
- **RPO achieved**: the largest `rpo_bytes` any step measured. If no step measured it, the run says
  so and does not claim the RPO target was met.
- `targets_met` is true only when the run succeeded and every target was measured and met.

The result, each step (its change, resolved parameters, plan facts, verified facts, and who
confirmed manual steps) and the plan are saved as an evidence bundle of kind `failover_run`, or
`failover_rehearsal` when the run was started with `"rehearsal": true`. A rehearsal is a real
failover of the systems the plan names; point a rehearsal plan at a replica pair kept for that
purpose.

## Example

```json
{
  "name": "orders-db", "environment": "dr", "rto_target_s": 120, "rpo_target_bytes": 0,
  "failover": [
    {"name": "fence", "connection_id": "<primary>", "operation": "postgres.set_read_only", "params": {"read_only": true}},
    {"name": "promote", "connection_id": "<standby>", "operation": "postgres.promote",
     "params": {"expect_lsn": "$fence.wal_lsn", "wait_s": 30}, "restores_service": true}
  ],
  "failback": [
    {"name": "reseed", "manual": "Re-seed the former primary as a streaming standby of the new primary"},
    {"name": "fence", "connection_id": "<standby>", "operation": "postgres.set_read_only", "params": {"read_only": true}},
    {"name": "promote", "connection_id": "<primary>", "operation": "postgres.promote",
     "params": {"expect_lsn": "$fence.wal_lsn", "wait_s": 30}, "restores_service": true}
  ]
}
```

`POST /orgs/{org}/failover/plans/{id}/runs` with `{"direction": "failover", "rehearsal": true}`
starts a rehearsal; `POST /orgs/{org}/failover/runs/{id}/confirm` with `{"step": "reseed"}`
confirms a manual step; `POST /orgs/{org}/failover/runs/{id}/abort` with a reason stops a run.

## How it is tested

`TestLiveFailover` (providers/postgres) and `TestFailover` (internal/api) run against a real
PostgreSQL 17 primary and hot standby (`scripts/test-targets.sh pgrepl`). The end-to-end test:

1. A plan that promotes without the primary's position fails at planning; nothing is applied and
   the standby stays a standby.
2. A failover rehearsal fences A and promotes B with A's final WAL position: RPO 0 bytes, all 2,000
   rows present on B, writes on B succeed, and a write on the fenced A is refused.
3. A failback waits for the manual re-seed (A is rebuilt from B with `pg_basebackup`), then fences
   B and promotes A; a row written on B during the failover is present on A.

## Limitations

- Only PostgreSQL streaming replication has failover operations so far. Steps can use any
  provider operation, but other engines have no fence or promote operation yet.
- Re-seeding a former primary is a manual step; AETHERION does not run `pg_basebackup` or
  `pg_rewind` itself.
- Client traffic redirection (DNS, load balancer or connection-string changes) is not built in. Add
  those as further steps with the DNS or load balancer providers.
- Tested with PostgreSQL 17 only.
