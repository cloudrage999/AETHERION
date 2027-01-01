# Coexistence: source and target in parallel

During a database migration the old and the new database can run side by side: the target
follows the source by replication while applications still use the source, so the move can be
watched for as long as needed, cut over late, or abandoned (CAP-MIG-018). For PostgreSQL this is
logical replication.

```
POST /api/v1/orgs/{org}/coexistence
GET  /api/v1/orgs/{org}/coexistence
GET  /api/v1/orgs/{org}/coexistence/{id}
POST /api/v1/orgs/{org}/coexistence/{id}/assess     re-run the safety assessment
POST /api/v1/orgs/{org}/coexistence/{id}/start
POST /api/v1/orgs/{org}/coexistence/{id}/refresh    read lag, per-table state and row counts
POST /api/v1/orgs/{org}/coexistence/{id}/cutover    {"note": "..."}  (migration:approve, not the requester)
POST /api/v1/orgs/{org}/coexistence/{id}/rollback   {"note": "..."}
```

```json
{
  "name": "accounts-move",
  "source_connection_id": "<postgresql>",
  "target_connection_id": "<postgresql>",
  "source_database": "shop", "target_database": "shop",
  "tables": ["public.accounts", "public.audit"],
  "source_address": "10.0.4.12:5432",
  "start": true
}
```

`source_address` is the source as the target server reaches it, when that differs from the
address AETHERION uses. With `start`, replication starts as soon as the assessment is safe.

## Only where technically safe

The assessment runs on a worker against both servers and lists **blockers** (coexistence does
not start) and **warnings**:

| Blocker | Why |
|---|---|
| source `wal_level` is not `logical`, PostgreSQL older than 10, no free replication slot | logical replication is not possible |
| a table has no primary key and no replica identity | its updates and deletes could not be replicated |
| a table or column is missing on the target, or a column type differs | logical replication does not copy DDL |
| a target table already has rows | the initial copy would duplicate them |
| the source role cannot create a replication role, or the target role cannot create a subscription | privileges |

Warnings cover replica identity full (slower), sequences (carried over at cutover, not
continuously), DDL (apply schema changes to the target first) and writes to the target (it must
not be written while it follows).

## What it creates

On the source: a role `aeth_repl_<id>` with `REPLICATION` and `SELECT` on the tables, whose
password is generated on the worker and never returned to AETHERION, and a publication
`aeth_coexist_<id>`. On the target: a subscription of the same name with the initial copy. The
password is only stored in the target's subscription (visible to its superusers).

## Watching

`refresh` reads the slot's confirmed position against the source's current WAL position (lag in
bytes), each table's state (initializing, copying, synchronized, ready) and row counts on both
sides. `in_sync` means every table is ready, row counts match and the slot reports a position.

## Cutover and rollback

A change freeze of production, or the time outside its maintenance windows, holds the cutover for an
admin or owner.

The cutover is decided by someone with `migration:approve` other than the requester, with a
note, and only from an in-sync status. The worker then reads the source's current position,
waits up to 60 seconds for the target to confirm it, compares row counts again (refusing if
they differ, for example because writes still reach the source), carries every sequence the
tables own over to the target, and removes the subscription, the slot, the publication and the
role. Stop writes on the source first; a failed cutover leaves replication running.

Rollback removes the same objects without touching sequences. The source is never changed
beyond the objects coexistence created. Both end with an evidence bundle (assessment and final
status).

## Limits

- PostgreSQL to PostgreSQL only. Other engines report that they cannot keep databases in step.
- Writes are not stopped by AETHERION; the cutover detects writes still arriving and refuses.
- Row counts are a parity check, not a checksum of every row (use a migration run's validation
  for that).
- `TRUNCATE` is replicated; DDL, large objects and sequences (except at cutover) are not.

Evidence: `providers/postgres/coexist_test.go` (`TestLiveCoexistence`) and
`internal/api/coexist_e2e_test.go` (`TestCoexistence`), PostgreSQL 17 to PostgreSQL 17.
