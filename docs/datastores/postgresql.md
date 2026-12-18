# PostgreSQL: backup and restore coverage

This page documents what AETHERION's PostgreSQL backups cover and what they don't (CAP-BDR-016).
The same information is served at runtime by `GET /api/v1/orgs/{org}/backup-coverage`, from the
provider's declared `backup` capability.

## Method

| Property | Value |
|---|---|
| Method | Logical. Schema DDL plus canonical `COPY` data for each table. |
| Consistency | **Application consistent.** All selected schemas are read in one `REPEATABLE READ READ ONLY` transaction, so the backup reflects a single snapshot. |
| Scope | One or more schemas of the connection's database. |
| Artifact | A versioned `tar.gz`: `ddl/*.pre.json`, `data/<schema>/<table>.copy`, `ddl/*.post.json`, `ddl/*.fk.json` and `manifest.json` (format version 1). |
| Encryption | The control plane encrypts with AES-256-GCM in 1 MiB chunks, using a per-tenant key derived from the platform master key. The nonce is a per-file prefix plus a counter. The additional data binds the backup id and the final-chunk flag, so reordering, truncation and splicing are all detected. Workers never store artifacts. |
| Tested versions | PostgreSQL 16 |

## What the manifest records (CAP-BDR-009)

- The format version, engine, server version, database and snapshot time.
- The consistency label, with a note explaining it.
- For every table: the row count, the column list and a SHA-256 of its data. The data is exported in a canonical text form, ordered by `r::text COLLATE "C"`, so the same data always gives the same checksum.
- Object counts: enums, sequences (with their current values), tables, constraints, indexes and views.
- Dependencies: the extensions in use, external schemas that are referenced, and the minimum server version.
- Limitations (listed below).

## Verification (CAP-BDR-010/011)

A backup has status `completed` once its artifact is stored. It becomes `verified` only after an
isolated restore test succeeds:

1. The worker restores the backup into fresh `aeth_rt_*` scratch schemas in a single transaction.
2. It reads back every table's row count and canonical checksum.
3. It always drops the scratch schemas afterwards, including after a failure.
4. The control plane compares the result with the manifest. A missing table, an unexpected table, or a row count or checksum that differs makes the status `verification_failed`. That sends a notification to the policy owner and the org admins, and saves an evidence bundle.

A real restore can only target schemas that don't exist yet, and it needs a reason. Restoring a
backup that isn't `verified` also needs `allow_unverified: true`.

## Failover (CAP-BDR-014)

`postgres.set_read_only` fences a primary and reports its final WAL position; `postgres.promote` promotes a
streaming standby only once it has replayed that position. Failover plans chain them with approvals,
manual steps and RTO/RPO measurement: see [failover](../guides/failover.md).

## Limitations

- Functions, procedures and triggers are not included. Recreate them from source control.
- Row-level security policies, grants, ownership and comments are not included.
- Extensions are listed as dependencies but a restore doesn't install them.
- Partitioned tables, materialized views, foreign tables, domains, composite types and table inheritance are refused, not half-copied.
- Cross-schema references keep the original schema name when a schema is restored under a new name.
- Large objects (`pg_largeobject`) are not included.
- Backups are full logical copies. Incremental, differential, PITR/WAL archiving, object lock and offsite replication are not implemented (CAP-BDR-002/003/004 remain planned).
- The measured RTO is the duration of the newest successful restore test. It doesn't include detection or decision time.
