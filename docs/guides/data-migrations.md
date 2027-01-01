# Data migrations (PostgreSQL to PostgreSQL, MySQL to PostgreSQL)

AETHERION moves table data between two PostgreSQL schemas, on the same server or on different
servers. The control plane plans and decides. Workers read, transform, write and checksum one key
range at a time. The source is only ever read.

## Lifecycle

1. **Create.** Pick the source and target connections and schemas, a consistency mode, the
   rows per chunk, the maximum parallelism and an optional rows-per-second limit.
2. **Assess** (CAP-MIG-001, CAP-DAT-007). Workers snapshot both schemas, with exact row
   counts, columns, keys, foreign keys, indexes, checks and triggers. The assessment reports:
   - type compatibility per column: same, widening, narrowing or incompatible;
   - blockers, such as a target `NOT NULL` column with no source and no default;
   - a schema comparison;
   - dependency levels, so parents are loaded before children.
3. **Map** (CAP-MIG-002). A mapping is versioned and identified by a digest. Each mapping names
   tables, an integer key and columns. Each column can have a transform: `identity`, `lower`,
   `upper`, `trim`, `null_if_empty`, `hash`, `cast:<type>`, `constant:<value>` or
   `coalesce:<value>`. Every mapping is checked against the assessment. Someone other than the
   author must approve it.
4. **Plan waves** (CAP-MIG-003). Each wave lists its tables and can set an owner, a time window
   and acceptance criteria (maximum rejected records and maximum duration). A table belongs to
   one wave. A table whose parents are in a later wave gets a warning.
5. **Dry run** (CAP-MIG-004). A sample of every table is copied into the real target tables
   inside a transaction that is then rolled back. You see the rows that would be rejected, and
   nothing is written.
6. **Copy** (CAP-MIG-005..010):
   - Each table is split into deterministic key ranges. The first and last ranges are open, so
     together they cover every key.
   - Each chunk deletes and rewrites its target range in one transaction. Re-running a chunk is
     therefore idempotent, and a crashed worker's chunk is simply reclaimed and run again.
   - Rows the target refuses are isolated one by one and kept in a dead-letter store with the
     database's reason. Once the cause is fixed, re-drive the wave.
   - The checksum of the accepted rows must equal the checksum of the target range read back.
     If it doesn't, the chunk fails.
   - Transient failures retry with exponential backoff and jitter, within an attempt budget.
   - Parallelism adapts: chunks slower than twice the target lower it, and fast chunks raise it
     up to the maximum. A rows-per-second limit throttles each chunk.
   - Runs can be paused and resumed. Completed chunks are never redone.
7. **Validate** (CAP-MIG-012). Validation compares:
   - row counts, adjusted for known rejects;
   - `sum`, `min` and `max` of every numeric column that is copied unchanged;
   - a random sample of rows, transformed on the source side and compared with the target.

   In offline mode it also checks that the source still has exactly the rows the run copied,
   and reports any difference as drift. The wave is accepted only if it meets its acceptance
   criteria. Evidence records the validation, the chunk ledger and the mapping (CAP-MIG-017).
8. **Cut over** (CAP-MIG-014). Cutover needs every wave accepted. It runs a final validation
   of every table and opens an approval. The requester can't approve their own request, and
   approval is refused while the final validation is failing, or when it finished more than an
   hour ago: it says nothing about rows written since. Reject the request then and ask again,
   which compares the tables again. Approving it saves a
   migration-report evidence bundle.
   Before that, a **readiness report** says what to know: whether the source schema has a good backup
   of the last 24 hours, whether a backup policy covers the target, which systems outside the schema depend on
   the source and on the target according to the resource graph, what in AETHERION still points at the
   source, and whether a change freeze or maintenance window holds the environment. Without a recent
   backup, the request needs a reason. During a freeze or outside the windows, the decision needs an admin or owner
   who says why it cannot wait. The report is read again at the decision and kept in the evidence bundle.
   What the graph does not know is reported as unknown, not as unaffected.
9. **Decommission** (CAP-MIG-016). Retiring the source is a separate approval after cutover.
   AETHERION never drops the source itself. Drop it through a change request, which goes
   through the change pipeline's own policy and approvals.
10. **Roll back** (CAP-MIG-015). The rollback plan says honestly what can be undone:
    - **full**: before cutover, if the target tables were empty;
    - **partial**: rows that were already in the target are replaced by the copy, and writes
      made after cutover aren't copied back, so you must acknowledge the caveats;
    - **none**: after decommissioning.

## Version upgrades and target provisioning (CAP-MIG-021)

A migration whose target runs a newer PostgreSQL major version is a logical upgrade. The
source is read only, so the old server keeps running until cutover.

- **Assessment** adds an `upgrade` section: both server versions, the direction (`same`,
  `upgrade`, `downgrade`), and what changes between them. A downgrade is a blocker. So are
  extensions that the target server cannot install, columns of types removed in between (for
  example `abstime` before 12), extensions removed in between (for example `adminpack` in 17),
  and a target encoding that cannot hold the source's characters. A different default
  collation or locale provider is a warning, because text may sort differently.
- **`POST .../migrations/{id}/provision-target`** creates the target schema and every source
  table that is missing there, in one transaction on the target: columns with their types,
  NOT NULL and defaults, primary keys, CHECK constraints, then foreign keys and indexes
  (expression and unique indexes included). Serial and identity columns become `BY DEFAULT`
  identity columns so the copied keys are kept; the result notes that their sequences must
  be advanced past the copied keys before new rows are written. Tables that already exist
  are reported as skipped and never altered, nothing is dropped, and provisioning is refused
  once data has been copied. Pass `{"tables": [...]}` to limit it to some tables.
- When provisioning finishes, the migration is assessed again; a clean assessment produces
  the default mapping, which a second person approves as usual. Waves, copy runs, validation
  and cutover are unchanged.

Tested from PostgreSQL 16 to a real PostgreSQL 17 server (`scripts/test-targets.sh pg17`,
`internal/api/dbupgrade_e2e_test.go`): the data is compared row for row by digest, and the
target's check constraint, foreign key and unique expression index are exercised.

## MySQL to PostgreSQL (CAP-MIG-020)

A `mysql` connection can be the source of a migration into a `postgresql` connection. The
source schema is the MySQL database name. Everything above applies: assessment, provisioning,
reviewed mapping, waves, dry runs, dead letters, validation, cutover and rollback.

- **Assessment** reads `information_schema` and reports MySQL columns with PostgreSQL types.
  The upgrade section says `direction: heterogeneous`. Every translation that changes meaning
  is listed as a warning:

  | MySQL | PostgreSQL |
  |---|---|
  | `tinyint(1)` | `boolean` |
  | other `tinyint`, `smallint`, `mediumint`, `int`, `bigint` | `smallint`, `integer`, `bigint` (unsigned widens; `bigint unsigned` becomes `numeric(20,0)`) |
  | `decimal(p,s)` / `float` / `double` | `numeric(p,s)` / `real` / `double precision` |
  | `char(n)`, `varchar(n)` / `*text` | `character varying(n)` / `text` |
  | `enum`, `set` | `text` (allowed values are not enforced) |
  | `json` | `jsonb` |
  | `date`, `datetime`, `timestamp`, `time`, `year` | `date`, `timestamp`, `timestamptz` (read in UTC), `time`, `smallint` |
  | binary, blob and `bit` types | `bytea` |
  | `AUTO_INCREMENT` | `GENERATED BY DEFAULT AS IDENTITY` |

  Views, triggers and stored routines are reported as not migrated. Check constraints,
  expression defaults, and expression and prefix indexes are listed as not translated.
- **Provisioning** creates the tables with those types, primary keys, foreign keys, unique and
  plain indexes, and literal or `CURRENT_TIMESTAMP` defaults.
- **Copy**: a worker reads each key range from MySQL in a read-only repeatable-read
  transaction and renders it as COPY text. The PostgreSQL side loads it into a temporary table
  with the translated types, applies the mapping's transforms there, and writes and
  checksums the range exactly as for PostgreSQL sources. A value PostgreSQL cannot hold (a
  `0000-00-00` date, for example) dead-letters only its row, with the reason.
- **Validation** re-reads each table in full from MySQL, stages it on the target and runs the
  same counts, numeric aggregates and sampled row comparison.

MySQL cannot be a migration target, and no other engine is supported yet.

## Consistency modes (CAP-MIG-013)

| Mode | Support | Guarantee |
|---|---|---|
| `offline` | supported | Writes to the source stop during the run, and you confirm that when you start each copy. Validation detects drift. |
| `snapshot` | not supported | One snapshot across parallel, resumable chunks needs a long-lived exported snapshot. |
| `full_load_cdc` | not supported | Needs logical decoding. |
| `replication` | not supported in runs | Runs do not replicate. For PostgreSQL, use [coexistence](coexistence.md) (logical replication, cutover and rollback). |
| `dual_write` | not supported | Coordinated by the application. |

## Limitations

- The target must use the PostgreSQL provider. The source is PostgreSQL or MySQL. Oracle,
  SQL Server and MongoDB sources are not implemented.
- Validation of a MySQL source reads the whole table once per validation run.
- Only tables are migrated. Views, functions, triggers, sequences' current values and grants are
  not. Create the target schema first, for example with `postgres.create_schema` and DDL
  changes.
- A table without a single-column integer key is copied as one unchunked range, ordered by row
  text.
- Encryption in transit follows each connection's `sslmode`.

## CLI

```
aeth migrations create crm-move --from SRC_CONN:app --to DST_CONN:crm --chunk 10000 --parallel 4
aeth migrations assess ID
aeth migrations map ID mapping.json && aeth migrations approve-mapping ID 1   # second person
aeth migrations wave ID parents --tables customers,tags
aeth migrations run ID WAVE --dry-run --sample 100
aeth migrations run ID WAVE --confirm-quiesced
aeth migrations status ID RUN && aeth migrations rejects ID && aeth migrations redrive ID WAVE
aeth migrations readiness ID
aeth migrations cutover ID go live && aeth migrations decide ID APPROVAL approve       # second person
aeth migrations report ID
```
