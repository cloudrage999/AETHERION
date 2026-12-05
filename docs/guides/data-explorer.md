# Data explorer

The data explorer browses and queries databases behind existing connections (PostgreSQL today;
any provider that implements `provider.DataExplorer`). User SQL never runs in the control plane:
each statement becomes a `data.query` job that the worker runs against the target.

## Profiles

A profile wraps a connection with limits: `max_rows` (≤ 10 000), `timeout_seconds` (≤ 300),
an optional database, and `allow_write` (off by default). The connection's secret stays a
reference; the worker gets it from the credential broker for every job.

```
aeth data profile add warehouse CONNECTION_ID --max-rows 500 --timeout 20
aeth data schema warehouse --refresh
aeth data health warehouse --refresh
```

## How a statement is handled

1. **Classified in the control plane** (`internal/dataexp/sqlguard.go`): comments and literals are
   stripped, more than one statement is rejected, and transaction or session control (`BEGIN`,
   `COMMIT`, `SET`, `COPY`, cursors, `LOCK`...) is always refused. The statement is `read`,
   `write` or `ddl`. Calls to administrative functions (`pg_terminate_backend`, `pg_read_file`...)
   count as writes. `DROP`, `TRUNCATE`, `DELETE`/`UPDATE` without `WHERE`, `ALTER ... DROP` and
   `MERGE ... DELETE` are **destructive**.
2. **Reads and plain EXPLAINs** are queued at once. The worker runs them in a `READ ONLY`
   transaction that is rolled back, with `statement_timeout` and `lock_timeout` set. It uses the
   extended protocol, so one call can carry only one statement.
3. **Writes and DDL** need `data:write`, a profile with `allow_write`, and a reason. They wait in
   `pending_approval` until someone **other than the requester** with `data:approve` approves.
   Destructive statements also need `confirm_destructive=true` (HTTP 428 otherwise). Approved
   writes run once and are never retried.

## Masking and classification

A schema snapshot classifies columns by name (email, phone, government id, financial,
credential, address, person name, date of birth, network, health). Manual classifications win,
and class `none` clears an automatic one. Before results leave the worker, values of classified
columns are masked (`••••` plus the last two characters). When a statement references a table
that has classified columns, computed columns (`email || ''`, `upper(email)`) are masked too.

Holders of `data:unmask` (admins and owners) see values in clear. Their results are recorded as
unmasked, and other people get `result_withheld` instead of the rows.

Limits: masking follows result columns back to their source table column. A view is matched on
its own column names, so classify view columns too, or give unmask-free users access only
through tables.

## History, explain, export and import

- `aeth data history --mine`, `aeth data show ID`: every statement, who ran or approved it, and
  its outcome. The audit log records the SQL's SHA-256, never its text or results.
- `--explain` returns the JSON plan. `--analyze` is only for reads, because it executes the statement.
- `aeth data export ID -o out.csv`: masked values stay masked, and cells that start like a
  spreadsheet formula are prefixed with `'`.
- `aeth data import warehouse shop.customers rows.csv --reason "backfill"`: the CSV (header =
  columns, up to 150 KiB) becomes one `INSERT` with escaped literals that goes through write approval.

## Permissions

| permission | roles |
|---|---|
| `data:read` | every role (browse profiles, schema, health and history) |
| `data:query` | developer, operator, approver, admin |
| `data:write` | developer, operator, admin |
| `data:approve` | approver, admin |
| `data:manage` | operator, admin (profiles, classifications) |
| `data:unmask` | admin, owner |
