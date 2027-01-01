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

Masking follows the data, not only the name. For every statement the worker reads PostgreSQL's
dependency records and the plan of that statement, and also masks:

- columns of views and materialized views over a classified table, unless the plan traces the
  column to one table column that is not classified;
- the same column in partitions and parent tables;
- computed columns whenever the plan, a function written in SQL or a procedural language, or a
  function that runs SQL given as text may reach a classified table;
- value samples in `pg_stats`;
- the text of errors that can quote a value, such as a failed cast.

If that cannot be worked out, the column is masked. Limits: a person may still filter on a
masked column (`WHERE email = '...'`) and learn from the number of rows, or from a plan,
whether a guess is right. Do not give the data explorer to people who must not learn even that.

Tested: `providers/postgres/masking_scope_test.go`.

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

## Topics and queues (Kafka, Redpanda, RabbitMQ)

Broker connections (`kafka`, `rabbitmq`) can be browsed without a data profile (CAP-DAT-009/010).
Both calls queue a worker job and return a request to poll at
`GET /api/v1/orgs/{org}/messaging/requests/{id}`.

| Call | Permission | What the worker does |
|---|---|---|
| `POST /connections/{id}/messaging/overview` | `data:read` | Lists topics or queues with message counts, consumers, consumer-group lag per partition (Kafka) or ready and unacknowledged counts (RabbitMQ), and dead-letter routes. |
| `POST /connections/{id}/messaging/peek` | `data:query` | Reads up to 100 messages with payloads truncated to `max_payload_bytes` (default 4 KiB, at most 64 KiB). UTF-8 payloads come back as text, others as base64. |

How a peek reads, and what it changes:

- **Kafka and Redpanda:** a direct partition fetch. No consumer group joins and no offset is
  committed, so nothing on the broker changes. Without `offset` it reads the last `limit`
  messages of each partition (or of `partition`).
- **RabbitMQ:** the management API `get` with requeue. The messages go back to the queue but
  are marked redelivered, and if the queue has active consumers their order can change. The
  result's `method` says so.

Every peek is audited (`messaging.peek.requested`, with destination and limit, never payloads).
Its result is readable only with `data:query` and is cleared after 24 hours.

Dead-letter routes: RabbitMQ routes come from `x-dead-letter-exchange` and
`x-dead-letter-routing-key` (arguments or policy) resolved through direct and fanout bindings.
Kafka has no dead-letter concept, so a topic named `<topic>.dlq`, `-dlq`, `_dlq`, `.DLT` or
`-dlt` is treated as `<topic>`'s dead-letter topic, and the overview notes that this is inferred.

### Replay and redrive

Moving messages is a change, with a plan, policy, approval and verification:

- `kafka.replay` copies `[from_offset, to_offset)` of one partition (at most 10,000 messages)
  to `target_topic` with keys, values and headers, adding `aetherion-replay-of: topic/partition/offset`.
  The plan counts what is not yet in the target, so a retried replay does not duplicate, and
  verification finds every replayed offset in the target. If other producers wrote so much
  that the scan window no longer reaches the replayed messages, verification is inconclusive.
- `rabbitmq.redrive` moves up to `max_messages` ready messages from a queue to `target_queue`
  over AMQP (`amqp_url`, default port 5672 on the management host). Each message is published
  with a publisher confirm and only then acknowledged on the source: none is lost, and a crash
  between the two can deliver one twice. Verification reads the live source depth: empty is
  verified; messages left (because of `max_messages` or new dead letters) is inconclusive.

Tests: `providers/kafka/messaging_test.go` (Apache Kafka 3.9 and Redpanda),
`providers/rabbitmq/messaging_test.go` and `internal/api/messaging_e2e_test.go`.
