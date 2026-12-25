# Data store and messaging providers

Each provider discovers its system and changes it only through a few narrow operations that
are planned from the live state, applied, and verified by reading the system again. Tests run
against real servers started by `scripts/test-targets.sh data` (CI job *live-targets*).

| Provider | Tested against | Discovery | Operations |
| --- | --- | --- | --- |
| `mysql` | MySQL 8.4 | server, databases (size, table count), tables and views (engine, row estimate), accounts (no credentials) | create database; drop database (refused while it holds tables unless `force`) |
| `mssql` | SQL Server 2022 (Linux) | server (version, edition), databases (state, recovery model, size), user tables with row counts, logins (no credentials), availability groups | create database with a recovery model; set recovery model (warns when leaving FULL breaks the log chain); drop database (refused while it holds tables or sessions unless `force`, which disconnects them) |
| `oracle` | Oracle Database 23ai Free | database (version, container), pluggable databases, tablespaces (status, size), schemas not maintained by Oracle (no credentials), tables with optimizer row estimates | create schema as a schema-only account (`NO AUTHENTICATION`, nobody can log in) with default tablespace and quota; set tablespace quota (warns when below current use); drop schema (refused while it owns objects unless `force`, which uses CASCADE; always refused with open sessions). Pure-Go driver, no Oracle client needed |
| `redis` | Valkey 8 | version, role, memory, persistence, replicas, evictions, keyspaces (key counts only) | `CONFIG SET` of allowlisted settings (`maxmemory`, `maxmemory-policy`, `timeout`, slowlog, keyspace events, `appendonly`), verified with `CONFIG GET` |
| `mongodb` | MongoDB 7 | server, replica set members, databases, collections (estimated counts, indexes) | create index (ascending/descending, unique), drop index (never `_id_`) |
| `kafka` | Apache Kafka 3.9 (KRaft), Redpanda | cluster, brokers, topics (partitions, replication, under-replicated and offline partitions), consumer groups with lag and the topics they consume | create topic, add partitions, set allowlisted topic configs, delete topic (refused while groups hold offsets unless `force`) |
| `rabbitmq` | RabbitMQ 3.13 | cluster, nodes (memory and disk alarms), vhosts, queues (depth, consumers), exchange-to-queue bindings | declare classic or quorum queue; delete queue (statistics in the plan, server-side `if-empty`/`if-unused` guard at delete) |
| `clickhouse` | ClickHouse 24.8 | server, databases, tables (engine, sorting key, rows, bytes), disks; queries run with `readonly=1` | create database; drop database (refused while it holds tables unless `force`) |
| `s3` | SeaweedFS S3 gateway | buckets with versioning and object counts (lower bound past 10,000) | create bucket, set versioning, delete **empty** bucket (objects are never deleted) |

Common rules:

- Credentials come from the connection's secret reference, resolved for one job; a wrong
  password is reported as an authentication failure, not a generic error.
- Data is never read: no rows, documents, messages, key names or object contents.
- Plans state the exact command, show the previous value for rollback, and warn about data loss
  or behaviour changes (for example key-to-partition mapping after adding partitions).
- `s3` signs requests with AWS Signature Version 4 itself; the signing key derivation is tested
  against the published AWS example.

Not tested here: MariaDB, Redis (as opposed to Valkey), Amazon S3 and MinIO, SASL
authentication for Kafka. They are expected to work through the same protocols but are not
claimed.
