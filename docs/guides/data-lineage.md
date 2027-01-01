# Data lineage

AETHERION keeps one lineage graph per organization, built from two sources.

* **External pipelines** report [OpenLineage](https://openlineage.io) run events to
  `POST /api/v1/orgs/{org}/lineage/events` (`data:write`, so a scoped API token works). Airflow,
  Spark, dbt, Flink and others can send them with their OpenLineage HTTP transport.
  * `COMPLETE` records datasets (with the `schema` facet's fields) and one edge per
    input × output. The `columnLineage` facet is stored as column edges.
  * `FAIL` and `ABORT` mark the job's edges. `START`, `RUNNING` and `OTHER` are recorded only.
  * Redelivered events are ignored. Out-of-order events never overwrite newer state.
* **AETHERION's own data movements** are derived from their records and need no events.
  * A **database migration** gives one edge per mapped table, with column edges and transforms
    from the current mapping version. It also reports **encryption in transit** for both sides:
    what the connection settings demand (`sslmode`) and what the server reported for the
    session at assessment (`pg_stat_ssl`: encrypted, protocol, cipher). The assessment warns
    when either side is not encrypted.
  * A completed **file or object transfer** gives an edge with the encryption measured at the
    transfer.

Datasets use OpenLineage naming. A PostgreSQL connection's tables are
`postgres://host:port` + `database.schema.table`, so a migration's target table is the same node
that a later Airflow or dbt job reads.

## Query

```http
GET /orgs/{org}/lineage/graph?namespace=postgres://db1:5432&name=sales.app.customers&direction=downstream&depth=3
GET /orgs/{org}/lineage/datasets?q=customers
```

`direction` is `upstream`, `downstream` or `both`. `depth` is 1 to 10 (default 3). Answers are
capped at 2,000 edges and say when they were truncated.

The console page **Lineage** shows the same: find a dataset, see what it is made from and what
depends on it, step by step, with the jobs, their last result, columns and encryption on the way.
Its second tab follows a commit or an artifact to the releases and deployments it ended up in.

## Tested

`internal/api/lineage_e2e_test.go` runs a real PostgreSQL migration assessment with TLS on the
source and none on the target. It then sends OpenLineage events for a two-step downstream chain
and checks the walks, column lineage, failures, redelivery and validation. A completed transfer
is seeded as a database record.
