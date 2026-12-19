# Vector collections (pgvector)

A vector collection is a PostgreSQL table built for retrieval-augmented generation: it holds
text chunks with their embeddings and finds the nearest ones quickly. AETHERION creates and
drops collections through the normal change pipeline (plan, policy, approval, apply,
independent verification) on any `postgresql` connection whose server has the
[pgvector](https://github.com/pgvector/pgvector) extension available.

## Create

```json
POST /api/v1/orgs/acme/changes
{"connection_id": "…", "operation": "postgres.create_vector_collection",
 "params": {"database": "app", "schema": "rag", "name": "docs", "dimensions": 1536,
            "metric": "cosine", "index": "hnsw"}}
```

The plan enables the extension when it is not installed yet, then creates:

| Column | Type |
|---|---|
| `id` | `text` primary key |
| `content` | `text` |
| `metadata` | `jsonb` (GIN index, for filters such as `metadata @> '{"lang":"en"}'`) |
| `embedding` | `vector(<dimensions>)` |
| `created_at` | `timestamptz` |

and an approximate-nearest-neighbour index for the metric:

| `metric` | Operator class | Query operator |
|---|---|---|
| `cosine` | `vector_cosine_ops` | `<=>` |
| `l2` | `vector_l2_ops` | `<->` |
| `inner_product` | `vector_ip_ops` | `<#>` |

`index` is `hnsw` (default), `ivfflat` (with `lists`) or `none`. IVFFlat learns its clusters
from the rows present when the index is built, so the plan warns to rebuild it after the
first bulk load. `dimensions` is 1-2000, the largest size pgvector can index.

Verification checks, independently of the apply output, that the table is marked as a
collection, that `embedding` has the declared type, that the index has the right access
method and operator class and is valid, and that a nearest-neighbour query runs.

## Use

Applications write and query the table directly with their own credentials:

```sql
INSERT INTO rag.docs (id, content, metadata, embedding) VALUES ($1, $2, $3, $4);
SELECT id, content FROM rag.docs WHERE metadata @> '{"lang":"en"}'
ORDER BY embedding <=> $1 LIMIT 5;
```

AETHERION does not compute embeddings or serve queries. Choose the embedding model in your
application, which keeps AI optional for the platform.

## Discovery and removal

Discovery reports each collection as `postgres.vector_collection` with its metric and
dimensions, read from the marker comment on the table. `postgres.drop_vector_collection`
drops only tables carrying that marker. It is destructive, so it follows the destructive
change policy and shows the estimated rows lost in its plan.

## Tested

`providers/postgres/vector_test.go#TestLiveVectorCollections` runs against
`pgvector/pgvector:pg17` (`scripts/test-targets.sh pgvector`). It covers parameter refusals,
creation with the extension, an idempotent second plan, a dimension conflict, a cosine query
with a metadata filter returning the right nearest row, the planner using the HNSW index, an
IVFFlat L2 collection, discovery of both collections, and the drop.
