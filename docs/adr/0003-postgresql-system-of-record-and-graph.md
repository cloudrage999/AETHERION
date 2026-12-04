# ADR-0003: PostgreSQL as system of record and resource graph

- Status: Accepted
- Date: 2026-12-04

## Context
The canonical resource model is a graph (dependencies, hosting, data flow, ownership). Graph
databases add a second datastore to operate, back up and secure.

## Decision
Use PostgreSQL (16+) for transactional data and for the graph: a generic `entities` table with
typed attributes in JSONB, a `relationships` table with `confidence` and `discovery_method`,
and `entity_history` for temporal validity. Traversals use recursive CTEs with indexes on
`(tenant_id, src_id, type)` and `(tenant_id, dst_id, type)`. Row-level security enforces tenancy.

A graph database is adopted only after a reproducible benchmark on realistic data shows
PostgreSQL cannot meet traversal depth or volume, after first trying a materialized closure table.

## Consequences
One datastore to back up. Impact queries are SQL and testable. History tables will need
partitioning at scale.
