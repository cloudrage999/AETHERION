# Product database and API setup

Once a product's architecture is accepted (see [product delivery](product-delivery.md)), its
data model becomes tables in PostgreSQL and an OpenAPI 3.1 contract. The model is declared,
not guessed, and the same model always gives the same tables and the same contract. No AI
model is involved.

## Declare the model

```
POST /api/v1/orgs/{org}/product-ideas/{id}/data-models
{"connection_id": "…", "schema": "tutor_match", "dry_run": true,
 "entities": [
   {"name": "tutors", "fields": [
     {"name": "email", "type": "string", "required": true, "unique": true},
     {"name": "hourly_rate", "type": "number"}]},
   {"name": "lessons", "fields": [
     {"name": "tutor_id", "references": "tutors", "required": true},
     {"name": "starts_at", "type": "timestamp", "required": true}]}]}
```

- Types: `string`, `integer`, `bigint`, `number`, `boolean`, `timestamp`, `date`, `uuid`,
  `json`, and `reference` (set by `references`, which names another entity).
- Every table gets `id` (uuid primary key), `created_at` and `updated_at`. Those names cannot
  be fields.
- `schema` defaults to the product name with dashes as underscores, and it cannot be `public`.
- The connection must be connected, use a provider of the accepted architecture
  (`postgresql`), belong to the product's project or to none, and pass resource allocations.

A dry run (`"dry_run": true`) stores the DDL and the contract and touches nothing. Without
it, creating tables also needs `migration:write`, and only one setup runs per product at a
time.

## What setup does

1. A worker creates the schema and the missing tables in one transaction through the
   PostgreSQL provider: columns, NOT NULL for required fields, primary keys, foreign keys for
   references (with an index each) and unique indexes. Tables that exist are left untouched
   and nothing is dropped.
2. The worker reads the schema back. The platform compares every expected table, column type,
   nullability, primary key and foreign key count with what the database reports.
3. With no differences the model is `ready`; otherwise it is `failed` with each difference
   listed in `mismatches` (for example a column someone changed by hand). Either way an
   evidence bundle holds the statements run and the schema observed.

## The API contract

`GET …/data-models/{mid}/openapi` returns the contract: for every entity, list (with `limit`
and `after`), create, read, update (PATCH, at least one field) and delete, with an input
schema whose `required` list matches the required fields. Generate a server or a client from
it with the tool your stack uses.

## Limits

- PostgreSQL only. The connection's own role is used; no separate application role or
  password is created.
- The contract describes the API; AETHERION does not generate or run the API server.
- Changing a model is a new version: new tables are added, but existing tables are never
  altered. Differences are reported instead.

## Tested

`internal/api/productdata_e2e_test.go` (`TestProductDataSetup`) runs against a real
PostgreSQL 17: validation, a dry run that leaves the database untouched, setup with unique
and foreign key constraints checked by inserting rows, evidence, and a hand-changed column
reported as a difference while the rows stay.
