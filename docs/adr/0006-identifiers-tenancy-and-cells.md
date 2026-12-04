# ADR-0006: UUIDv7 identifiers, tenant and cell on every row

- Status: Accepted
- Date: 2026-12-04

## Decision
- Primary keys are UUIDv7 (time-ordered, index friendly). Provider IDs are attributes, never keys.
- Every tenant-owned table has `tenant_id` (the organization) and `cell_id`.
- `cell_placements` maps tenant → cell; today always the local cell, but routing consults it.
- All tenant data access goes through repositories that take a tenant ID; PostgreSQL row-level
  security policies keyed on `app.tenant_id` back this up as defence in depth.

## Consequences
A second cell later is a second `aetherd` + database plus routing, not a rewrite.
