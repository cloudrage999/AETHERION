# ADR-0004: Durable workflow engine on PostgreSQL behind an interface

- Status: Accepted
- Date: 2026-12-04

## Context
Provisioning, discovery, migration, deployment, backup and DR are long-running and must survive
crashes. Temporal is excellent but adds a heavy service and its own database, which hurts small
and air-gapped installs.

## Decision
Build a thin engine over PostgreSQL:
- `workflow_runs` and `jobs` tables. Workers claim jobs with `FOR UPDATE SKIP LOCKED`, hold a
  time-bound lease and heartbeat; expired leases are reclaimed by another worker.
- Steps are idempotent and keyed; side effects carry idempotency keys.
- Errors are classified `transient`, `permanent`, `business`. Transient errors retry with
  exponential backoff and full jitter within an attempt budget.
- Cancellation is cooperative; definitions are versioned; payloads are references.
- Per-tenant concurrency caps and bounded queues (admission control).
- The `workflow.Engine` interface allows a Temporal adapter for large deployments.

## Consequences
No extra service. We own correctness of leasing and retries, so crash-resume tests are mandatory.
