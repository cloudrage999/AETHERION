# ADR-0005: Event fabric — transactional outbox first, brokers as adapters

- Status: Accepted
- Date: 2026-12-04

## Decision
Domain events are inserted into `outbox` in the same transaction as the state change and delivered
at least once by a dispatcher to in-process subscribers. Consumers deduplicate through `inbox`.
Every event carries `type`, `schema_version`, `tenant_id`, `cell_id`, `correlation_id`,
`causation_id`. NATS JetStream (multi-node) and Kafka/Redpanda (enterprises already running it)
are adapters behind `events.Bus`. The broker is never the authoritative state of a workflow.

## Consequences
"Effectively once" at controlled boundaries; no generic exactly-once claims.
