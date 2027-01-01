# Inventory freshness and impact analysis

## Parts that could not be read

Discovery often sees only part of a system: a token that may not list volumes, a database that
refuses the connection, a list that is cut off. A provider names those parts in
`Observation.Unread`, by entity type, by the start of the provider reference, or by relationship
type. Known entities in them keep their state and their old `last_seen`, and their relationships
stay open. Only an entity in a part that was read, and that is no longer there, becomes `missing`.

The run's statistics count them as `entities_not_read`. The connection shows the warnings of its
last discovery.

For provider authors: call `o.NotRead("what and why", provider.Scope{…})` wherever discovery skips,
truncates or is refused something, and never only add a warning. A list that a provider also uses
to decide whether something exists must fail at its limit instead of returning a part.
`tools/archlint` refuses a loop over query rows that does not check `rows.Err()`.

## Scheduled discovery

After its first discovery a connection is read again every six hours, with some jitter.
`discover_every_minutes` changes that per connection (5 minutes to 30 days, 0 turns it off). One
control-plane replica starts due runs, and a connection that fails waits for its next turn. A
connection nobody has discovered yet is left alone.

A request for discovery joins a run that is still queued. It does not join one that is already
reading, because that one may have missed what just changed.

## Blast radius

A change reaches:

- what the target contains, hosts, manages, scales, deploys or replicates to;
- what depends on, uses, calls, mounts, connects to or is routed through it.

Monitoring, silences, alerts and provenance do not carry impact. The best path per entity counts:
its confidence is the product along the path, and its depth is the length of that path. The walk goes
layer by layer, so dense graphs take time in proportion to their relationships. It stops at 5000
entities and then lists that as an unknown. Connections whose last discovery failed, or read only a
part, are named as unknowns too: something that depends on the target may be missing there.

The teardown of an environment is not held up by entities the environment created itself.

Tests: `internal/api/inventory_integrity_e2e_test.go`.

## Relationships that several connections see

Two connections to the same system, or a cluster and a service mesh, can report the same
relationship. The graph shows it once, with the source that is most confident, and it ends only
when none of them sees it any more.

## Measured speed

`AETHER_TEST_SCALE=100000 go test ./internal/nexus -run TestScale -v` builds a graph of 100,000
entities and 310,000 relationships in a local PostgreSQL 16 and prints what each step took. One
run in a small cloud container, with `fsync` off, so writes are faster than in production:

| Step | Time |
|---|---|
| First discovery written | 15.6 s |
| Discovery without changes | 11.7 s |
| First page of the inventory | 57 ms |
| Blast radius of one entity (246 reached) | 198 ms |
| Blast radius of a shared service (stops at 5000) | 115 ms |
| What-if: the connection is removed (5000 analysed) | 354 ms |

A million entities was not measured.
