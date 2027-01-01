# External event bus (Kafka / Redpanda, NATS JetStream)

Every domain event is first written to the PostgreSQL outbox in the same transaction as the
change it describes. By default the in-process dispatcher delivers it to subscribers and to
live listeners (the console's event stream) on the node that delivered it.

With an external bus, each delivered event is also published to a broker, and every node feeds
its live listeners from the broker. That gives:

- **Multi-node fan-out:** a browser connected to node B sees events delivered by node A.
- **Integration:** other systems consume `aetherion` events from Kafka or NATS.

| Variable | Kafka / Redpanda | NATS JetStream |
| --- | --- | --- |
| `AETHER_EVENT_BUS` | `kafka` | `nats` |
| endpoint | `AETHER_EVENT_BUS_KAFKA_BROKERS=host1:9092,host2:9092` | `AETHER_EVENT_BUS_NATS_URL=nats://nats:4222` |
| destination | `AETHER_EVENT_BUS_TOPIC` (default `aetherion.events`), key = tenant id (per-tenant order) | stream `AETHER_EVENT_BUS_STREAM` (default `AETHERION_EVENTS`) on subjects `<prefix>.<tenant>.<type>`, prefix `AETHER_EVENT_BUS_SUBJECT_PREFIX` (default `aetherion.events`) |
| deduplication | header `event-id`; consumers deduplicate | `Nats-Msg-Id` = event id; the server drops repeats within 10 minutes |

Messages carry the full envelope: `id`, `type`, `schema_version`, `tenant_id`, `cell_id`,
`correlation_id`, `causation_id`, `occurred_at` and `payload` (validated against
`api/events/<type>.v<version>.json` before it entered the outbox).

Delivery semantics: publishing is a durable outbox consumer, so a broker outage delays events
(they are retried with the outbox) but never loses them, and each event is published once per
successful delivery; a crash between publish and commit can publish an event twice, which the
event id makes harmless. While the broker is unreachable, live listeners receive nothing.

Tested against Apache Kafka 3.9 (KRaft) and NATS 2.10 with two dispatchers on one database
(`internal/events/bus`). Redpanda speaks the same protocol and is used by the provider tests.

## Failing consumers

Every consumer of an event (the bus, notifications, alerts, ticket sync, extensions) is tracked on
its own. When one fails, its work is undone and it is offered the event again after 1 s, 2 s, 4 s
and so on up to every 2 hours, 20 times in all (about a day). Other consumers are not held up and
do not see the event twice.

After that the event is *dead*: it is logged as an error, kept, and listed by
`GET /api/v1/orgs/{org}/dead-events` with the consumer's last error. Fix the cause, then call
`POST /api/v1/orgs/{org}/dead-events/retry`, with `{"id": "..."}` for one event or an empty body
for all. Delivered events and consumer receipts are deleted after 30 days; undelivered and dead
events are never deleted.

Because a failed consumer may have done part of its work outside the database (for example, sent a
message before failing), delivery is at least once and consumers must accept duplicates.
