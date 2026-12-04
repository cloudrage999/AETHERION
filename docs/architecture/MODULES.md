# Modules and boundaries

AETHERION is a modular monolith (ADR-0002): one control-plane binary with
strict internal boundaries, plus a separate execution plane. `tools/archlint`
enforces the rules below in CI.

## Binaries

| Binary | Package | Role | Database |
|---|---|---|---|
| `aetherd` | `cmd/aetherd` | API, console, workflow engine, policy, audit, evidence | yes (system of record) |
| `aeth-worker` | `cmd/aeth-worker` | Runs discovery, plan, apply and verify jobs against target systems | **none**: uses the worker API and per-job brokered credentials |
| `aeth` | `cmd/aeth` | CLI | none: public API only |
| `catalogctl` | `cmd/catalogctl` | Validates and renders the capability catalog | none |

## Packages

```
pkg/provider            Public provider contract (the SDK). Imports nothing internal.
providers/postgres      Real PostgreSQL provider.
providers/simulated     Simulated platform provider (always labelled).

internal/platform/      Infrastructure. Knows no domain module.
  config                AETHER_* configuration
  db                    pgx pool, migrations, tenant transactions with RLS, dbtest helper
  httpx                 error envelope, middleware, rate limit, security headers
  ids, logx, metrics    UUIDv7, redacting slog, Prometheus

internal/identity       users, Argon2id, sessions, API tokens
internal/tenancy        organisations, members, projects
internal/authz          RBAC permissions and the built-in change policy (aether.change.v2)
internal/secrets        secret references; local encrypted store
internal/audit          hash-chained audit log
internal/evidence       content-addressed evidence bundles
internal/events         transactional outbox, dispatcher, SSE fan-out
internal/workflow       durable runs and jobs on PostgreSQL
internal/jobs           job kinds and wire types shared with the worker (no DB)
internal/inventory      entities, relationships, history, graph snapshots
internal/nexus          blast-radius analysis
internal/providers      provider registry
internal/discovery      connections and discovery runs
internal/change         change pipeline and risk rules (aether.risk.v1)
internal/worker         execution-plane loop (no DB)
internal/api            HTTP delivery layer (public API, worker API, SPA)
internal/app            composition root
internal/catalog        capability catalog model and renderer
internal/blueprint      blueprint specs: parsing, validation against providers, templating, ordering, Ed25519 signing, registry
internal/environment    installs blueprints as environments via change requests; terminal hooks, TTL reconciler, verified teardown
```

## Rules (enforced)

| From | Must not import | Why |
|---|---|---|
| `pkg/*` | `internal/*`, `providers/*`, `cmd/*` | the SDK stands alone |
| `providers/*` | `internal/*`, `cmd/*` | providers depend only on the contract |
| `internal/platform/*` | any domain module | infrastructure stays generic |
| `internal/worker`, `cmd/aeth-worker` | (transitively) `platform/db`, `workflow`, `secrets`, `audit`, `evidence`, `inventory`, `change`, `discovery`, `identity`, `tenancy`, `api`, `app` | the execution plane has no database and no control-plane state |
| `internal/*` | `internal/api`, `internal/app` | domain does not depend on delivery (except the composition root) |
| `cmd/aeth` | `internal/*` | the CLI is a pure API client |
| `nexus`, `authz`, `audit`, `catalog` | `change`, `discovery` | analysis and trust modules do not depend on orchestration |

## Data flow of a change

```mermaid
sequenceDiagram
    participant U as User / CLI
    participant A as aetherd (API)
    participant DB as PostgreSQL
    participant W as aeth-worker
    participant T as Target system
    U->>A: POST /changes (intent, Idempotency-Key)
    A->>DB: change=planning, job change.plan, audit, outbox
    W->>A: claim (worker token)
    A-->>W: job + per-job credentials
    W->>T: read current state
    W->>A: complete(plan)
    A->>DB: impact (graph), risk, policy decision
    alt requires approval
        U->>A: approve (not the requester)
    end
    A->>DB: job change.apply
    W->>T: apply
    W->>A: complete(applied, untrusted)
    A->>DB: job change.verify
    W->>T: re-observe independently
    W->>A: complete(verification)
    A->>DB: succeeded | verification_failed | inconclusive, evidence bundle, audit
    A-->>U: SSE change.status_changed
```
