# AETHERION — Master Architecture

Status: **living document**. Decisions referenced here are recorded in [`docs/adr/`](../adr/).
Labels: ✅ implemented · 🟡 partial · 📐 designed, not built.

## 1. Style

Scale-out-first, domain-isolated, event-driven **modular monolith** control plane with a
separate, untrusted **execution plane**, out-of-process providers and an outbound-only
edge agent. Cells, HA and heavy infrastructure (Temporal, Kafka, ClickHouse,
OpenSearch) are *designed for* behind narrow interfaces and adopted only on measured
need ([ADR-0002](../adr/0002-modular-monolith-control-plane.md)).

```mermaid
flowchart TB
  subgraph EXP[Experience]
    UI[Web console<br/>React + TS]:::ok
    CLI[aeth CLI]:::ok
    SDK[SDKs / IDE / Git hooks]:::plan
  end
  subgraph CP[Control plane — aetherd · trusted]
    GW[HTTP API<br/>authn · rate limit · request IDs]:::ok
    ID[identity]:::ok
    TEN[tenancy]:::ok
    AZ[authz<br/>RBAC + policy]:::ok
    INV[inventory<br/>resource graph]:::ok
    CHG[change engine]:::ok
    WF[workflow engine<br/>PostgreSQL leases]:::ok
    EVD[evidence + audit chain]:::ok
    EVT[events / outbox]:::ok
    PRV[provider registry]:::ok
    NX[NEXUS<br/>impact · time machine]:::partial
  end
  subgraph EP[Execution plane — untrusted]
    WK[aeth-worker pools]:::ok
    AG[aeth-agent edge]:::plan
    PL[provider plugins gRPC]:::plan
    SB[agent tool sandbox]:::plan
  end
  subgraph DP[Data plane]
    PG[(PostgreSQL<br/>system of record + graph)]:::ok
    BLOB[(Blob store<br/>FS today · S3 planned)]:::partial
    TEL[(Telemetry via connectors)]:::plan
  end
  EXP --> GW
  GW --> ID & TEN & AZ & INV & CHG & NX
  CHG --> WF --> EVD
  WF -. jobs .-> WK
  WK --> PRV
  CP --> PG
  EVD --> BLOB
  classDef ok fill:#0f3d2e,stroke:#34d399,color:#d1fae5
  classDef partial fill:#3b2f0b,stroke:#fbbf24,color:#fef3c7
  classDef plan fill:#1e1b4b,stroke:#818cf8,color:#e0e7ff
```

## 2. Deployables

| Binary | Role | Status |
|--------|------|--------|
| `aetherd` | Control plane: API, identity, tenancy, authz, inventory, change, workflow scheduler, evidence, NEXUS, serves the web UI | ✅ |
| `aeth-worker` | Execution plane: claims jobs by pool, runs provider operations, uploads evidence, reports results. Holds no database credentials: it talks only to the worker API and receives per-job credentials. `tools/archlint` proves it links no control-plane DB code | ✅ |
| `aeth` | CLI over the public REST API | ✅ |
| `aeth-agent` | Edge agent: outbound mTLS, hosts local providers, credentials never leave the customer network | 📐 |
| provider plugins | One process per provider over versioned gRPC (go-plugin pattern) | 📐 (in-process registry with the same contract today) |

## 3. Control-plane modules

Each module is a Go package under `internal/`. Imports follow the table; `tools/archlint`
fails CI on violations.

| Module | Responsibility | May depend on |
|--------|----------------|---------------|
| `platform/*` | config, db, logging, metrics, ids, httpx | — |
| `identity` | users, sessions, API tokens, bootstrap admin, password hashing | platform |
| `tenancy` | organizations, memberships, projects, cell placement | platform, identity |
| `authz` | roles, permissions, policy evaluation, decisions with reasons | platform |
| `audit` | hash-chained append-only log, verification | platform |
| `evidence` | content-addressed evidence bundles, blob store | platform |
| `events` | transactional outbox, inbox dedup, dispatcher | platform |
| `workflow` | durable runs/steps, leases, retries with jitter, cancellation | platform, events |
| `inventory` | entities, relationships, history, desired vs observed, graph queries | platform, events |
| `providers` | provider contract, capability declarations, registry, implementations | platform |
| `change` | change requests, plans, risk, policy, approvals, operations, verifiers | inventory, authz, workflow, evidence, audit, providers |
| `nexus` | impact / blast radius, time machine, output levels | inventory |
| `api` | HTTP handlers composing modules | all of the above |

## 4. Control plane vs execution plane

| Control plane (trusted) | Execution plane (untrusted) |
|-------------------------|-----------------------------|
| AuthN, AuthZ, policy, approval | Provider discovery and apply |
| Validation, workflow creation, scheduling, quotas | IaC plans/applies, builds, scans |
| Audit and evidence index | Migrations, backups, restores |
| Never executes repository code, IaC or agent tools | Receives per-job scoped inputs, returns evidence |

Sandboxing ladder for workers: rootless containers + seccomp + deny-by-default egress →
gVisor → Firecracker/Kata. Never mount a Docker socket into a job.

## 5. The change pipeline

```mermaid
stateDiagram-v2
  [*] --> draft
  draft --> planned: plan()
  planned --> policy_denied: policy deny
  planned --> awaiting_approval: policy requires approval
  planned --> approved: policy allow (low risk)
  awaiting_approval --> approved: approve (≠ requester)
  awaiting_approval --> rejected: reject
  approved --> executing: workflow dispatched
  executing --> executed: worker reports applied
  executing --> failed: permanent error
  executed --> verifying
  verifying --> succeeded: verifier = verified
  verifying --> verification_failed: verifier = failed
  verifying --> inconclusive: verifier = inconclusive
  succeeded --> [*]
```

`executed` never becomes `succeeded` without a verifier result
([ADR-0011](../adr/0011-verified-operations.md)).

## 6. Workflow engine

([ADR-0004](../adr/0004-durable-workflow-engine-on-postgresql.md))

- Tables `workflow_runs`, `workflow_steps`, `jobs`. Workers claim with
  `SELECT … FOR UPDATE SKIP LOCKED`, hold a lease, heartbeat; expired leases are reclaimed.
- Errors are classified `transient | permanent | business`. Transient retries use
  exponential backoff with full jitter and a hard attempt budget.
- Idempotency keys on jobs and on API mutations.
- Steps are explicit, versioned definitions (no replayed arbitrary code).
- A `WorkflowEngine` interface keeps a Temporal adapter possible for large installs.

## 7. Events

Transactional outbox written in the same transaction as the state change, delivered
at least once by a dispatcher, deduplicated by consumers through an inbox table.
Envelope: `id, type, schema_version, tenant_id, cell_id, correlation_id, causation_id,
occurred_at, payload`. NATS JetStream and Kafka/Redpanda are optional adapters
([ADR-0005](../adr/0005-event-fabric-outbox-first.md)).

## 8. Data architecture

- **PostgreSQL** is the system of record *and* the resource graph (recursive CTEs,
  indexes on `(src_id, type)` and `(dst_id, type)`), with row-level security by tenant.
  A graph database is adopted only with a benchmark ([ADR-0003](../adr/0003-postgresql-system-of-record-and-graph.md)).
- **Blob store** (filesystem in dev, S3-compatible in production), content-addressed by SHA-256.
- Large objects are always referenced by hash/URI, never embedded in events or workflow history.
- IDs are UUIDv7; every row carries `tenant_id` and `cell_id` ([ADR-0006](../adr/0006-identifiers-tenancy-and-cells.md)).

## 9. Security

See [THREAT_MODEL.md](../security/THREAT_MODEL.md). Highlights: opaque, hashed,
revocable session and API tokens; Argon2id passwords; deny-by-default authorization on
every route; separation of duties for approvals; hash-chained audit; secret references
only; credentials never sent to the browser.

## 10. Deployment profiles

| Profile | Shape | HA claim | Status |
|---------|-------|----------|--------|
| Local evaluation | `aetherd` + `aeth-worker` + PostgreSQL via Compose (or `make dev`) | None (stated plainly) | 🟡 `make dev` is tested; the Compose stack is written but not yet exercised in CI |
| Small self-hosted | 2× aetherd, primary + replica PostgreSQL, workers, S3 | Limited, documented | 📐 |
| Resilient multi-node | 3× aetherd, PostgreSQL failover, NATS, worker pools | After failover drills only | 📐 |
| Enterprise private (K8s / VM / bare metal) | Separate failure domains, customer IdP and vault | Per design | 📐 |
| Bare-metal enterprise | As above on physical hosts | Per design | 📐 |
| Air-gapped / restricted | Signed offline bundle, local registry | Per design | 📐 |
| Managed cloud with cells | Isolated cells per tenant group | Per cell | 📐 |
| Hybrid global management + customer cells | Global plane + customer-controlled cells and edge agents | Per cell | 📐 |

## 11. Scaling path (measure first)

| Measured symptom | Response |
|------------------|----------|
| API CPU / latency | More `aetherd` replicas (stateless) |
| Queue delay | More workers; partition pools by tenant class |
| PostgreSQL write pressure | Partition history/audit; move delivery to NATS; pooling |
| Analytics slow | ClickHouse for those datasets only |
| Noisy tenants | Separate cells |
| Graph traversal slow | Materialized closure; graph DB only with benchmark proof |
