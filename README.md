<div align="center">

<img src="web/public/favicon.svg" width="84" alt="AETHERION logo" />

# AETHERION

**The engineering intelligence and verified-operations control plane.**
Discover what you run, understand what depends on what, change it safely, and prove what happened.

[![CI](https://img.shields.io/badge/CI-GitHub_Actions-2088FF?logo=githubactions&logoColor=white)](.github/workflows/ci.yml)
![Go](https://img.shields.io/badge/Go-1.26-00ADD8?logo=go&logoColor=white)
![React](https://img.shields.io/badge/React-19-61DAFB?logo=react&logoColor=black)
![TypeScript](https://img.shields.io/badge/TypeScript-7-3178C6?logo=typescript&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16%20%7C%2017-4169E1?logo=postgresql&logoColor=white)
![License](https://img.shields.io/badge/license-Apache--2.0-blue)
![Stage](https://img.shields.io/badge/stage-pre--alpha-orange)

[Quick start](#quick-start) · [What works today](#status-what-works-today) · [Architecture](#architecture) · [Capability catalog](docs/CAPABILITY_CATALOG.md) · [Roadmap](ROADMAP.md) · [Vision](docs/PRODUCT_VISION.md)

<img src="docs/assets/screenshots/command-center.png" alt="AETHERION Command Center" width="100%" />

</div>

---

## Why AETHERION

Platform teams run dozens of systems. Each has its own console, its own idea of an inventory, and its own
"apply" button. Nobody can answer three simple questions with evidence:

1. **What exists, and what depends on it?**
2. **If I change this, what breaks?**
3. **Did the change actually do what it claimed, and can I prove it later?**

AETHERION answers them with one model and one pipeline:

- A **temporal resource graph** built from real discovery. Every relationship records *how* it was learned and *how confident* we are. Inferred edges are never shown as fact.
- A **verified change pipeline**: intent → plan → blast radius → risk → policy → approval → isolated execution → **independent verification** → evidence. "Executed" is never reported as "succeeded".
- **Trust by construction**: a hash-chained audit log, content-addressed evidence bundles you can verify offline, deny-by-default RBAC, separation of duties, and PostgreSQL row-level security for tenant isolation.
- **AI is optional.** Every feature works with AI disabled. Nothing simulated is ever presented as real.

## Highlights

| | |
|---|---|
| **Resource graph + time machine.** Explore entities and evidence-backed relationships, then rewind the graph to any point in time. Select a node to see its blast radius with per-path confidence. | <img src="docs/assets/screenshots/graph-blast-radius.png" alt="Resource graph with blast radius" /> |
| **Verified changes.** Every change shows its plan, impact, transparent risk factors, the policy rules that fired, approvals, and an independent verifier's checks. | <img src="docs/assets/screenshots/change-verified.png" alt="Verified change" /> |
| **Signed blueprints.** Author a blueprint in YAML and it is validated live against the installed providers. Publishing signs it with the organisation's Ed25519 key; installs re-verify the digest and signature and refuse anything tampered. | <img src="docs/assets/screenshots/blueprint-signed.png" alt="Signed blueprint with resource graph" /> |
| **Environments that clean up after themselves.** Each blueprint resource becomes an ordinary change, applied in dependency order. When the TTL expires, teardown runs in reverse and every removal is independently verified. | <img src="docs/assets/screenshots/environment-detail.png" alt="Environment with live resource graph" /> |
| **Approvals with separation of duties.** Production and destructive changes wait for the right role. The requester cannot approve their own change. | <img src="docs/assets/screenshots/change-approval.png" alt="Change awaiting approval" /> |
| **Evidence you don't have to trust us on.** Bundles are content-addressed; the console re-hashes every item in your browser with Web Crypto, and `aeth evidence verify` does the same offline. | <img src="docs/assets/screenshots/evidence-verified.png" alt="Evidence verified in the browser" /> |
| **Honest capability catalog.** All 594 capabilities from the vision, each with a maturity status. Moving past `planned` requires test evidence, and CI rejects deletions. | <img src="docs/assets/screenshots/capability-catalog.png" alt="Capability catalog" /> |

## Quick start

### Option A: local binaries (fastest)

Requires Go 1.26+, Node 22+, PostgreSQL 16+ and `make`.

```bash
git clone <your-fork-url> aetherion && cd aetherion
createdb aetherion_dev            # a local PostgreSQL database
make web                          # build the console
make dev                          # control plane on :8080 + one worker, demo data seeded
```

Open **http://localhost:8080** and sign in with the credentials that `make dev` prints.

The demo seed adds a **simulated** platform (Kubernetes cluster, deployments, a database, a cache, a topic),
clearly labelled as simulated everywhere, so you can try the whole pipeline without real infrastructure.
To see real discovery, add a PostgreSQL connection in **Connections → Add connection**.

### Option B: Docker Compose

```bash
cp deploy/compose/.env.example deploy/compose/.env    # replace every value
make compose-up                                       # PostgreSQL 17 + aetherd + 2 workers
```

> The Compose stack and images are written and built in CI, but this repository's own end-to-end
> tests run against local binaries. See [status](#status-what-works-today).

### Try the pipeline in five minutes

1. **Command Center**: see totals, the audit-chain status and the live event feed.
2. **Resource Graph**: click `orders-primary` to see what depends on it, with confidence per path. Drag the time-machine slider back.
3. **Changes → Request change**: pick the simulated connection, `Scale deployment`, environment `development`. Watch it plan, auto-approve, execute and verify live.
4. Request the same in **production**: policy requires approval. Sign in as a second user with the `approver` role to approve. You cannot approve your own change.
5. Tick **fail_verification** on a simulated change: apply "succeeds" but the target drifts back, so the verifier reports `verification_failed`, not success.
6. **Evidence → Verify in browser**, then **Audit Log → Verify chain**.

### CLI

```bash
make build
export AETH_URL=http://localhost:8080
./bin/aeth login --email admin@aetherion.local
./bin/aeth connections list
./bin/aeth changes create --connection <id> --op simulated.scale_deployment \
    --param deployment=checkout --param replicas=4 --env development --wait
./bin/aeth audit verify
./bin/aeth evidence download <id> -o bundle.json && ./bin/aeth evidence verify bundle.json
```

## Status: what works today

AETHERION is **pre-alpha**. The vision is very large; this repository implements a deep, tested vertical
slice of it and tracks everything else honestly in the [capability catalog](docs/CAPABILITY_CATALOG.md)
(**69 of 594** capabilities at `prototype`, each citing the tests that prove it; the rest `planned`).

### Implemented and tested

| Area | What you get | Evidence |
|---|---|---|
| Control plane | `aetherd` modular monolith; boundaries enforced by `tools/archlint` | CI |
| Execution plane | `aeth-worker` claims jobs over a worker API, receives per-job credentials, links **no** control-plane DB code | e2e, archlint |
| Workflows | Durable runs/jobs on PostgreSQL: `SKIP LOCKED` leases, crash-resume, error classes, jittered backoff, budgets, idempotent enqueue | `workflow_test.go` |
| Identity | Argon2id passwords, opaque revocable sessions, scoped expiring API tokens | unit + e2e |
| Tenancy | Organisations with cell IDs; forced PostgreSQL RLS (superusers drop to an unprivileged role) | `TestTenantIsolation` |
| Authorization | Deny-by-default RBAC (7 roles), token scopes, built-in change policy with per-rule reasons, policy simulation | `authz_test.go`, e2e |
| Audit | Per-org SHA-256 hash chain, append-only trigger, verify endpoint; tampering detected | e2e |
| Evidence | Content-addressed bundles; item hashes verified server-side, in the browser and offline | unit + e2e + web test |
| Events | Transactional outbox, dispatcher, inbox dedup, SSE to the console | e2e |
| Providers | Contract: Describe, ValidateConfig, Health, Discover, Plan, Apply, Verify. **PostgreSQL** (real) and **Simulated** (labelled) | e2e against real PostgreSQL |
| Inventory | Idempotent discovery, entity history, relationship method + confidence, missing-entity tracking, as-of graph | e2e |
| NEXUS | Blast radius with confidence, evidence, assumptions, freshness and unknowns | e2e |
| Change pipeline | Full state machine; risk rules `aether.risk.v1`; policy `aether.change.v2`; approvals; cancel; independent verification | e2e |
| Blueprints | `aetherion.io/v1` specs (typed inputs, constraints, bindings, resource DAG), validation against providers, Ed25519 signing, immutable published versions, provenance check on install | `spec_test.go`, environments e2e |
| Environments | Install → per-resource changes in dependency order → ready; TTL reconciler; verified reverse-order teardown; policy rule R016 for owned teardown; evidence per environment | environments e2e against real PostgreSQL |
| API | Versioned REST API, [OpenAPI 3.1](api/openapi.yaml) with a drift test, error envelope, idempotency keys, rate limiting, request IDs | e2e + unit |
| Operability | Structured logs with secret redaction, Prometheus metrics, health/readiness, config validation at startup | e2e + unit |

### Built, awaiting automated tests

- **Web console** (React 19, Vite 8, TypeScript 7, Tailwind 4, React Flow): 16 pages including blueprints and environments, live updates, command palette. Exercised manually in a real browser against the running stack.
- **`aeth` CLI**: login, contexts, connections, discovery, entities, impact, the change lifecycle, audit and offline evidence verification.
- **Container images and Compose stack**: images build in CI; the stack has not been exercised end to end.

### Not built yet (planned, all tracked)

Edge agent, out-of-process gRPC provider plugins, more providers (Kubernetes, Git, Prometheus, clouds), OIDC/SSO,
Vault secrets, OPA/Rego policy, blueprint upgrade/rollback and test harness, environment quotas and isolation, CI/CD and artifact lineage, migration center,
backup/DR, FinOps, AI & Autopilot, extensions marketplace, cells/HA/air-gap profiles, and more. See
[ROADMAP.md](ROADMAP.md) for the order and [docs/CAPABILITY_CATALOG.md](docs/CAPABILITY_CATALOG.md) for every item.

## Architecture

```mermaid
flowchart LR
  subgraph Clients
    UI[Web console]
    CLI[aeth CLI]
  end
  subgraph CP["aetherd (control plane, trusted)"]
    API[REST API + SSE]
    AZ[authn / RBAC / policy]
    CHG[change engine]
    NX[NEXUS impact]
    INV[inventory graph]
    WF[workflow engine]
    TR[audit chain + evidence]
  end
  subgraph EP["aeth-worker (execution plane, untrusted)"]
    W[job runner]
    P[providers]
  end
  PG[(PostgreSQL<br/>system of record, graph, RLS)]
  BLOB[(evidence blobs)]
  T[(target systems)]
  UI & CLI --> API --> AZ --> CHG & INV & NX
  CHG --> WF
  WF -. lease jobs over worker API .-> W --> P --> T
  CP --> PG
  TR --> BLOB
```

- **Modular monolith control plane, separate untrusted execution plane.** The control plane never runs provider code against targets; workers never touch the control-plane database. ([ADR-0002](docs/adr/0002-modular-monolith-control-plane.md))
- **PostgreSQL is the system of record and the graph** (recursive CTEs, bitemporal history, RLS). Heavier infrastructure is designed for behind interfaces and adopted only on measured need. ([ADR-0003](docs/adr/0003-postgresql-system-of-record-and-graph.md), [ADR-0004](docs/adr/0004-durable-workflow-engine-on-postgresql.md))
- **Verified operations**: a change only becomes `succeeded` after an independent verifier re-observes the target. ([ADR-0011](docs/adr/0011-verified-operations.md))
- **Analysis output levels**: every analysis states whether it is deterministic, graph-derived, heuristic or AI-assisted, with evidence and unknowns. ([ADR-0012](docs/adr/0012-analysis-output-levels.md))

More: [Master architecture](docs/architecture/MASTER_ARCHITECTURE.md) · [Modules and boundaries](docs/architecture/MODULES.md) · [Threat model](docs/security/THREAT_MODEL.md) · [All ADRs](docs/adr/README.md)

## Repository layout

```
cmd/            aetherd, aeth-worker, aeth (CLI), catalogctl
internal/       control-plane modules (see docs/architecture/MODULES.md)
pkg/provider    public provider contract (SDK)
providers/      postgres (real), simulated (labelled)
web/            React console
api/            OpenAPI 3.1 spec
blueprints/     example blueprints (embedded, seeded in demo mode)
catalog/        capabilities.yaml (source of truth)
deploy/         Docker Compose
tools/archlint  module-boundary linter
docs/           vision, ADRs, architecture, security, guides, generated catalog
```

## Development

```bash
make help        # all tasks
make check       # gofmt, vet, archlint, catalog rules, typecheck, unit tests
make test-e2e    # full suite against PostgreSQL with the race detector
make dev-web     # console with hot reload on :5173
```

Read the [development guide](docs/guides/DEVELOPMENT.md) for environment variables, the test database, how to add a
provider and how catalog statuses change.

## Tech stack

| Layer | Choice |
|---|---|
| Control plane, worker, CLI | Go 1.26, `net/http` routing, pgx v5, slog, Prometheus client |
| Data | PostgreSQL 16/17 (RLS, recursive CTEs, advisory locks, `SKIP LOCKED`) |
| Console | React 19, Vite 8, TypeScript 7, Tailwind CSS 4, TanStack Query, React Router, React Flow + dagre, lucide |
| Security | Argon2id, AES-256-GCM secret store, SHA-256 hash chains, CSP and security headers |
| Delivery | Multi-stage distroless images (non-root), Docker Compose, GitHub Actions, Dependabot |

## Principles

These are enforced by code, tests or CI, not just written down:

1. **Never delete a capability.** Defer it with a reason. CI fails on deletions.
2. **No fake success.** `executed` ≠ `succeeded`. Simulated providers are labelled in the API, UI, audit and evidence.
3. **Secrets are references.** Never in config, logs, events, evidence or API responses.
4. **The control plane never runs untrusted work.** Execution happens in workers with per-job credentials.
5. **AI is optional.** The full test suite runs with AI disabled.
6. **Evidence or it didn't happen.** Status claims in the catalog cite tests.

## Contributing

Contributions are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md) (conventional commits, DCO sign-off,
`make check` before opening a PR), the [Code of Conduct](CODE_OF_CONDUCT.md), and report vulnerabilities privately
as described in [SECURITY.md](SECURITY.md).

## License

[Apache License 2.0](LICENSE).
