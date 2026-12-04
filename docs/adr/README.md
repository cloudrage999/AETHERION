# Architecture Decision Records

We use lightweight ADRs ([Michael Nygard format](https://cognitect.com/blog/2011/11/15/documenting-architecture-decisions)).
An ADR is immutable once accepted; to change a decision, add a new ADR that supersedes it.

| # | Title | Status |
|---|-------|--------|
| [0001](0001-record-architecture-decisions.md) | Record architecture decisions | Accepted |
| [0002](0002-modular-monolith-control-plane.md) | Modular monolith control plane, separate execution plane | Accepted |
| [0003](0003-postgresql-system-of-record-and-graph.md) | PostgreSQL as system of record and resource graph | Accepted |
| [0004](0004-durable-workflow-engine-on-postgresql.md) | Durable workflow engine on PostgreSQL behind an interface | Accepted |
| [0005](0005-event-fabric-outbox-first.md) | Event fabric: transactional outbox first, brokers as adapters | Accepted |
| [0006](0006-identifiers-tenancy-and-cells.md) | UUIDv7 identifiers, tenant and cell on every row | Accepted |
| [0007](0007-go-core-typescript-ui.md) | Go for the core, TypeScript/React for the UI | Accepted |
| [0008](0008-authorization-rbac-plus-policy.md) | Authorization: deny-by-default RBAC plus policy rules, OPA-ready | Accepted |
| [0009](0009-hash-chained-audit-log.md) | Tamper-evident hash-chained audit log | Accepted |
| [0010](0010-provider-contract.md) | Provider contract with honest capability declarations | Accepted |
| [0011](0011-verified-operations.md) | Verified operations: no success without a verifier | Accepted |
| [0012](0012-analysis-output-levels.md) | Analysis output levels (anti-hallucination contract) | Accepted |
| [0013](0013-machine-readable-capability-catalog.md) | Machine-readable capability catalog as the project's spine | Accepted |
| [0014](0014-opaque-tokens-and-argon2id.md) | Opaque hashed session/API tokens and Argon2id passwords | Accepted |
| [0015](0015-license-apache-2.md) | Apache-2.0 license with DCO | Accepted |
| [0016](0016-web-console-stack.md) | Web console stack | Accepted |
