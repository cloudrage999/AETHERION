# AETHERION — invariants for AI coding agents and contributors

This file is intentionally short. The full vision lives in `docs/PRODUCT_VISION.md`,
the architecture in `docs/architecture/`, decisions in `docs/adr/`, and the complete
capability list in `catalog/capabilities.yaml`.

## Non-negotiable rules

1. **Never delete a capability.** The catalog (`catalog/capabilities.yaml`) is permanent.
   Deferring is not removing. Change `status`/`phase`, never drop an entry.
2. **No success without verification.** An operation reaches `succeeded` only through a
   verifier result. `executed` never becomes `succeeded` directly.
3. **The control plane never runs untrusted work.** Repository code, IaC, migrations and
   agent tools run only in the execution plane (`aeth-worker`, edge agent, plugins).
4. **Ownership is separate from management authority.** Every resource has both
   `owner_ref` and `management_mode` (managed, observed, external, imported, retired).
5. **AI is optional and never an authority.** Every core workflow works with AI disabled.
   Model output is data that enters the normal change pipeline.
6. **Tenant identity everywhere.** Every table and event carries `tenant_id` and `cell_id`.
   All data access goes through tenant-scoped repositories; PostgreSQL RLS backs it up.
7. **Durable state lives in PostgreSQL.** The event bus is notification, not state.
8. **Bounded everything.** Retries, queues, payloads, timeouts and concurrency have limits.
9. **Uncertainty is displayed.** Every analysis result carries `level`
   (`deterministic`, `graph_derived`, `estimate`, `prediction`, `unknown`), evidence,
   assumptions and freshness.
10. **No fake integrations.** Simulated providers are labeled `simulated` in code, API, UI
    and logs. Never return hardcoded success.
11. **No secrets in source, logs, events, prompts or evidence.** Use secret references.
12. **Server-side authorization on every protected operation.** Hiding a button is not a control.

## Layout

```
cmd/            entry points: aetherd (control plane), aeth-worker, aeth (CLI), catalogctl
internal/       Go modules of the control plane (see docs/architecture/MODULES.md)
providers/      provider implementations (out-of-process ready)
catalog/        capabilities.yaml — single source of truth for scope
api/            OpenAPI contract and event schemas
web/            React + TypeScript console
deploy/         compose, helm, air-gap bundles
docs/           vision, architecture, ADRs, security, guides
```

## Definition of done

Purpose, API/data contract, authn/authz, validation, errors, audit, observability,
tests including a failure path, docs, and stated limitations. A UI page alone is never done.
Only CI evidence moves a capability to `ga`.
