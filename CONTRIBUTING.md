# Contributing to AETHERION

Thank you for helping. AETHERION is a large, long-lived platform, so we optimise for
contributions that are small, reviewable and backed by tests.

## Where to start

| Area | Good for | Owner |
|------|----------|-------|
| `providers/` | New connectors (PostgreSQL, Kubernetes, Git, Prometheus, …) | community + maintainers |
| `blueprints/` | Tested architecture packages | community |
| `web/` | UI pages for existing APIs | community |
| `catalog/` | Clarifying capabilities, acceptance criteria | everyone |
| `internal/` (kernel) | Identity, authz, workflow, audit, inventory | maintainers — propose via ADR first |

## Workflow

1. Open an issue (or comment on one) describing the change and the capability ID(s)
   from `catalog/capabilities.yaml` it advances.
2. Branch from `main`: `feat/<topic>`, `fix/<topic>`, `docs/<topic>`, `chore/<topic>`.
3. Use [Conventional Commits](https://www.conventionalcommits.org/): `feat(inventory): …`.
4. Sign off every commit (`git commit -s`) — we use the
   [Developer Certificate of Origin](https://developercertificate.org/), not a CLA.
5. Run `make check` (lint, tests, catalog validation, architecture lint) before pushing.
6. Kernel changes that alter a contract need an ADR in `docs/adr/`.

## Rules that reviews enforce

- No capability is removed from the catalog. Change its status or phase instead.
- A connector must declare its capabilities and limitations honestly and pass the
  conformance kit for every capability it claims. Do not write a connector for a
  system you cannot run and test.
- Simulated behaviour must be labeled `simulated` everywhere.
- Every new endpoint: server-side authorization, audit entry, typed validation, tests
  for the deny path.

## Local development

See [docs/guides/DEVELOPMENT.md](docs/guides/DEVELOPMENT.md).
