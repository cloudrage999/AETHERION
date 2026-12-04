# ADR-0013: Machine-readable capability catalog as the project's spine

- Status: Accepted
- Date: 2026-12-04

## Decision
`catalog/capabilities.yaml` holds every capability from the source documents with a stable ID,
domain, delivery mode (`native | managed | connected | extension`), phase, status
(`planned | prototype | beta | ga | deprecated | not_applicable`), dependencies, providers,
air-gap compatibility, security class, acceptance criteria, evidence links and source references.
`catalogctl` validates it and generates `docs/CAPABILITY_CATALOG.md` and
`docs/TRACEABILITY.md`. CI fails if:
- an ID is duplicated or malformed, or a dependency is unknown;
- a capability is `beta`/`ga` without evidence (a test reference);
- an entry disappears compared with the previous catalog (deletions are forbidden; use `deprecated`).
