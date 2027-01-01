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
- a status says more than its tests: `beta` and `ga` need a test against a real system, or for a
  capability that works with nothing outside AETHERION, a test on the running platform;
- `catalog/verification.json` is out of date.

## What the tests run against
`catalogctl generate` reads the source of every evidence test and writes the strongest thing each
capability's tests exercise to `catalog/verification.json`: `real` (with the names of the
systems), `platform`, `simulated`, `unit` or `none`. Nobody types this level, and setting it in
`capabilities.yaml` is an error. It is read from the source, so it shows that such a test exists,
not that it ran: tests against real systems skip where the system is absent. Moving a capability
to `ga` therefore still needs the CI run as proof. Evidence that names a whole test file counts
only for what every test in that file reaches; name the test (`file_test.go#TestName`) instead.
