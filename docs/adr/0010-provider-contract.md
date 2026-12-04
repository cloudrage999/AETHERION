# ADR-0010: Provider contract with honest capability declarations

- Status: Accepted
- Date: 2026-12-04

## Decision
A provider implements `Describe`, `ValidateConfig`, `Health`, `Discover`, `Plan`, `Apply`,
`Verify` (and later `Observe`, `Cancel`). `Describe` returns a capability declaration: per
operation `supported | supported_with_limits | unsupported`, tested version ranges, whether plans
are exact, whether apply is idempotent, whether rollback exists, and free-text limitations. UI and
planner read the declaration; nothing is assumed.

Providers run in-process today through the same Go interface; the gRPC/go-plugin transport
moves them out of process without changing the contract. A simulated provider exists for demos and
CI and is labeled `simulated` everywhere.

## Consequences
Published compatibility comes from conformance tests, not marketing.
