# ADR-0002: Modular monolith control plane, separate execution plane

- Status: Accepted
- Date: 2026-12-04

## Context
The vision demands scale-out, cell isolation and fault containment, but also warns against
"dozens of microservices prematurely". Every extra deployable is a permanent operational tax,
especially for self-hosted and air-gapped customers.

## Decision
- One control-plane binary, `aetherd`, composed of Go packages with enforced import rules
  (`tools/archlint`). It is stateless and scales horizontally; all state lives in PostgreSQL.
- A separate execution plane (`aeth-worker`, later `aeth-agent` and provider plugins) runs all
  untrusted or side-effecting work. The control plane never executes repository code, IaC,
  migrations or agent tools.
- A module is extracted into its own service only when independent scaling, security
  isolation, ownership, release cadence or fault containment justifies it, measured.

## Consequences
Simple install (one binary + PostgreSQL). Extraction is mechanical because module boundaries
are enforced. The worker/control-plane trust boundary exists from day one.
