# ADR-0007: Go for the core, TypeScript/React for the UI

- Status: Accepted
- Date: 2026-12-04

## Decision
Go for `aetherd`, `aeth-worker`, `aeth` and first-party providers: single static binaries (easy
offline install), strong concurrency, and the infrastructure ecosystem (Kubernetes, OpenTofu,
OPA, Temporal, NATS) is Go. TypeScript + React for the web console. Other languages only inside
out-of-process providers. Rust/C++ only for benchmarked hotspots.

## Consequences
Two languages to master. Providers in other languages are possible through the gRPC contract.
