# ADR-0009: Tamper-evident hash-chained audit log

- Status: Accepted
- Date: 2026-12-04

## Decision
`audit_log` is append-only per tenant. Each entry stores `prev_hash` and
`entry_hash = SHA-256(canonical(prev_hash, seq, ts, actor, action, target, outcome, payload_hash))`.
Writes take a per-tenant advisory lock to serialise the chain. A verification endpoint and CLI
recompute the chain and report the first broken link. Heads can be exported and anchored externally.

We call this **tamper-evident**, never tamper-proof.
