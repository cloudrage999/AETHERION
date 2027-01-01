# ADR-0009: Tamper-evident hash-chained audit log

- Status: Accepted
- Date: 2026-12-04

## Decision
`audit_log` is append-only per tenant. Each entry stores `prev_hash` and
`entry_hash = SHA-256(canonical(prev_hash, seq, ts, actor, action, target, outcome, payload_hash))`.
Writes take a per-tenant advisory lock to serialise the chain. A verification endpoint and CLI
recompute the chain and report the first broken link. Heads can be exported and anchored externally.

Since 2027-01-01 new entries also hash `request_id`, behind a leading `"v2"`. Verification accepts both
forms, so chains written before stay valid, and an entry cannot be moved from the newer form to the older
one without breaking its hash. Signed exports are `aetherion.audit-export.v2`; verifying them needs an
`aeth` of this version or later, which still verifies v1 exports.

We call this **tamper-evident**, never tamper-proof.
