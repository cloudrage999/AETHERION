# ADR-0011: Verified operations — no success without a verifier

- Status: Accepted
- Date: 2026-12-04

## Decision
Every operation type registers at least one verifier. The change engine moves
`executed → verifying → {succeeded | verification_failed | inconclusive}` only from a verifier
result that re-observes the target independently of the provider's apply response.
`inconclusive` is a legitimate outcome that prompts a human. Plans, approvals, logs and verifier
results are bundled into a content-addressed evidence bundle.
