# ADR-0001: Record architecture decisions

- Status: Accepted
- Date: 2026-12-04

## Context
AETHERION is a multi-year, multi-domain platform that will be built by a small core team
and outside contributors, often assisted by AI coding agents. Without a written record,
decisions are re-litigated and context is lost.

## Decision
Every significant decision (new datastore, language, service, contract, security model)
is an ADR in `docs/adr/NNNN-title.md`. Accepted ADRs are immutable; superseding ADRs link back.

## Consequences
Contributors and agents share context. Kernel changes without an ADR are rejected in review.
