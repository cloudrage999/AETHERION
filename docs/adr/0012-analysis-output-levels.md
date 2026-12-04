# ADR-0012: Analysis output levels (anti-hallucination contract)

- Status: Accepted
- Date: 2026-12-04

## Decision
Every NEXUS output carries `level` ∈ {`deterministic`, `graph_derived`, `estimate`,
`prediction`, `unknown`}, plus `evidence`, `assumptions` and `freshness` (age of the newest and
oldest observation used). Missing any field is a test failure. Unknowns state what data would
resolve them. Relationship confidence (`declared`, `observed_config`, `observed_runtime`,
`inferred`) weights impact analysis and is always displayed.
