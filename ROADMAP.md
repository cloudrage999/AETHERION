# AETHERION Roadmap

The roadmap orders delivery; it never removes scope. Every item maps to capability IDs in
[`catalog/capabilities.yaml`](catalog/capabilities.yaml). Status is generated in
[`docs/CAPABILITY_CATALOG.md`](docs/CAPABILITY_CATALOG.md).

| Phase | Name | Goal | Exit criteria (abridged) |
|-------|------|------|--------------------------|
| 0 | Foundations | Repo, vision, catalog, ADRs, threat model, CI, Compose | Catalog complete with no silent drops; CI green; arch lint catches a violation |
| 1 | Kernel | Identity, tenancy, authz, audit, workflow, evidence, events, API, CLI, UI shell | Deny on every endpoint for unauthorized actors; tenant isolation tests; worker crash-resume; audit tamper detected; platform DB restore tested |
| 2 | Providers, discovery, graph | Provider SDK, PostgreSQL/Kubernetes/Git/Prometheus connectors, temporal graph, edge agent v1 | Discover twice → identical graph; time-machine query; capability matrix from conformance |
| 3 | Change pipeline (first E2E slice) | Intent → plan → policy → approval → execute → verify → evidence | Breaking the target after apply yields `verification_failed`; evidence hashes verified independently — **v0.1 alpha** |
| 4 | Blueprints & environments; Resource & Product Factory | Blueprint spec, environment factory, resource catalog and allocation | Preview env lifecycle verified; masking enforced |
| 5 | Developer experience & delivery | Unified service context, CI/CD integrations, artifact lineage, code analysis, workspaces | Commit → runtime trace; unsigned/critical-vuln deploy blocked — **v0.5 beta** |
| 6 | Data platform & migration center | Chunked, resumable, validated migrations with evidence | Kill/resume yields identical data; corruption detected |
| 7 | Operate & observe; remote operations | Telemetry connectors, SLOs, incidents, change correlation, JIT access | Credentials never reach browser/agent (tested) |
| 8 | Backup, DR & governance | Restore-tested backups, DR drills, access reviews, compliance evidence | Backup "verified" only after restore |
| 9 | NEXUS intelligence | Time machine, impact, what-if, rehearsal, intent compiler, ORACLE v1, twin view | Every output shows level/evidence/assumptions/freshness — **v1.0** |
| 10 | Resilience lab & engineering benchmark | Fault injection, failover rehearsal, benchmark harness | Chaos aborts on safety condition |
| 11 | FinOps & capacity; resource brokerage | Attribution, budgets as policy, forecasts, provider comparison | No cost shown without source and confidence |
| 12 | AI & Compute Factory; Autopilot; Startup-to-Production completion | Model gateway, agents, GPU allocation, model registry, RAG, guided product flow | Full suite passes with AI disabled; forbidden agent action denied |
| 13 | Extension ecosystem | Manifest, SDK, signing, private registry, lifecycle | Malicious extension contained |
| 14 | Scale, cells, air-gap | Cells, HA profiles, offline bundles, adapters (Temporal, NATS, Kafka, ClickHouse) | Cell failure contained; offline upgrade verified |
| 15 | Breadth & evolution | ITSM/collab, data studio, knowledge/transfer centers, evolution engine, more providers, marketplace | Catalog reflects reality |

## Current position

Phase 0 complete. Kernel (Phase 1), the first provider and graph (Phase 2) and the first change
pipeline slice (Phase 3) are implemented as a **pre-alpha** vertical slice.

Phase 4 has started: signed blueprints, environment install through the change pipeline, the TTL
reconciler, verified teardown, deny-by-default promotion rules, production-connection isolation and
orphan detection, quotas, a blueprint test harness, masked data copies, and in-place upgrade/rollback with revision history are implemented and tested
against real PostgreSQL. Still open in Phase 4: masked transfer out of production-tier sources (the rest of the exit
criterion), budgets, and the resource and product factory. See the README "Status" section for exactly what is implemented, partial or planned.
