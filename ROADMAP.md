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

Phase 4 is largely implemented: signed blueprints with a test harness, environment install
through the change pipeline, the TTL reconciler and verified teardown, in-place upgrade/rollback
with revision history, deny-by-default promotion rules, production-connection isolation, masked data
copies, quotas, orphan detection, and the resource factory foundations (ownership and rights
records, separated allocation approval, reclaim and retire, owner usage). All of it is tested against
real PostgreSQL. Still open in Phase 4: masked transfer out of production-tier sources (the rest of
the exit criterion), budgets, and product provisioning and delivery workflows. See the README
"Status" section for exactly what is implemented, partial or planned.

Later phases are underway as tested slices (420 of 594 capabilities at `prototype`):

- **Phase 5:** the software supply chain. This covers SBOM ingest and tracking, OSV
  vulnerability matching, org-key signing, in-toto/DSSE attestations with SLSA provenance,
  license policy, and an admission decision that blocks unsigned or critical-vulnerability
  artifacts. Delivery covers pipelines, test reports, releases, gated canary and blue-green
  deployments with rollback, and lineage. Code quality covers scan ingestion from more than
  ten tools, suppressions, coverage and a quality gate on deployments.
- **Phase 7:** remote operations. This covers just-in-time SSH, RDP and VNC access with
  approval, SSH certificates, Guacamole-brokered sessions, revocation and session evidence,
  plus OpenBao secret references.
- **Phase 2/8:** identity federation. This covers OIDC single sign-on with group-to-role
  mapping and SCIM 2.0 provisioning.
- **Phase 6:** the data migration center.
- **Phase 7:** incidents, on-call, alerts, SLOs and postmortems.
- **Phase 8:**
  - restore-tested backups;
  - DR plans and drills with measured RPO and RTO;
  - compliance evidence, including signed audit export and anchors, retention with legal
    hold, control checks and framework mappings.
- **Phase 11:** FinOps cost attribution and budgets.
- **Extensions:** a signed registry with a public marketplace and private packages,
  namespace and typosquatting protection, a semver resolver with lockfiles, supply-chain
  admission, and a WebAssembly sandbox in the worker. Lifecycle covers canaries with automatic
  rollback, quarantine, and revocation that reaches every organization.
- **AI (optional):** a gateway to OpenAI, Anthropic, Google, vLLM, Ollama and
  OpenAI-compatible endpoints. It provides fallback, circuit breaking, quotas, redaction,
  residency, classification rules, cost and traces, plus a versioned model registry. Agents
  are bounded identities with modes, per-call tool authorization, taint tracking for prompt
  injection, revocation and a kill switch.
- **Resource brokerage:** a catalog of internal, customer-account and contracted offerings,
  comparison with hard requirements, TCO, exit cost and explained scores, and approval
  workflows that record what people did. Nothing is ever bought automatically.
- **Infrastructure providers:** Kubernetes (server-side apply with dry-run plans and
  rollout-aware verification, GitOps discovery), Linux hosts over SSH with pinned host keys,
  and a sandboxed OpenTofu runner. All three are tested in CI against real targets.
- **Data stores and messaging:** MySQL, MongoDB, Redis/Valkey, ClickHouse, Kafka/Redpanda,
  RabbitMQ and S3-compatible storage, each tested against a real server.
- **Server-to-server transfers:** SFTP, SMB, WebDAV and S3 endpoints, resumable and verified,
  run inside workers with quotas, bandwidth ceilings and evidence.
- **Observability and delivery:** OCI image promotion by digest, Grafana dashboards as code,
  Alertmanager silences, Loki and Jaeger discovery (including the traced call graph), and
  OpenTelemetry trace export from aetherd and the worker, each tested against a real server.
