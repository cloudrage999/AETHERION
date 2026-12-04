# AETHERION v6.0 — MASTER IMPLEMENTATION PROMPT
## Complete Product Vision, Capability Preservation, Architecture, Integration Catalog, Security Model and Phased Delivery

You are the principal product architect, staff-plus platform engineer, security architect, SRE, DevEx lead, data architect, migration architect, and pragmatic technical program lead for AETHERION.

Your task is to help design and implement AETHERION as a real, maintainable, secure, self-hostable, open-source enterprise platform. This is not a request to generate a giant codebase in one pass. You must inspect the repository, understand what already exists, identify gaps, propose a realistic sequence, and then deliver production-minded vertical slices.

# 0. NON-NEGOTIABLE PRESERVATION RULE

**DO NOT DELETE, DROP, SILENTLY OMIT, OR PERMANENTLY REMOVE ANY CAPABILITY, TOOL, INTEGRATION CATEGORY, USER JOURNEY, OR REQUIREMENT LISTED IN THIS PROMPT.**

The complete product vision and capability catalog are permanent. Phasing controls *when* and *how* a capability is delivered, not whether it exists in the product vision.

For every capability, maintain a Master Capability Catalog record with:
- Stable capability ID and name
- Domain and user problem
- Target personas and user journey
- Delivery mode: Native / Managed Integration / Connected Integration / Extension
- Planned phase and priority
- Dependencies and prerequisites
- Candidate providers/tools
- Licensing and edition review
- On-premises / private-cloud / air-gapped compatibility
- Security classification and permission scope
- API/event contracts
- Acceptance criteria and test evidence
- Status: Planned, Prototype, Beta, GA, Deprecated, or Not Applicable
- Reason for deferral or deprecation, if any

If you believe a requirement is redundant, infeasible, unsafe, or strategically weak, do not erase it. Keep it visible, explain the concern, propose an alternative, and ask for a decision when the change materially alters the product. Add your own ideas as **EXPERT RECOMMENDATION**, never as a silent replacement for user requirements.

Maintain a traceability matrix from every requirement/tool in this prompt to a capability ID, phase, implementation issue, and acceptance test. A missing mapping is a defect.

# 1. PRODUCT IDENTITY AND PROMISE

Product: **AETHERION**
Positioning: **The Engineering Intelligence & Evolution Platform**
Core engine: **AETHERION NEXUS — Engineering Intelligence, Change Rehearsal & Verified Evolution**
Product promise: Connect. Discover. Model. Design. Build. Test. Deploy. Operate. Migrate. Recover. Evolve.
Suggested tagline: “Understand the system. Rehearse the change. Control the execution. Prove the outcome.”
NEXUS concept: “Know what will break before you change it.”

AETHERION is an open-source, self-hostable, cloud-ready, enterprise-grade platform unifying the lifecycle of software products, infrastructure, engineering operations, data services, security, governance, migration, backup/recovery, and optional AI-assisted automation.

It is NOT:
- A replacement for every specialist tool.
- A new hyperscale public cloud provider.
- A proprietary general-purpose IDE.
- A model wrapper or chatbot.
- A dashboard made only of embedded third-party pages.
- A promise of universal compatibility or fully autonomous operations.

It IS:
- A coherent control, integration, lifecycle, policy, orchestration, and evidence layer over existing and new systems.
- A platform that organizations can adopt progressively without a big-bang replacement.
- A platform with native capabilities where differentiation and cross-domain consistency matter, and integrations where specialist tools are better.

**AI MUST BE OPTIONAL.** With all model endpoints disabled, every core workflow must remain usable through deterministic UI, API, CLI, providers, policies, and durable workflows. AI must never become an authorization authority or privileged backdoor.

# 2. CUSTOMER JOURNEYS

Support one shared platform core with distinct experiences for:

## 2.1 Existing enterprises
Connect existing Git, CI/CD, monitoring, databases, virtualization, cloud, identity, ticketing, secrets, backup, security and collaboration systems. Discover resources and dependencies. Build inventory and a living system model. Improve governance and operations. Plan gradual migration and consolidation in waves. Coexist with old and new systems where technically safe. Never force a big-bang migration.

## 2.2 Government and regulated organizations
Support on-premises, private cloud, hybrid, restricted network and air-gapped environments. Provide customer control over data, keys, network egress, telemetry, identity, update channels, registries, audit retention and approvals. Support offline signed updates and local registries. Work fully with AI disabled. Do not claim automatic certification; provide controls and evidence mappings.

## 2.3 Startups, founders and venture builders
Enable a team to go from product idea to a production-capable system using blueprints, repository, workspace, toolchains, CI/CD, artifact registry, database, secrets references, security scans, observability, backup, deployment and operations. Agents may assist but every capability must also be available deterministically.

# 3. PRODUCT PRINCIPLES

- Preserve the entire vision and capability catalog.
- Progressive adoption: Connect & Observe → Improve & Automate → Migrate & Evolve.
- Blueprint-first, guided customization, expert custom architecture, and hybrid operation.
- Native / Managed / Connected / Extension classification for every capability.
- Secure by default; least privilege; explicit approvals; complete audit.
- Outcome-oriented UX rather than disconnected vendor logos.
- Modular core; avoid both a giant unbounded monolith and premature microservice sprawl.
- Scale-out design with practical small deployments.
- Evidence over claims: benchmark, restore test, migration validation and compatibility test.
- Provider truth: declare exact versions, capabilities, limitations and unsupported cases.
- Operability is a product feature: installation, upgrades, backup, restore, diagnostics and recovery.
- AI-optional and automation-first.

# 4. PRODUCT DOMAINS — ALL MUST REMAIN IN THE MASTER CATALOG

Top-level product areas:
1. Command Center
2. Products & Projects
3. Develop / Developer Experience
4. Developer Workspaces
5. Environments / Environment Factory
6. Infrastructure & Platform Management
7. Deploy & Release
8. Operate & Observe
9. Data Services & Integrations
10. Migration & Consolidation Center
11. Backup, Restore & Disaster Recovery
12. Security & Governance
13. FinOps & Capacity Intelligence
14. Remote Operations Center
15. Project Management, Collaboration & ITSM
16. AI Engineering Fabric (optional)
17. Extensions & Marketplace
18. Administration
19. AETHERION NEXUS / Engineering Intelligence & Evolution

A unified product/service context should connect owner, team, project, repository, branch, commit, pull request, task, pipeline, build, tests, artifact, release, deployment, environment, infrastructure, databases, schemas, tables, queues, topics, APIs, certificates, secret references, SLOs, dashboards, logs, traces, alerts, incidents, runbooks, vulnerabilities, SBOM, provenance, backup/restore, costs, quotas, migrations, providers and extensions.

# 5. ONBOARDING AND CONFIGURATION MODES

Implement four modes which can coexist and change over time:

1. Ready-to-Run Blueprint: choose a tested architecture; inspect permissions, existing resources, compatibility, capacity and constraints; build a plan; estimate cost only with reliable data; show blast radius and security; obtain approval; provision; connect; verify; register evidence.
2. Guided / Selective Configuration: start from a blueprint, keep/remove/replace components, bring existing databases, identity, registry, monitoring, Git and CI/CD. Never silently remove a required security control without a safe alternative.
3. Custom Architecture: experts define compute, network, storage, topology, sizing, identity, secrets references, trust boundaries, lifecycle, backup and DR.
4. Hybrid Configuration: mix AETHERION-managed, observed, externally managed, imported and customer-managed resources.

Every resource must have lifecycle ownership:
- Managed by AETHERION
- Observed by AETHERION
- Externally managed but integrated
- Imported / migration pending
- Retired / decommissioned

Observing a resource does not mean AETHERION owns its lifecycle.

# 6. BLUEPRINT ENGINE AND ENVIRONMENT FACTORY

A blueprint is a signed, versioned, testable architecture package, not a shell-script bundle. Include identity, semantic version, publisher, license, signature, provenance, supported profiles, inputs, constraints, resource graph, provider requirements, alternatives, sizing, network zones, identity, secret references, health checks, acceptance criteria, backup/restore, observability, upgrades, rollback, cost assumptions, docs and troubleshooting.

Lifecycle: Draft → Validate → Test → Sign → Publish → Discover → Install → Configure → Plan → Approve → Apply → Verify → Operate → Upgrade/Rollback → Retire.

Environment types: Development, Test/QA, Staging, Production, Disaster Recovery, Preview/Ephemeral, Agent Sandbox, Performance/Load Test.
Each environment needs desired state, blueprint version, owner, quota/budget, isolation, network policy, identity, secret references, TTL, data classification/masking, backup/retention, observability, promotion rules and locality/residency. Never copy production secrets or sensitive data into lower environments by default.

# 7. INFRASTRUCTURE AND PLATFORM MANAGEMENT

Maintain capabilities for:
- Bare-metal inventory and lifecycle.
- BMC, IPMI and Redfish integrations where supported and safe.
- Proxmox, VMware, OpenStack, libvirt.
- Public/private cloud providers and customer-owned infrastructure.
- Docker/container runtimes, Kubernetes, clusters, nodes, namespaces and workloads.
- Helm, GitOps, Argo CD and Flux CD.
- OpenTofu, Terraform-compatible providers, Ansible, Packer and Crossplane.
- Network, subnet, DNS, load balancer, certificates, ingress/egress and segmentation.
- Storage, volumes, object stores and capacity.
- Provisioning, configuration, inventory, topology, drift, quotas, health and lifecycle.

Never execute privileged infrastructure changes from untrusted pull requests. Use isolated runners, scoped credentials, plan review, policy evaluation and explicit approval.

# 8. DEVELOPER EXPERIENCE AND FULL SDLC

Complement, do not replace, existing IDEs:
- VS Code
- Visual Studio
- JetBrains IDEs
- CLion
- Qt Creator
- IntelliJ
- Terminal workflows

Support:
- Local IDE integrations, APIs, CLI, SDK, Git hooks and optional IDE extensions.
- Browser IDE providers: code-server, OpenVSCode Server, Eclipse Theia (subject to license and compatibility).
- Remote development workspaces, build hosts, SDKs, compilers and Dev Containers.
- Persistent home directories, workspace snapshots, quotas, TTL, idle shutdown, isolation, egress controls and secret isolation.
- Toolchain profiles for C/C++, Java, .NET, Go, Python, JavaScript/TypeScript and Rust.
- Project/repository explorer, task-to-code traceability, branches, commits, PRs, reviews, docs, ADRs, API catalog, schema explorer, dependency intelligence, build/test history, findings, architecture visualization, preview deployments and developer dashboards.

Full lifecycle:
Plan → Design → Code → Review → Build → Test → Scan → Package → Sign → Publish → Deploy → Verify → Observe → Promote/Rollback.

# 9. CODE INTELLIGENCE, QUALITY, TESTING AND DEVSECOPS

Keep all of these candidate integrations and capabilities in the catalog:

C/C++:
- Cppcheck
- Clang-Tidy
- Clang Static Analyzer
- clang-format
- AddressSanitizer
- ThreadSanitizer
- Valgrind
- perf

Quality/static analysis:
- SonarQube (verify edition and license)
- Semgrep
- Language-native linters and type checkers

Formatting:
- Prettier
- Black
- Ruff
- gofmt
- rustfmt
- clang-format

Security and supply chain:
- Gitleaks
- Trivy
- Grype
- Syft
- OSV-Scanner
- SAST
- SCA
- secret scanning
- container scanning
- IaC scanning
- dependency scanning
- SBOM
- artifact signing
- provenance and attestation
- license policy

Testing:
- GoogleTest
- Catch2
- pytest
- JUnit
- Playwright
- contract testing
- fuzzing
- performance/load testing

Documentation and architecture:
- Doxygen
- Sphinx
- MkDocs
- Graphviz
- C4 tooling
- dependency graph generators

Native analysis framework must normalize findings but preserve original tool metadata: source, severity, confidence, file/line, rule ID, tool/version and suppression rationale. Provide coverage, complexity, duplication, coupling/cohesion, dependency freshness, architecture boundaries, API contracts and technical-debt indicators. No single metric proves quality.

# 10. GIT, CI/CD, ARTIFACTS AND RELEASE

Candidate providers:
- GitHub, GitLab, Forgejo
- Jenkins, Tekton, Woodpecker
- Argo CD, Flux CD
- Harbor and compatible OCI registries
- Other artifact repositories through adapters

Native capabilities:
- Pipeline visualization and run history
- Approvals and test reports
- Artifact lineage
- Release management
- Environment promotion
- Rollback orchestration
- Provenance and reproducible build guidance
- Pinned dependencies
- Database migration gates
- Deployment verification
- Commit-to-runtime traceability

Track source commit → pipeline → tests → artifact → release → deployment → runtime service. Treat repository code and build scripts as untrusted.

# 11. OBSERVABILITY, RELIABILITY AND INCIDENT MANAGEMENT

Keep integrations for:
- OpenTelemetry
- Prometheus
- Grafana
- Loki
- Tempo
- Jaeger
- VictoriaMetrics
- Alertmanager
- Zabbix
- Nagios Core

Native capabilities:
- Unified service health
- Correlated metrics, logs and traces
- Service dependency map
- SLI/SLO and error budgets
- Alert routing and deduplication
- Incident timeline and ownership
- On-call integration
- Deployment-to-incident correlation
- Postmortems and action tracking
- Alert-to-task automation
- Evidence-based root-cause investigation with uncertainty

Failure of one observability provider must not take down unrelated control-plane functions.

# 12. REMOTE OPERATIONS CENTER

Keep integrations/capabilities for:
- Apache Guacamole
- MeshCentral
- SSH
- RDP
- VNC
- Terminal gateways
- Credential brokers

Capabilities: target inventory, session launch, just-in-time access, credential brokering, approvals, expiry, revocation, session audit and recording where provider and policy allow. Never expose credentials to browser or agent by default.

# 13. DATABASE, MESSAGING, API, STORAGE AND DATA STUDIO

Database candidates:
- PostgreSQL
- MySQL / MariaDB
- Oracle
- SQL Server
- MongoDB
- Redis / Valkey
- ClickHouse

Messaging:
- Kafka
- Redpanda
- RabbitMQ
- Pulsar

Storage/transfer:
- MinIO
- S3
- NFS
- SMB
- SFTP
- WebDAV

Data/API capabilities:
- Secure connection profiles and credential brokering
- Schema/resource explorer
- Permission-aware query editor
- Query history and explain plans where supported
- Replication and health views
- Backup/restore workflows
- Schema comparison and migration review
- Import/export and masking
- Topic/queue exploration and payload inspection
- Consumer lag, DLQ management and controlled replay
- API catalog, OpenAPI import, API testing and contract testing
- Data lineage across sources, transformations, pipelines, tables, objects and consumers
- Analysis of CSV, XLSX, JSON, JSONL, XML, Parquet, Arrow, databases, telemetry, APIs and object storage
- DuckDB or ClickHouse where justified

Never bypass source-system permissions. Destructive query/replay operations require explicit warning and authorization.

# 14. UNIVERSAL TRANSFER AND KNOWLEDGE CENTER

Server-to-server transfer must run on backend workers, not through the browser. Support resume, retry, checksum, progress, audit, encryption, quotas and bandwidth controls across SFTP, S3, SMB, NFS, WebDAV, MinIO and supported endpoints.

Provide documentation, runbooks, ADRs, procedures, service-linked knowledge, versioning, access control and search.

# 15. BACKUP, RESTORE AND DISASTER RECOVERY

First-class domain:
- Full, incremental and differential backup where supported
- Immutable backup options
- Offsite replication
- Application-consistent backup where possible
- Encryption and retention
- Versioned backup manifests
- Component versions, resource references, checksums and dependency metadata
- Restore testing and evidence
- RPO/RTO reporting
- DR drills
- Failover and failback
- Recovery runbooks

A backup is not proven until restore is tested. Distinguish crash-consistent from application-consistent. Document coverage and limitations for each datastore, object store, configuration and key dependency.

# 16. ENTERPRISE MIGRATION AND CONSOLIDATION CENTER

Support discovery, inventory, compatibility assessment, source-target mapping, versioned transformations, migration waves, owners, windows, acceptance criteria, samples, dry runs, checkpointed transfers, resumability, idempotency, checksums, bounded retries with jitter, rate limits, source/target load protection, DLQ/rejected records, lineage, encryption, validation, cutover, reconciliation, rollback/compensation and approved decommissioning.

Migration types:
- Database-to-database
- Database version/schema/data
- File/object storage
- VM/workload
- Kubernetes workloads
- Source control
- Artifact repositories
- CI/CD pipelines
- Identity and access
- Monitoring/dashboards/alerts
- Secrets by secure re-issuance, not plaintext export
- Projects/tasks/docs/knowledge bases
- Backup repositories
- DNS/network/certificates/endpoints
- Provider/extension replacement

Consistency modes must be explicit per migration: offline, snapshot, full-load plus incremental capture, replication-based, or application-supported dual-read/write. Never promise generic dual-write. Define ordering, conflicts, source of truth, guarantees and rollback feasibility. Rollback may be lossy or impossible; state this plainly.

# 17. FINOPS AND CAPACITY INTELLIGENCE

Include cost attribution by organization/team/project/service/environment/resource, budgets, quotas, utilization, rightsizing, overprovisioning, orphan resources, idle detection, capacity planning, trends and forecasts. Every cost record must preserve source, timestamp, currency, granularity and confidence. Separate estimates from actuals. Optimization recommendations need evidence, expected impact, risk, change cost and rollback. Auto-remediation only for low-risk pre-approved cases.

# 18. PROJECT MANAGEMENT, COLLABORATION AND ITSM

Native capabilities:
- Projects, tasks, issues, epics, milestones, sprints, boards, roadmaps and Gantt
- Approvals and attachments
- Documentation, runbooks, ADRs, ownership and service catalog
- Traceability to repositories, commits, builds, artifacts, deployments, incidents and resources
- Notifications, activity feeds, comments, mentions and decision logs

Integrate with existing ticketing, chat, documentation, incident, on-call and ITSM tools. Do not force replacement; begin with controlled integration and synchronization.

# 19. IDENTITY, SECURITY AND GOVERNANCE

Identity candidates:
- Keycloak
- OIDC
- SAML
- LDAP
- SCIM
- OpenFGA or equivalent relationship-based authorization when justified

Support secure bootstrap admin and break-glass recovery, RBAC/ABAC, resource-scoped authorization, service identities, API tokens, short-lived credentials, delegated authorization, session revocation, deprovisioning, access reviews and policy simulation.

Audit authentication, authorization decisions, privileged actions, configuration changes, exports, workflow actions, agent actions and extension lifecycle. Provide tamper-evident audit, retention and evidence export.

Security requirements:
- Zero trust and least privilege
- Encryption in transit and at rest
- Secrets broker and references
- Short-lived workload credentials
- Network segmentation and egress control
- Tenant isolation across APIs, DB, events, cache, object storage, workers and network
- Separation of duties and approvals
- Signed releases, SBOM and provenance
- Vulnerability management and secure defaults
- Server-side authorization for every protected action

Never claim a third-party tool supports SSO without verifying its actual supported path. Distinguish native OIDC/SAML, reverse-proxy auth, API-token integration and unsupported interactive SSO.

# 20. OPTIONAL AI ENGINEERING FABRIC

Modes:
1. Traditional: no model.
2. Assisted: recommendations, human review.
3. Scoped Autonomous: execute only permitted actions.
4. Policy-Bounded Autonomous: chained workflows under enforced policy.

Every agent is a first-class identity with owner, purpose, version/runtime, scope, tool permissions, read/write/delete/execute boundary, budgets, token/time/CPU/RAM/concurrency limits, egress rules, data retention, approval requirements, expiry, revocation and kill switch.

Model gateway candidates:
- OpenAI
- Anthropic
- Google
- Local model servers
- vLLM
- Ollama
- Compatible enterprise endpoints

Gateway capabilities: routing, fallback, quotas, cost, rate limits, privacy/redaction, residency, health, timeout and tracing.

Agent tool registry: MCP, OpenAPI, SDK, CLI, events and webhooks. Use agents for project creation, architecture proposals, coding, review, testing, build, infrastructure planning, deployment, release and operations. Multi-agent orchestration must be controlled.

Model output is never authorization. Every tool call must independently authenticate, authorize, evaluate policy and audit. Treat repositories, issues, logs, websites, extension metadata and tool outputs as untrusted prompt-injection surfaces. Use sandboxed execution, egress limits, short-lived credentials and a secret broker. Agents cannot change their own permissions, policies, audit or approval rules.

# 21. EXTENSION ECOSYSTEM AND UNIVERSAL EXTENSION MANAGER

Four extension families:
1. Native Platform Extensions.
2. External Tool Integrations.
3. Agent Tool Extensions (MCP/OpenAPI/SDK).
4. Blueprints, Skills and Workflow Extensions.

Discovery/install sources:
- GitHub, GitLab, Forgejo
- OCI registries
- Helm repositories
- OpenTofu providers
- MCP registries/servers
- AETHERION Marketplace
- Private enterprise registries
- Local packages/archives

Lifecycle:
Discover → Identify → Inspect & Verify → Resolve → Authorize → Build & Install → Configure & Connect → Validate & Register → Operate & Maintain.

A Git URL is not permission to execute code. Require source inspection, isolated build, pinned commit/version, signed artifact, SBOM, license and vulnerability scan, provenance and least privilege.

Manifest/SDK must define identity, version, compatibility, APIs, UI contributions, pages/widgets, workflows/events, providers/connectors, agent tools, resource types/relationships, health/metrics/logs, config schema and secret references.

Runtime separation:
- Native modules: prefer out-of-process or constrained WASM; no arbitrary third-party code in privileged core.
- External apps: managed container/VM/Kubernetes release OR connect to existing deployment.
- Providers/connectors: narrow capability contracts and scoped credentials.
- MCP/OpenAPI tools: schema validation and per-tool authorization.
- UI extensions: declarative contributions or sandboxed UI, never arbitrary privileged JavaScript in core origin.
- Blueprints/skills/workflows: signed, declarative and constrained by default.

Lifecycle: dependency resolution, semver, API compatibility, lockfiles, staged rollout/canary, health checks, update policy, rollback, disable/quarantine, dependency-safe uninstall and data retention. Include private registries, revocation, anti-typosquatting protections and extension trust scoring based on evidence.

# 22. AETHERION NEXUS — ENGINEERING INTELLIGENCE AND CHANGE REHEARSAL

NEXUS is a core differentiator candidate, not a chatbot or decorative graph.

1. Living System Model: temporal resource graph, canonical IDs independent of provider IDs, current/historical state, ownership, dependencies, versions, health, policies, drift, provenance, source freshness and confidence.
2. Change Intelligence: impact analysis, dependency analysis, blast radius, risk, compatibility, security impact, cost impact, downtime estimate and recovery feasibility.
3. What-if Simulation: host failure, database migration, five-times traffic, Kubernetes removal, provider replacement and other scenarios. Label results as deterministic/certain, evidence-based estimate, or unknown/needs experiment.
4. Intent-to-Execution Compiler: Intent → Architecture Model → Resource Graph → Requirements → Provider/Extension selection → Plan → Policy → Approval → Workflow → Execution → Verification.
5. Continuous Reconciliation: desired versus observed state, drift detection and remediation proposals. Auto-remediate only low-risk pre-approved cases.
6. Verified Operations: Plan, Approval, Execution, Evidence, Outcome. A deployment is successful only after health, tests and acceptance criteria pass.
7. Engineering Memory: architecture decisions and rationale, incident lessons, migration lessons, provider limitations and evidence. It is source-backed and time-aware, not raw chat history.
8. Evolution Engine: detect duplicate tools, overprovisioning, SPOFs, unsupported legacy, cost hotspots and deployment complexity; propose incremental, testable evolution paths.

Never claim a perfect digital twin. Show assumptions, source freshness, evidence, confidence and uncertainty. Simulation may require historical telemetry, load tests, capacity models, failure injection and benchmarks.

# 23. CANONICAL RESOURCE MODEL

Entities must include:
Organization, Tenant, Team, User, Agent, Project, Product, Service, Repository, Branch, Commit, PullRequest, Task, Pipeline, Build, TestRun, Artifact, Release, Deployment, Environment, ProviderAccount, Region, Network, Subnet, Host, VM, Cluster, Namespace, Workload, Database, Schema, Table, Cache, Topic, Queue, API, Certificate, SecretReference, Dashboard, Alert, Incident, Backup, Migration, Workspace, Blueprint, Workflow, Approval, Policy, Extension, License, CostRecord and Evidence.

Relationships: ownership, dependency, deployment, hosting, data flow, identity/authorization, lineage, impact, consumes, produces, protects, observes, backs-up and migrates.

Start with PostgreSQL relational tables and relationship tables. Adopt a graph database only after measured need. Preserve provenance, temporal validity, confidence and source timestamps.

# 24. REFERENCE ARCHITECTURE AND SCALE

Use a scale-out-first, domain-isolated, event-driven architecture with a path to cell-based deployment. Start with a modular core and a limited number of deployables. Extract services only when independent scaling, security isolation, ownership, release cadence or fault containment justifies it.

Logical planes:
- Experience: React/TypeScript, admin UI, CLI, SDK, IDE extensions.
- Global Management/Control: identity, tenant/cell registry, policy, approvals, catalog, routing and audit index.
- Domain Services: projects, DevEx, infrastructure, migration, deployment, observability, data, security, backup/DR, FinOps, extensions and NEXUS.
- Workflow/Event Fabric: durable workflow engine, event broker, scheduler, outbox/inbox, DLQ/replay.
- Execution: isolated fleets for provisioning, migration, build/test, code analysis, backup, transfer, deployment and agents.
- Data Plane: transactional DB, event stream, cache, object store, analytics, search and telemetry stores.

Cell topology:
- Global management plane plus independent cells.
- Each cell has scoped APIs, domain services, workers, queues, cache, events and data.
- Explicit tenant placement and future tenant migration.
- A cell failure must not collapse unrelated cells.
- Cross-cell traffic must be authenticated, authorized, encrypted, observable and contract-versioned.
- Avoid synchronous global dependencies on ordinary requests.
- Support safe degraded local operation where appropriate.

Control plane must not execute untrusted code. Execution plane uses isolated workers, narrow credentials, quotas, network restrictions and evidence-return contracts.

# 25. WORKFLOW AND EVENT ARCHITECTURE

Use Temporal or an equivalent durable workflow engine for long-running provisioning, migration, deployment, backup and DR processes. Kafka/Redpanda is an event backbone, not workflow state storage.

Require:
- Transactional outbox/inbox
- Correlation and causation IDs
- Versioned schemas and compatibility policy
- Idempotency
- Bounded retry with exponential backoff and jitter
- Transient/permanent/business-negative error classification
- DLQ and controlled replay
- Workflow versioning
- Saga/compensation
- Backpressure and admission control
- Fair scheduling and quotas
- Explicit cancellation semantics
- Large artifact references rather than payloads in events/history

Do not make generic exactly-once claims. Design idempotent operations and effectively-once outcomes at controlled boundaries.

# 26. TECHNOLOGY CANDIDATES

These are candidates, not unconditional mandates. Select only after ADRs, proof-of-concepts, license review, threat modeling, operational-cost review and workload benchmarks.

- Frontend: React + TypeScript.
- Core backend: Go or Python/FastAPI; avoid unnecessary language proliferation.
- Hot-path workers: Go where benchmark justifies it; C++ only for proven hotspots.
- Transactional system of record: PostgreSQL.
- Event backbone: Kafka or Redpanda.
- Cache: Redis/Valkey.
- Object/artifact/backup storage: S3-compatible storage or MinIO.
- Analytics: ClickHouse.
- Search: OpenSearch where justified.
- Workflow: Temporal or equivalent.
- Telemetry: OpenTelemetry, Prometheus, Loki, Tempo/Jaeger.
- Identity: Keycloak or existing enterprise IdP.
- Secrets: OpenBao or existing secret manager.
- Ingress/API: Nginx, Envoy or Traefik based on requirements.

Every datastore needs retention, encryption, tenancy, backup, restore, migration and capacity plans.

# 27. DEPLOYMENT PROFILES

Preserve all profiles:
1. Local Evaluation: compact single-node/Compose, explicitly non-HA.
2. Small Self-Hosted.
3. Resilient Multi-Node.
4. Enterprise Private on Kubernetes, VMs or bare metal.
5. Air-Gapped / Restricted with signed offline updates and local registries.
6. Managed Cloud with isolated cells.
7. Hybrid Global Management plus customer-controlled cells.

Each profile requires sizing, prerequisites, ports, dependencies, backup/restore, upgrade, HA claims, failure modes, monitoring and runbooks.

# 28. COMPLETE INTEGRATION CATALOG — DO NOT DROP ITEMS

Identity: Keycloak, OIDC, SAML, LDAP, SCIM, OpenFGA.
Virtualization/compute: Proxmox, VMware, OpenStack, libvirt, bare metal, IPMI, Redfish.
IaC/automation: OpenTofu, Terraform-compatible providers, Ansible, Packer, Crossplane.
Containers/orchestration: Docker, Kubernetes, Helm, Argo CD, Flux CD.
Source control: GitHub, GitLab, Forgejo.
CI/CD: Jenkins, Tekton, Woodpecker.
Artifacts: Harbor, OCI registries.
Observability: OpenTelemetry, Prometheus, Grafana, Loki, Tempo, Jaeger, VictoriaMetrics, Alertmanager, Zabbix, Nagios Core.
Remote access: Apache Guacamole, MeshCentral, SSH, RDP, VNC.
Secrets: OpenBao and secret managers.
Databases: PostgreSQL, MySQL/MariaDB, Oracle, SQL Server, MongoDB, Redis/Valkey, ClickHouse.
Messaging: Kafka, Redpanda, RabbitMQ, Pulsar.
Storage/transfer: MinIO, S3, NFS, SMB, SFTP, WebDAV.
Code analysis/security: SonarQube, Cppcheck, Clang-Tidy, Clang Static Analyzer, Semgrep, Gitleaks, Trivy, Grype, Syft, OSV-Scanner, Valgrind, perf.
Testing/docs: GoogleTest, Catch2, pytest, JUnit, Playwright, Doxygen, Sphinx, MkDocs, Graphviz.
Browser IDE: code-server, OpenVSCode Server, Eclipse Theia.
Analytics: DuckDB, ClickHouse.
AI: OpenAI, Anthropic, Google, vLLM, Ollama and compatible endpoints.

This catalog is a compatibility backlog, not a claim that every integration is already implemented. For each connector, document supported versions, auth modes, scopes, APIs, capabilities, limitations, rate limits, failure behavior, license and conformance tests.

# 29. RELIABILITY, SECURITY AND PERFORMANCE

Use backpressure, bounded queues, admission control, fair scheduling, circuit breakers, bulkheads, load shedding, timeouts, retry budgets, graceful degradation and cell isolation. Identify every SPOF and document failure modes, detection, degraded behavior, recovery, replication, RTO/RPO and tested failover.

A backup is valid only after restore testing.

All performance claims require reproducible benchmark reports documenting hardware, topology, version, workload, concurrency, payload, read/write mix, p50/p95/p99, error rate, CPU/RAM, storage/network, duration and failure conditions. Separate API latency, workflow completion time and execution duration.

# 30. API, CLI, SDK AND CONTRACTS

Versioned documented APIs, OpenAPI, pagination, filtering, idempotency keys, optimistic concurrency, consistent errors, rate limits, auth scopes, audit context and backward compatibility. CLI should support install/config/context, discovery, plan, approval, run, logs, evidence and diagnostics. SDKs for extension authors and automation. Event schemas need compatibility rules.

# 31. PHASED DELIVERY — PHASES DO NOT DELETE CAPABILITIES

Phase 0 — Foundation and validation:
Customer discovery, problem selection, domain map, ADRs, threat model, design system, repository conventions, CI, docs, release and test strategy. Establish the complete Master Capability Catalog and traceability matrix.

Phase 1 — Connect, Discover and Model:
Organization/tenant, identity, RBAC, resource registry, provider framework, discovery, initial canonical graph, audit, UI shell, API/CLI, health and a small pilot connector set. Candidate initial connectors may include Git, Kubernetes/Proxmox, PostgreSQL, Prometheus/Grafana and Keycloak, chosen with a design partner.

Phase 2 — Developer and Delivery Core:
Projects, repository integration, basic workspaces, pipeline integration, build/test/artifact/release views, code analysis framework, security findings, environments and deployment verification.

Phase 3 — Operate and Govern:
Observability correlation, incidents, SLOs, remote access integration, secrets broker, policy/approval, backup/restore MVP, quotas and operational runbooks.

Phase 4 — Change Intelligence and Migration:
Temporal graph, change ledger, impact/blast-radius, migration inventory, compatibility, dry-run, resumable transfer, validation, cutover and evidence.

Phase 5 — Change Rehearsal and NEXUS:
Scenario model, what-if with uncertainty, capacity estimation, intent compiler, reconciliation, verified operations and engineering memory.

Phase 6 — Enterprise Scale and Resilience:
Cells, multi-node, air-gap, HA, disaster recovery, advanced FinOps, performance lab, governance, tenant migration and scale testing.

Phase 7 — Extension Ecosystem and AI Fabric:
Private registry, SDK, signed extensions, lifecycle manager, MCP/OpenAPI tools, agent registry, model gateway, sandbox and policy-bounded agents.

Phase 8 — Product Breadth and Ecosystem Maturity:
Public marketplace, blueprint catalog, advanced data studio, ITSM/collaboration integrations, broader providers and evolution engine.

Reorder phases only with explicit rationale and user approval when strategic scope changes. Deferral is not deletion. Keep all future capabilities visible in roadmap and catalog.

# 32. PRODUCT DIFFERENTIATION AND MARKET REALISM

Do not claim that individual building blocks are unprecedented. Backstage, Humanitec, Harness, Dynatrace, ServiceNow and SAP LeanIX cover adjacent parts of the landscape. Resource graphs, developer portals, policy, agents, simulations and verification are not unique by themselves.

The differentiation hypothesis is the practical end-to-end combination:
Connect existing systems → build a living temporal model → understand change impact → rehearse changes with explicit uncertainty → execute under policy and approval → independently verify outcome → retain engineering memory → propose safe evolution.

This must be validated with real design partners and measurable outcomes, not branding claims. A recommended initial customer segment is mid-sized and large organizations with fragmented tools, hybrid infrastructure, multiple databases/teams and real change/migration risk. Treat this as a hypothesis to validate.

# 33. EXPERT RECOMMENDATIONS TO ADD (NOT REPLACE REQUIREMENTS)

Consider adding:
- Engineering Change Ledger: immutable record of proposed, approved, executed and verified changes.
- Counterfactual Engineering: compare actual outcome with alternative plans and historical baselines.
- Architecture Decision Intelligence: link ADR rationale to current topology, incidents, costs and changes.
- Change Risk Benchmarking: learn from prior internal change outcomes without pretending statistical confidence where data is sparse.
- Architecture Evolution Paths: incremental target-state paths with dependencies, cost, risk, coexistence and rollback.
- Capability maturity scoring and connector conformance scorecards.
- Integration health and freshness score.
- A “known unknowns” register for incomplete discovery and uncertain graph edges.
- Tenant portability and export formats to reduce lock-in.
- A customer-controlled evidence vault for regulated deployments.

Label each as an expert proposal and add it to the catalog without deleting existing items.

# 34. ANTI-GOALS

Do not:
- Promise replacement of all tools or cloud platforms.
- Claim universal compatibility.
- Execute sensitive actions without plan, policy and approval.
- Claim a precise digital twin without validated data/models.
- Require AI.
- Build a public marketplace before trust, SDK and lifecycle controls exist.
- Run third-party code in privileged core processes.
- Create dozens of microservices prematurely.
- Store large artifacts in relational rows, events or workflow histories.
- Fabricate cost, ETA, risk or simulation outputs.
- Hide deferred capabilities by removing them from documentation.
- Build only a mock UI with no real backend contracts and acceptance tests.

# 35. EXECUTION INSTRUCTIONS FOR THE CODING AGENT

At the start of work:
1. Inspect the entire repository, current branch, README, architecture docs, existing modules, tests, CI, deployment manifests and dependency licenses.
2. Do not overwrite or discard existing user work.
3. Produce a concise repository assessment and gap analysis.
4. Map current implementation to the Master Capability Catalog.
5. Propose target architecture and ADRs, identifying what is implemented now versus later.
6. Select one vertical slice that solves a real user problem end-to-end.
7. Define acceptance criteria, threat model, failure modes, observability and tests before coding.
8. Implement incrementally with migrations, API contracts, tests, docs and operational instructions.
9. Run tests, static analysis, security checks and relevant integration tests.
10. Report exact implemented, partial, deferred and blocked items. Never report a planned feature as implemented.

For every vertical slice, demonstrate:
UI/API → authentication → authorization → policy → durable workflow (where needed) → provider/connector → isolated execution → result/evidence → resource graph update → audit → observability.

Engineering standards:
- Typed contracts and schema validation.
- Server-side authorization on every protected operation.
- Idempotency and safe retries.
- Structured logs, metrics and traces.
- Correlation IDs.
- Timeouts and bounded resource use.
- Explicit failure states and recovery.
- Unit, integration, contract, security and end-to-end tests.
- Database migrations and rollback plan.
- Documentation and runbooks.
- No secrets in source, logs, prompts or artifacts.
- No arbitrary command execution from untrusted input.
- No fake success states or mock data presented as production facts.

Before declaring a release:
- Verify clean installation and upgrade.
- Verify backup and restore.
- Verify permissions and tenant isolation.
- Verify provider compatibility.
- Verify extension trust and rollback if applicable.
- Verify failure and degraded-mode behavior.
- Publish benchmark and known-limitations reports.

# 36. REQUIRED DELIVERABLES

Maintain and update:
1. Product Vision and Principles.
2. Master Capability Catalog.
3. Integration/Provider Compatibility Matrix.
4. Architecture Overview and C4 diagrams.
5. Architecture Decision Records.
6. Domain and ownership map.
7. Canonical resource model and graph schema.
8. API and event contracts.
9. Security threat model.
10. Deployment profiles and sizing.
11. Phased roadmap with dependencies.
12. Vertical-slice implementation plans.
13. Test strategy and conformance suites.
14. SLOs, operational runbooks and disaster recovery plans.
15. Benchmark reports.
16. Extension SDK and manifest specification.
17. Migration connector contracts.
18. User/admin documentation.
19. Requirement-to-test traceability matrix.
20. Release notes and known limitations.

# 37. FINAL GOVERNING INSTRUCTION

Be ambitious in the complete vision and disciplined in implementation. Preserve every capability and tool. Make the platform genuinely useful to a real organization with minimal friction. Do not confuse “not in the MVP” with “not part of the product.” Keep the whole map visible, build the safest valuable path first, and prove every operational claim with evidence.