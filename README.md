<div align="center">

<img src="web/public/favicon.svg" width="88" alt="AETHERION logo" />

# AETHERION

### The engineering intelligence & verified-operations platform

**Know what you run. See what a change will break. Change it safely. Prove what happened.**

[![CI](https://img.shields.io/badge/CI-GitHub_Actions-2088FF?logo=githubactions&logoColor=white)](.github/workflows/ci.yml)
![Go](https://img.shields.io/badge/Go-1.26-00ADD8?logo=go&logoColor=white)
![React](https://img.shields.io/badge/React-19-61DAFB?logo=react&logoColor=black)
![TypeScript](https://img.shields.io/badge/TypeScript-7-3178C6?logo=typescript&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16%20%7C%2017-4169E1?logo=postgresql&logoColor=white)
![License](https://img.shields.io/badge/license-Apache--2.0-blue)
![Stage](https://img.shields.io/badge/stage-pre--alpha-orange)

[Why](#the-problem) · [What it does](#what-aetherion-does) · [Tour](#a-tour-of-the-console) · [Quick start](#quick-start) · [Status](#honest-status) · [Architecture](#architecture) · [Roadmap](ROADMAP.md) · [Vision](docs/PRODUCT_VISION.md)

<img src="docs/assets/screenshots/command-center.png" alt="AETHERION Command Center" width="100%" />

</div>

---

## The problem

Modern engineering organisations run hundreds of systems: databases, clusters, queues, clouds, SaaS. Each one
has its own console, its own inventory and its own "apply" button. When something has to change, the same three
questions come up every time, and nobody can answer them with evidence:

> **1. What exists, and what depends on it?**
> **2. If I change this, what will break?**
> **3. Did the change actually work, and can I prove it to an auditor six months from now?**

Teams fill the gap with spreadsheets, tribal knowledge, Slack threads and hope. Tools report *"applied"* and
everyone assumes *"working"*. Post-incident reviews start with *"we didn't know that depended on it."*

## What AETHERION does

AETHERION is a self-hostable control plane that puts **one living model of your systems** behind **one trusted
change pipeline**.

<table>
<tr>
<td width="50%" valign="top">

#### 🧭 Discover and understand
Connect a system and AETHERION builds a **temporal resource graph** from real discovery. Every relationship
records *how* it was learned (observed config, runtime, declared, inferred) and *how confident* it is. Rewind the
graph to any point in time with the time machine.

</td>
<td width="50%" valign="top">

#### 💥 Predict the blast radius
**NEXUS**, the analysis core, walks the graph to show what a change touches, path by path, with confidence,
evidence, assumptions, freshness and an explicit list of unknowns. It never shows a guess as a fact.

</td>
</tr>
<tr>
<td valign="top">

#### 🛡️ Change through one verified pipeline
Every change follows the same path: **intent → plan → impact → risk → policy → approval → isolated execution →
independent verification → evidence**. A change is `succeeded` only after a separate verifier re-observes the
target. *Executed* never means *succeeded*.

</td>
<td valign="top">

#### 🔏 Prove everything
A **hash-chained audit log** catches tampering. **Content-addressed evidence bundles** can be re-verified in your
browser or offline with the CLI. You don't have to trust the platform's word: you can check the hashes yourself.

</td>
</tr>
<tr>
<td valign="top">

#### 📦 Package infrastructure as signed blueprints
Describe a set of resources once in YAML: typed inputs, constraints, bindings and a dependency graph. Blueprints
are validated against the installed providers, then **signed with your organisation's Ed25519 key**. Installs
re-check the signature and refuse anything that was tampered with.

</td>
<td valign="top">

#### ♻️ Run environments that clean up after themselves
Install a blueprint as a sandbox, preview or test environment. Each resource becomes an ordinary change in
dependency order. When the **TTL** expires, teardown runs in reverse and **every removal is verified**, so
temporary environments really are temporary.

</td>
</tr>
</table>

### Who it is for

- **Platform and SRE teams** who need one inventory, one approval flow and one audit trail across many systems.
- **Security and compliance teams** who need evidence they can verify, not screenshots and promises.
- **Engineering leaders** who want to modernise incrementally, and know the impact of each step before taking it.
- **Startups** that want production-grade discipline (approvals, audit, verification) from day one, without
  building it themselves.

### What makes it different

| Typical tooling | AETHERION |
|---|---|
| "Applied successfully" | `succeeded` only after an **independent verifier** re-observes the target. Otherwise `verification_failed` or `inconclusive`. |
| Dependency maps drawn by hand, or guessed | Relationships carry their **discovery method and confidence**; inferred edges are labelled as inferred. |
| Audit logs you have to trust | A **SHA-256 hash chain** per organisation, append-only in the database, verifiable on demand. |
| "AI-powered" everything | **AI is optional.** Every feature and the whole test suite run with AI disabled. |
| Demo data dressed up as real | **Simulated providers are labelled** in the API, UI, audit and evidence. |
| A feature list in the marketing site | An **honest capability catalog**: 596 capabilities, each with a status; moving past `planned` requires test evidence. |

## A tour of the console

| | |
|---|---|
| **Resource graph and time machine.** Explore entities and evidence-backed relationships, rewind to any moment, and select a node to see its blast radius with per-path confidence. | <img src="docs/assets/screenshots/graph-blast-radius.png" alt="Resource graph with blast radius" /> |
| **Verified changes.** Each change shows its plan, impact, transparent risk factors, the policy rules that fired, approvals, and the verifier's checks. | <img src="docs/assets/screenshots/change-verified.png" alt="Verified change" /> |
| **Approvals with separation of duties.** Production and destructive changes wait for the right role. Requesters can't approve their own changes. | <img src="docs/assets/screenshots/change-approval.png" alt="Change awaiting approval" /> |
| **Signed blueprints.** Write YAML and see validation, the digest and the resource graph update as you type. Publishing signs and freezes the version. | <img src="docs/assets/screenshots/blueprint-signed.png" alt="Signed blueprint with resource graph" /> |
| **Live environments.** Watch each resource move through its change, check the TTL, and tear down with verification. | <img src="docs/assets/screenshots/environment-detail.png" alt="Environment with live resource graph" /> |
| **Resources with explicit rights.** Record who provides each system and who holds IP, data and infrastructure rights; projects use it only through approved allocations. | <img src="docs/assets/screenshots/resources.png" alt="Resource with rights, usage and allocations" /> |
| **Safe upgrades.** Preview exactly what moving to a new blueprint version does to each resource, then roll back to any earlier revision. | <img src="docs/assets/screenshots/environment-upgrade-plan.png" alt="Upgrade plan preview" /> |
| **Evidence you can check yourself.** The console re-hashes every evidence item in your browser with Web Crypto. `aeth evidence verify` does the same offline. | <img src="docs/assets/screenshots/evidence-verified.png" alt="Evidence verified in the browser" /> |
| **Honest capability catalog.** Every capability from the vision, with phase, maturity and the tests that back each claim. | <img src="docs/assets/screenshots/capability-catalog.png" alt="Capability catalog" /> |

## How a change flows

```mermaid
flowchart LR
  I([Intent]) --> P[Plan<br/>execution plane]
  P --> X[Impact<br/>NEXUS blast radius]
  X --> R[Risk<br/>aether.risk.v1]
  R --> Po{Policy<br/>aether.change.v2}
  Po -- deny --> D([policy_denied])
  Po -- require approval --> A[Approval<br/>separation of duties]
  Po -- allow --> E
  A --> E[Execute<br/>isolated worker]
  E --> V[Independent verification]
  V -- verified --> S([succeeded])
  V -- drifted --> F([verification_failed])
  V -- unsure --> N([inconclusive])
  S & F & N --> Ev[(Evidence bundle<br/>+ audit chain)]
```

Blueprints and environments use exactly this pipeline. An environment is a set of changes started in dependency
order, so it gets the same policy, approvals and verification as anything else.

## Quick start

### Option A: local binaries (fastest)

Requires Go 1.26+, Node 22+, PostgreSQL 16+ and `make`.

```bash
git clone https://github.com/<you>/aetherion.git && cd aetherion
createdb aetherion_dev            # a local PostgreSQL database
make web                          # build the console
make dev                          # control plane on :8080 + one worker, demo data seeded
```

Open **http://localhost:8080** and sign in with the credentials that `make dev` prints.

The demo seed adds a **simulated** platform (cluster, deployments, a database, a cache, a topic), labelled as
simulated everywhere, plus two signed example blueprints. You can try the whole pipeline without real
infrastructure. For real discovery, add a PostgreSQL connection under **Connections → Add connection**.

### Option B: Docker Compose

```bash
cp deploy/compose/.env.example deploy/compose/.env    # replace every value
make compose-up                                       # PostgreSQL 17 + aetherd + 2 workers
```

> This profile is for evaluation: one node, explicitly **not** highly available. `make compose-smoke` (run in CI on
> every push) builds the images, starts this stack with fresh random secrets and checks health, the bootstrap
> login, discovery and a change applied and verified through the two worker containers, and that state survives
> a control-plane restart. Building behind a TLS-inspecting proxy: `EXTRA_CA=/path/ca.pem make compose-smoke`
> passes the CA as a build secret, never into an image layer.

### Five-minute walkthrough

1. **Command Center**: totals, audit-chain status and the live event feed.
2. **Resource Graph**: click `orders-primary` to see what depends on it, then drag the time-machine slider back.
3. **Changes → Request change**: pick the simulated connection, *Scale deployment*, environment `development`.
   Watch it plan, auto-approve, execute and verify live.
4. Request the same change in **production**: policy requires approval, and you can't approve your own change.
5. Tick **fail_verification** on a simulated change. The apply "succeeds", the target drifts back, and the verifier
   reports `verification_failed`.
6. **Blueprints → Checkout load test → Install** into a `performance` environment, then **Tear down**.
7. **Evidence → Verify in browser**, then **Audit Log → Verify chain**.

### CLI

```bash
make build
export AETH_URL=http://localhost:8080
./bin/aeth login --email admin@aetherion.local
./bin/aeth changes create --connection <id> --op simulated.scale_deployment \
    --param deployment=checkout --param replicas=4 --env development --wait
./bin/aeth blueprints validate blueprints/examples/analytics-sandbox.yaml
./bin/aeth envs create --name sbx-1 --type sandbox --blueprint analytics-sandbox \
    --input database=warehouse --bind warehouse=<postgres-connection-id> --ttl 4 --wait
./bin/aeth audit verify
./bin/aeth evidence download <id> -o bundle.json && ./bin/aeth evidence verify bundle.json
```

### SDKs

Go (`pkg/client`), Python (`sdk/python`) and TypeScript (`sdk/typescript`) clients are generated from
`api/openapi.yaml` with one method per operation (`make sdk`), and all three are tested against a real
control plane. See the [SDK guide](docs/guides/sdks.md).

## Honest status

AETHERION is **pre-alpha**. The [vision](docs/PRODUCT_VISION.md) is very large: it runs from idea to production
and continuous evolution. This repository implements a deep, tested vertical slice of it, and tracks everything
else in the [capability catalog](docs/CAPABILITY_CATALOG.md). **596 of 596** capabilities are at `prototype`, and
each one cites the tests that prove it. None are hidden, and each one's notes say what is simulated or not yet tested.

### Implemented and tested

| Area | What you get | Evidence |
|---|---|---|
| Control plane | `aetherd` modular monolith; module boundaries enforced by `tools/archlint` | CI |
| Execution plane | `aeth-worker` claims jobs over a worker API, gets per-job credentials, and links **no** control-plane DB code; edge agents enrolled for one site run the jobs of connections pinned there and nothing else, connecting outbound only | e2e, archlint, `TestEdgeAgents` |
| Workflows | Durable runs and jobs on PostgreSQL: `SKIP LOCKED` leases, crash-resume, error classes, jittered backoff, idempotent enqueue | `workflow_test.go` |
| Identity and tenancy | Argon2id passwords, revocable sessions, scoped API tokens; organisations with forced PostgreSQL row-level security | unit, `TestTenantIsolation` |
| Single sign-on and provisioning | OpenID Connect sign-in (PKCE, RS256/ES256 tokens checked against the provider's keys) with group-to-role mapping; LDAP directory sign-in (LDAPS/StartTLS, group-to-role mapping, lockout); SAML 2.0 sign-in from pasted IdP metadata (signed assertions, single-use relay state, replay cache, SHA-1 refused); SCIM 2.0 users and groups; deactivating someone revokes their access at once | `TestIdentityFederation` against a Keycloak-shaped provider, `TestLDAPLogin` against OpenLDAP, `TestSAMLSSO` |
| Authorization | Deny-by-default RBAC (7 roles), token scopes, built-in change policy with per-rule reasons, policy simulation; optional relationship-based grants on teams, projects and environments in your own OpenFGA (grant or restrict mode, fails closed, admins never locked out) | `authz_test.go`, e2e, `TestRelationshipAuthz` against OpenFGA |
| Audit and evidence | Per-org SHA-256 hash chain (tampering detected); content-addressed bundles verified server-side, in the browser and offline | unit, e2e, web test |
| Events | Transactional outbox, dispatcher, inbox dedup, live SSE to the console; optional Kafka/Redpanda or NATS JetStream bus for integration and multi-node live fan-out | e2e, `TestKafkaBus`, `TestNATSBus` |
| Providers | Contract: Describe, ValidateConfig, Health, Discover, Plan, Apply, Verify. **PostgreSQL**, **Kubernetes**, **Linux hosts over SSH**, **OpenTofu**, **Packer**, **MySQL**, **MongoDB**, **Redis/Valkey**, **ClickHouse**, **Kafka/Redpanda**, **RabbitMQ**, **S3**, **SQL Server**, **Oracle Database**, **libvirt / KVM**, **NFS**, **package discovery sources**, **Docker**, **OCI registries**, **Harbor**, **MLflow**, **Grafana**, **Alertmanager**, **Loki**, **Tempo**, **Prometheus**, **Git (smart HTTP)**, **Jaeger**, **Helm**, **Jenkins**, **Woodpecker CI**, **Pulsar**, **restic**, **k6**, **Ansible**, **PowerDNS**, **DNS zone transfer (AXFR, read-only)** and **pgBackRest** (real), **Simulated** (labelled). Verification outcomes include `partially_applied` (configuration landed, rollout not ready) | e2e against real PostgreSQL; CI job *live-targets* against k3s, OpenSSH, tofu, MySQL, MongoDB, Valkey, ClickHouse, Kafka, Redpanda, RabbitMQ, an S3 gateway, registry:2, Grafana, Alertmanager, Loki, Tempo, Jaeger, SQL Server and Docker |
| Inventory and NEXUS | Idempotent discovery, bitemporal history, relationship method and confidence, as-of graph, blast radius with unknowns, Graphviz DOT/SVG export; Change Intelligence on every planned change (compatibility, security impact, cost and capacity, downtime ranges from run history, recovery feasibility) | e2e, `TestGraphExport`, `TestChangeIntelligence` |
| Change pipeline | Full state machine, risk rules, built-in policy plus organization Rego policies (embedded OPA, tighten-only, tested before save), approvals, cancel, independent verification | e2e, `TestRegoChangePolicies` |
| Deployment | Compose evaluation profile smoke-tested in CI (2 workers, discovery, a verified change, restart); a small self-hosted single-host profile with HTTPS only, file-mounted secrets, hardened non-root containers and scheduled backups with a restore drill; Helm chart with non-root, read-only pods, NetworkPolicy and secrets by reference, installed live into k3s by AETHERION's own Helm provider in CI. Offline signed update bundles (Ed25519, every file and image blob checked before anything is written, atomic switch and rollback) and air-gapped installs from a local registry with digest-pinned images. Resilient multi-node control plane (several aetherd replicas, schedulers on one elected replica with failover); bare-metal and VM installs as hardened systemd services from a checksum- and signature-verified release; an enterprise private cloud profile combining both. Global management of isolated cells, run by the operator or by customers in their own infrastructure: cells report outbound with their own tokens and the plane routes each organization to its cell ([guide](docs/guides/global-directory.md)) | `scripts/compose-smoke.sh`, `scripts/small-smoke.sh`, `TestLiveChart`, `TestVerifyRejects`, `TestApplyAndRollback`, `TestLiveImagePush`, `TestFailover`, `TestResilientProfile`, `TestBareMetalProfile`, `TestGlobalDirectory` |
| Blueprints | `aetherion.io/v1` specs, validation against providers, Ed25519 signing, immutable published versions, provenance check on install, test harness in ephemeral environments | `spec_test.go`, environments e2e |
| Environments | Install as per-resource changes in dependency order, TTL reconciler, verified reverse-order teardown, evidence per environment; in-place upgrade and rollback with plan preview and revision history; quotas; masked data copies (deny-by-default rules, verified); deny-by-default promotion rules, production-connection isolation, orphan detection | environments, upgrade, quota, masking and promotion e2e against real PostgreSQL |
| Resource factory | Resources with explicit owner and rights records, allocations to projects approved by someone other than the requester, availability, reclaim and retire, owner usage report | `resources_e2e_test.go` |
| FinOps | Cost import with source and confidence, estimates kept apart from actuals, attribution by project, environment and resource, budgets that alert and block over-budget provisioning, orphan and idle detection; FOCUS cloud exports and OpenCost imports; GPU and AI workload cost analysis; rate cards, plan comparison and variance against actuals; auto-remediation of expired environments only under a two-person-approved policy | `TestFinOps`, `TestCostExports`, `TestAICostAnalysis`, `TestCostPlanning`, `TestCostAutoRemediation` |
| Backup and recovery | Encrypted, application-consistent PostgreSQL backups; a backup is `verified` only after an isolated restore test matches its manifest; policies, schedules, retention, coverage report; restic repositories (snapshot discovery, integrity checks, restore tests, retention with an exact plan); directory and bucket backups from SFTP, SMB, WebDAV and S3 with per-file SHA-256 restore tests and restores that never overwrite | `TestDatabaseBackups` against real PostgreSQL, `TestLiveResticS3`, `TestFileBackups` |
| Disaster recovery | DR plans over backup policies with RPO/RTO targets; drills restore into isolated schemas and measure achieved RPO/RTO; failed or overdue drills raise alerts; drill evidence includes the runbook version used | `TestDRDrill` against real PostgreSQL |
| Data migrations | Assessed, reviewed, chunked and resumable table-data migrations with waves, validation, cutover and rollback. File and object storage trees migrated in repeatable delta passes, verified by SHA-256 on both sides, cut over with a second person's approval. PostgreSQL major-version upgrades with a version assessment (downgrades, removed types and extensions, collation changes) and target schema provisioning from the source. OCI artifact repositories moved between registries by digest in repeatable verified passes, and Git repositories (branches and tags) mirrored between servers the same way, and Grafana folders, dashboards and alert rules (never data source or contact point credentials), and restic backup repositories copied with re-encryption and verified by tree. Secrets moved into OpenBao/Vault with database credentials re-issued (new login verified, old one rejected). Table and column lineage of every migration with encryption in transit measured on both sessions | `TestPostgresMigration` against real PostgreSQL, `TestTreeMigration` (SFTP to S3), `TestDatabaseUpgrade` (PostgreSQL 16 to 17), `TestRegistryMigration` (two registry:2 servers), `TestGitMigration` (two Gitea 1.22 servers), `TestMonitoringMigration` (two Grafana 11.3 servers), `TestBackupRepoMigration` (local to S3), `TestSecretMigration`, `TestLineage` |
| Incidents and reliability | Service map, on-call rotations and escalation, deduplicated alerts with routing, incidents with correlation hypotheses, versioned runbooks, SLOs with burn-rate alerts, postmortems with tracked actions | `TestOperationsIncidents` |
| Compliance | Signed audit export verifiable offline, ed25519 audit anchors, retention behind checkpoints with legal hold, 20 live control checks, evidence-backed assessments, mappings to ISO 27001, SOC 2, NIST CSF, NIST 800-53, CIS, SLSA and SAMM (supporting evidence, not certification); every evidence bundle copied to your own S3 bucket under Object Lock and re-verified by version; product and production readiness evaluations with evidence | `TestCompliance`, `pkg/auditexport` tests, `TestEvidenceVault`, `TestReadiness` |
| Software supply chain | Artifacts by digest, CycloneDX/SPDX SBOM ingest and diff, OSV advisory matching with CVSS v3 scoring and time-boxed exceptions, org-key signatures (cosign payload), in-toto/DSSE attestations with SLSA provenance verifiable offline, SPDX license policy, one admission decision | `TestSupplyChain`, `pkg/attest` tests |
| Delivery | CI pipelines and runs from GitHub/GitLab webhooks, JUnit reports from pytest, GoogleTest, Catch2 and Playwright, releases approved by a second person, deployments gated on tests, supply chain, quality and database backups, canary and blue-green rollouts with automatic rollback, verification probes run by a worker outside the cluster that can fail a step and roll back, commit-to-deployment lineage; preview environments per pull or merge request; new repositories initialized with a service skeleton, passing tests and CI, from an explained stack recommendation | `TestDelivery`, `TestDeploymentVerification`, `TestPreviewEnvironments`, `TestRepositoryInit` against Gitea, `TestStackRecommendation` |
| Code quality | Reports from Semgrep, SonarQube, Clang-Tidy, Cppcheck, Clang Static Analyzer, Gitleaks, Trivy, Grype, OSV-Scanner, Checkov, sanitizers, Valgrind and formatters in one findings list; new-vs-baseline per tool; expiring suppressions; coverage trends; k6 load test results with p95 regression against the baseline; Linux perf CPU profiles (hottest functions, flame-graph stacks, shifts against the baseline); load tests run as changes; a quality gate that blocks deployments | `TestQuality`, `TestLoadTests`, `TestCPUProfiles`, `TestLivePerf` |
| Remote access | SSH, RDP and VNC targets; time-boxed access approved by a second person for production; SSH certificates for your own key, or Guacamole sessions whose credentials the browser never sees; revocation, expiry, recording and evidence; OpenBao secret references | `TestRemoteOps` with a real SSH server |
| Forecasts | Capacity exhaustion with earliest/expected/latest dates, rightsizing, cost growth, regression detection and deployment risk from Prometheus/VictoriaMetrics series, costs and recorded deployments; every forecast has a 90% range, a model version and limits, and is backtested | `TestCapacityOracle` with a fake Prometheus |
| Engineering memory | Architecture decisions and lessons linked to services, incidents, entities and costs with before/after outcomes; knowledge graph; time machine with field-level diffs; incident reconstruction with candidate causes; permission-aware global search; SPOF register, evolution findings, known unknowns and integration health | `TestEngineeringMemory` |
| Developer portal | Personal dashboard; API catalog of versioned OpenAPI contracts with breaking-change gating and contract checks of recorded interactions; issue-to-deployment tracing from commits; repositories; dependencies and version drift from SBOMs; layered architecture view; tenant export; capability maturity and connector scorecards; role-aware navigation | `TestDeveloperPortal` |
| Data explorer | Connection profiles with row caps and timeouts; schema browser; SQL classified before it runs; reads run read-only in the worker; writes need a reason, a writable profile and a second person's approval; destructive statements need explicit confirmation; masking by automatic or manual column classification, applied before results leave the worker; EXPLAIN plans, history, saved queries; CSV export and approved CSV import; replication and health views | `TestDataExplorer` |
| Data lineage | OpenLineage run events from Airflow, Spark, dbt and others (datasets, column lineage, failures, redelivery) joined with lineage derived from AETHERION's own migrations and transfers; upstream and downstream walks | `TestLineage` |
| Work and knowledge | Work items with epics, sprints, milestones and dependencies; board, roadmap, Gantt with critical path, velocity; comments with mentions, immutable decisions, approvals, sandboxed attachments; traceability from items to commits and deployments; versioned knowledge center with per-document access control, full-text search, MkDocs export and Markdown import; signed two-way sync with Jira and ServiceNow, plus Slack, Teams, Mattermost, PagerDuty and Opsgenie delivery with retries | `TestProjectManagement` |
| Extensions and marketplace | Ed25519-signed immutable packages (WebAssembly module, manifest, SBOM); namespaces with reserved and look-alike protection; public marketplace and private registry; semver resolver with lockfiles and dependency installs; admission through supply-chain policy; sandboxed WASI runtime in the worker (memory, time and output caps, no file system or network); event and signed webhook triggers; canary upgrades with automatic rollback, quarantine, cross-organization revocation; evidence-based trust scores; discovery sources (OCI registries, Helm repositories, Gitea releases, worker directories) with a signature, namespace, published-content and look-alike assessment of each bundle; Go SDK and `aeth ext` | `TestExtensions`, `TestRun`, `TestNoHostAccess`, `TestPackageDiscoverySources` |
| AI gateway and agents (optional) | Gateway to OpenAI, Anthropic, Google, vLLM, Ollama and OpenAI-compatible endpoints with ordered fallback or hybrid inference (self-hosted first, external overflow capped by data classification), deployment kinds (external API, customer-hosted, AETHERION-managed, dedicated GPU), circuit breaking, per-principal rate limits and token/cost budgets, redaction, residency and data-classification ceilings, cost and per-attempt traces (content never stored); versioned model registry with aliases and rollback; agents as expiring service accounts with modes (assisted, supervised, autonomous), tool registry, per-call authorization with egress and schema checks, prompt-injection fencing and taint tracking, approvals by people only, revocation and an organization kill switch; ten least-privilege lifecycle agent templates (project creation to operations) | `TestAIGateway`, `TestAIDeploymentKinds`, `TestLifecycleAgentTemplates`, `TestScanAndFence`, `TestRedact` |
| Model training and MLOps (optional) | Training from a repository in the no-network build sandbox, runs recorded in MLflow with params, metrics, commit and model files, registration only when a metric gate holds, alias promotion through an approved change, and a per-organization priority queue with a concurrency limit | `TestModelTrainingPipeline`, `TestLiveTrainingRecord` |
| Resource brokerage | Catalog of internal, customer-account, contracted and signed provider-marketplace-feed offerings with price source and age; comparison with hard requirements (residency, certifications, encryption, SLA, terms), TCO, exit cost and explained weighted scores; approval workflows (two approvers above a threshold) that record what people did; acquisition through a connection's provider API as a verified change after approval (offerings without a provisioning operation are refused, never implied) | `TestBrokerage`, `TestCompare`, `TestProviderAPIAcquisition` |
| Infrastructure | Kubernetes discovery of nodes, workloads, networking, storage, quotas and Argo CD/Flux objects (never secrets); server-side apply planned with a server dry run, scale, delete, rollout-aware verification. Hosts over SSH with pinned host keys: facts, filesystems, interfaces, ports; atomic file writes with backup and checksum verification; allowlisted commands. OpenTofu modules in a sandboxed workspace: provider allowlist checked before plugins run, saved plans applied exactly, fresh-plan verification, no local-exec, never applied from untrusted pull requests. Docker engines: containers, images, networks and volumes; containers run only with limits and without privileged mode, host namespaces or host mounts; segmented bridge networks (fixed subnets, internal mode, overlap refusal, verified with real traffic) and named volumes. TLS certificates from Vault PKI issued, rotated and revoked through the change engine (the private key never reaches AETHERION) with an expiry report. Host firewalls with nftables: one managed table from a declarative policy, rule-level plans, refusal of policies that would cut the management connection, and commit-confirm with automatic rollback on the host. HAProxy pools: drain, maintenance, weights and dynamic servers, never emptying a backend by accident | `TestLiveFirewall`, `TestLiveHAProxy`, `TestLiveCluster`, `TestLiveHost`, `TestApplyWithRealTofu`, `TestLiveInfrastructure`, `TestLiveDocker`, `TestLiveNetworks`, `TestLiveVaultPKI`, `TestCertificateLifecycle` |
| Virtual machines | libvirt / KVM: discovery of the host, domains, storage pools, volumes and networks, and virtual machine creation (thin qcow2 overlay on a base image, NIC on a libvirt network), power changes and deletion through the change pipeline, limited to machines AETHERION created; cold migration of machines between libvirt hosts (volumes with backing images, definition, hash verification, two-person cutover) | `TestLiveLibvirt`, `TestVirtualMachineLifecycle`, `TestLiveVMMigration`, `TestVirtualMachineMigration` against libvirt 10 with QEMU |
| Hypervisors and private cloud | Proxmox VE (power, snapshots, template clones, task tracking), VMware vSphere (graceful power through VMware Tools, snapshots, template clones) and OpenStack (Keystone v3, power, images, server creation): discovery of hosts, machines, storage and networks | `TestVCSim` against govmomi's vCenter simulator; Proxmox and OpenStack against **SIMULATED** APIs only |
| GPUs and hosted models | Kubernetes GPU discovery (capacity, model, allocated and free per node), namespace GPU quotas, model servers on GPUs from digest-pinned images, and gateway endpoints created from the discovered model server (`dedicated_gpu` with GPU model and count). [Guide](docs/guides/gpu-models.md) | `TestLiveGPUHosting` on k3s and kind, `TestHostedModelEndpoint`; GPUs advertised as extended resources, **no real GPU used** |
| Hybrid cloud orchestration | One fleet view of the virtual machines on every private and public compute connection with normalized power state, and fleet actions (start, stop, snapshot) over a selector that become one governed change per machine on its own connection, with dry runs, a 50-machine cap and no whole-fleet default. [Guide](docs/guides/hybrid-cloud.md) | `TestHybridFleet` against vcsim over HTTPS, `TestMappingMatchesProviders`, `TestMachines` |
| Public cloud | AWS (SigV4, AssumeRole, EC2 discovery with internet-open security groups, power, EBS snapshots, IMDSv2-only launches), Azure (Entra service principal, Resource Manager discovery, power including deallocate, managed-disk snapshots) and Google Cloud (service account JWT, Compute Engine discovery with internet-open firewall rules, power, disk snapshots). [Guide](docs/guides/public-cloud.md) | `TestLiveLocalStack` against the LocalStack 4.4 emulator; Azure and Google Cloud against **SIMULATED** APIs only. No real cloud account has been used |
| NFS shares | NFSv3 in pure Go: exports, capacity and top-level directories; creating share directories with owner and mode, permission changes and removal of empty directories through the change pipeline | `TestLiveNFS` against NFS-Ganesha 4.3, checked with `stat` on the server |
| Data stores and messaging | MySQL, SQL Server, Oracle Database, MongoDB, Redis/Valkey, ClickHouse, Kafka and Redpanda, RabbitMQ and S3-compatible storage: discovery without reading data (databases, tables, indexes, keyspaces, topics with partition health, consumer lag, queues, buckets) and narrow verified operations (databases, indexes, runtime settings, topics, queues, buckets) with guards against data loss | `TestLiveMySQL`, `TestLiveSQLServer`, `TestLiveOracle`, `TestLiveMongo`, `TestLiveValkey`, `TestLiveClickHouse`, `TestLiveBrokers`, `TestLiveRabbitMQ`, `TestLiveS3` |
| Observability and delivery | Image promotion by digest in OCI registries; Grafana dashboards as code (content-compared plans) and data sources; Alertmanager silences for change windows that list the alerts they mute; Loki log streams per service and bounded LogQL evidence; Tempo and Jaeger services, operations and the traced call graph; Prometheus 3.0 jobs, targets and rules; correlations that tie one trace (given or picked from an exemplar) to its spans, the Loki lines that mention it and PromQL series for its services, all queried on a worker; `aetherd` and `aeth-worker` export their own spans over OTLP (route-named server spans, W3C trace context, job spans) | `TestLiveRegistry`, `TestLiveGrafana`, `TestLiveAlertmanager`, `TestLiveLoki`, `TestLiveJaeger`, `TestLiveTempo`, `TestLiveObservability`, `TestLiveJaegerExport`, `TestLivePrometheus`, `TestCorrelation` |
| CI and messaging | Jenkins builds with declared parameters followed to their result, job enable/disable; Woodpecker CI repository activation and manual pipelines with variables followed to their result; Apache Pulsar namespaces, partitioned topics and retention with deletes refused while subscriptions have a backlog | `TestLiveJenkins`, `TestLiveWoodpecker`, `TestLivePulsar` |
| Server-to-server transfers | Files move between SFTP, SMB, WebDAV and S3 connections inside the worker, never through the control plane or a browser; resume into partial files, bandwidth limits, SHA-256 with read-back verification, encryption in transit required by default, daily quotas, evidence per transfer | `TestLiveTransfers` (SFTP -> S3 -> WebDAV -> SMB -> SFTP against real servers), `TestTransferResumeVerifyAndLimits` |
| API and operations | Versioned REST API with [OpenAPI 3.1](api/openapi.yaml) and a drift test; idempotency keys, rate limiting, redacted structured logs, Prometheus metrics, health checks. Signed installation subscriptions reported against live usage, never enforced | e2e, unit, `TestLicense` |

### Built, awaiting automated tests

- **Web console** (26 pages, live updates, command palette), checked manually in a real browser.
- **`aeth` CLI** covering connections, discovery, entities, impact, changes, blueprints, environments, audit and
  offline evidence verification.
- **Container images and Compose stack**: they build in CI but haven't been run end to end.
- **Velero, Crossplane, Tekton, Chaos Mesh and Litmus**: built against their real CRDs with the
  controllers simulated; the `Kubernetes operators` workflow runs them for real in kind, and has
  not been seen passing yet.

### On the roadmap

Every catalog capability is at `prototype`. Next: functionality and usability of the console
and workflows, and moving prototypes to beta with longer soak tests on real infrastructure.
See the [roadmap](ROADMAP.md) for the order.

## Architecture

```mermaid
flowchart LR
  subgraph Clients
    UI[Web console]
    CLI[aeth CLI]
  end
  subgraph CP["aetherd: control plane (trusted)"]
    API[REST API + SSE]
    AZ[authn / RBAC / policy]
    CHG[change engine]
    ENV[blueprints + environments]
    NX[NEXUS impact]
    INV[inventory graph]
    WF[workflow engine]
    TR[audit chain + evidence]
  end
  subgraph EP["aeth-worker: execution plane (untrusted)"]
    W[job runner]
    P[providers]
  end
  PG[(PostgreSQL<br/>system of record, graph, RLS)]
  BLOB[(evidence blobs)]
  T[(target systems)]
  UI & CLI --> API --> AZ --> CHG & ENV & INV & NX
  ENV --> CHG --> WF
  WF -. lease jobs over worker API .-> W --> P --> T
  CP --> PG
  TR --> BLOB
```

- **A trusted control plane and an untrusted execution plane.** The control plane never runs provider code
  against targets, and workers never touch its database. ([ADR-0002](docs/adr/0002-modular-monolith-control-plane.md))
- **PostgreSQL is the system of record and the graph**, using recursive CTEs, bitemporal history and RLS. Heavier
  infrastructure sits behind interfaces and is adopted only when measured need justifies it.
  ([ADR-0003](docs/adr/0003-postgresql-system-of-record-and-graph.md), [ADR-0004](docs/adr/0004-durable-workflow-engine-on-postgresql.md))
- **Verified operations**: success requires independent re-observation. ([ADR-0011](docs/adr/0011-verified-operations.md))
- **Analysis output levels**: every analysis says whether it is deterministic, graph-derived, heuristic or
  AI-assisted, and shows its evidence and unknowns. ([ADR-0012](docs/adr/0012-analysis-output-levels.md))

More: [Master architecture](docs/architecture/MASTER_ARCHITECTURE.md) · [Modules](docs/architecture/MODULES.md) ·
[Threat model](docs/security/THREAT_MODEL.md) · [ADRs](docs/adr/README.md)

## Principles

These are enforced by code, tests or CI, not just written down:

1. **No fake success.** `executed` ≠ `succeeded`. Simulated providers are always labelled.
2. **Evidence or it didn't happen.** Every catalog status claim cites tests.
3. **Never delete a capability.** Scope can be deferred with a reason, never silently dropped. CI fails on deletions.
4. **Secrets are references.** They never appear in config, logs, events, evidence or API responses.
5. **The control plane never runs untrusted work.** Execution happens in workers with per-job credentials.
6. **AI is optional.** The full test suite runs with AI disabled.

## Repository layout

```
cmd/            aetherd (control plane), aeth-worker, aeth (CLI), catalogctl
internal/       control-plane modules (see docs/architecture/MODULES.md)
pkg/provider    public provider contract (SDK)
pkg/client      generated Go API client
sdk/            generated Python and TypeScript API clients
providers/      postgres, kubernetes, ssh, opentofu, mysql, mssql, oracle, mongodb, redis, clickhouse, kafka, pulsar, rabbitmq, s3, sftp, smb, webdav,
                ansible, docker, helm, jenkins, k6, restic, grafana, loki, tempo, prometheus, git, jaeger, alertmanager, oci registry, powerdns, dnsxfr (AXFR), pgbackrest; simulated (labelled)
blueprints/     example blueprints (embedded, seeded in demo mode)
web/            React console
api/            OpenAPI 3.1 spec
catalog/        capabilities.yaml, the source of truth for scope and status
deploy/         Docker Compose
tools/archlint  module-boundary linter
docs/           vision, ADRs, architecture, security, guides, generated catalog
```

## Tech stack

| Layer | Choice |
|---|---|
| Control plane, worker, CLI | Go 1.26, `net/http` routing, pgx v5, slog, Prometheus client |
| Data | PostgreSQL 16/17 (RLS, recursive CTEs, advisory locks, `SKIP LOCKED`) |
| Console | React 19, Vite 8, TypeScript 7, Tailwind CSS 4, TanStack Query, React Router, React Flow + dagre |
| Security | Argon2id, AES-256-GCM secret store, Ed25519 blueprint signing, hybrid post-quantum TLS (X25519MLKEM768) and ML-DSA-65 attestation signatures, SHA-256 hash chains, CSP |
| Delivery | Multi-stage distroless images (non-root), Docker Compose, GitHub Actions, Dependabot |

## Guides

- [Single sign-on (OIDC), LDAP and SCIM provisioning](docs/guides/identity-federation.md)
- [Pipelines, releases and progressive deployment](docs/guides/delivery.md)
- [Code quality and security scan ingestion, fuzzing results, quality gates](docs/guides/code-quality.md)
- [Just-in-time SSH, RDP and VNC access](docs/guides/remote-access.md)
- [Capacity, cost and deployment-risk forecasts](docs/guides/forecasts.md)
- [Decisions, time machine, incident reconstruction, SPOF and unknowns registers](docs/guides/engineering-memory.md)
- [API catalog and contracts, issue tracing, dependencies, export](docs/guides/developer-portal.md)
- [Data explorer: guarded queries, approvals, masking, import and export, Kafka and RabbitMQ browsing](docs/guides/data-explorer.md)
- [Data analysis with DuckDB over files and object storage](docs/guides/data-analysis.md)
- [Work items, sprints, knowledge center and connectors](docs/guides/work-and-knowledge.md)
- [Extensions and marketplace](docs/guides/extensions.md) · [manifest](docs/extensions/manifest.md)
- [AI gateway and agent controls](docs/guides/ai-gateway.md)
- [Model training and MLOps pipelines](docs/guides/ml-training.md)
- [Resource brokerage](docs/guides/brokerage.md)
- [MinIO: policies, users, quotas](docs/guides/minio.md)
- [Forgejo and Gitea: organizations, repositories, branch protection](docs/guides/forgejo.md)
- [Kubernetes-hosted integrations: Velero, Crossplane, Tekton, Chaos Mesh, Litmus](docs/guides/kubernetes-operators.md)
- [Infrastructure providers: Kubernetes, SSH, OpenTofu, Packer, Docker, Redfish and IPMI BMCs, MeshCentral](docs/guides/infrastructure-providers.md)
- [Data store and messaging providers](docs/guides/data-store-providers.md)
- [Observability and delivery integrations](docs/guides/observability-providers.md)
- [Server-to-server transfers](docs/guides/transfers.md)
- [External event bus (Kafka, NATS)](docs/guides/event-bus.md)
- [SDKs (Go, Python, TypeScript)](docs/guides/sdks.md)
- [Accounts and shared secrets](docs/guides/accounts-and-shared-secrets.md)
- [Stand-ins, emergency access, maintenance windows and audit streams](docs/guides/team-governance.md)
- [What needs attention, change freezes and undo](docs/guides/daily-operations.md)
- [Inventory freshness and impact analysis](docs/guides/inventory-freshness-and-impact.md)
- [Change approvals and outcomes](docs/guides/change-approvals.md)
- [Change policies in Rego (OPA)](docs/guides/change-policies.md)
- [Load testing with k6 and CPU profiles from perf](docs/guides/load-testing.md)
- [API contract testing](docs/guides/contract-testing.md)
- [Git hooks](docs/guides/git-hooks.md)
- [Documentation builds and the build sandbox](docs/guides/documentation-builds.md)
- [Toolchain builds: compile and test in the sandbox](docs/guides/toolchain-builds.md)
- [restic repositories](docs/guides/restic.md)
- [Jenkins, Pulsar and Graphviz export](docs/guides/jenkins-pulsar-graphviz.md)
- [Helm releases](docs/guides/helm.md)
- [Ansible playbooks](docs/guides/ansible.md)
- [DNS management (PowerDNS)](docs/guides/dns.md)
- [PostgreSQL backups with pgBackRest](docs/guides/pgbackrest.md)
- [Offsite and immutable backups (S3 object lock)](docs/guides/offsite-backups.md)
- [Engineering benchmarks and regression detection](docs/guides/benchmarks.md)
- [Developer workspaces: browser IDEs (OpenVSCode, code-server, Eclipse Theia), Dev Containers and SSH for desktop IDEs](docs/guides/workspaces.md)
- [OpenFGA stores, models and tuples](docs/guides/openfga.md)
- [Worker identity with mTLS](docs/guides/worker-identity.md)
- [Worker egress controls](docs/guides/worker-egress.md)
- [Edge agents for restricted networks](docs/guides/edge-agents.md)
- [Certificate lifecycle with Vault PKI](docs/guides/certificates.md)
- [Host firewall policies (nftables)](docs/guides/firewall.md)
- [Load balancer pools (HAProxy)](docs/guides/load-balancers.md)
- [File and object store backups](docs/guides/file-backups.md)
- [Offline signed updates and air-gapped installs](docs/guides/offline-updates.md)
- [Small self-hosted profile (single host, HTTPS, file secrets, backups)](docs/guides/small-profile.md)
- [Deployment profiles: sizing, ports, recovery and limits](docs/guides/deployment-profiles.md)
- [Installation subscription (licenses, non-billing)](docs/guides/subscription.md)
- [Customer-managed keys (BYOK)](docs/guides/customer-managed-keys.md)
- [Test suites: what runs when, and what it can show](docs/guides/test-suites.md)
- [Console browser tests](docs/guides/console-tests.md)
- [Organization quotas](docs/guides/org-quotas.md)
- [Provider conformance, capability matrix and deprecation policy](docs/providers/LIFECYCLE.md) · [matrix](docs/PROVIDER_MATRIX.md)
- [Installing on Kubernetes (Helm chart)](docs/guides/kubernetes.md)
- [Change Intelligence](docs/guides/change-intelligence.md)
- [Incidents, on-call, SLOs and postmortems](docs/guides/incidents-and-reliability.md)
- [Disaster recovery plans and drills](docs/guides/disaster-recovery.md)
- [Failover, failback and failover rehearsals](docs/guides/failover.md)
- [Fault-injection experiments](docs/guides/fault-injection.md)
- [Out-of-process plugins over gRPC (providers and secret managers)](docs/guides/plugins.md)
- [SAML 2.0 single sign-on](docs/guides/saml.md)
- [Automatic cost remediation (pre-approved, low-risk only)](docs/guides/cost-auto-remediation.md)
- [Product and production readiness](docs/guides/readiness.md)
- [Cost-aware architecture planning and provider comparison](docs/guides/cost-planning.md)
- [Secret migration by re-issuance](docs/guides/secret-migration.md)
- [Preview environments for pull and merge requests](docs/guides/preview-environments.md)
- [Evidence vault](docs/guides/evidence-vault.md)
- [Relationship-based authorization (OpenFGA)](docs/guides/relationship-authz.md)
- [Cloud cost exports (FOCUS) and OpenCost](docs/guides/cost-exports.md)
- [GPU and AI workload cost analysis](docs/guides/ai-cost-analysis.md)
- [Data lineage (OpenLineage, migrations, transfers)](docs/guides/data-lineage.md)
- [Repository initialization](docs/guides/repository-init.md)
- [Product delivery: staging to production](docs/guides/product-delivery.md)
- [Operations kit: observability and backups for a product](docs/guides/operations-kit.md)
- [Change rehearsal](docs/guides/change-rehearsal.md)
- [From idea to architecture](docs/guides/idea-to-architecture.md)
- [Vector collections (pgvector)](docs/guides/vector-collections.md)
- [Datasets](docs/guides/datasets.md)
- [Scaling guidance](docs/guides/scaling-guidance.md)
- [Developer self-service actions](docs/guides/self-service.md)
- [Cells and tenant placement](docs/guides/cells-and-placement.md)
- [Architecture evolution paths](docs/guides/evolution-paths.md)
- [Environment guardrails: budget, network policy, identity](docs/guides/environment-guardrails.md)
- [DNS, endpoint and certificate migration](docs/guides/dns-migration.md)
- [Coexistence: source and target in parallel](docs/guides/coexistence.md)
- [Product database and API setup](docs/guides/product-data.md)
- [Intents: from sentences to executed plans](docs/guides/intents.md)
- [Artifact repositories](docs/guides/artifact-repositories.md)
- [Harbor](docs/guides/harbor.md)
- [MLflow model registry](docs/guides/mlflow.md)
- [Provider and investor workspace](docs/guides/provider-workspace.md)
- [Canonical resource model](docs/guides/canonical-model.md)
- [Custom architecture and hybrid environments](docs/guides/custom-hybrid-environments.md)
- [Job dispatch through Temporal](docs/guides/temporal-dispatch.md)
- [Provider replacement](docs/guides/provider-replacement.md)
- [CI/CD pipeline migrations](docs/guides/ci-migrations.md)
- [3D view of the digital twin](docs/guides/graph-3d.md)
- [Sandboxed agent runs and multi-agent workflows](docs/guides/agent-sandbox.md)
- [Virtual machines with libvirt / KVM](docs/guides/virtual-machines.md)
- [Public cloud: AWS, Azure and Google Cloud](docs/guides/public-cloud.md)
- [Private and hybrid cloud orchestration](docs/guides/hybrid-cloud.md)
- [GPUs and hosted models on Kubernetes](docs/guides/gpu-models.md)
- [NFS shares](docs/guides/nfs.md)
- [Model evaluation and AI observability](docs/guides/model-evaluation.md)
- [Data migrations](docs/guides/data-migrations.md)
- [Compliance evidence](docs/guides/compliance.md)
- [Supply chain: SBOMs, advisories, signatures](docs/guides/supply-chain.md)
- [Releases of AETHERION: SBOM, vulnerability gate, signing](docs/guides/releases.md)
- [Post-quantum cryptography: hybrid ML-KEM TLS and ML-DSA signatures](docs/guides/post-quantum.md)

## Development

```bash
make help        # all tasks
make check       # gofmt, vet, archlint, catalog rules, typecheck, unit tests
make test-e2e    # full suite against PostgreSQL with the race detector
make dev-web     # console with hot reload on :5173
```

The [development guide](docs/guides/DEVELOPMENT.md) covers environment variables, the test database, adding a
provider, and how catalog statuses change.

## Contributing

Contributions are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md) (conventional commits, DCO sign-off,
`make check` before opening a PR) and the [Code of Conduct](CODE_OF_CONDUCT.md). Report vulnerabilities privately
as described in [SECURITY.md](SECURITY.md).

## License

[Apache License 2.0](LICENSE).

<div align="center">
<sub><b>Build with intelligence. Operate with confidence. Evolve without limits.</b></sub>
</div>
