# From idea to architecture

The startup workspace (console: **Startup workspace**) takes a product from an idea to an
accepted architecture, then follows it to launch (CAP-S2P-001..004, CAP-UXW-002). Everything is
rule-based: the same answers always give the same requirements, specification and proposals,
and no AI model is needed.

## 1. Intake

`POST /api/v1/orgs/{org}/product-ideas`

```json
{"name": "tutor-match", "title": "Tutor Match", "problem": "…", "audience": "…", "value": "…",
 "constraints": {"budget_monthly": 800, "currency": "EUR", "deadline": "2027-03-01", "compliance": ["GDPR"]}}
```

## 2. Discovery

`GET …/questions` lists the open questions; `POST …/answers` answers any of them
(`{"workload": "web", "personal_data": true}`). Follow-ups appear when an answer needs them
(personal data asks where it must stay and how long it may be kept); when an answer changes so
that a follow-up no longer applies, its answer and the requirements it produced are dropped.

| Question | Becomes |
|---|---|
| workload, team languages, latency, realtime | the stack ranking and topology |
| features, integrations | functional requirements (must / should) |
| users expected | scale requirements; a broker above a million users |
| availability | the availability SLO; redundancy at 99.9% and above |
| sign-in | an identity requirement |
| personal data, residency, retention | encryption, audited access, placement and deletion constraints |
| payments | the PCI DSS constraint that card data stays with a compliant provider |

Requirements can also be added by hand (`POST …/requirements`); those stay when answers change.

## 3. Specification

`POST …/specs` drafts the next version once every required question is answered: a structured
document and its Markdown, with a SHA-256 digest. A new draft supersedes older versions.
`POST …/specs/{sid}/approve` approves it; the author cannot approve their own.

## 4. Architecture proposals

`GET …/architecture-proposals` needs an approved specification and returns two or three
alternatives (modular monolith, services with a message broker, single node), each with its
components and instance counts, the stack ranked from the team's languages and workload, every
scoring reason (with points), trade-offs, a relative cost class (not a price), the availability
SLO and the published blueprints whose providers it uses. The highest score is marked
recommended.

`POST …/architecture-proposals/{key}/accept` records the decision with an evidence bundle
(`architecture_decision`), creates the operations service (tier from the SLO, owner the person
accepting) with its availability SLO, and returns a repository-init spec for the chosen stack
(see [repository initialization](repository-init.md)). Accepting needs `project:write` and
`ops:configure`. After acceptance the idea's requirements are frozen.

## 5. Launch

For an accepted idea the workspace shows the service's CI pipelines, its delivery path stage by
stage with the next step ([product delivery](product-delivery.md)), the latest readiness verdict
([readiness](readiness.md)) and the budget to set under Costs. The
[operations kit](operations-kit.md) sets up on-call, alerting, SLOs and backups.

## 6. Project and environments

Acceptance also creates a project named after the idea (409 if the slug is taken) and records the
providers of the accepted architecture. `POST /orgs/{org}/product-ideas/{id}/environments` then
creates environments in that project from published blueprints:

```json
{"stage": "staging", "blueprint": "tutor-db", "blueprint_version": "1.0.0",
 "inputs": {"version": "1.0.0"}, "bindings": {"db": "<connection id>"},
 "release_input": "version", "value_template": "{version}"}
```

- Blueprints whose providers are outside the accepted architecture are refused (400).
- Resources come only from the project's approved allocations; otherwise 403 mentioning the
  allocation to request.
- `stage` `staging` or `production` forces the environment type to match.
- With `release_input`, the service's promotion path is set to staging then production if it is
  not configured yet, and the environment is bound to the stage, so releases deploy into it
  ([product delivery](product-delivery.md)). This needs `delivery:approve` as well.

## 7. Development workspaces

`POST /orgs/{org}/product-ideas/{id}/workspaces` gives the caller a browser IDE running in a
[dev container](workspaces.md#dev-containers) for the product. Without a `devcontainer` in the
body the platform proposes one for the accepted stack:

| Stack | Image |
|---|---|
| go | `mcr.microsoft.com/devcontainers/go:1` |
| python | `mcr.microsoft.com/devcontainers/python:3` |
| node | `mcr.microsoft.com/devcontainers/typescript-node:22` |
| other | `mcr.microsoft.com/devcontainers/base:bookworm` |

with `remoteUser` `vscode`, the folder `/workspaces/<idea name>` and `AETHERION_PRODUCT` set.
The organization's workspace policy still decides: if the proposed image is not in
`devcontainer_images` the request is refused (403) and the team passes its own
`devcontainer.json`. The workspace is named `<idea name>-dev` unless `name` is given.

## Tested

- `internal/api/product_e2e_test.go#TestIdeaToArchitecture`: intake validation, follow-up
  questions, derived and manual requirements, dropping stale follow-ups, two specification
  versions with second-person approval, proposals with reasons and blueprint matches, and
  acceptance creating the service, SLO, evidence and project, then provisioning a staging
  environment from an allocated PostgreSQL connection bound to the staging stage, and a development workspace in a dev container (live Docker).
- `web/e2e/startup.spec.ts`: the same flow in the console, through acceptance and the launch view.
