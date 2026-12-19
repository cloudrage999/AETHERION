# Delivery: pipelines, releases and gated deployments

AETHERION does not run your builds or push to your clusters:

- Your CI system reports runs, test results and artifacts.
- Your CD system (Argo CD, Flux, Helm in a script) performs each deployment step and
  reports the outcome.

AETHERION decides whether a deployment may start or continue, keeps the history and the
evidence, and rolls back when a step or the service's health says so.

## Pipelines and runs

```sh
aeth pipelines create shop-api-ci github_actions <service-id>
aeth pipelines template github_actions go registry.example/shop-api > .github/workflows/build.yml
```

Runs arrive in one of three ways:

- **GitHub:** `workflow_run` webhooks to `/api/v1/hooks/pipelines/{id}/github`, signed with
  the pipeline's webhook secret (`X-Hub-Signature-256`).
- **GitLab:** pipeline webhooks to `/api/v1/hooks/pipelines/{id}/gitlab`, with the secret
  sent as `X-Gitlab-Token`.
- **Any other CI:** `POST /pipelines/{id}/runs`.

A finished run is never moved back by a late event. A pipeline without a webhook secret
refuses webhooks.

### Test reports

`aeth pipelines report-tests <pipeline> <run> report.xml` uploads JUnit XML.

- **Supported producers:** GoogleTest, Catch2, pytest, Maven Surefire / Gradle and Playwright.
  The producer is detected automatically or can be named explicitly.
- **Counting:** counts come from the test cases themselves, not from the summary attributes.
- **Evidence:** the raw report is kept as evidence.
- **History:** `GET /pipelines/{id}/history` shows the success rate, durations, and tests that
  failed in more than one run.

## Releases

A release is a version of one service and the artifacts it ships. Create it from a build run,
which also supplies the artifacts that run produced, or from an explicit list of artifacts. It
needs approval from someone other than its creator (`delivery:approve`).

A release can declare a database migration:

```json
{"db_migration": {"description": "add orders.currency", "reversible": false}}
```

## Promotion and gates

Each service has a promotion path. The default is development → staging → production; set
your own with `PUT /ops/services/{id}/promotion-path`. Starting a deployment evaluates these
gates:

| Gate | Passes when |
|---|---|
| `release_approved` | The release was approved by someone other than its creator |
| `promotion` | The release succeeded in the previous stage |
| `supply_chain` | Every artifact passes the [supply-chain admission decision](supply-chain.md) |
| `tests` | The build run succeeded and its test reports show no failures or errors |
| `db_migration` | No migration is declared, **or**: a restore-verified backup of the path's backup policy is younger than `backup_max_age_hours`, and an irreversible migration already succeeded in an earlier stage |

If any gate fails, the attempt is recorded as `blocked` with every failing gate named, and
nothing starts. `aeth deploy` exits with status 1. `GET /deployments/gates` previews the gates
without recording an attempt.

## Strategies, health and rollback

| Strategy | Steps |
|---|---|
| `rolling` | One rollout step |
| `blue_green` | Deploy green alongside blue, switch traffic, retire blue |
| `canary` | Traffic steps, 10% → 50% → 100% by default (`canary_steps` overrides them) |

The CD system reports each step with
`aeth deployments advance <id> succeeded|failed`.

- **Canary health checks.** Before a canary takes more traffic, AETHERION checks the service's
  health (open incidents, firing alerts, SLO burn). If the service is degraded or down, the
  canary fails. A service with no signals at all is `unknown` and does not stop a canary.
- **Automatic rollback.** A failed step, or a canary failed on health, starts a rollback to the
  release that ran in the stage before. When the rollback succeeds, the failed deployment is
  marked `rolled_back`.
- **Manual rollback.** `aeth deployments rollback <id> "<reason>"` needs a reason, and needs a
  release that ran in the stage before this one.
- **Evidence.** Every finished deployment stores an evidence bundle containing the release,
  the gates and the steps.

## Verification from outside the cluster

A CD system that reports "the pods are ready" has only checked the inside of the cluster.
`POST /orgs/{org}/deployments/{id}/verifications` checks what users reach: a worker in the
`delivery` pool, placed wherever you run it (another region, another network, a laptop on the
office VPN), sends HTTP probes to the service's public URLs, through DNS, load balancers,
ingress and TLS. The control plane never makes these requests.

```json
{
  "advance": true,
  "timeout_ms": 10000,
  "probes": [
    { "name": "health", "url": "https://shop.example.com/healthz", "body_contains": "\"status\":\"ok\"",
      "max_latency_ms": 800, "samples": 5, "min_tls_days": 14 },
    { "name": "home", "url": "https://shop.example.com/", "expect_status": [200, 301] }
  ]
}
```

Each probe sends `samples` requests (3 by default, GET or HEAD) and records every status, the
p50 and maximum latency, the TLS version and how many days the certificate has left. A sample
fails on an unexpected status (any 2xx by default; redirects are reported, never followed), a
missing body string, a latency over the limit or a certificate that expires too soon. A probe
passes only when every sample does.

- Without `advance` the verification only reports, which is useful between steps.
- With `advance` it decides the current step: a pass completes it (a canary still checks the
  service's health before taking more traffic), a failure fails the deployment and starts the
  automatic rollback. Only one deciding verification can run per step, and if the step has
  moved on by the time the probes finish, the result is recorded with outcome `step_moved`.
- A verification that cannot run, for example because the worker's
  [egress policy](worker-egress.md) refuses the destination, ends as `error` and changes
  nothing: AETHERION does not invent a verdict.

Every finished verification saves an evidence bundle with the probes and results, writes
`deployment.verification_passed`, `deployment.verification_failed` or
`deployment.verification_error` to the audit log and the event bus, and the decided step
carries its `verification_id`. Probe URLs cannot carry credentials.

## Lineage and service context

- `aeth lineage --commit <sha>` and `--artifact <id or digest>` walk from the commit through
  runs, test reports, artifacts, releases and deployments, to inventory entities whose
  observed state names the digest. Missing links are listed as gaps, never guessed.
- `GET /ops/services/{id}/context` returns the following for one service in a single answer:
  - owner, and who is paged first right now;
  - health and open incidents;
  - pipelines and releases;
  - what runs in each stage;
  - 30-day cost.
- `GET /artifacts/{id}/reproducibility` checks the following, with guidance for each check
  that fails:
  - exact dependency versions;
  - verified SLSA provenance with digest-pinned resolved dependencies;
  - the build commit.

## Permissions

| Permission | Who has it | What it allows |
|---|---|---|
| `delivery:read` | All roles | View pipelines, runs, releases and deployments |
| `delivery:write` | Developers and operators | Register pipelines, record runs and reports, create releases |
| `delivery:approve` | Approvers | Approve releases and set promotion paths |
| `delivery:deploy` | Operators | Start, advance and roll back deployments |

## Selective install

A blueprint resource can be marked `optional: true`. When you create an environment, list the
optional resources to leave out in `exclude`:

```json
{"name": "pay-test", "type": "test", "blueprint": "analytics", "exclude": ["mart", "audit"], ...}
```

Only optional resources can be excluded. A resource that depends on an excluded one must be
excluded too, and the request says which. The choice is recorded on the environment
(`excluded`), kept by upgrades and promotions, and refused by an upgrade to a version where an
excluded resource is no longer optional. Tested in `internal/api/selective_e2e_test.go` against
real PostgreSQL schemas.
