# Change Intelligence

Every planned change carries an intelligence report (`intelligence` on the change, the
**Intelligence** tab in the console). It is computed when the plan arrives, next to the blast
radius, risk and policy decision. It informs reviewers; it does not approve or block anything by
itself (policy does). Like every NEXUS output, each section states its level (deterministic,
estimate or unknown), the evidence it used, its assumptions, and what it does not know.

| Section | What it looks at | Typical findings |
|---|---|---|
| **Compatibility** (CAP-NEX-005) | `current_*version*` / `desired_*version*` pairs in the plan facts, and a requested `version` against the target's recorded version | downgrade, skipped major versions, major upgrade (PostgreSQL: pg_upgrade or dump and restore, extensions), Kubernetes minor skew, pre-1.0 minor changes; an unknown when dependents may not support the new version |
| **Security impact** (CAP-NEX-006) | the operation, plan changes and parameter names, the blast radius classification | access changes, network controls, exposure (published ports, load balancers, ingress), secret material, encryption, destructive data loss, restricted entities in the blast radius, production |
| **Cost and capacity** (CAP-NEX-007) | actual cost records attributed to the target over 30 days, the rate card for create operations, replica changes | monthly cost now and the estimated monthly change (linear in replicas; deleting stops the whole cost), capacity change; unknown when no cost data exists |
| **Downtime** (CAP-NEX-008) | the kind of operation and plan, and earlier successful runs of the same operation on the same connection | none / partial / brief / full / permanent with a seconds range; observed apply time p50 and p90, which also raises the upper bound when needed |
| **Recovery** (CAP-NEX-009) | the provider's declared rollback, destructiveness, the connection's latest backup | trivial (noop), reversible (with the previous value from the plan), from backup (verified or completed backup in the last 24 hours, changes after it lost), not recoverable, or unknown |

The rules are versioned (`aether.intel.v1`). Security impact is a rule-based screen, not a
security review; downtime ranges do not account for load or the target's own redundancy; cost
estimates are only as good as the imported cost data. Tests: `internal/nexus/intel_test.go`
(compatibility, security and recovery rules) and `internal/api/intelligence_e2e_test.go` (the
report on real planned changes, with imported costs and run history).

## What-if simulation

`POST /api/v1/orgs/{org}/graph/what-if` (CAP-NEX-014) runs a scenario on the live graph without
changing anything:

| `scenario` | Input | Result |
|---|---|---|
| `entity_failure` | `entity_ids` (hosts, databases, services) | what goes down or is degraded (a dependent that still reaches another entity of the same type is degraded) |
| `connection_removal` | `connection_id` | everything the connection discovered fails at once: removing or replacing a platform such as a Kubernetes cluster or a provider |
| `traffic_multiplier` | one entry `entity_ids`, `factor` (1 to 100) | every entity the entry point depends on, the replicas it would need (linear) and the extra monthly cost from attributed cost data; entities without a replica count have unknown headroom |
| `database_migration` | `entity_ids` of databases | the clients that see the cut-over, with a compatibility unknown |

Results carry the same level, evidence, assumptions and unknowns as every NEXUS output; for
example a failing host whose workloads have no placement edges yields no claimed impact and an
explicit unknown. `internal/api/whatif_e2e_test.go#TestWhatIf` covers all four scenarios.

## Resilience lab

Scenarios worth keeping are saved under `/api/v1/orgs/{org}/resilience/scenarios` (CAP-NEX-028):

- `POST` with `name` (lowercase, dashes), `description` and a what-if `request`. The request is
  evaluated once, so an invalid scenario is refused with 400.
- `POST .../{id}/run` evaluates it against the graph as it is now and stores the run. A run adds a
  `cascade`: the failure in waves by hop count (step 0 is what failed, step 1 what depended on it
  directly, and so on), with entities that are only degraded or at risk listed apart from those
  that go down. `changes_since_previous` lists entities whose effect changed since the last run,
  so a new dependency on a database shows up the next time its failure scenario runs.
- `GET` lists scenarios with their latest run; `DELETE` removes one and its runs.

This is analysis on the dependency graph. Nothing is injected; bounded fault injection is a
separate capability (CAP-NEX-029) and is not implemented.

## Predicted vs actual

When the verifier reports, the change records a `comparison` (CAP-NEX-013): the plan against the
verifier outcome and checks, the downtime estimate against the observed apply time, and the
declared recovery path (marked as not exercised unless the change was rolled back). The
comparison and the intelligence report are part of the change's evidence bundle, so estimates
can be checked against outcomes over time.
