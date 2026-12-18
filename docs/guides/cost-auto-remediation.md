# Automatic cost remediation (pre-approved, low risk only)

Cost recommendations (`/cost-recommendations`) are normally acted on by a person.
CAP-FIN-014 lets an organization pre-approve automatic action, but only for cases that are
low risk and whose action is verified and evidenced elsewhere.

## What can be automated

| Kind | Automatable | Why |
|---|---|---|
| `expired_environment` | yes | Teardown is verified and evidenced. The environment can be reinstalled from the same signed blueprint version. |
| `idle_resource` | no | Medium risk: retiring a resource needs a person. |
| `orphan_cost`, `unattributed_cost` | no | There is no executable action, only review and re-import. |

**Production environments are never remediated automatically.** This is enforced in three
places: policy validation, a database constraint on the policy, and a check at execution time.

## Two-person approval

1. Someone with `cost:write` proposes a policy:

```json
POST /api/v1/orgs/acme/cost-remediation-policies
{"kind": "expired_environment", "env_types": ["test", "preview"],
 "max_impact": 100, "max_per_run": 5, "reason": "ephemeral environments past TTL"}
```

2. A **different** admin or owner approves it with `POST .../{id}/decide`, sending
   `{"decision": "approve"}`. The proposer cannot approve their own policy, and the approver
   role is not enough. Anyone with `cost:write` can disable a policy with `{"decision": "disable"}`.

## Runs

- aetherd runs active policies every 5 minutes. It refreshes recommendations first, and
  takes a per-organization advisory lock, so this is safe on every replica.
- `POST .../cost-recommendations/auto-remediate?dry_run=true` shows what would happen without
  changing anything. Without `dry_run`, it runs the policies now.
- Each run acts on the highest-impact eligible recommendation first, at most `max_per_run`.
  It skips anything above `max_impact`, outside `env_types`, or not low risk.
- A started recommendation becomes `remediating`. When the teardown is verified it becomes
  `resolved`, with note "remediated automatically; teardown verified" and a `remediation`
  record (policy, approver, environment status).
- If the teardown fails, the recommendation goes back to `open` with `remediation.failed`.
  It is **never retried automatically**; a person decides.
- A dismissed recommendation is never acted on.
- Teardowns are audited as `environment.teardown` by `system:cost-autoremediation`, with the
  policy and approver in the reason. Every step is audited as `cost.auto_remediation`.

## Tested

`internal/api/costremediation_e2e_test.go` covers:

- refusing ineligible kinds and production;
- two-person approval;
- a dry run;
- the impact limit, per-run limit and production guard;
- two verified teardowns, one through the background loop;
- switching the policy off.

Not tested: the path where a teardown fails, because the simulated provider does not fail
teardowns on demand.
