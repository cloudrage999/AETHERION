# Change policies in Rego

Every change is decided by the built-in rule set (`internal/authz/policy.go`) first. An
organization can add its own rules in [Rego](https://www.openpolicyagent.org/docs/policy-language),
evaluated by an embedded OPA engine (`internal/policy`, CAP-SEC-003). Custom policies **can only
tighten** a decision: they can deny a change or require approval from narrower roles or more
approvers, never allow something the built-in rules hold back.

## Contract

```rego
package aetherion.change

# Deny: the change stops in policy_denied.
deny contains "no destructive production change on an approximate plan" if {
	input.change.environment == "production"
	input.change.destructive
	not input.change.plan_exact
}

# Require approval: a message, or an object with roles and a minimum approval count.
require_approval contains {"msg": "data changes in staging need an admin", "roles": ["admin"], "min_approvals": 2} if {
	input.change.environment == "staging"
	startswith(input.change.operation, "postgres.")
}

# Info: recorded with the decision, no effect.
info contains "reviewed by the platform team" if input.builtin.effect == "allow"
```

`input.change` has the same fields as the policy simulator: `operation`, `operation_supported`,
`destructive`, `risk_level`, `environment`, `plan_exact`, `impact_count`, `impact_unknown`,
`simulated`, `restricted_targets`, `environment_owned_teardown`. `input.builtin.effect` is the
built-in engine's verdict.

## On past changes

**Try on past changes** in the editor, `aeth policies replay draft.rego --days 90` or
`POST /orgs/{org}/change-policies/replay` evaluate a draft on the facts that were recorded with the
changes of up to a year (the newest 2000). The answer counts the changes it would have denied, and how many of those had
succeeded, those it would have held for more approval, and lists the newest 100 of them. Nothing is saved
and no change is touched. Only what the draft adds is shown: it is compared with the decision each
change had when it was planned last. Changes from before these facts were kept are counted and left out.

## Guarantees

- **Sandboxed.** Modules are compiled with a reduced set of built-in functions: no
  `http.send`, DNS lookups, `opa.runtime`, clock, randomness or UUIDs, so a decision is
  reproducible from its recorded input. Imports other than `input` and `rego.v1` are refused.
  Each evaluation has a 500 ms deadline; modules are capped at 64 KiB.
- **Tested before saved.** A policy needs at least one test case (an input and the effect the
  policy alone must produce). Create and update compile the module and run every test; a failing
  test returns `422 policy_tests_failed` with the results and nothing is saved.
  `POST /change-policies/check` does the same without saving.
- **Monotonic.** Deny wins. Approval roles narrow to the intersection with what is already
  required (falling back to `owner` when they do not overlap) and the approval count only grows.
- **Fails closed.** An enforced policy that fails to compile or evaluate at change time holds
  the change for admin or owner approval, with the error in the decision's reasons.
- **Audit mode.** `mode: audit` records what the policy would have done as `info` reasons
  without changing the outcome, so a rule can be trialled on real traffic.
- **Versioned and audited.** Every save bumps the version; create, update and delete are in
  the audit log with the module's SHA-256 and a mandatory reason. Decisions name the policy and
  version that contributed (`rego:<name>@v<version>`), and the decision's engine is
  `builtin+rego`.

## Console

**Change policies** lists the policies with their effect (enforced, only recorded, off), edits
the Rego and its tests, runs the tests without saving, and saves with a reason. The server
refuses to save a policy whose tests fail, whichever way it is sent.

## API

| | |
|---|---|
| `GET /orgs/{org}/change-policies` | list (permission `policy:simulate`) |
| `POST /orgs/{org}/change-policies` | create (`policy:manage`, admins and owners) |
| `POST /orgs/{org}/change-policies/check` | compile and test without saving |
| `POST /orgs/{org}/change-policies/replay` | try a draft on past changes (`change:read`) |
| `GET/PUT/DELETE /orgs/{org}/change-policies/{id}` | read, replace, delete |
| `POST /orgs/{org}/policy/simulate` | evaluate built-in plus custom policies for an input |

Tests: `internal/policy/policy_test.go` (sandbox refusals, monotonic escalation, test gating) and
`internal/api/policy_e2e_test.go#TestRegoChangePolicies` (real changes through the worker: audit
mode, enforcement, simulation, audited delete).
