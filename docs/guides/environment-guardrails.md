# Environment guardrails: budget, network policy and identity

An environment already has an owner, bindings, inputs, a TTL, an isolation tier (only production
and DR environments may bind production connections) and quotas. Guardrails add the last three
things an environment needs before it is safe to hand out: a budget, a network policy and a
workload identity (CAP-ENV-011).

```
GET    /api/v1/orgs/{org}/environments/{id}/guardrails
PUT    /api/v1/orgs/{org}/environments/{id}/guardrails/budget
PUT    /api/v1/orgs/{org}/environments/{id}/guardrails/network
DELETE /api/v1/orgs/{org}/environments/{id}/guardrails/network
POST   /api/v1/orgs/{org}/environments/{id}/guardrails/identity
DELETE /api/v1/orgs/{org}/environments/{id}/guardrails/identity
```

`GET` returns everything in one place: owner, type, expiry, bindings, the provisioning estimate,
the budget with this period's spend, the network policy with its rollout status, and the
identity (never its token).

## Budget

```json
{ "amount": 400, "currency": "EUR", "enforce": true, "period": "monthly", "thresholds": [50, 80, 100] }
```

The budget is an ordinary FinOps budget scoped to the environment, so threshold alerts,
forecasts and reports work as for any other budget. Setting one needs `cost:write` as well as
`environment:write`.

- An enforcing budget below the environment's own provisioning estimate (same currency) is
  refused with 409: it would be exceeded by design.
- When an enforcing budget is spent for the period, extending the environment's TTL is refused
  until someone raises the budget. The environment keeps running; its TTL still ends it.
- Spend is actual cost records only (imports with `environment_id`); estimates never count.
- Teardown archives the budget.

## Network policy

```json
{
  "connection_id": "<one of the environment's bound connections>",
  "ingress": { "default": "deny", "rules": [ { "proto": "tcp", "ports": [22], "comment": "management" },
                                             { "proto": "tcp", "ports": [8080], "cidrs": ["10.0.0.0/8"] } ] },
  "egress":  { "default": "allow" },
  "expect":  [ { "port": 8080, "open": false } ]
}
```

Each direction has a default (`allow` or `deny`) and exceptions to it: with `deny` a rule allows
the traffic, with `allow` it drops it. A rule matches protocol (`tcp`, `udp`, `any`), ports and
peer CIDRs (sources for ingress, destinations for egress).

The policy is rendered for the connection's provider and applied as a normal change request
(origin `environment_guardrail`, linked to the environment), so it is planned, checked by
policy, approved, verified and evidenced like any other change:

| Provider | Rendered as | Notes |
|---|---|---|
| nftables | the managed table's `input` and `output` chains | The provider refuses a policy that would lock out its SSH connection, rolls back unless the change is confirmed, and runs the reachability probes in `expect` after the change. |
| Kubernetes | a `NetworkPolicy` named `aeth-env-<name>` for every pod in `namespace` | Kubernetes can only allow traffic, so exceptions need a `deny` default. Enforcement depends on the cluster's network plugin. |

Only one policy rollout runs at a time. Moving the policy to another binding needs the current
one removed first (`DELETE .../network`). Teardown requests removal of an applied policy.

## Identity

```json
{ "role": "viewer", "ttl_days": 7 }
```

Creates a service account `env-<name>` with the role (`viewer`, `developer` or `operator`) and
one API token, which is stored only in the secret store as `local:env-<id>-identity`. Callers,
events and the audit log see the reference, never the token; workloads resolve it through the
secret store like any other secret. Creating or revoking an identity needs `members:manage` and
a signed-in user (API tokens cannot mint tokens).

`DELETE .../identity` revokes the token, deletes the stored copy and disables the account.
Teardown revokes the token and deletes the stored copy automatically.

## Limits

- The identity's permissions are its role's, organisation-wide. To restrict it to this
  environment, turn on relationship-based authorization and grant it on the environment.
- Teardown revokes the identity's token but leaves the (tokenless) account and its membership
  until someone revokes the identity explicitly.
- The network policy covers the bound host or namespace, not traffic between environments that
  share them.
- In the development sandbox the Kubernetes policy is verified as applied by the API server;
  the test cluster cannot run pods, so its enforcement was not observed. Enforcement on the
  nftables host was observed (a port denied and then allowed).

Evidence: `internal/api/envguard_e2e_test.go` (`TestEnvironmentGuardrails`).
