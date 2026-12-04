# ADR-0008: Authorization — deny-by-default RBAC plus policy rules, OPA-ready

- Status: Accepted
- Date: 2026-12-04

## Decision
- Coarse permissions come from organization roles (`owner`, `admin`, `operator`, `developer`,
  `approver`, `viewer`, `auditor`) mapped to permission strings such as `inventory:write`.
- Context-sensitive rules (environment, risk, data class, separation of duties) are evaluated by
  the policy engine. The first engine is native Go with declarative, versioned rules and full
  decision explanations; an embedded OPA/Rego engine implements the same `authz.PolicyEngine`
  interface and is planned (CAP-SEC-POL-002).
- Every protected route checks authorization server-side and records the decision.
- Requesters can never approve their own change (separation of duties).
- Agents are principals and go through the same checks; model output never grants authority.

## Consequences
Policy unit tests are mandatory. A policy simulator endpoint explains decisions.
