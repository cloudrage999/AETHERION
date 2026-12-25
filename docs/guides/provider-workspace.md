# Provider and investor workspace

The console's **Provider workspace** (and `GET /api/v1/orgs/{org}/provider-workspace`) groups
onboarded resources by the party that owns them. For each party and resource it shows:

- **Catalog**: the resources the party contributes, their kind, provider and availability.
- **Capacity and allocations**: the maximum number of concurrent allocations, active and
  requested allocations, and utilization (active over maximum; resources without a maximum
  have no utilization figure).
- **Commitments**: what was committed around the resource and how far it is met.
- **Costs**: actual cost records attributed to the resource's connection over 30 days.
- **Ownership record**: who holds the IP, data and infrastructure rights, and the history of
  onboarding, allocations, cost changes, commitments and retirement from the audit log.

`?party=<name>` limits it to one party.

## Commitments

```
POST /api/v1/orgs/{org}/resource-commitments
{"resource_id": "…", "party": "Northwind Hosting", "kind": "capacity", "quantity": 2,
 "starts_on": "2027-01-01", "ends_on": "2027-12-31", "reference": "MSA-2027-04"}
{"resource_id": "…", "party": "Acme Retail", "kind": "spend", "amount": 500, "currency": "EUR",
 "starts_on": "2027-01-01", "ends_on": "2027-03-31"}
```

- A **capacity** commitment promises concurrent allocations; it is measured against the active
  allocations now and cannot exceed the resource's maximum. An active capacity commitment that
  is not met counts as at risk.
- A **spend** commitment promises an amount; it is measured against actual cost records of the
  resource's connection inside the period.

Commitments are records: AETHERION measures them but does not enforce them. Recording one
needs `resource:write`; reading needs `resource:read`.

## Tested

`TestProviderWorkspace` (`internal/api/providerws_e2e_test.go`) checks grouping by party,
capacity, utilization, both commitment kinds against allocations and imported costs, the
ownership record and validation. `web/e2e/provider.spec.ts` loads the page in a browser with
an automated WCAG 2.2 AA check.
