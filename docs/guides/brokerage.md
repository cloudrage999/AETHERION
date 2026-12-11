# Resource brokerage

The brokerage lets an organization keep one catalog of what it can get (its own onboarded
resources, offerings in accounts it owns, and contracted services), compare offerings against
requirements, and run acquisition requests through approvals.

**AETHERION never buys anything.** People act and record what they did. Purchasing through
provider APIs is not available in this installation and requests for such offerings are
refused with that reason.

## Catalog

An offering has a category (`compute`, `bare_metal`, `gpu`, `kubernetes`, `database`,
`storage`, `backup`, `network`, `model`, `inference`), a source (`internal`,
`customer_account`, `contract`, `provider_api`), a price per unit (`hour`, `month`,
`gb_month`, `mtok`, `unit`) with its billing model, price source and date, and the facts the
comparison uses: regions, capacity, availability, SLA, benchmark, measured uptime and incidents,
residency, certifications, encryption, customer-managed keys, dedicated tenancy, quotas, terms,
egress price, export formats and restrictions.

```sh
aeth broker import offerings.json        # {"offerings":[...]}, upsert by name
aeth broker offerings --category gpu
```

Internal offerings must name the onboarded resource they allocate (`resource_id`).

## Comparison

```sh
aeth broker compare needs.json
```

Requirements (`residency`, `region`, `certifications`, `min_sla`, `max_monthly`, `currency`,
`encryption_at_rest`, `customer_managed_keys`, `dedicated`, `max_term_months`) are hard: an
offering that misses one is ineligible and the reason is listed. Eligible offerings are scored
0-100 on price (relative to the cheapest eligible), performance (benchmark relative to the
best), reliability (measured uptime, or stated SLA discounted when not measured) and
portability (penalties for proprietary interfaces, missing export formats, egress, minimum
terms), weighted by `weights` (default price 0.4, the others 0.2). Every score is explained.
Prices older than the staleness setting and manually entered prices are flagged. Currencies are
never converted: offerings in another currency are not comparable and are marked so.

## Acquisition

| Source | What happens | Who acts |
| --- | --- | --- |
| `internal` | An allocation request to the resource's owner | the resource owner |
| `customer_account` | Approval, then your team creates it in your own account and records account reference, provider reference and evidence | approvers, then your team |
| `contract` | Approval, then procurement records PO and vendor reference, then delivery with evidence | approvers, procurement, vendor |
| `provider_api` | Refused | nobody |

The requester can never approve their own request; each approver decides once. Above the
`second_approval_over` monthly estimate (default 1000) two approvals are required. Every
response carries `automatic: false`, `who_acts` and `what_happens`.

Permissions: `brokerage:read` (all roles), `brokerage:request` (developer, operator),
`brokerage:write` (operator), `brokerage:approve` (approver); owners and admins have all.
