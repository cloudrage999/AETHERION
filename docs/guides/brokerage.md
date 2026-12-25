# Resource brokerage

The brokerage lets an organization keep one catalog of what it can get (its own onboarded
resources, offerings in accounts it owns, and contracted services), compare offerings against
requirements, and run acquisition requests through approvals.

**AETHERION never buys anything from a vendor.** People act and record what they did, except
for `provider_api` offerings that name a provisioning operation of one of your connections:
those provision through that provider's API after approval, as a change (below). Whatever the
provider bills goes to the account behind the connection.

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
| `provider_api` with `provision` | Approval, then a change runs the offering's operation on its connection through the change pipeline; fulfilled only when that change succeeds and verifies | approvers, then the change pipeline |
| `provider_api` without `provision` | Refused (comparison only) | nobody |

The requester can never approve their own request; each approver decides once. Above the
`second_approval_over` monthly estimate (default 1000) two approvals are required. Every
response carries `automatic` (true only for provisioning `provider_api` requests), `who_acts`
and `what_happens`.

### Acquisition through provider APIs (CAP-BRK-008)

A `provider_api` offering may carry:

```json
"provision": {"connection_id": "...", "operation": "nfs.create_dir",
              "params": {"mode": "2770", "gid": 3000}, "request_params": ["path"]}
```

When the offering is saved, the operation must be a supported, non-destructive operation of
the connection's provider (simulated connections are refused), every key in `params` and
`request_params` must be one of its parameters, and a key cannot be both fixed and requested.
A request supplies exactly the `request_params` (`"params": {"path": "teams/payments"}`),
quantity 1. After approval the request moves to `provisioning` with a `change_id`: the change
is requested by the requester and goes through policy, its own approvals, apply in a worker
and independent verification. A succeeded change fulfils the request with the target
reference and the change's evidence; any other outcome marks it `failed`, recording nothing as
acquired. A provisioning request is cancelled by cancelling its change.

Tested end to end with an NFS share directory on NFS-Ganesha (`TestProviderAPIAcquisition`).
Any provider operation that passes the checks above can be used; buying from a public cloud's
API needs a provider for that cloud, which this installation does not have.

Permissions: `brokerage:read` (all roles), `brokerage:request` (developer, operator),
`brokerage:write` (operator), `brokerage:approve` (approver); owners and admins have all.

## Provider marketplace feeds

A resource provider publishes its offerings as a signed feed at a URL of its own, and an
organization subscribes to it with the publisher's Ed25519 public key (CAP-BRK-012):

```json
POST /api/v1/orgs/acme/brokerage/marketplace/feeds
{"name": "northwind", "url": "https://market.northwind.example/feed.json",
 "publisher": "Northwind Cloud", "public_key": "<base64 Ed25519 public key>"}
```

The feed is an envelope `{"payload": "<base64>", "signature": "<base64>"}`; the signature is
Ed25519 over the payload bytes, and the payload is
`{"publisher", "sequence", "issued_at", "expires_at", "offerings": [...]}` with offerings in
the catalog's format. `POST …/feeds/{id}/refresh` fetches and verifies it:

- the signature must verify with the subscribed key and the publisher must match;
- the sequence must be higher than the last one accepted (no replays or rollbacks), the feed
  must not have expired, and at most 1000 offerings are accepted;
- offerings are saved as `northwind/<name>`, with source and price source `marketplace`, the
  publisher as provider and the feed's issue time as the price date; `provision` and
  `resource_id` are stripped, so a feed can never make a request provision automatically;
- offerings missing from a newer feed are retired; unsubscribing retires them all.

A feed that fails any check is marked `failed` with the reason, and the catalog stays as it
was. Fetches refuse private addresses and redirects unless the control plane runs with
`AETHER_BROKERAGE_ALLOW_PRIVATE_FEEDS=true`.

Limits: there is no hosted public marketplace; publishers host their own feeds, and
refreshes run when called (schedule them with your automation). Test:
`internal/api/brkmarket_e2e_test.go#TestMarketplaceFeeds`.
