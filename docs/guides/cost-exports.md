# Cloud cost exports and OpenCost

AETHERION imports actual cost from the two formats most platforms already produce. Both go
through the ordinary cost import, so attribution, idempotent re-imports, reports and budget
alerts work as for any other source.

## FOCUS (AWS, Azure, Google Cloud, OCI)

[FOCUS](https://focus.finops.org) is the FinOps Foundation's common billing export layout. AWS
Data Exports, Azure Cost Management exports, Google Cloud Billing and OCI can all write it.

```sh
curl -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: text/csv" \
  --data-binary @focus-2026-12.csv \
  "$AETHER/api/v1/orgs/acme/costs/import?format=focus&source=aws-focus&granularity=day"
```

* `cost_column=effective` is the default and uses `EffectiveCost` (amortized).
  `cost_column=billed` uses `BilledCost` instead.
* Each line's identity becomes a stable key: provider, sub-account, charge period, resource,
  SKU, charge category and description. Re-importing a corrected export updates lines instead of
  duplicating them. Lines with the same identity in one file are summed.
* Negative lines (credits, refunds) are listed in the import's errors, not imported.
* `ResourceId` is matched to discovered entities by provider reference, so the cost follows the
  entity's project.
* Tags `project`, `team`, `product` and `environment_id` (also `aetherion:` or `aetherion.io/`
  prefixed) attribute the line. A tag project that is not an AETHERION project leaves the line
  unattributed and keeps it as the label `tag_project`. Up to 20 other tags are kept as labels.

## OpenCost

Post the body of OpenCost's allocation API, for example
`GET /allocation/compute?window=yesterday&step=1d&aggregate=namespace,controller`:

```sh
curl -s "$OPENCOST/allocation/compute?window=yesterday&step=1d" | \
curl -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" --data-binary @- \
  "$AETHER/api/v1/orgs/acme/costs/import?format=opencost&source=opencost-prod&currency=EUR"
```

OpenCost does not report a currency, so `currency` is required. Without it, every line is
rejected. Pod labels, then namespace labels, named `project`, `team`, `product` or
`environment_id` attribute the allocation. Cluster, namespace and controller become labels.
`__idle__` and `__unallocated__` costs are kept and labelled `kind=idle` or `kind=unallocated`.

## Tested

`internal/api/costexports_e2e_test.go` imports hand-written fixtures in the FOCUS 1.x and
OpenCost allocation layouts through the API into PostgreSQL. It checks keys, summing, credits,
effective versus billed cost, entity and tag attribution, and OpenCost labels and idle costs.
It has **not** been run against a live cloud account's export or a live OpenCost.
