# DNS, endpoint and certificate migration

A zone migration moves a DNS zone from the server it lives on today to PowerDNS managed by
AETHERION, points its names at the new endpoints, and issues certificates for those names from
the new PKI (CAP-MIG-033).

```
POST /api/v1/orgs/{org}/dns-migrations
GET  /api/v1/orgs/{org}/dns-migrations
GET  /api/v1/orgs/{org}/dns-migrations/{id}
```

## Sources and target

| Role | Connection |
|---|---|
| Source | `dnsxfr`: any authoritative server that allows a zone transfer (AXFR) to the worker (BIND, Knot, NSD, Windows DNS, PowerDNS, ...). Read-only. Or `powerdns`: read through its API. |
| Target | `powerdns` (the zone must be one of the connection's `zones`; set `dns_address` so verification asks the server over DNS) |
| Certificates (optional) | `vaultpki`: one `vaultpki.issue_certificate` change per name |

The source is read by a worker with the connection's own access; the control plane only maps
the result. Nothing is changed on the source.

## Request

```json
{
  "name": "move-shop-zone",
  "source_connection_id": "<dnsxfr or powerdns>",
  "target_connection_id": "<powerdns>",
  "zone": "shop.example.com",
  "nameservers": ["ns1.newdns.example.com"],
  "rewrites": { "10.0.0.10": "10.1.0.10", "fd00::10": "fd01::10", "mail.legacy.example.com": "mail.example.net" },
  "ttl": 120,
  "environment": "production",
  "certificates": { "connection_id": "<vaultpki>", "role": "services", "store_prefix": "migrated/shop",
                    "names": ["api.shop.example.com", "www.shop.example.com"], "ttl": "720h" },
  "dry_run": false
}
```

- **rewrites** map old endpoints to new ones: an address to an address of the same family (A and
  AAAA contents), a name to a name (CNAME, NS and PTR targets, MX and SRV hosts). Rules that
  matched nothing are listed in the report as `unused_rewrites`, so a typo is visible.
- **ttl** sets every record set's TTL, for example a short TTL for the first days after cutover.
- **nameservers** are needed when the zone does not exist on the target yet; the source's apex NS
  records are not copied (the target's own name servers answer for the zone).
- **certificates.names** defaults to every A, AAAA and CNAME name of the zone (no wildcards or
  service labels), at most 50.
- **environment** decides the approval policy of the changes (default `production`).

## What happens

1. `exporting`: a worker transfers the zone. SOA, apex NS, DNSSEC and unsupported types are
   counted in `skipped`.
2. With `dry_run`, the migration stops at `planned` with the report: record sets by type, every
   rewritten record set with its records before and after, unused rewrites, skipped records and
   certificate names.
3. `importing`: one `dns.import_zone` change on the target, origin `migration`. Its plan lists
   every record set created, updated or deleted (with `prune`) and warns about the longest TTL
   resolvers may still serve. It goes through policy and approval like any change; verification
   reads every record set back through the API and asks the server over DNS.
4. `certifying`: one certificate change per name, each stored at `<store_prefix>/<name>` in
   Vault's KV. The private keys never reach AETHERION.
5. `completed` (or `failed` with the reason), with an evidence bundle holding the report, the
   export's SHA-256 and the change ids.

Running the same migration again is safe: the import plans a noop when the target already
matches.

## Limits

- The target is PowerDNS. Delegation to the new name servers at the parent zone (registrar or
  parent DNS) is not changed: do that once verification passed.
- TSIG-signed transfers and IXFR are not supported; the source must allow AXFR from the worker.
- Network rules (firewalls) are not imported from the old estate; manage them with the nftables
  provider or environment network policies.
- Endpoint reachability is not probed: the zone is verified to answer with the new addresses, not
  that the services there answer.

Evidence: `internal/api/dnsmig_e2e_test.go` (`TestDNSMigration`, PowerDNS 4.9 as both source by
zone transfer and target, Vault 1.18 PKI), `providers/dnsxfr/dnsxfr_test.go` (`TestLiveAXFR`).
