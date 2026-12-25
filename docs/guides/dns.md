# DNS management (PowerDNS)

`providers/powerdns` (CAP-INF-010) manages zones and record sets on a PowerDNS Authoritative
server through its HTTP API.

- **Scope.** The connection lists the `zones` it may change; everything else is read-only (other
  zones are discovered as zone entities only). The API key is the secret.
- **Operations.** `dns.create_zone` (native zone with name servers), `dns.upsert_rrset` (replace one
  name and type with the given records and TTL) and `dns.delete_rrset`. Plans are exact: an
  update shows the old records and TTL and warns that resolvers may serve the old answer for up
  to the old TTL; identical records and TTL are a noop; a delete lists what disappears.
- **Guards.** A, AAAA, CNAME, MX, TXT, NS, SRV, CAA and PTR only; SOA, DNSSEC keys, apex NS and
  apex CNAME are refused. Contents are checked per type (addresses, fully qualified targets, MX
  preference, quoted TXT). A CNAME may not share a name with any other record set.
- **Verification** reads the record set back from the API and, when `dns_address` is set, asks
  the server itself over DNS (UDP) and compares the answer for A, AAAA, CNAME, MX, TXT and NS, so
  a record that the API accepted but the server does not serve fails verification.
- **Discovery** lists zones (kind, DNSSEC, serial) and, for the managed zones, every record set
  with its TTL and records.

Zones can also be migrated in from other servers: see [DNS, endpoint and certificate migration](dns-migration.md).

Limitations: PowerDNS only for now; secondaries and public resolvers are not checked; TXT records
made of several strings are compared joined. Tested against PowerDNS Authoritative 4.9 with the
SQLite backend (`scripts/test-targets.sh dns`, `providers/powerdns/powerdns_test.go#TestLivePowerDNS`).
