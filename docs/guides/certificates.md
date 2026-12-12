# Certificate lifecycle

AETHERION tracks TLS certificates and issues, rotates and revokes them through the
HashiCorp Vault PKI secrets engine (CAP-INF-013), with every change planned, approved where
policy asks, applied by a worker and verified by reading Vault back.

## Connect a PKI mount

```bash
curl -X POST "$AETHER/api/v1/orgs/acme/secrets" -H "Authorization: Bearer $TOKEN" \
  -d '{"name": "vault-pki", "value": "<vault token>"}'      # stored encrypted, used by reference
curl -X POST "$AETHER/api/v1/orgs/acme/connections" -H "Authorization: Bearer $TOKEN" -d '{
  "name": "pki", "provider": "vaultpki", "discover": true, "secret_ref": "local:vault-pki",
  "config": {"url": "https://vault.example.com", "mount": "pki", "kv_mount": "secret"}}'
```

The token's policy needs `read` and `list` on the mount, `update` on `pki/issue/<role>` and
`pki/revoke`, and `create`/`update`/`read` on the KV paths certificates are stored in.
Discovery records the mount, its issuers (with CA expiry), its roles, and up to 500 issued
certificates as `tls.certificate` entities with serial, names, issuer, expiry and
revocation state.

## Issue and rotate

`vaultpki.issue_certificate` asks Vault to issue a certificate from a role and writes
`certificate`, `private_key`, `ca_chain` and `serial` to a KV v2 path, where the service
reads it (Vault Agent, the External Secrets Operator, or the application itself).

```json
{"operation": "vaultpki.issue_certificate",
 "params": {"role": "services", "common_name": "shop.example.com", "alt_names": "www.shop.example.com",
            "ttl": "720h", "store_path": "services/shop/tls", "revoke_previous": true}}
```

- The private key travels from Vault to Vault inside the worker's request and is dropped
  right away. It never reaches the control plane, the change record, the audit log or an
  API response.
- If the path already holds a certificate, the plan shows a **rotation** and names the
  serial it replaces. With `revoke_previous` the replaced certificate is revoked after the
  new one is stored. Services that have not reloaded yet will then fail TLS, so leave it off
  when consumers reload slowly, and revoke later.
- Names outside the role are refused by Vault and nothing is stored.
- Verification checks that the stored serial is a certificate of the mount, names the
  requested host, is valid now and is not revoked, and that the replaced one is revoked when
  asked.

`vaultpki.revoke_certificate` revokes by serial; revoking an already-revoked certificate
plans as a no-op. Revocation is permanent.

## What expires soon

`GET /orgs/{org}/certificates?within_days=30` lists every discovered certificate, soonest
expiry first, with `state` `expired`, `expiring`, `ok` or `revoked` and counts per state.
`attention=true` keeps only expired and expiring ones. Rediscovery keeps it current, and a
rotation change is the fix.

## Limits

- ACME (Let's Encrypt) and cert-manager are not driven yet; certificates they manage are
  not listed unless another provider discovers them.
- Issuers, roles and CRL settings are observed, not changed.
- Tested against HashiCorp Vault 1.18. OpenBao implements the same API but is not tested.
