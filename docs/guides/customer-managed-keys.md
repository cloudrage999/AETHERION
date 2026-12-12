# Customer-managed keys (BYOK)

An organization can protect its stored secrets with a key it controls (CAP-SEC-016). The key
lives in the customer's own Transit-compatible key service (OpenBao or Vault Transit) and
never leaves it. AETHERION holds only a data key **wrapped** by that key.

## How it works

* Enabling BYOK proves that the key service can wrap and unwrap, creates a random 256-bit
  data key, has the customer key wrap it, and re-encrypts every `local:` secret of the
  organization under the data key (AES-256-GCM, bound to the organization and secret name),
  all in one transaction. New secrets follow automatically.
* To read a secret, AETHERION asks the key service to unwrap the data key. Unwrapped keys
  are cached in memory for at most 5 minutes; nothing unwrapped is ever written to disk.
* If the customer disables, restricts or deletes the key, unwrapping fails and the secrets
  are **unreadable**: jobs that need them fail with `credential_unavailable`, and the failure
  shows on the KMS status. Access returns as soon as the key does. A process that unwrapped
  the key within the cache window keeps it until the window ends.
* After the customer rotates the key, `POST /kms/rotate` rewraps the data key under the
  newest key version (the plaintext key stays inside the key service), so the old versions can
  be retired there.
* Disabling BYOK re-encrypts everything back under the platform master key; it needs the
  customer key one last time.
* The key service token is stored sealed by the platform master key and is never returned by
  the API or written to audit records.

## Scope

BYOK covers the organization's stored secrets (`local:` references), which hold every
credential AETHERION uses to reach your systems. `env:` and `vault:` references are not stored
by AETHERION at all. Other platform-held material (workload CA, SSH CA, blueprint signing keys,
backup artifact keys) stays under the platform master key.

## Setting it up

In the key service:

```sh
bao secrets enable transit                 # or: vault secrets enable transit
bao write -f transit/keys/aetherion-acme
# a token allowed only encrypt, decrypt and rewrap on that key:
bao policy write aetherion-acme - <<'POL'
path "transit/encrypt/aetherion-acme" { capabilities = ["update"] }
path "transit/decrypt/aetherion-acme" { capabilities = ["update"] }
path "transit/rewrap/aetherion-acme"  { capabilities = ["update"] }
POL
bao token create -policy=aetherion-acme -period=768h
```

Then, as an organization administrator:

```sh
curl -X PUT https://aetherion.example/api/v1/orgs/acme/kms -H "Authorization: Bearer $AES" \
  -d '{"addr":"https://kms.acme.example:8200","mount":"transit","key":"aetherion-acme","token":"hvs...."}'
curl https://aetherion.example/api/v1/orgs/acme/kms -H "Authorization: Bearer $AES"
```

The key service must use https. `AETHER_KMS_ALLOW_HTTP=true` allows http for testing only.
Calls to the key service refuse cloud metadata and link-local addresses, and follow no
redirects, because the address is supplied by the organization.

## Tested

`internal/api/kms_e2e_test.go#TestCustomerManagedKeys`, against a real Vault 1.18 Transit
engine (`scripts/test-targets.sh kms`): only administrators manage keys; bad names, metadata
addresses and a wrong token are refused; enabling re-encrypts existing secrets and new ones
follow; the database and audit log hold neither the token nor the data key; a discovery job
still gets its credential; restricting the key makes secrets unreadable and the job fails;
rotation rewraps under the new version and survives retiring the old ones; disabling moves
secrets back to the platform key.
