# Evidence vault

Regulated deployments often need audit evidence held somewhere the platform
operator cannot quietly rewrite. The evidence vault copies every evidence
bundle (readiness evaluations, compliance runs, drills and so on) into an
S3 bucket **you** own, under S3 Object Lock.

## Configure

```http
PUT /api/v1/orgs/{org}/evidence-vault          (org admin)
{"connection_id": "<s3 connection>", "bucket": "audit-evidence",
 "prefix": "aetherion", "lock_mode": "compliance", "retention_days": 2555}
```

* The connection must be an object-store (S3-compatible) connection. Its
  credentials stay in the secret store; the control plane never touches the
  bucket. A worker gets short-lived credentials from the broker and does the copy.
* A lock mode is mandatory: `compliance` (no one can shorten retention) or
  `governance`. A bucket without Object Lock enabled makes every copy **fail**.
  Nothing is marked copied unless the locked write was accepted.

## What happens

1. When evidence is saved, a copy job is queued in the same transaction.
2. The worker fetches the canonical bundle, writes
   `bucket/prefix/YYYY/MM/DD/<evidence id>.json` with the retention lock, then
   reads that object **version** back and compares its SHA-256 with the
   recorded checksum. The result is `copied` or `mismatch`.
3. `GET /orgs/{org}/evidence/{id}/vault` shows the key, version id, lock,
   retain-until and checksum.

`POST /evidence-vault/backfill` copies evidence saved before the vault was
configured. `POST /evidence-vault/verify` re-reads every copy by its recorded
version id. An overwritten key still verifies because the locked version is
untouched. A version that cannot be read is marked `missing`.

## Tested

`internal/api/evidencevault_e2e_test.go` runs against a real S3 server with an
Object Lock bucket. It checks automatic copies, that the stored bundle matches,
that deleting a locked version is refused, backfill, verification after an
overwrite, `missing` for a bogus version, and `failed` for a bucket without a lock.
