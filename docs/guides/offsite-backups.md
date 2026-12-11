# Offsite and immutable backups (CAP-BDR-003, CAP-BDR-004)

Database backups (see [PostgreSQL coverage](../datastores/postgresql.md)) are stored by the
control plane as tenant-encrypted `.aeb` artifacts. A backup policy can also copy every
completed backup to an **S3 or S3-compatible bucket**, optionally under **S3 object lock**, so
that a copy survives losing the control plane's storage and cannot be deleted early, by an
attacker or by mistake.

## What is copied

The copy is the encrypted artifact byte for byte. The offsite store never sees plaintext, and
the copy can only be decrypted by the AETHERION installation whose master key encrypted it.
Back up the master key separately (see [disaster recovery](disaster-recovery.md)); without it
the offsite copies are unreadable by design.

## Setting it up

1. Create a bucket with object lock. Object lock can only be chosen when the bucket is created,
   and it implies versioning. With an S3 connection you can do this as a change:
   `s3.create_bucket` with `{"bucket": "acme-vault", "object_lock": true}`. The change is
   verified with GetObjectLockConfiguration.
2. Give the policy an offsite target:

```json
PATCH /api/v1/orgs/acme/backup-policies/{id}
{"offsite": {"connection_id": "<s3 connection>", "bucket": "acme-vault", "prefix": "db/prod",
             "lock_mode": "governance", "lock_days": 35}}
```

`lock_mode` is `none`, `governance` (a privileged principal of the store can still lift it) or
`compliance` (nobody, including the bucket owner, can shorten or remove it until it expires).
`{"offsite": {"connection_id": ""}}` removes the target.

You can also copy a single backup: `POST /backups/{id}/copies` with the same fields, or with
no body to use its policy's target.

## How a copy is checked

1. The control plane decrypts the artifact once to check it still matches the backup's recorded
   checksum, so a damaged artifact is never shipped. It then streams the ciphertext to the
   worker and sends its SHA-256 as an HTTP trailer.
2. The worker spools the artifact, checks the trailer, and writes it in a single PUT. The PUT
   carries the object lock headers, so the version is never unlocked, even briefly. The payload
   SHA-256 and Content-MD5 are signed, so the store rejects a body that changed in transit.
3. If a lock was requested and the bucket does not have object lock enabled, the copy **fails**.
   It is never written unlocked instead.
4. The worker reads the version back and hashes it. The control plane marks the copy `copied`
   only when:
   - the read-back hash equals the artifact's;
   - the store reports a version id;
   - the store reports the requested lock mode with a retain-until date that is no earlier
     than requested.

   The evidence bundle records what the store reported.

## Recovering from a copy

`POST /backups/{id}/copies/{copy}/recover` (needs `backup:restore`) reads the copy's exact
version back. Later objects written at the same key do not affect it. The control plane
accepts the artifact only when:

- its SHA-256 equals the copy's;
- it decrypts (AES-256-GCM authenticates every chunk) to the backup's recorded plaintext
  checksum.

The recovered artifact then atomically replaces the local one. An expired backup becomes
`completed` again. Either way a new restore test starts at once, so the backup counts as
verified only after the recovered artifact has actually been restored.

## Reporting and alerts

`GET /backup-report` shows `offsite_configured` and `last_offsite_copy_at` for each policy. A
policy whose newest backup has had no offsite copy for over an hour is `at_risk`. Failed copies
and failed recoveries publish `backup.copy_failed` and `backup.recover_failed`, which notify
org admins and the policy owner.

## Limitations

- An immutable copy is a single PUT of at most 5 GiB. Multipart upload is not implemented.
- AETHERION never deletes offsite copies. Local retention (`retention_days`, `keep_last`) only
  removes local artifacts. Use the bucket's lifecycle rules to expire old versions once their
  lock has passed.
- Object lock was tested against the SeaweedFS S3 gateway, where a locked version's DELETE is
  refused with 403. Amazon S3, MinIO and other stores have not been tested here.
