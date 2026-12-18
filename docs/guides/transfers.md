# Server-to-server transfers

A transfer copies one file or object from one connection to another **inside a worker**. The
bytes never pass through the control plane or a browser; the control plane only records the
request, enforces the organization's limits, and keeps the evidence.

Supported endpoints (each is a normal connection, so its credentials are secret references
brokered to the worker for one job):

| Provider | Paths are relative to | Resumable writes | Encrypted transport |
| --- | --- | --- | --- |
| `sftp` | the connection's `root` directory | yes (append to a partial file) | yes (SSH, pinned host key) |
| `smb` | the share (and optional `base` directory) | yes | not verified, treated as unencrypted |
| `webdav` | the base collection URL | no, an interrupted upload restarts | when the URL is `https` |
| `s3` | `bucket/key` | no (single PUT, at most 5 GiB) | when the endpoint is `https` |

Reads resume on every endpoint (seek or HTTP range).

## What a transfer does

1. Refuses an unencrypted transport unless the request sets `allow_unencrypted` **and** the
   organization allows it (`require_encryption` is on by default).
2. Checks the source exists, the daily byte quota, and that the target does not exist unless
   `overwrite` is set.
3. Streams through the worker at no more than `bandwidth_bps` (the organization's ceiling wins),
   hashing with SHA-256, into a partial file named after the source's size and modification
   time. A retry after a network failure continues that partial file instead of starting over;
   a source that changed in between never resumes into stale bytes.
4. Verifies the target: size always, and by default the whole file is read back and its
   SHA-256 compared. An `expected_sha256` in the request is checked too. Mismatches remove the
   partial file.
5. Moves the partial file into place (atomic rename where the store has one), then records an
   evidence bundle with the request and result, an audit entry and a `transfer.completed` event.

Progress (bytes, total, rate, resumed offset) is sent with the worker's job heartbeats and
shown on `GET /transfers/{id}` while it runs.

```bash
curl -X POST $API/orgs/acme/transfers -d '{
  "source_connection_id": "<sftp>", "source_path": "exports/2026-12.tar.zst",
  "target_connection_id": "<s3>",   "target_path": "archive/2026-12.tar.zst",
  "bandwidth_bps": 52428800, "reason": "monthly archive"}'
```

Limits per organization (`PUT /transfer-settings`, needs `transfer:manage`): bytes per rolling
24 hours, a bandwidth ceiling per transfer, and whether unencrypted transports may be used.
Transfers into a production connection need a reason.

Not supported: NFS (needs a kernel or privileged client on the worker), MinIO (expected to work
as S3 but untested), directory trees in a single transfer (use a tree migration, below), S3 multipart uploads.

## Migrating directory trees (CAP-MIG-022)

A tree migration moves a whole directory from one file-store connection to another, for
example from an old SFTP server to an S3 bucket, while the source stays in use.

```bash
curl -X POST $API/orgs/acme/tree-migrations -d '{"name": "share to objects",
  "source_connection_id": "<sftp>", "source_dir": "share",
  "target_connection_id": "<s3>", "target_dir": "archive/share"}'
curl -X POST $API/orgs/acme/tree-migrations/<id>/sync     # repeat as often as needed
curl -X POST $API/orgs/acme/tree-migrations/<id>/verify
curl -X POST $API/orgs/acme/tree-migrations/<id>/cutover -d '{"reason": "clients switched"}'
curl -X POST $API/orgs/acme/tree-migrations/<id>/cutover/decision -d '{"approve": true}'   # someone else
```

- **Sync** lists both trees on a worker and copies new files, files whose size changed, files
  that failed before and files a verification found different, in batches of up to 100 files or
  256 MiB. Each file goes through the same engine as a single transfer: streamed, hashed,
  verified (read back by default) and moved into place. The inventory reports new, changed,
  unchanged and *unproven* files (present on the target with the same size but never copied or
  verified by AETHERION, so they are copied), files removed from the source, and files that exist
  only on the target. Nothing is ever deleted on either side.
- **Verify** reads every copied file on both sides and compares SHA-256. This catches edits
  that keep the size, which a sync cannot see. Mismatched files are copied again by the next
  sync.
- **Cutover** needs a verification in which every file matched, a reason, and approval by
  someone other than the requester (`migration:approve`). Approval saves an evidence bundle
  with the migration, the verification and the manifest of every file with its SHA-256. The
  source is left in place; retire it through a change request.

Encryption, bandwidth ceilings and `allow_unencrypted` follow the organization's transfer
settings. Limits: at most 100,000 files per migration (split larger trees by directory); writes to
the source after the last verification are not part of the cutover, so stop writers or run a
final sync and verify first; permissions, owners and timestamps are not carried over.

Evidence: `internal/api/treemig_e2e_test.go#TestTreeMigration` (SFTP to S3: three passes while
the source changes, a same-size edit caught only by hashing, cutover refused until clean and
decided by a second person, target and source compared byte for byte).
