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
as S3 but untested), directory trees (one file per transfer), S3 multipart uploads.
