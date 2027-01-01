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

In the console this is the **Transfers** page: single files, folder migrations with their
differences and cutover, and the organization's limits.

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
- **Freezes and maintenance windows** of the named environment (production if none is named) hold
  the approval of every cutover in this guide for an admin or owner who says why it cannot wait.
- **Cutover** needs a verification in which every file matched, a reason, and approval by
  someone other than the requester (`migration:approve`). Approval saves an evidence bundle
  with the migration, the verification and the manifest of every file with its SHA-256. The
  source is left in place; retire it through a change request.

Encryption, bandwidth ceilings and `allow_unencrypted` follow the organization's transfer
settings. Limits: at most 100,000 files per migration (split larger trees by directory); writes to
the source after the last verification are not part of the cutover, so stop writers or run a
final sync and verify first, and a verification older than one hour does not count for the
approval; permissions, owners and timestamps are not carried over.

Evidence: `internal/api/treemig_e2e_test.go#TestTreeMigration` (SFTP to S3: three passes while
the source changes, a same-size edit caught only by hashing, cutover refused until clean and
decided by a second person, target and source compared byte for byte).

## Migrating artifact repositories (CAP-MIG-026)

`/api/v1/orgs/{org}/registry-migrations` moves OCI repositories (container images, Helm
charts stored as OCI artifacts, anything an OCI Distribution registry holds) from one
`oci_registry` connection to another. Name the repositories, or leave the list empty to take
every repository in the source catalog; `target_prefix` places them under a namespace on the
target (required when source and target are the same registry).

1. **Sync** (`POST .../sync`) runs in a worker. Every tag is copied by content: blobs stream
   from the source to the target and are hashed on the way, so a corrupted transfer fails
   instead of landing; manifests and image indexes (with every platform manifest) are written
   with their exact bytes, so each tag resolves to the same digest on both registries. Tags
   whose digest already matches are skipped, so passes can repeat while the source is in use.
2. **Verify** (`POST .../verify`) resolves every tag on both registries and checks that the
   target holds every blob each manifest references. A tag that moved on the source since the
   last sync fails verification; a new sync invalidates the previous verification.
3. **Cutover** needs a clean verification, a reason, and approval by a second person with
   `migration:approve`. Approval writes an evidence bundle with every repository, tag and
   digest. The source registry is never modified or deleted.

One pass handles at most 2,000 tags; larger registries are split into several migrations.
Credentials stay secret references and are brokered to the worker for each job. Tested
between two real `registry:2` servers, including a 12 MiB layer and a two-platform image
index (`providers/ociregistry/copy_test.go`, `internal/api/registrymig_e2e_test.go`).

## Migrating source control (CAP-MIG-025)

`/api/v1/orgs/{org}/git-migrations` works like registry migrations, between two connections
of the `git` provider (any server that speaks Git smart HTTP: Gitea, Forgejo, GitLab,
GitHub). Name the repositories as `owner/name`; `target_prefix` sets the owner on the target.

- **Sync** runs in a worker: it lists the branches and tags on both servers, fetches the
  objects into a temporary bare store and pushes only the refs that differ (force-updating
  them), then reads the target's refs back. Nothing from the repository is checked out or
  executed, so hooks and build scripts never run; the store is deleted after each pass.
  Refs that exist only on the target are kept and reported as `target_only`.
- **Verify** compares every branch and tag hash on both servers. A push to the source after
  the last sync makes verification fail until another sync.
- **Cutover** is the same two-person decision, and its evidence lists every ref and hash.

The target repository must exist or the server must allow push-to-create. Pull requests,
issues, wikis, CI settings and Git LFS objects are not migrated. Tested between two real
Gitea 1.22 servers with private repositories (`providers/git/git_test.go`,
`internal/api/gitmig_e2e_test.go`).

## Migrating monitoring: dashboards and alerts (CAP-MIG-029)

`/api/v1/orgs/{org}/monitoring-migrations` moves Grafana content between two `grafana`
connections. `repositories` optionally limits the migration to folder uids; uids are kept,
so links and alert references keep working.

- **Sync** writes folders, then dashboards, then Grafana-managed alert rules whose content
  hash differs on the target. Rules are written without provisioning provenance, so they stay
  editable in the target's UI. Nothing on the target is deleted.
- **Data sources and contact points carry credentials and are never copied.** Every data
  source uid referenced by a dashboard or rule must exist on the target; a missing one is
  listed as `missing_on_target` and fails verification until it is created there with its own
  credentials. Contact points are listed as `not_migrated` so they can be re-created.
- **Verify** compares every item's hash; **cutover** is the same two-person decision with
  evidence.

Tested between two real Grafana 11.3 servers (`providers/grafana/migrate_test.go`,
`internal/api/monmig_e2e_test.go`). Notification policies, library panels, users, teams and
permissions are not migrated.

## Migrating backup repositories (CAP-MIG-032)

`/api/v1/orgs/{org}/backup-migrations` moves every snapshot of one `restic` connection to
another (for example from a disk on a backup host to S3-compatible object storage).

- **Sync** runs `restic copy` in a worker. Snapshots are re-encrypted under the target
  repository's own password; the source password is passed to restic only through its
  environment and never stored in results. When the target does not exist it is created
  with the source's chunker parameters, so data deduplicates and every copied snapshot keeps
  its tree id. Snapshots already on the target are skipped.
- **Verify** matches every source snapshot to a target snapshot by id and tree and runs
  `restic check --read-data-subset=10%` on the target. A backup taken on the source after the
  last sync fails verification until another sync.
- **Cutover** is the usual two-person decision with evidence; the source repository is only
  read and stays in place, so its retention can be ended separately.

restic copy uses one set of S3 credentials, so two S3 repositories must share the access key.
Tested from a local repository to SeaweedFS S3 with restic 0.17 (`providers/restic/copy_test.go`,
`internal/api/backupmig_e2e_test.go`).
