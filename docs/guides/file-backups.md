# File and object store backups

The backup service protects directory trees on SFTP servers, SMB shares, WebDAV servers and
S3-compatible object stores the same way it protects databases (CAP-BDR-007): scheduled by
policies, encrypted at rest by the control plane, retained and expired, verified by an
automatic restore test, and restorable into a new location.

## Scopes are paths

For these providers a backup's `schemas` are **paths** relative to the connection's root:

| Provider | Scope | Example |
|---|---|---|
| `sftp`, `smb`, `webdav` | a directory | `reports`, `www/site` |
| `s3` | a bucket, or `bucket/prefix` | `assets`, `assets/site` |

Paths must be relative, use `/`, contain no `..`, and must not overlap (`www` and `www/site`
together are refused). Up to 20 scopes and 50,000 files per backup.

```bash
curl -X POST "$AETHER/api/v1/orgs/acme/backups" -H "Authorization: Bearer $TOKEN" \
  -d '{"connection_id": "<sftp connection>", "schemas": ["reports"], "retention_days": 30}'
```

## What is kept

Every regular file below the scope, recursively, with its content. The manifest lists each
file with its size and SHA-256 (in the same `tables` list databases use: `schema` is the
scope, `name` the relative path, `rows` the size in bytes). Symbolic links, empty
directories, permissions, ownership, extended attributes, and S3 metadata, tags and
versions are **not** kept.

Consistency is per file: files are read one at a time, so a file that changes during the
backup is captured as it was when read, and a file that shrinks while being read fails the
backup rather than producing a torn copy.

## Verification and restore

- The restore test writes the archive into a scratch directory next to the scope (for S3, in
  the same bucket), reads every file back, compares size and SHA-256 with the manifest, and
  removes the scratch directory again. Only then is the backup `verified`.
- A real restore maps a scope to a new path: `{"schemas": {"reports": "reports-restored"}}`.
  The target must be empty or missing; restores never overwrite files.

## Server notes

- **WebDAV on Apache**: set `DirectoryIndex disabled` for the DAV location. Otherwise Apache
  answers `405` when listing a folder that contains `index.html`, and the backup fails with
  a message saying so.
- **SMB**: transport encryption depends on the share (SMB3 encryption); files locked by
  Windows fail the backup with an error.
