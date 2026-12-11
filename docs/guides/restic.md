# restic repositories

The `restic` provider (CAP-INT-098) manages existing [restic](https://restic.net) repositories
from the worker. It does not take backups itself: snapshots come from restic on your hosts or a
backup job. Tested against restic 0.17.3 with a repository on the worker's disk and one on S3
(SeaweedFS), `providers/restic/restic_test.go`.

| Config | |
|---|---|
| `repository` | `s3:`, `sftp:`, `rest:`, `b2:`, `azure:`, `gs:` URL, or an absolute path (needs `allow_local_repository`) |
| `access_key` | S3 access key id |
| secret | the repository password, or `{"password": ..., "secret_key": ...}` for S3 |

restic runs as a separate binary (`AETHER_RESTIC_BIN`) with a minimal environment and `--no-cache`;
the password and keys are passed in its environment, never written to disk, and redacted from
any output. Exit codes are mapped: wrong password is an auth failure, a missing repository is
not found, a locked repository is a conflict.

- **Discovery:** the repository (backend, raw size, blob count, snapshot count, age of the
  latest snapshot) and every snapshot (time, host, paths, tags, files, bytes) as graph entities.
- **`restic.check`:** integrity check, optionally reading a subset of pack data (`5%`, `1/10`).
- **`restic.restore_test`:** restores a snapshot (default: latest) into a scratch directory on
  the worker with `--verify`, compares the restored file count with the snapshot's own record,
  and always removes the directory. Bounded by `max_bytes`.
- **`restic.forget`:** retention (`keep_last`, `keep_daily`, `keep_weekly`, `keep_monthly`,
  `keep_yearly`, optional `tag`/`host`, optional `prune`). The plan runs `forget --dry-run` and
  lists the exact snapshot ids that would be removed and kept; apply forgets exactly those ids.
  An empty policy, or one that would remove every snapshot in a group, is refused. Verification
  confirms the policy selects nothing more and `restic check` passes.

Kopia is not supported. Stale locks are reported, not removed.
