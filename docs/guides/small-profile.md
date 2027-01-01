# Small self-hosted profile (CAP-DPL-002)

`deploy/small/compose.yaml` runs AETHERION on one host for a small team: PostgreSQL 17, one
`aetherd`, one worker and a backup job. It is **single node and not highly available**: if the
host is lost, you restore from backup on another host. For evaluation on a laptop use
`deploy/compose` instead; for HA use the Helm chart.

`scripts/small-smoke.sh` builds the images, starts this profile with fresh secrets and checks
everything below. It runs in CI next to the evaluation smoke test.

## What it adds over the evaluation profile

| Area | Small profile |
| --- | --- |
| Transport | `aetherd` serves HTTPS itself (TLS 1.2+). Plain HTTP is not served. The worker reaches `aetherd` over HTTPS and trusts only the CA in `ca.crt`. |
| Secrets | Every secret is a file mounted as a Compose secret and read through `NAME_FILE` (`AETHER_DATABASE_URL_FILE`, `AETHER_MASTER_KEY_FILE`, `AETHER_WORKER_TOKEN_FILE`, `AETHER_BOOTSTRAP_ADMIN_PASSWORD_FILE`, `POSTGRES_PASSWORD_FILE`). No secret appears in any container's environment (`docker inspect` shows only paths). Setting both `NAME` and `NAME_FILE` is refused at startup. |
| Containers | `aetherd`, the worker and the backup job run non-root with a read-only root file system, every Linux capability dropped and `no-new-privileges`. Each container has memory, CPU and process limits. |
| Backups | The `backup` service runs `scripts/backup.sh` every `BACKUP_INTERVAL_SECONDS` (default daily): a consistent `pg_dump` plus the evidence blob store and a SHA-256 manifest, written to a `.partial` directory and renamed when complete. The newest `BACKUP_KEEP` (default 7) are kept on the `backups` volume. |

## Sizing and ports

| Service | Memory | CPU | Notes |
| --- | --- | --- | --- |
| postgres | 1 GiB | 1 | `shared_buffers=256MB`, 60 connections |
| aetherd | 512 MiB | 1 | 20 database connections |
| worker | 1 GiB | 2 | 4 concurrent jobs, every pool |
| backup | 256 MiB | 0.5 | |

Plan for about 3 GiB of RAM and 2 to 4 cores. Only `AETHER_HTTPS_PORT` (default 443) is
published; PostgreSQL is reachable only on the Compose network.

## Install

1. Create a directory readable only by root (`install -d -m 0700 /etc/aetherion`) with
   these files, each mode `0444` so the non-root containers can read them:
   `pg_password`, `db_url` (`postgres://aether:<pw>@postgres:5432/aetherion?sslmode=disable`),
   `master_key` (64 hex characters), `worker_token` (32+ characters), `admin_password`,
   `tls.crt` and `tls.key` (a certificate for your host name that also names `aetherd`, the
   name the worker uses), and `ca.crt` (the CA that signed it).
2. `SECRETS_DIR=/etc/aetherion AETHER_PUBLIC_URL=https://aetherion.example docker compose -f deploy/small/compose.yaml up -d --wait`
3. Sign in as `AETHER_BOOTSTRAP_ADMIN_EMAIL` with the bootstrap password, then change it.

**Back up `master_key` separately.** Database backups hold secret ciphertexts only; without
the master key they cannot be read.

## Restore

Copy a backup directory off the `backups` volume (for example
`docker run --rm -v aetherion-small_backups:/b -v $PWD:/out alpine cp -r /b/<stamp> /out`),
then on the new host start only PostgreSQL and run `scripts/restore.sh <dir> <database-url>
<blob-dir>`: it checks the manifest checksums, refuses a non-empty target, restores the
database and blobs, and compares the schema version. Start the rest with the same
`master_key`. The smoke test restores the latest scheduled backup into a scratch PostgreSQL
and checks the data is there.

A backup is a moment in the past, so after a restore:

- everybody signs in again;
- a step that must not run twice, and was waiting or running at the time of the backup, is not run
  again. A change in that state shows its outcome as unknown, and the verifier looks at the target;
- API tokens, members and secrets are as they were. Revoke again what was revoked since.

## Upgrade

Take a backup (`docker compose restart backup` runs one immediately), pull or load the new
images (offline bundles: [offline updates](offline-updates.md)), and run `up -d --wait`
again. Migrations run when `aetherd` starts; state is kept across restarts.

Upgrade `aetherd` before the workers. An older `aetherd` and older workers keep working next to
the new one while it is rolled out. `scripts/upgrade-test.sh` checks this from one version to the
next with real binaries: data, sessions, secrets, a change that was waiting for approval, and the
audit chain. A control plane serves workers of its own protocol version and older ones, and turns
newer ones away (`worker_too_new`) before they take a job.

Some versions end all sessions when they change how sign-in works, and everybody signs in once more.
The version that ties single sign-on to its organization does.

There are no down migrations. To go back, restore the backup from before the upgrade. An older
`aetherd` refuses to start on a database that a newer one has migrated;
`AETHER_ALLOW_NEWER_DATABASE=true` overrides that at your own risk.

## Failure modes

- Host or disk lost: restore the latest backup elsewhere; work since that backup is lost.
- `aetherd` restarts: the worker retries; running jobs resume from durable state.
- Worker lost: jobs time out and are retried by the next worker that claims them.
- Backups fail: the job logs `backup <stamp> failed` and leaves the previous backups in place.
