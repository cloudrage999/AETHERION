# PostgreSQL backups with pgBackRest

`providers/pgbackrest` (CAP-INT-099, CAP-BDR-002) drives pgBackRest on the database host over SSH.
The host key is pinned (`host_key`); the secret is the SSH private key. With `run_as: postgres`
the provider runs `sudo -n -u postgres /usr/bin/pgbackrest …`, so the SSH user needs nothing more
than that one sudo rule (the test target's rule is
`aeth ALL=(postgres) NOPASSWD: /usr/bin/pgbackrest`). Arguments are fixed by the provider; stanza
names are validated.

- **`pgbackrest.backup`** takes a `full`, `diff` (changes since the last full backup) or `incr`
  (changes since the last backup) backup. The plan names the backup it builds on; differential
  and incremental backups are refused when there is no full backup to build on, instead of
  letting pgBackRest silently switch to a full one. A full backup's plan warns that the
  repository's retention settings may expire older sets, which the plan cannot list, so it is
  marked approximate.
- **Verification** reads the backup sets back: the newest set has the requested type, finished
  without error within `max_age_minutes` (default 60) and has its WAL range archived; then
  `pgbackrest verify` checks the checksums of backup files and WAL in the repository.
- **`pgbackrest.check`** runs the archive check (configuration valid and WAL reaches the
  repository; it forces one WAL switch).
- **Discovery** lists stanzas (status, PostgreSQL version, WAL range, last backup) and every
  backup set with type, times, sizes and WAL range, linking each differential or incremental set
  to the set it depends on.

Not done by this provider: restores (a restore rehearsal is still a manual or Ansible step),
retention changes, and repositories other than the default selection. Tested with pgBackRest 2.50
and PostgreSQL 16 on Ubuntu 24.04 (`scripts/test-targets.sh pgbackrest`,
`providers/pgbackrest/pgbackrest_test.go#TestLivePgBackRest`).
