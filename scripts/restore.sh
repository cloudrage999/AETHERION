#!/usr/bin/env bash
# Platform restore (CAP-KRN-029): verifies the backup manifest, restores into an EMPTY
# database and blob directory, then checks the restored schema version.
#   scripts/restore.sh BACKUP_DIR TARGET_DATABASE_URL TARGET_BLOB_DIR
# After restoring, start aetherd with the same AETHER_MASTER_KEY and run
# `aeth audit verify` and `aeth ledger verify` for every organisation. API tokens, secrets and members
# are as they were at the time of the backup: revoke again what was revoked after it.
set -euo pipefail
in=${1:?BACKUP_DIR}; url=${2:?TARGET_DATABASE_URL}; blobs=${3:?TARGET_BLOB_DIR}
for f in db.dump blobs.tar; do
  want=$(grep "\"$f\"" "$in/manifest.json" | sed -E 's/.*: "([0-9a-f]+)".*/\1/')
  got=$(sha256sum "$in/$f" | cut -d' ' -f1)
  if [[ "$want" != "$got" ]]; then echo "checksum mismatch for $f" >&2; exit 2; fi
done
if [[ "$(psql "$url" -Atc "SELECT count(*) FROM pg_tables WHERE schemaname='public'")" != "0" ]]; then
  echo "target database is not empty; refusing to restore over existing data" >&2; exit 3
fi
pg_restore --no-owner --no-privileges --exit-on-error --dbname "$url" "$in/db.dump"
mkdir -p "$blobs"
if [[ -n "$(ls -A "$blobs" 2>/dev/null)" ]]; then echo "target blob directory is not empty" >&2; exit 3; fi
tar -C "$blobs" -xf "$in/blobs.tar"
want=$(grep '"migrations"' "$in/manifest.json" | sed -E 's/.*: "([^"]*)".*/\1/')
got=$(psql "$url" -Atc "SELECT string_agg(version, ',' ORDER BY version) FROM schema_migrations")
if [[ "$want" != "$got" ]]; then echo "restored migrations differ from the manifest" >&2; exit 4; fi
# The backup is a moment in the past. Steps that were waiting or running then may have run since, and
# sign-ins may have been ended since. So everybody signs in again, and a step that must not run
# twice does not run: it counts as one whose worker never reported back, and for a change the
# verifier looks at the target. aetherd acts on both when it starts.
psql "$url" -v ON_ERROR_STOP=1 -q >/dev/null <<'SQL'
BEGIN;
SELECT set_config('app.system', 'on', true);
UPDATE sessions SET revoked_at=now(), revoked_by='system', revoke_reason='platform restored from a backup' WHERE revoked_at IS NULL;
UPDATE jobs SET status='leased', attempt=max_attempts, lease_owner='before-restore', lease_expires_at=now() - interval '1 second'
  WHERE status IN ('queued','leased') AND max_attempts=1;
COMMIT;
SQL
echo "restore complete: $(psql "$url" -Atc 'SELECT count(*) FROM organizations') organizations"
