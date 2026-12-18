#!/usr/bin/env bash
# Scheduled platform backups for the small self-hosted profile (deploy/small): runs
# scripts/backup.sh into /backups/<UTC timestamp> every BACKUP_INTERVAL_SECONDS and keeps the
# newest BACKUP_KEEP complete backups. A backup is written to a .partial directory first, so an
# interrupted run never looks complete. The database URL is read from /run/secrets/db_url.
set -uo pipefail
interval=${BACKUP_INTERVAL_SECONDS:-86400}
keep=${BACKUP_KEEP:-7}
root=/backups
while true; do
  stamp=$(date -u +%Y%m%dT%H%M%SZ)
  if bash /usr/local/bin/aetherion-backup "$(cat /run/secrets/db_url)" /blobs "$root/$stamp.partial" >/dev/null; then
    mv "$root/$stamp.partial" "$root/$stamp"
    echo "backup $root/$stamp"
  else
    echo "backup $stamp failed" >&2
  fi
  # Retention: complete backups only, newest first; anything past the newest $keep is removed.
  count=0
  for d in $(ls -1 "$root" | grep -E '^[0-9]{8}T[0-9]{6}Z$' | sort -r); do
    count=$((count + 1))
    if [ "$count" -gt "$keep" ]; then
      rm -r -- "${root:?}/${d:?}"
    fi
  done
  sleep "$interval"
done
