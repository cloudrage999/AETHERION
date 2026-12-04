#!/usr/bin/env bash
# Platform backup (CAP-KRN-029): a consistent pg_dump of the AETHERION database plus the
# evidence blob store, with a manifest of SHA-256 checksums.
#   scripts/backup.sh DATABASE_URL BLOB_DIR OUT_DIR
# The dump contains secret ciphertexts but never the master key: back the key up
# separately (AETHER_MASTER_KEY), it is required to read secrets after a restore.
set -euo pipefail
url=${1:?DATABASE_URL}; blobs=${2:?BLOB_DIR}; out=${3:?OUT_DIR}
mkdir -p "$out"
pg_dump --format=custom --no-owner --no-privileges --serializable-deferrable --file "$out/db.dump" "$url"
tar -C "$blobs" -cf "$out/blobs.tar" .
version=$(psql "$url" -Atc "SELECT string_agg(version, ',' ORDER BY version) FROM schema_migrations")
{
  echo "{"
  echo "  \"format\": \"aetherion.backup/v1\","
  echo "  \"created_at\": \"$(date -u +%Y-%m-%dT%H:%M:%SZ)\","
  echo "  \"migrations\": \"$version\","
  echo "  \"files\": {"
  echo "    \"db.dump\": \"$(sha256sum "$out/db.dump" | cut -d' ' -f1)\","
  echo "    \"blobs.tar\": \"$(sha256sum "$out/blobs.tar" | cut -d' ' -f1)\""
  echo "  }"
  echo "}"
} > "$out/manifest.json"
echo "backup written to $out"
