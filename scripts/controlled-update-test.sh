#!/usr/bin/env bash
# Controlled update with real programs (CAP-ADM-007): an update is asked for, a real backup is
# named, it is approved and started with the command line, the control plane is replaced by a build
# with another version name, and that build must confirm the update itself.
#
#   UPGRADE_DATABASE_URL=postgres://…/scratch scripts/controlled-update-test.sh
#
# The database must be empty. Both builds come from this working tree; scripts/upgrade-test.sh
# covers an older version and its database changes. Needs pg_dump and psql.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${UPGRADE_DATABASE_URL:?set it to an empty scratch database}"
WORK=$(mktemp -d)
PIDS=()
cleanup() {
  status=$?
  for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  if [ $status -ne 0 ]; then for f in "$WORK"/*.log; do echo "== $f" >&2; grep -v '"msg":"http"' "$f" | tail -n 20 >&2; done; fi
  rm -r -- "${WORK:?}"
  exit $status
}
trap cleanup EXIT
for v in v1.0.0 v1.1.0; do
  go build -ldflags "-X github.com/aetherion/aetherion/internal/api.Version=$v" -o "$WORK/$v/" ./cmd/aetherd
done
go build -o "$WORK/" ./cmd/aeth ./cmd/aeth-worker

PORT=${UPGRADE_NEW_PORT:-18192}
export AETHER_DATABASE_URL=$UPGRADE_DATABASE_URL AETHER_BLOB_DIR=$WORK/blobs AETHER_DEMO_SEED=true AETHER_LISTEN=127.0.0.1:$PORT
export AETHER_MASTER_KEY AETHER_WORKER_TOKEN AETHER_BOOTSTRAP_ADMIN_PASSWORD AETH_PASSWORD
AETHER_MASTER_KEY=$(openssl rand -hex 32) AETHER_WORKER_TOKEN=$(openssl rand -hex 24) AETHER_BOOTSTRAP_ADMIN_PASSWORD=$(openssl rand -hex 16)
AETH_PASSWORD=$AETHER_BOOTSTRAP_ADMIN_PASSWORD
export AETHER_BOOTSTRAP_ADMIN_EMAIL=admin@update.test HOME=$WORK NO_PROXY=127.0.0.1 no_proxy=127.0.0.1
mkdir -p "$WORK/blobs"

start() { # version
  "$WORK/$1/aetherd" >"$WORK/aetherd-$1.log" 2>&1 &
  LAST=$!; PIDS+=("$LAST")
  for _ in $(seq 60); do curl -fsS --noproxy 127.0.0.1 "http://127.0.0.1:$PORT/readyz" >/dev/null 2>&1 && return; sleep 1; done
  echo "$1 did not start" >&2; exit 1
}
aeth() { "$WORK/aeth" updates "$@"; }

start v1.0.0; OLD=$LAST
AETHER_CONTROL_PLANE_URL=http://127.0.0.1:$PORT "$WORK/aeth-worker" >"$WORK/worker.log" 2>&1 &
PIDS+=("$!")
"$WORK/aeth" login --url "http://127.0.0.1:$PORT" --email "$AETHER_BOOTSTRAP_ADMIN_EMAIL" >/dev/null
aeth request v1.1.0 --note "update test" --package "built from this tree" >/dev/null
ID=$(aeth | awk '$3=="v1.1.0"{print $1}')
aeth approve "$ID" >/dev/null
if aeth start "$ID" >/dev/null 2>&1; then echo "FAIL started without a backup" >&2; exit 1; fi
echo "ok   it does not start without a backup"
scripts/backup.sh "$UPGRADE_DATABASE_URL" "$WORK/blobs" "$WORK/backup" >/dev/null
aeth backup "$ID" "$WORK/backup/manifest.json" >/dev/null
aeth start "$ID" >/dev/null
echo "ok   it starts with the manifest of a real backup"
kill "$OLD"; wait "$OLD" 2>/dev/null || true
start v1.1.0
"$WORK/aeth" discover "$("$WORK/aeth" connections | awk 'NR==2{print $1}')" >/dev/null # work for the worker
for _ in $(seq 40); do
  OUT=$(aeth show "$ID")
  case $(head -1 <<<"$OUT") in *verified) echo "$OUT"; echo "controlled update test passed"; exit 0 ;; *failed) break ;; esac
  sleep 3
done
echo "$OUT" >&2; exit 1
