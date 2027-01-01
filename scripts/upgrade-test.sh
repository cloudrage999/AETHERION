#!/usr/bin/env bash
# Upgrade test: an installation of an earlier version, with data in it, is upgraded in place to
# this working tree, the way a rolling update does it.
#
#   UPGRADE_DATABASE_URL=postgres://…/scratch scripts/upgrade-test.sh [FROM]
#
# FROM is the earlier version (a tag or commit). By default it is the newest v* tag, or the
# commit before this one on the main line when there is no release yet. The database must be
# empty. Real binaries run on both sides; only the provider behind the connection is simulated.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${UPGRADE_DATABASE_URL:?set it to an empty scratch database}"
FROM=${1:-$(git describe --tags --abbrev=0 --match 'v*' HEAD^ 2>/dev/null || git rev-parse HEAD^)}
WORK=$(mktemp -d)
PIDS=()
cleanup() {
  status=$?
  for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  if [ $status -ne 0 ]; then for f in "$WORK"/*.log; do echo "== $f" >&2; grep -v 'level=INFO msg=http' "$f" | tail -n 25 >&2; done; fi
  git worktree remove --force "$WORK/src" >/dev/null 2>&1 || true
  rm -r -- "${WORK:?}"
  exit $status
}
trap cleanup EXIT

echo "from $(git describe --tags --match "v*" --always "$FROM") to the working tree at $(git describe --tags --match "v*" --always --dirty)"
git worktree add --detach -q "$WORK/src" "$FROM"
(cd "$WORK/src" && go build -o "$WORK/old/" ./cmd/aetherd ./cmd/aeth-worker)
go build -o "$WORK/new/" ./cmd/aetherd ./cmd/aeth-worker

export AETHER_DATABASE_URL=$UPGRADE_DATABASE_URL AETHER_BLOB_DIR=$WORK/blobs AETHER_LOG_FORMAT=text AETHER_DEMO_SEED=true
export AETHER_MASTER_KEY AETHER_WORKER_TOKEN AETHER_BOOTSTRAP_ADMIN_PASSWORD
AETHER_MASTER_KEY=$(openssl rand -hex 32) AETHER_WORKER_TOKEN=$(openssl rand -hex 24) AETHER_BOOTSTRAP_ADMIN_PASSWORD=$(openssl rand -hex 16)
export AETHER_BOOTSTRAP_ADMIN_EMAIL=admin@upgrade.test
OLD=${UPGRADE_OLD_PORT:-18191} NEW=${UPGRADE_NEW_PORT:-18192}

control_plane() { # version port
  AETHER_LISTEN=127.0.0.1:$2 "$WORK/$1/aetherd" >"$WORK/aetherd-$1.log" 2>&1 &
  PIDS+=($!); LAST=$!
  for _ in $(seq 1 300); do
    curl -fsS "http://127.0.0.1:$2/readyz" >/dev/null 2>&1 && return
    kill -0 "$LAST" 2>/dev/null || { echo "FAIL the $1 control plane stopped" >&2; exit 1; }
    sleep .2
  done
  echo "FAIL the $1 control plane is not ready" >&2; exit 1
}
worker() { # version port
  AETHER_CONTROL_PLANE_URL=http://127.0.0.1:$2 "$WORK/$1/aeth-worker" >"$WORK/worker-$1-$2.log" 2>&1 &
  PIDS+=($!); LAST=$!
}
stop() { kill "$1"; wait "$1" 2>/dev/null || true; }
step() { python3 scripts/upgrade_steps.py "$WORK/state.json" "$1" "http://127.0.0.1:$2"; }

control_plane old "$OLD"; old_cp=$LAST
worker old "$OLD"; old_worker=$LAST
step seed "$OLD"

control_plane new "$NEW" # migrates while the old version is serving
echo "ok   $(grep -o 'migrations applied.*\|applied migration.*' "$WORK/aetherd-new.log" | head -1 | cut -c1-200)"
step both "$OLD"
stop "$old_worker"; stop "$old_cp"

worker old "$NEW"; old_worker=$LAST
step old-worker "$NEW"
stop "$old_worker"
worker new "$NEW"
step new "$NEW"
echo "upgrade test passed"
