#!/usr/bin/env bash
# Starts a throwaway AETHERION (fresh database, demo seed, built console) plus one worker for
# the console's browser tests (web/e2e). Playwright runs this as its webServer.
#   AETHER_UI_ADMIN_URL  PostgreSQL URL with CREATE DATABASE rights (default: local postgres)
#   AETHER_UI_PORT       listen port (default 18431)
set -euo pipefail
cd "$(dirname "$0")/.."
ADMIN_URL=${AETHER_UI_ADMIN_URL:-postgres://postgres:postgres@localhost:5432/postgres?sslmode=disable}
PORT=${AETHER_UI_PORT:-18431}
DB=aether_ui_$$
OUT=$(mktemp -d)
psql -q "$ADMIN_URL" -c "CREATE DATABASE $DB" >/dev/null
cleanup() {
  kill "${PIDS[@]}" 2>/dev/null || true
  wait 2>/dev/null || true
  psql -q "$ADMIN_URL" -c "DROP DATABASE IF EXISTS $DB WITH (FORCE)" >/dev/null 2>&1 || true
  rm -rf "$OUT"
}
trap cleanup EXIT INT TERM
[ -f web/dist/index.html ] || (cd web && npm run -s build)
go build -o "$OUT/aetherd" ./cmd/aetherd
go build -o "$OUT/aeth-worker" ./cmd/aeth-worker
TOKEN=ui-e2e-worker-token-0123456789abcdef
export AETHER_DATABASE_URL="${ADMIN_URL%/*}/$DB?sslmode=disable"
PIDS=()
AETHER_LISTEN=127.0.0.1:$PORT AETHER_MASTER_KEY=$(printf '7%.0s' $(seq 1 64)) AETHER_WORKER_TOKEN=$TOKEN \
  AETHER_BOOTSTRAP_ADMIN_EMAIL=admin@aetherion.local AETHER_BOOTSTRAP_ADMIN_PASSWORD=ui-e2e-admin-password \
  AETHER_BOOTSTRAP_ORG=acme AETHER_DEMO_SEED=true AETHER_WEB_DIR=web/dist AETHER_BLOB_DIR="$OUT/blobs" \
  AETHER_AI_ALLOW_PRIVATE_URLS=true AETHER_RATE_LIMIT_PER_MIN=100000 AETHER_LOG_LEVEL=warn "$OUT/aetherd" 2>"$OUT/aetherd.log" &
PIDS+=($!)
for _ in $(seq 1 60); do curl -sf "http://127.0.0.1:$PORT/readyz" >/dev/null && break; sleep 0.5; done
AETHER_CONTROL_PLANE_URL=http://127.0.0.1:$PORT AETHER_WORKER_TOKEN=$TOKEN AETHER_WORKER_ID=ui-worker \
  AETHER_LOG_LEVEL=warn "$OUT/aeth-worker" &
PIDS+=($!)
wait -n || true
cat "$OUT/aetherd.log" >&2
