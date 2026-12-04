#!/usr/bin/env bash
# Runs aetherd and one worker locally against PostgreSQL. Development only:
# the defaults below are NOT secrets for any real deployment.
set -euo pipefail
cd "$(dirname "$0")/.."

: "${AETHER_DATABASE_URL:=postgres://postgres:postgres@localhost:5432/aetherion_dev?sslmode=disable}"
: "${AETHER_WORKER_TOKEN:=dev-only-worker-token-change-me-0000000}"
: "${AETHER_MASTER_KEY:=$(printf '0%.0s' {1..64})}"
: "${AETHER_BOOTSTRAP_ADMIN_EMAIL:=admin@aetherion.local}"
: "${AETHER_BOOTSTRAP_ADMIN_PASSWORD:=aetherion-dev-password}"
: "${AETHER_DEMO_SEED:=true}"
: "${AETHER_BLOB_DIR:=.data/blobs}"
: "${AETHER_LOG_FORMAT:=text}"
export AETHER_DATABASE_URL AETHER_WORKER_TOKEN AETHER_MASTER_KEY AETHER_BOOTSTRAP_ADMIN_EMAIL \
  AETHER_BOOTSTRAP_ADMIN_PASSWORD AETHER_DEMO_SEED AETHER_BLOB_DIR AETHER_LOG_FORMAT

if [[ -d web/dist ]]; then export AETHER_WEB_DIR=web/dist; else echo "hint: run 'make web' to serve the console from aetherd"; fi

make build >/dev/null
./bin/aetherd & CP=$!
trap 'kill $CP $WK 2>/dev/null || true' EXIT INT TERM
for _ in {1..50}; do curl -fsS http://localhost:8080/readyz >/dev/null 2>&1 && break; sleep 0.2; done
AETHER_CONTROL_PLANE_URL=http://localhost:8080 ./bin/aeth-worker & WK=$!
echo
echo "  AETHERION is running"
echo "  Console : http://localhost:8080   (or 'make dev-web' for hot reload on :5173)"
echo "  Login   : $AETHER_BOOTSTRAP_ADMIN_EMAIL / $AETHER_BOOTSTRAP_ADMIN_PASSWORD"
echo
wait
