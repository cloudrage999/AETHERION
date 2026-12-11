#!/usr/bin/env bash
# Compose smoke test for the local evaluation profile (single node, explicitly non-HA).
# Builds the images from the Dockerfile, starts deploy/compose with fresh random secrets, and
# checks the stack really works: health and readiness, bootstrap login, a connection discovered
# by a worker container, and a change planned, applied and verified through the worker pool.
# Everything (containers, volumes, the generated env file) is removed at the end.
#
#   scripts/compose-smoke.sh            # EXTRA_CA=/path/ca.pem when building behind a TLS proxy
set -euo pipefail
cd "$(dirname "$0")/.."
PROJECT=aeth-smoke
PORT=${AETHER_HTTP_PORT:-18080}
ENVF=$(mktemp)
COMPOSE=(docker compose -p "$PROJECT" --env-file "$ENVF" -f deploy/compose/compose.yaml)
cleanup() {
  status=$?
  if [ $status -ne 0 ]; then "${COMPOSE[@]}" logs --no-color --tail=80 >&2 || true; fi
  "${COMPOSE[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
  rm -f "$ENVF"
  exit $status
}
trap cleanup EXIT

ADMIN_PW=$(openssl rand -hex 16)
cat >"$ENVF" <<ENV
POSTGRES_PASSWORD=$(openssl rand -hex 16)
AETHER_MASTER_KEY=$(openssl rand -hex 32)
AETHER_WORKER_TOKEN=$(openssl rand -hex 24)
AETHER_BOOTSTRAP_ADMIN_EMAIL=admin@aetherion.local
AETHER_BOOTSTRAP_ADMIN_PASSWORD=$ADMIN_PW
AETHER_BOOTSTRAP_ORG=acme
AETHER_DEMO_SEED=false
AETHER_HTTP_PORT=$PORT
ENV

secret=()
[ -n "${EXTRA_CA:-}" ] && secret=(--secret "id=extra_ca,src=$EXTRA_CA")
for target in aetherd aeth-worker; do
  echo "building $target"
  docker build -q "${secret[@]}" --target "$target" -t "aetherion/$target:dev" . >/dev/null
done

echo "starting the stack"
"${COMPOSE[@]}" up -d --no-build --wait --wait-timeout 180
BASE=http://127.0.0.1:$PORT
for _ in $(seq 1 60); do curl -sf "$BASE/readyz" >/dev/null && break; sleep 1; done

json() { python3 -I -c "import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1], {}, {'d': d}))" "$1"; }
api() { # method path [body]
  local args=(-sS -f -X "$1" -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' "$BASE$2")
  [ $# -ge 3 ] && args+=(-d "$3")
  curl "${args[@]}"
}

curl -sf "$BASE/healthz" >/dev/null; echo "ok   healthz"
curl -sf "$BASE/readyz" >/dev/null; echo "ok   readyz"
curl -sf "$BASE/" | grep -qi "<html"; echo "ok   console served"
TOKEN=$(curl -sS -f -H 'Content-Type: application/json' -d "{\"email\":\"admin@aetherion.local\",\"password\":\"$ADMIN_PW\"}" "$BASE/api/v1/auth/login" | json "d['token']")
echo "ok   bootstrap admin login"
[ "$("${COMPOSE[@]}" ps --status running -q worker | wc -l)" -eq 2 ] || { echo "FAIL expected 2 running workers" >&2; exit 1; }
echo "ok   2 worker replicas running"

O=/api/v1/orgs/acme
CONN=$(api POST $O/connections '{"name":"smoke","provider":"simulated","discover":true}' | json "d['connection']['id']")
for _ in $(seq 1 60); do
  [ "$(api GET $O/connections/$CONN | json "d['connection']['status']")" = connected ] && break; sleep 1
done
[ "$(api GET $O/connections/$CONN | json "d['connection']['status']")" = connected ] || { echo "FAIL connection was not discovered" >&2; exit 1; }
echo "ok   connection discovered by a worker"

CH=$(api POST $O/changes "{\"connection_id\":\"$CONN\",\"operation\":\"simulated.scale_deployment\",\"environment\":\"development\",\"params\":{\"deployment\":\"search\",\"replicas\":3}}" | json "d['id']")
status=
for _ in $(seq 1 90); do
  status=$(api GET $O/changes/$CH | json "d['change']['status'] if 'change' in d else d['status']")
  case "$status" in succeeded|failed|rejected|cancelled|rolled_back) break ;; esac
  sleep 1
done
[ "$status" = succeeded ] || { echo "FAIL change ended as '$status'" >&2; api GET $O/changes/$CH >&2; exit 1; }
echo "ok   change planned, applied and verified through the worker pool"

# Restart: state survives in the named volume.
"${COMPOSE[@]}" restart aetherd >/dev/null
for _ in $(seq 1 60); do curl -sf "$BASE/readyz" >/dev/null && break; sleep 1; done
[ "$(api GET $O/changes/$CH | json "d['change']['status'] if 'change' in d else d['status']")" = succeeded ] || { echo "FAIL state lost after restart" >&2; exit 1; }
echo "ok   state survives a control-plane restart"
echo "compose smoke test passed"
