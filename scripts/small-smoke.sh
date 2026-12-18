#!/usr/bin/env bash
# Smoke test for the small self-hosted profile (deploy/small, CAP-DPL-002). Generates fresh
# secrets and a private CA in a 0700 directory, starts the stack, and checks that it really
# works and is hardened: HTTPS only, worker pinned to the CA, no secret in any container's
# environment, read-only root file systems without capabilities, a discovered connection and
# a verified change through the worker, a scheduled backup that restores into a scratch
# database, and state kept across a control-plane restart. Everything is removed at the end.
#
#   scripts/small-smoke.sh        # SKIP_BUILD=1 to reuse aetherion/aetherd:dev and aeth-worker:dev
set -euo pipefail
cd "$(dirname "$0")/.."
PROJECT=aeth-small-smoke
PORT=${AETHER_HTTPS_PORT:-18443}
SECRETS=$(mktemp -d)
chmod 0700 "$SECRETS"
export SECRETS_DIR=$SECRETS AETHER_HTTPS_PORT=$PORT BACKUP_INTERVAL_SECONDS=3600 BACKUP_KEEP=2 AETHER_PUBLIC_URL=https://localhost:$PORT
COMPOSE=(docker compose -p "$PROJECT" -f deploy/small/compose.yaml)
cleanup() {
  status=$?
  if [ $status -ne 0 ]; then "${COMPOSE[@]}" logs --no-color --tail=60 >&2 || true; fi
  "${COMPOSE[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
  docker rm -f aeth-small-restore >/dev/null 2>&1 || true
  rm -r -- "${SECRETS:?}"
  exit $status
}
trap cleanup EXIT

# ---- secrets and a private CA ----
PG_PW=$(openssl rand -hex 16)
ADMIN_PW=$(openssl rand -hex 16)
printf '%s' "$PG_PW" >"$SECRETS/pg_password"
printf 'postgres://aether:%s@postgres:5432/aetherion?sslmode=disable' "$PG_PW" >"$SECRETS/db_url"
openssl rand -hex 32 | tr -d '\n' >"$SECRETS/master_key"
openssl rand -hex 24 | tr -d '\n' >"$SECRETS/worker_token"
printf '%s' "$ADMIN_PW" >"$SECRETS/admin_password"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=aetherion smoke CA" \
  -keyout "$SECRETS/ca.key" -out "$SECRETS/ca.crt" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=aetherd" -keyout "$SECRETS/tls.key" -out "$SECRETS/tls.csr" 2>/dev/null
printf 'subjectAltName=DNS:aetherd,DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' >"$SECRETS/ext"
openssl x509 -req -in "$SECRETS/tls.csr" -CA "$SECRETS/ca.crt" -CAkey "$SECRETS/ca.key" -CAcreateserial -days 2 -extfile "$SECRETS/ext" -out "$SECRETS/tls.crt" 2>/dev/null
chmod 0444 "$SECRETS"/*

if [ -z "${SKIP_BUILD:-}" ]; then
  extra=()
  [ -n "${EXTRA_CA:-}" ] && extra=(--secret "id=extra_ca,src=$EXTRA_CA")
  for target in aetherd aeth-worker; do
    echo "building $target"
    docker build -q "${extra[@]}" --target "$target" -t "aetherion/$target:dev" . >/dev/null
  done
fi

echo "starting the stack"
"${COMPOSE[@]}" up -d --wait --wait-timeout 180
BASE=https://localhost:$PORT
CURL=(curl -sS -f --cacert "$SECRETS/ca.crt")
for _ in $(seq 1 60); do "${CURL[@]}" "$BASE/readyz" >/dev/null 2>&1 && break; sleep 1; done
"${CURL[@]}" "$BASE/readyz" >/dev/null; echo "ok   HTTPS readyz with the private CA"
if curl -sS -m 5 "http://127.0.0.1:$PORT/healthz" 2>/dev/null | grep -q ok; then echo "FAIL plain HTTP answered" >&2; exit 1; fi
if curl -sS -m 5 "$BASE/healthz" >/dev/null 2>&1; then echo "FAIL certificate accepted without the CA" >&2; exit 1; fi
echo "ok   plain HTTP and untrusted TLS refused"

# ---- hardening ----
for svc in aetherd worker backup; do
  id=$("${COMPOSE[@]}" ps -q "$svc")
  ro=$(docker inspect -f '{{.HostConfig.ReadonlyRootfs}}' "$id")
  caps=$(docker inspect -f '{{.HostConfig.CapDrop}}' "$id")
  nnp=$(docker inspect -f '{{.HostConfig.SecurityOpt}}' "$id")
  mem=$(docker inspect -f '{{.HostConfig.Memory}}' "$id")
  [ "$ro" = true ] && [[ "$caps" == *ALL* ]] && [[ "$nnp" == *no-new-privileges* ]] && [ "$mem" -gt 0 ] ||
    { echo "FAIL $svc hardening: ro=$ro caps=$caps opts=$nnp mem=$mem" >&2; exit 1; }
done
echo "ok   read-only root, no capabilities, no-new-privileges and memory limits"
for svc in postgres aetherd worker backup; do
  envs=$(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$("${COMPOSE[@]}" ps -q "$svc")")
  for s in "$PG_PW" "$ADMIN_PW" "$(cat "$SECRETS/master_key")" "$(cat "$SECRETS/worker_token")"; do
    if grep -qF -- "$s" <<<"$envs"; then echo "FAIL a secret is in the environment of $svc" >&2; exit 1; fi
  done
done
echo "ok   no secret in any container environment"

json() { python3 -I -c "import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1], {}, {'d': d}))" "$1"; }
login() { "${CURL[@]}" -H 'Content-Type: application/json' -d "{\"email\":\"admin@aetherion.local\",\"password\":\"$ADMIN_PW\"}" "$BASE/api/v1/auth/login" | json "d['token']"; }
api() { # method path [body]
  local args=(-X "$1" -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' "$BASE$2")
  [ $# -ge 3 ] && args+=(-d "$3")
  "${CURL[@]}" "${args[@]}"
}
TOKEN=$(login)
echo "ok   bootstrap admin login (password from a file)"

O=/api/v1/orgs/acme
CONN=$(api POST $O/connections '{"name":"smoke","provider":"simulated","discover":true}' | json "d['connection']['id']")
for _ in $(seq 1 60); do
  [ "$(api GET $O/connections/$CONN | json "d['connection']['status']")" = connected ] && break; sleep 1
done
[ "$(api GET $O/connections/$CONN | json "d['connection']['status']")" = connected ] || { echo "FAIL connection was not discovered" >&2; exit 1; }
echo "ok   connection discovered by the worker over pinned TLS"
CH=$(api POST $O/changes "{\"connection_id\":\"$CONN\",\"operation\":\"simulated.scale_deployment\",\"environment\":\"development\",\"params\":{\"deployment\":\"search\",\"replicas\":3}}" | json "d['id']")
status=
for _ in $(seq 1 90); do
  status=$(api GET $O/changes/$CH | json "d['change']['status'] if 'change' in d else d['status']")
  case "$status" in succeeded|failed|rejected|cancelled|rolled_back) break ;; esac
  sleep 1
done
[ "$status" = succeeded ] || { echo "FAIL change ended as '$status'" >&2; exit 1; }
echo "ok   change applied and verified through the worker"

# ---- scheduled backup and a restore drill ----
"${COMPOSE[@]}" restart backup >/dev/null # take a backup now that there is data
BK=
for _ in $(seq 1 60); do
  BK=$("${COMPOSE[@]}" exec -T backup sh -c 'ls -1 /backups | grep -E "^[0-9]{8}T[0-9]{6}Z$" | sort | tail -1' || true)
  [ -n "$BK" ] && "${COMPOSE[@]}" exec -T backup test -f "/backups/$BK/manifest.json" && break
  sleep 1
done
[ -n "$BK" ] || { echo "FAIL no backup was written" >&2; exit 1; }
manifest=$("${COMPOSE[@]}" exec -T backup cat "/backups/$BK/manifest.json")
for f in db.dump blobs.tar; do
  want=$(json "d['files']['$f']" <<<"$manifest")
  got=$("${COMPOSE[@]}" exec -T backup sha256sum "/backups/$BK/$f" | cut -d' ' -f1)
  [ "$want" = "$got" ] || { echo "FAIL checksum of $f" >&2; exit 1; }
done
echo "ok   scheduled backup $BK written with matching checksums"
vol=$(docker volume ls -q | grep "^${PROJECT}_backups$")
docker run -d --name aeth-small-restore -e POSTGRES_PASSWORD=restore -v "$vol:/backups:ro" postgres:17-alpine >/dev/null
for _ in $(seq 1 30); do docker exec aeth-small-restore pg_isready -U postgres >/dev/null 2>&1 && break; sleep 1; done
sleep 2
docker exec aeth-small-restore createdb -U postgres restored
docker exec aeth-small-restore pg_restore -U postgres --no-owner --no-privileges -d restored "/backups/$BK/db.dump"
n=$(docker exec aeth-small-restore psql -U postgres -d restored -Atc "SELECT count(*) FROM connections WHERE name='smoke'")
[ "$n" = 1 ] || { echo "FAIL restored database lacks the connection ($n)" >&2; exit 1; }
echo "ok   backup restores into a scratch PostgreSQL with the data"

# ---- restart keeps state ----
"${COMPOSE[@]}" restart aetherd >/dev/null
for _ in $(seq 1 60); do "${CURL[@]}" "$BASE/readyz" >/dev/null 2>&1 && break; sleep 1; done
TOKEN=$(login)
[ "$(api GET $O/changes/$CH | json "d['change']['status'] if 'change' in d else d['status']")" = succeeded ] || { echo "FAIL state lost after restart" >&2; exit 1; }
echo "ok   state kept across a control-plane restart"
echo "small profile smoke test passed"
