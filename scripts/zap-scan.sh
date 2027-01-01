#!/usr/bin/env bash
# Attacks a throwaway AETHERION with OWASP ZAP: the API (every operation of api/openapi.yaml, signed
# in as an owner) and the console. Reports go to the directory in $1. Needs Docker and the same
# PostgreSQL as the browser tests (AETHER_UI_ADMIN_URL).
#   ZAP_MINUTES  the most time for the attack on the API (default 45)
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=$(mkdir -p "${1:-zap-report}" && cd "${1:-zap-report}" && pwd)
export AETHER_UI_PORT=${AETHER_UI_PORT:-18431}
URL=http://127.0.0.1:$AETHER_UI_PORT
IMAGE=zaproxy/zap-stable@sha256:fe2488fefce791fb4cb8588a19b0a3b055f50c66fb6fb729e0f91e3a2c9d88d8
scripts/ui-e2e-server.sh >"$OUT/server.log" 2>&1 &
SERVER=$!
trap 'kill $SERVER 2>/dev/null; wait $SERVER 2>/dev/null || true' EXIT
for _ in $(seq 1 240); do curl -sf "$URL/readyz" >/dev/null && break; sleep 1; done

json() { python3 -c 'import json,sys; print(json.load(sys.stdin)[sys.argv[1]])' "$1"; }
SESSION=$(curl -sf "$URL/api/v1/auth/login" -d '{"email":"admin@aetherion.local","password":"ui-e2e-admin-password"}' | json token)
# A token keeps working when the scan signs the person out or changes their password.
TOKEN=$(curl -sf "$URL/api/v1/orgs/acme/tokens" -H "Authorization: Bearer $SESSION" -d '{"name":"zap","scopes":["*"],"ttl_days":1}' | json token)
sed 's#{org}#acme#g' api/openapi.yaml >"$OUT/openapi.yaml"
cp scripts/zap-rules.tsv "$OUT/rules.tsv"
chmod -R a+rwX "$OUT"
zap() { docker run --rm --network host -v "$OUT:/zap/wrk:rw" -e ZAP_AUTH_HEADER_VALUE -e ZAP_AUTH_HEADER_SITE=127.0.0.1 "$IMAGE" "$@"; }

# Exit codes: 0 nothing, 1 a rule marked FAIL, 2 warnings only, 3 the scan itself broke.
bad=0
ZAP_AUTH_HEADER_VALUE="Bearer $TOKEN" zap zap-api-scan.py -t openapi.yaml -f openapi -O "$URL" -c rules.tsv \
  -z "-config scanner.maxScanDurationInMins=${ZAP_MINUTES:-45}" -T 90 -r api.html -w api.md -J api.json || { c=$?; [ $c = 2 ] || bad=$c; }
zap zap-baseline.py -t "$URL/login" -j -c rules.tsv -r console.html -w console.md -J console.json || { c=$?; [ $c = 2 ] || bad=$c; }
curl -sf "$URL/readyz" >/dev/null || { echo "the control plane did not survive the scan"; bad=1; }
if grep -E '"msg":"panic"|^panic:|DATA RACE' "$OUT/server.log"; then echo "the control plane panicked"; bad=1; fi
exit $bad
