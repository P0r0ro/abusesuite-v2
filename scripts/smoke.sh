#!/usr/bin/env bash
# Post-deploy smoke test. Usage: scripts/smoke.sh <host>
set -u
H="${1:?host}"
# Ports from .env (same defaults as compose.yaml).
envval() { [ -f .env ] && sed -n "s/^$1=//p" .env | tail -1; }
HTTP_PORT="${HTTP_PORT:-$(envval HTTP_PORT)}";   HTTP_PORT="${HTTP_PORT:-80}"
HTTPS_PORT="${HTTPS_PORT:-$(envval HTTPS_PORT)}"; HTTPS_PORT="${HTTPS_PORT:-443}"
KUMA_PORT="${KUMA_PORT:-$(envval KUMA_PORT)}";   KUMA_PORT="${KUMA_PORT:-3443}"
EDGE_MODE="${EDGE_MODE:-$(envval EDGE_MODE)}";   EDGE_MODE="${EDGE_MODE:-https}"
if [ "$EDGE_MODE" = http ]; then U="http://$H:$HTTP_PORT"; K="http://$H:$KUMA_PORT"
else U="https://$H:$HTTPS_PORT"; K="https://$H:$KUMA_PORT"; fi
pass=0; fail=0
ok()  { printf '  \033[32mok\033[0m   %s\n' "$1"; pass=$((pass+1)); }
bad() { printf '  \033[31mFAIL\033[0m %s\n' "$1"; fail=$((fail+1)); }
CURL="curl -ks --connect-to ::127.0.0.1:"
code() { $CURL -o /dev/null -w '%{http_code}' --max-time 10 "$@"; }
expect() { # name expected-code curl-args...
  n="$1"; e="$2"; shift 2; c="$(code "$@")"
  [ "$c" = "$e" ] && ok "$n ($c)" || bad "$n: expected $e, got $c"
}

echo "Edge ($EDGE_MODE)"
[ "$EDGE_MODE" = https ] && expect "http redirects to https" 301 "http://$H:$HTTP_PORT/"
expect "web app served"                  200 "$U/"
expect "deep link served (SPA)"          200 "$U/cves/CVE-2024-0001"
expect "api health"                      200 "$U/api/health"
expect "anonymous api is rejected"       401 "$U/api/cves"
expect "anonymous health-reports reject" 401 "$U/api/health-reports"
$CURL --max-time 10 "$U/api/health/deep" | grep -qE '"(detail|last_sync)"' && bad "deep health shows details to anonymous users" || ok "deep health hides details from anonymous users"
expect "kuma requires admin"             302 "$K/"
expect "kuma push path is public"        404 "$K/api/push/smoke-nonexistent"
if [ "$EDGE_MODE" = https ]; then
  $CURL -I "$U/" | grep -qi 'strict-transport-security' && ok "HSTS header" || bad "HSTS header missing"
fi
$CURL -I "$U/" | grep -qi 'content-security-policy' && ok "CSP header" || bad "CSP header missing"

echo "Exposure"
# Only nginx may publish ports.
pub="$(docker compose ps --format '{{.Service}} {{.Publishers}}' 2>/dev/null | grep -v '^nginx ' | grep -E 'PublishedPort:[1-9]|[1-9][0-9]*->' || true)"
[ -z "$pub" ] && ok "only nginx publishes ports" || bad "services other than nginx publish ports: $pub"

echo "Inside the stack"
deep="$(docker compose exec -T api python -c "
import urllib.request as u, urllib.error as e
try: print(u.urlopen('http://127.0.0.1:8000/api/health/deep').read().decode())
except e.HTTPError as x: print(x.read().decode())" 2>/dev/null)"
echo "$deep" | grep -q '"status":"healthy"' && ok "deep health: healthy" || bad "deep health: $deep"
docker compose exec -T postfix postfix status >/dev/null 2>&1 && ok "postfix running" || bad "postfix not running"
docker compose exec -T redis sh -c 'redis-cli ping' 2>/dev/null | grep -q NOAUTH && ok "redis requires auth" || bad "redis without auth?"

echo; echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
