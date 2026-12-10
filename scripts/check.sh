#!/usr/bin/env bash
# Runs every check CI runs. Used by `make check` and the pre-push hook.
# Usage: scripts/check.sh [api|web|infra ...]   (no argument = all)
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$PWD"
parts=("$@"); [ ${#parts[@]} -eq 0 ] && parts=(api web infra)

step() { printf '\n\033[1m▸ %s\033[0m\n' "$1"; }

api() {
  cd "$ROOT/services/api"
  local py=python3; [ -x .venv/bin/python ] && py=.venv/bin/python
  step "api: lint (ruff)";  $py -m ruff check app tests
  step "api: tests";        PYTHONPATH=. $py -m pytest -q
}

web() {
  cd "$ROOT/apps/web"
  [ -d node_modules ] || npm ci
  step "web: lint";         npm run -s lint
  step "web: typecheck";    npm run -s typecheck
  step "web: tests";        npx vitest run
  step "web: build";        npm run -s build >/dev/null
}

infra() {
  cd "$ROOT"
  step "infra: compose file"
  SECRET_KEY=x REDIS_PASSWORD=x POSTGRES_PASSWORD=x SMTP_FROM=x \
    docker compose --env-file .env.example config -q
  step "infra: nginx configs"
  local certs; certs="$(mktemp -d)"; trap 'rm -rf "$certs"' RETURN
  openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=check \
    -keyout "$certs/tls.key" -out "$certs/tls.crt" 2>/dev/null
  chmod 755 "$certs"; chmod 644 "$certs"/*
  for mode in http https; do
    docker run --rm \
      -v "$ROOT/infra/nginx/$mode.conf:/etc/nginx/nginx.conf:ro" \
      -v "$ROOT/infra/nginx/suite_locations.conf:/etc/nginx/suite_locations.conf:ro" \
      -v "$ROOT/infra/nginx/kuma_locations.conf:/etc/nginx/kuma_locations.conf:ro" \
      -v "$ROOT/infra/nginx/proxy_params.conf:/etc/nginx/proxy_params.conf:ro" \
      -v "$certs:/etc/nginx/certs:ro" \
      --entrypoint nginx nginxinc/nginx-unprivileged:1.27-alpine -t -q
    echo "  $mode.conf ok"
  done
}

for p in "${parts[@]}"; do "$p"; done
printf '\n\033[32mAll checks passed.\033[0m\n'
