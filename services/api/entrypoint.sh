#!/bin/sh
# api    : migrate, then serve
# worker : celery worker
# beat   : celery beat
# anything else is exec'd as-is (e.g. "python -m app.db_bootstrap")
set -e

RULES="${RULES_FILE_PATH:-/rules/abusecve_filters.yaml}"
if [ ! -f "$RULES" ] && [ -f /app/defaults/abusecve_filters.yaml ]; then
  echo "[entrypoint] seeding default rules to $RULES"
  cp /app/defaults/abusecve_filters.yaml "$RULES"
fi

case "$1" in
  api)
    echo "[entrypoint] schema bootstrap"
    python -m app.db_bootstrap
    exec uvicorn app.main:app --host 0.0.0.0 --port 8000 --workers "${API_WORKERS:-2}" \
      --proxy-headers --forwarded-allow-ips="*" --no-server-header
    ;;
  worker)
    exec celery -A app.tasks.celery_app worker --loglevel=info \
      --concurrency="${WORKER_CONCURRENCY:-4}" --max-memory-per-child=300000
    ;;
  beat)
    exec celery -A app.tasks.celery_app beat --loglevel=info --schedule=/app/beat/celerybeat-schedule
    ;;
  *)
    exec "$@"
    ;;
esac
