#!/bin/sh
# Nightly pg_dump (custom format) with retention and an Uptime Kuma push.
#   BACKUP_HOUR (UTC, default 2)  BACKUP_RETENTION_DAYS (default 14)
#   KUMA_BACKUP_PUSH_URL (optional)   PG* env vars for the connection
set -eu
DIR=/backups
HOUR="${BACKUP_HOUR:-2}"
KEEP="${BACKUP_RETENTION_DAYS:-14}"

push() {  # status msg
  [ -n "${KUMA_BACKUP_PUSH_URL:-}" ] || return 0
  sep='?'; case "$KUMA_BACKUP_PUSH_URL" in *\?*) sep='&';; esac
  wget -q -O /dev/null -T 10 "${KUMA_BACKUP_PUSH_URL}${sep}status=$1&msg=$(echo "$2" | sed 's/ /%20/g')" || true
}

run_backup() {
  stamp="$(date -u +%Y%m%d-%H%M)"
  out="$DIR/abusesuite-$stamp.dump"
  echo "[backup] dumping to $out"
  if pg_dump -Fc --no-owner -f "$out.partial" && pg_restore --list "$out.partial" >/dev/null; then
    mv "$out.partial" "$out"
    size="$(du -h "$out" | cut -f1)"
    find "$DIR" -name 'abusesuite-*.dump' -mtime "+$KEEP" -delete
    echo "[backup] ok ($size)"
    push up "backup ok $size"
  else
    rm -f "$out.partial"
    echo "[backup] FAILED" >&2
    push down "pg_dump failed"
  fi
}

case "${1:-loop}" in
  now) run_backup ;;
  loop)
    echo "[backup] daily at ${HOUR}:00 UTC, keeping ${KEEP} days"
    while :; do
      now=$(date -u +%s)
      next=$(date -u -d "$(date -u +%Y-%m-%d) ${HOUR}:00:00" +%s 2>/dev/null || echo 0)
      [ "$next" -le "$now" ] && next=$((next + 86400))
      sleep $((next - now))
      run_backup
    done ;;
esac
