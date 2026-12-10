#!/bin/sh
# Restore a dump into the database (DESTRUCTIVE: drops existing objects).
#   docker compose run --rm pg-backup /restore.sh /backups/abusesuite-YYYYmmdd-HHMM.dump
set -eu
f="${1:?usage: restore.sh /backups/<file>.dump}"
[ -f "$f" ] || { echo "no such file: $f" >&2; exit 1; }
echo "Restoring $f into ${PGDATABASE} on ${PGHOST} (existing objects are dropped)"
pg_restore --clean --if-exists --no-owner -d "$PGDATABASE" "$f"
echo "done"
