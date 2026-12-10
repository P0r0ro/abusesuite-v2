# Monitoring (Uptime Kuma)

Kuma is at `https://<host>:3443` (or the configured `KUMA_PORT`; Admin → Monitoring in the sidebar links to it) (`http://` with `EDGE_MODE=http`) (administrators only). Kuma 1.23 has no config file, so
create these monitors once in its UI. Push URLs are used from inside the compose network:
replace the host in the URL Kuma shows with `http://uptime-kuma:3001`, e.g.
`http://uptime-kuma:3001/api/push/AbC123?status=up&msg=OK&ping=`, and put it in `.env`.

| Monitor | Type | Target | Interval | Notes |
|---|---|---|---|---|
| Suite health | HTTP(s) – Keyword | `http://api:8000/api/health/deep`, keyword `"healthy"` | 60 s | 503 when any component is degraded |
| Web | HTTP(s) | `http://nginx:8080/` → expect redirect, or `http://web:8080/` | 60 s | |
| Mail relay port | TCP | `postfix` : `25` | 60 s | Relay is listening |
| Mail delivery | Push | → `KUMA_MAIL_PUSH_URL` | 26 h | Daily 06:00 canary mail through Postfix; pushes up only when the relay accepts it. Skip this monitor with `MAIL_CANARY=false` |
| Worker heartbeat | Push | → `KUMA_WORKER_PUSH_URL` | 5 min | Queued by beat every 90 s and sent by a worker; down means workers or beat are stuck |
| Backups | Push | → `KUMA_BACKUP_PUSH_URL` | 26 h | Sent after each nightly dump |
| Postgres | TCP | `postgres` : `5432` | 60 s | Optional; covered by deep health |

After editing `.env`, run `make up` so the api, worker and pg-backup pick up the URLs, then
`make mail-test` to see the mail monitor turn green.

Recommended Kuma notification: e-mail (SMTP host `postfix`, port 25, no auth, no TLS) to
the SOC team address, attached to every monitor.

## Health in the app

*Health* in the web app shows the same components as `/api/health/deep`, the last successful
sync per source, and the daily health reports (also e-mailed to `HEALTH_RECIPIENTS`).
