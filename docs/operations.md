# Operations

Commands run from the folder you cloned into. `make help` lists them all.

## First installation

1. Install Docker with the Compose plugin. Plan for about 4 GB of RAM and 10 GB of disk.
2. `cp .env.example .env`, then fill it in (see Configuration below). `make secrets` prints
   random values for the secrets.
3. With `EDGE_MODE=https`: `make certs` for a self-signed certificate, or copy your CA-issued
   `tls.crt` / `tls.key` into `infra/nginx/certs/` and `chmod 644` both (nginx runs as uid 101).
   With `EDGE_MODE=http` skip this step.
4. `make up`. The api container creates the schema and the `admin` user, with the password from
   `ADMIN_INITIAL_PASSWORD` or, if that is empty, a generated one printed once in `make logs S=api`.
5. Sign in, add the AbuseIPDB / VirusTotal keys under Admin › API keys, then load the CVE data
   under Admin › Operations: upload the MITRE `cves` archive (fastest) or start a full mirror.
6. Import or write your rules (Rules page, or `make import-rules FILE=…`).
7. Set up the Kuma monitors ([monitoring.md](monitoring.md)) and send a test mail
   (`make mail-test`).

## Configuration

`.env` (copy of `.env.example`) is read by compose only; each container receives just the
variables it needs. After changing it run `make up`.

| Setting | Purpose |
|---|---|
| `PUBLIC_BASE_URL` | Used in e-mail links and the cert name, e.g. `https://abusesuite.corp.example` |
| `EDGE_MODE` | `https` (certificate in `infra/nginx/certs/`) or `http` (no certificate, e.g. an mDNS `.local` name) |
| `SECRET_KEY`, `REDIS_PASSWORD`, `POSTGRES_PASSWORD` | `make secrets` prints random values |
| `ADMIN_INITIAL_PASSWORD` | Used only when there is no admin, or to replace a legacy default password |
| `ALERT_RECIPIENTS`, `HEALTH_RECIPIENTS`, `SCAN_RECIPIENTS`, `FEEDBACK_RECIPIENTS` | Comma-separated |
| `ALLOWED_RECIPIENT_DOMAINS` | Postfix refuses every other domain |
| `MAIL_CVE_ALERTS` | `false`: no e-mail per CVE; the scan summary lists every matched CVE instead |
| `MAIL_SCAN_SUMMARY` | `always`, `hits` (only scans that matched CVEs) or `off` |
| `MAIL_HEALTH_REPORT`, `MAIL_FEEDBACK`, `MAIL_CANARY` | `false` turns that e-mail off (the health report is still kept in the app) |
| | These are the starting values. Admins change them later under **Admin › Mail settings**, which wins over `.env`. |
| `RELAYHOST` | Company smarthost, e.g. `[smtp.corp.example]:25`; empty = deliver directly |
| `PG_VOLUME`, `KUMA_VOLUME` | Docker volume names for the database and Kuma (set them to reuse existing volumes) |

## Everyday

| Task | How |
|---|---|
| Status / logs | `make ps`, `make logs S=worker` |
| Run a scan now | Web: Admin › Operations › Run scan |
| API keys | Web: Admin › API keys |
| Users and SOC permissions | Web: Admin › Users & access |
| Which e-mails are sent | Web: Admin › Mail settings (SOC analysts only with the "See and change mail settings" permission) |
| Test mail | Web: Admin › Tests, or `make mail-test` |
| Backup now | `make backup` (files in `BACKUP_DIR`) |
| Restore | `make restore FILE=backups/<name>.dump` (replaces the database) |
| Smoke test | `make smoke` |

## Upgrading

1. `make backup`.
2. `git pull` (or check out a release tag).
3. `make migrate`. On a large database a schema change can take many minutes; running it on
   its own avoids the api health check giving up while it runs.
4. `make up`, then `make smoke`.

To go back, check out the previous version and restore the backup taken in step 1: migrations
are not reversed automatically.

After an upgrade that changes the vendor/product logic, `make recompute` re-resolves every
stored CVE, and `make backfill-mitre` adds the CNA's vendor/product from the full MITRE archive
to CVEs that NVD has not analysed yet. Both run in the background; avoid restarting the worker
while they run.

## Troubleshooting

- **Health shows "pipeline stale"**: a source has not synced for a long time. Check
  `make logs S=worker` and Admin › Worker logs; NVD without `NVD_API_KEY` is slow.
- **Scan says "another ingestion job is running"**: a mirror or import holds the lock; it is
  released when that job ends, or after 3 hours if a worker died mid-job.
- **No alert e-mails**: Admin › Mail & tests › Send a test e-mail. A 554 from Postfix means
  the recipient domain is not in `ALLOWED_RECIPIENT_DOMAINS`.
