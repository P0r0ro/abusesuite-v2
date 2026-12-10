# Architecture

```
            :443 / :3443 (Kuma, admins only)
browser ──► nginx (TLS, CSP, rate limit, auth_request)
              ├─ /        → web    (static SPA, nginx-unprivileged)
              ├─ /api/    → api    (FastAPI, uvicorn)
              └─ :3443    → uptime-kuma
api ─┬─ postgres 16   CVEs, alerts, users, audit, encrypted intel keys
     ├─ redis 7       db0 Celery broker · db1 sessions/rate limits · db2 ingestion pool
     └─ postfix       mail relay (only to ALLOWED_RECIPIENT_DOMAINS)
worker / beat         same image as api; scans, imports, reports, canaries
pg-backup             nightly pg_dump -Fc, retention, Kuma push
```

## Ingestion

1. Beat schedules `run_cve_scan` every `SCAN_INTERVAL_MINUTES`.
2. The scan takes the pipeline lock (`abs:pipeline:lock`); full mirrors and MITRE imports
   take the same lock, so only one ingestion job runs at a time.
3. Each source (NVD, MITRE cvelistV5, CISA KEV, Red Hat) fetches changes since its own
   `last_sync`, which advances only after that source's records are committed.
4. Records go through a Redis list; workers move items to a processing list (`LMOVE`) and
   acknowledge only after the database commit, so a crash re-queues them.
5. Dedup merges every source's view of a CVE and re-resolves vendor/product.
6. Rules (YAML, PQL) are evaluated; alerts are sent for matches whose `alert_sent` is false,
   so a retry never mails twice.

## Vendor / product identity

`app/engine/identity/` collects candidates from every source with a rank
(NVD vulnerable CPE 100, CNA `affected[]` 90, ADP 85, KEV 80, … description 30) and
normalises names (aliases, `n/a`, CPE-style keys). The best pair becomes `cves.vendor` /
`cves.product`; all pairs are kept for the "+N" chip and for rule matching. Display labels
come from the CPE dictionary title, the CNA's original spelling, or a prettified key.
`make recompute` re-runs this over every stored CVE.

## Rules

Stored in one YAML file on the `rules` volume. Writes from the API are atomic
(temp file + rename under a file lock); workers reload when the file's mtime changes.
Regex operators run with a 50 ms timeout per match.

## Web app

Session is an HttpOnly, Secure, SameSite=Strict cookie; the app keeps no token. Pages are
gated by role (ADMIN / SOC) and by the SOC toggles, and the API enforces the same checks.
IP and hash scans call `/api/intel/*`; the server holds the API keys, rotates them by
remaining quota and paces VirusTotal.
