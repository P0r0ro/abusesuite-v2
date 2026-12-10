# AbuseSuite

A self-hosted web app for security operations (SOC) teams. One sign-in gives you:

- **CVE database**: every published vulnerability from NVD, MITRE (CVE List v5), CISA KEV and
  Red Hat, merged into one searchable record each, with clean vendor and product names.
- **Alerts**: an email when a new or changed CVE matches one of your rules.
- **Rules**: what you want to be alerted about, e.g. "Fortinet, CVSS 9 or higher", or any
  known-exploited (KEV) vulnerability for a list of products.
- **IP reputation**: check a list of IPs against AbuseIPDB and export the results to Excel.
- **Hash lookup**: check a list of file hashes against VirusTotal and export the results to Excel.

Admins also get user management with per-page SOC permissions, encrypted API key storage,
an audit log, daily health reports and Uptime Kuma monitoring.

## What's inside

Everything runs with Docker Compose on one host:

```
apps/web/        the web app (React)
services/api/    the API and background jobs (Python: FastAPI, Celery)
infra/           web server (nginx), mail relay (Postfix), backups
docs/            install, run, monitor and develop
```

Postgres stores the data, Redis runs the job queue and sessions, Postfix sends the mail and
Uptime Kuma watches it all. Only nginx is exposed.

## Quick start

You need Docker with the Compose plugin, and about 4 GB of RAM and 10 GB of disk for the full CVE
database.

```sh
git clone https://github.com/P0r0ro/abusesuite-v2.git && cd abusesuite-v2
cp .env.example .env
make secrets          # paste the printed values into .env
# edit .env: PUBLIC_BASE_URL, mail settings, recipients
make certs            # self-signed certificate, or put your own in infra/nginx/certs/
make up
```

Then open your `PUBLIC_BASE_URL`, sign in as `admin` and load the CVE data from
Admin › Operations. The full steps are in [docs/operations.md](docs/operations.md).

## Documentation

| Document | Read it when you want to… |
|---|---|
| [docs/operations.md](docs/operations.md) | install it, configure it, back it up, upgrade it |
| [docs/monitoring.md](docs/monitoring.md) | set up the Kuma monitors |
| [docs/architecture.md](docs/architecture.md) | understand how the parts fit together |
| [docs/security.md](docs/security.md) | know how access, secrets and data are protected |
| [docs/development.md](docs/development.md) | change the code, run the tests, open a pull request |
