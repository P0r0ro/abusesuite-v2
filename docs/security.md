# Security notes

- **Exposure.** Only nginx publishes ports. Postgres, Redis, Postfix, the API and Kuma are
  reachable only on the internal compose network.
- **TLS.** With `EDGE_MODE=https` port 80 redirects to 443. Use the company CA certificate
  where possible; the self-signed one from `make certs` is a fallback. With `EDGE_MODE=http`
  (for example an mDNS `.local` name) there is no encryption: passwords
  and the session cookie cross the LAN in clear text, and the cookie loses its `Secure` flag.
  It stays `HttpOnly` and `SameSite=Strict`. Acceptable only on a trusted internal segment;
  moving to a company-CA certificate is a one-line `.env` change plus the cert files.
- **Sessions.** Server-side in Redis, cookie only. Login is rate-limited in nginx and locks
  an account after repeated failures. Disabling a user or changing a password ends their
  sessions.
- **Accounts.** No shared or passwordless accounts. Passwords are at least 12 characters.
  On start, if no administrator exists one is created from `ADMIN_INITIAL_PASSWORD` (or a
  generated password printed once in the api log). An administrator still on a legacy
  default password blocks startup in production until `ADMIN_INITIAL_PASSWORD` is set.
- **Authorisation.** Admin-only: users, API keys, audit log, operations, mail tests, clearing
  logs. SOC access to other pages and rule changes is controlled by the toggles under
  Users & access and enforced by the API.
- **Secrets.** AbuseIPDB and VirusTotal keys are stored encrypted (key derived from
  `SECRET_KEY`) and never returned to browsers. Integration header values are masked.
  Rotating `SECRET_KEY` signs everyone out and makes stored intel keys unreadable: re-enter
  them afterwards.
- **Outbound requests.** Integrations and webhooks may not target loopback, link-local,
  metadata or internal service names; private ranges only if listed in
  `WEBHOOK_ALLOWED_NETWORKS`. Redirects are not followed.
- **Mail.** Postfix accepts mail only from the suite network and only for
  `ALLOWED_RECIPIENT_DOMAINS`; it is not an open relay.
- **Kuma.** Its port is behind the same sign-in and requires the ADMIN role, except the
  push and public status-page paths.
- **Audit.** Sign-ins (success and failure) and every administrative change are recorded.
- **Code changes.** The repository must never contain real settings, passwords, keys or
  internal addresses; real settings live only in each installation's `.env`.
  - Every change is tested and scanned for leaked secrets (gitleaks in CI, and GitHub secret
    scanning, which also blocks pushes that contain a known key format).
  - `main` is protected: changes go in only through a pull request whose checks all passed.
  - Workflows from outside contributors' pull requests run only after the owner approves them.
