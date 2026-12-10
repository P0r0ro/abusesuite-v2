---
name: abusesuite-dev
description: How to build and change AbuseSuite v2 (FastAPI + Celery backend, React web app, nginx/Postfix/Kuma infra) so it stays consistent, tested and deployable. Use for any feature, fix, refactor, UI change, migration, or doc/PR writing in this repo.
---

# Building AbuseSuite v2

The goal of every change: **useful, uncluttered, consistent, tested.** Prefer improving what
exists over adding something new. If a feature adds a control most people won't use, leave it out
or tuck it away (hidden column, collapsed section, menu item).

## Map

| Area | Where | Notes |
|---|---|---|
| API routes | `services/api/app/api/routes_*.py` | FastAPI routers under `/api/...` |
| Access rules | `services/api/app/security/policy.py` | One table for every route. `tests/test_policy.py` checks it. |
| Models / schema | `services/api/app/models/`, `migrations/versions/` | Alembic only, one new numbered revision per change |
| CVE pipeline | `services/api/app/engine/` (sources, dedup, `identity/`) | Ranked vendor/product candidates |
| Background jobs | `services/api/app/tasks/` | Celery worker + beat schedule |
| Email | `services/api/templates/email/`, `app/services/smtp_service.py` | Jinja, inline styles, shared `_macros.html` |
| Web pages | `apps/web/src/pages/<area>/` | One file per page; split large pages into local components |
| Shared UI | `apps/web/src/ui/` | `Button`, `Field`, `Controls`, `Dialog`, `Panel`, `Badge`, `DataTable`, `ResultGrid` |
| Web helpers | `apps/web/src/lib/` | `api.ts` (fetch + errors), `queries.ts`, `format.ts`, `sheets.ts` (xlsx/csv), `levels.ts` |
| Navigation | `apps/web/src/layout/nav.ts` | Sidebar + Ctrl+K palette read the same list |
| Infra | `compose.yaml`, `infra/nginx`, `infra/postfix`, `infra/backup` | Only nginx publishes ports |

## Backend rules
- **Access:** a new route defaults to "any signed-in user". If it is admin-only, destructive, or
  sends anything outside, add a line to `RULES` in `security/policy.py` and extend `test_policy.py`.
- **Schema:** never `create_all` or ad-hoc DDL. Add `migrations/versions/00NN_<name>.py`.
  Migrations must work on a large existing database (hundreds of thousands of CVEs: keep them fast and batched) and on an empty one.
- **Secrets / API keys:** stored server-side (encrypted settings), never sent to the browser.
- **Outbound calls:** go through `app/services/outbound.py` (blocks private addresses unless allow-listed, sets timeouts).
- **Lists:** paginate, allow-list `sort_by`, escape LIKE input (`like_pattern`), and don't select `raw_json` in lists.
- **Config:** new settings go in `app/config.py` and `compose.yaml` (`x-api-env`) and `.env.example`, all three.
- **Tests:** `services/api/tests/`, pytest + fakeredis. DB tests use `TEST_DATABASE_URL`, which CI sets.

## Frontend rules
- **Look:** neutral, dense console. Colours only from the tokens in `src/styles.css`
  (`bg-panel`, `text-muted`, `border-line`, `text-crit`/`high`/`med`/`low`/`ok`…). Colour means
  something (severity, status); never decoration. No gradients, glows, emoji or new fonts.
- **Reuse first:** tables → `DataTable` (server data) or `ResultGrid` (scan results with filters,
  column chooser, Excel/CSV export). Forms → `Field`/`Input`/`Select`. Modals → `Dialog`.
  Messages → `sonner` toasts. Don't add UI libraries.
- **Data:** TanStack Query via `api.get/post` from `lib/api.ts`. Filters that should survive reload use `useUrlState`.
- **Access in the UI:** hide what the user can't do (`useAuth().isAdmin` / `can("<toggle>")`), but
  the server is the real gate.
- **Accessibility:** real `<button>`/`<label>`, `aria-label` on icon-only buttons, keyboard works.
- **Tests:** Vitest next to the code (`*.test.ts`) for logic in `lib/`.

## Before you say it's done
1. `make check` passes (lint, tests, typecheck, build, compose + nginx configs).
2. For anything visible, run the stack locally and click through the change in a browser,
   light and dark, and narrow width. Check the browser console for errors.
3. Docs updated if behaviour or setup changed (`README.md`, `docs/`).
4. Commit on a branch and open a PR using the template. Plain language, no AI mentions.

## Local stack
- `cp .env.example .env`, fill in, then `make up`. Use `EDGE_MODE=http` locally if you don't want certificates.
- Keep `SCAN_INTERVAL_MINUTES` very high locally so no scans run by themselves. Point all
  recipients at a test mailbox. Never point them at the team.

## Writing (docs, PRs, UI text)
Plain and short: what it does, what to do, in that order. Numbered steps, commands in code
blocks, everyday words. UI labels are sentence case and name the action ("Export Excel", not "Submit").
