# AbuseSuite: rules for working in this repo

Self-hosted SOC web app: CVE alerts, IP reputation and hash lookup in one place.
For how to build features here, use the `abusesuite-dev` skill (`.claude/skills/abusesuite-dev/`).

## Commits and pull requests
- Commits and PRs are written as the repo owner. Never add `Co-Authored-By`,
  "Generated with …", or any mention of Claude, AI or an assistant: not in commit
  messages, PR titles or bodies, code comments, or docs.
- Commit messages: a short first line that says what changed, then a few plain lines on why if needed.
- PR text follows `.github/pull_request_template.md`: What changed, Why, How it was tested.
  Short sentences, everyday words, no jargon or marketing tone.

## Writing style (README, docs, PRs, UI text)
- Plain and short. Say what something does and what to do, in the order people need it.
- Steps as numbered lists. Commands in code blocks.
- No emoji, no hype words, no filler.

## How changes get in
1. Work on a branch, never directly on `main`.
2. `make check` must pass (the pre-push hook runs it; enable it once with `make hooks`).
3. Open a PR. CI runs the same checks plus image builds and a secret scan.
4. Merge only when CI is green (squash merge).

Never use `git push --no-verify` or skip CI to get something in faster.

## Hard rules
- The repo is public and is about the tool only. No secrets, real email addresses, internal IPs,
  company domain names, or details of any particular installation (hosts, paths, deploy setup).
  `.env*` files stay local (only `.env.example` is committed). Use `corp.example` in examples.
- Schema changes go through a new Alembic migration in `services/api/migrations/versions/`.
- New logic needs a test. Bug fixes get a test that fails without the fix.
