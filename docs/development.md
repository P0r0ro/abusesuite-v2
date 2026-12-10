# Development

## Set up once

```sh
git clone https://github.com/P0r0ro/abusesuite-v2.git && cd abusesuite-v2
make hooks                                   # run the checks before every push
cd services/api && uv venv && uv pip install -r requirements-dev.txt && cd -
cd apps/web && npm ci && cd -
```

## Make a change

1. Start a branch: `git switch -c short-name-of-change`
2. Change the code. New logic gets a test; a bug fix gets a test that fails without the fix.
3. Run `make check`. It runs everything GitHub will run:
   - API: lint (ruff) and tests (pytest)
   - Web: lint, type check, tests and a production build
   - Config: the compose file and both nginx configs
4. Commit and push. The pre-push hook runs `make check` again and stops the push if anything fails.
5. Open a pull request. Fill in the three headings: what changed, why, how it was tested.
6. Wait for the green checks, then **Squash and merge**.

## Try it locally

```sh
cp .env.example .env     # use EDGE_MODE=http, test recipients only, SCAN_INTERVAL_MINUTES=100000
make up                  # then open http://localhost
```

- Point every email recipient at a test mailbox, never at real people.
- A full CVE load takes hours and several GB. For most work a few days of data is enough
  (Admin › Operations › Run scan).

For quick web work, run only the web app: `cd apps/web && npm run dev` (it forwards `/api` to `127.0.0.1:8000`).

## Continuous integration

GitHub runs four jobs on every pull request and every push to `main`:

- `api`: lint and tests, with a real Postgres;
- `web`: lint, type check, tests and a production build;
- `infra`: the compose file, both nginx configs, and the Docker image builds;
- `secrets`: a scan for leaked passwords or keys (gitleaks).

`main` only accepts pull requests whose four checks passed.

## Rules of the road

The short version is in [`CLAUDE.md`](../CLAUDE.md). The full building guide (where things live,
which components to reuse, how things should look) is in
[`.claude/skills/abusesuite-dev/SKILL.md`](../.claude/skills/abusesuite-dev/SKILL.md).
