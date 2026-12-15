# Jovian — notes for Claude

## Git workflow (owner-approved standing rule, 2026-12-15)
- Remote `origin` = private GitHub repo `hemant-yadav-121428/Jovian-new`; single branch `main`.
  `azure` (Azure DevOps) is a read-only historical remote with diverged history: never push to it.
- When a piece of work is finished **and its tests/lint pass**, commit and push to `origin main`
  without asking. Use a clear commit message describing what changed and why.
- After pushing, check CI with `gh run list --limit 1` / `gh run view <id> --log-failed`; if it fails,
  fix it and push again.
- Never commit secrets: `.env`, `*.local.txt`, tokens, keys. Scan the staged diff before committing.
- Don't rewrite history on `main` or force-push without asking first.

## Running things
- Whole stack: `docker compose up -d --build` (from the repo root).
- Platform (new backend, `services/platform`): tests `docker compose run --rm platform-api pytest`,
  lint `docker compose run --rm platform-api ruff check .`.
- Frontend build check: `docker compose exec frontend npx ng build --configuration production`.
- Rancher Desktop sometimes fails with "timed out dialing Hyper-V socket": retry the docker command.

## Where things are
- Plan, priorities and progress checklists: `docs/product-rebuild-plan.md` (keep it updated).
- New backend: `services/platform` (see its README). Legacy: `services/core-api`, `sca`, `dast`.
