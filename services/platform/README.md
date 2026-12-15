# Jovian Platform (Phase 1 foundation)

FastAPI API + Celery worker on PostgreSQL and Redis. It runs alongside the legacy
`core-api` until the engines (Phase 2) and the frontend (Phase 3) move over.

- API: http://localhost:8100/api/v1 · interactive docs: http://localhost:8100/api/v1/docs
- One image, two processes: `platform-api` (uvicorn) and `platform-worker` (celery)

## Layout
```
jovian/
├── config.py            settings from JOVIAN_* environment variables
├── db.py                engine, sessions, declarative base
├── security.py          argon2 passwords, access tokens, refresh-token hashing
├── models/              users, organizations, memberships, auth sessions,
│                        projects, scans, findings, scan_findings, audit, AI usage
├── schemas/             request/response models
├── api/
│   ├── main.py          app, CORS, /api/v1 router, /health
│   ├── deps.py          current user, org roles, object access (404 for others' data), audit
│   └── routes/          auth · projects (+ organizations) · scans (+ SSE events) · findings
├── scanners/
│   ├── base.py          Scanner plugin interface: run(target, ctx) -> ScanResult
│   ├── registry.py      engine -> scanner (Phase 2 adds SAST/SCA/DAST/threat model)
│   └── demo.py          deterministic demo scanner for exercising the pipeline
├── scans/
│   ├── runner.py        lifecycle, per-scan workspace, progress, cancellation
│   └── events.py        Redis pub/sub progress + cancel flags
├── findings/
│   ├── fingerprint.py   stable identity across scans (ignores line shifts, versions)
│   └── ingest.py        dedupe, new / fixed / reopened, triage kept across rescans
├── ai/
│   ├── gateway.py       provider-agnostic calls: cache, concurrency limit, retries, usage
│   └── providers.py     OpenAI-compatible provider, Redis cache, DB usage recorder
└── worker/celery_app.py Celery app + run_scan task
```

## Key behaviours
- **Auth:** HTTP-only cookies (`jovian_access` 15 min, `jovian_refresh` 14 days, scoped to
  `/api/v1/auth`). Refresh tokens rotate; replaying an old one revokes all of the user's
  sessions. API clients may send the access token as `Authorization: Bearer`.
- **Access:** every object is reached through its organization membership. Others' data returns
  404. Roles: viewer (read) < member (scan, triage) < admin (delete) < owner.
- **Scans:** `POST /projects/{id}/scans` returns `202` immediately; the worker claims the scan
  atomically (duplicate deliveries are ignored), runs it in its own workspace and streams
  progress to `GET /scans/{id}/events` (SSE).
- **Findings:** one row per issue per project (`fingerprint`). A full rescan marks missing active
  findings `fixed`; a fixed finding that reappears is reopened; `false_positive` /
  `accepted_risk` (reason required) survive rescans.

## Development
```powershell
docker compose up -d --build platform-api platform-worker   # from the repo root
docker compose run --rm platform-api pytest                  # tests (jovian_test DB, Redis db 15)
docker compose run --rm platform-api ruff check .
docker compose run --rm platform-api alembic revision --autogenerate -m "describe change"
```

Dependencies are pinned. To change them, edit `requirements.in` / `requirements-dev.in`, then:
```powershell
docker run --rm -v "${PWD}:/src" -w /src python:3.12-slim sh -c "pip install -q uv && uv pip compile -q requirements.in -o requirements.lock && uv pip compile -q requirements-dev.in -o requirements-dev.lock"
```
