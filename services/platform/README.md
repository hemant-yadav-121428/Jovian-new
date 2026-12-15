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
│   ├── registry.py      engine -> scanner (SCA now; SAST/DAST/threat model next)
│   ├── trivy_sca.py     SCA: Trivy over every lockfile, CycloneDX SBOM, EPSS/KEV enrichment
│   ├── sast.py          SAST: OpenGrep security rules + gitleaks secrets, grouped per line
│   ├── sast_triage.py   AI review of SAST findings (verdict, explanation, fix) via the gateway
│   └── process.py       run scanner binaries with timeout + cancellation
│   └── demo.py          deterministic demo scanner for exercising the pipeline
├── dast/
│   ├── targets.py       domain ownership verification (DNS TXT / HTTP file) + DAST target rules
│   ├── zap.py           client for the ZAP daemon (crawl, passive/active, alerts)
│   └── scanner.py       DAST engine: ZAP + nuclei, safe modes, finding grouping
├── threat_model/
│   ├── schema.py        architecture model (components, flows, trust boundaries) + fixed STRIDE threat catalogue
│   ├── context.py       deterministic choice of files for the AI, secret files skipped, secrets masked
│   ├── pipeline.py      AI: code -> architecture (batched + merged, one repair) -> STRIDE threats
│   ├── diagram.py       Mermaid data-flow diagram with risky flows highlighted
│   └── scanner.py       engine: versioned models, threats as findings
├── sources/             git clone (GitHub, GitLab, Azure DevOps, any HTTPS git) and safe ZIP extraction
├── intel/               CISA KEV + FIRST EPSS lookups, cached in Redis
├── scans/
│   ├── runner.py        lifecycle, per-scan workspace, progress, cancellation
│   └── events.py        Redis pub/sub progress + cancel flags
├── findings/
│   ├── fingerprint.py   stable identity across scans (ignores line shifts, versions)
│   └── ingest.py        dedupe, new / fixed / reopened, triage kept across rescans
├── api/ratelimit.py     failed-login throttling (per email and per IP)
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
- **Scan sources:** `config.source` is `{"type": "repo", "url"?, "branch"?}` (defaults to the project's
  repo) or `{"type": "upload", "upload_id"}` from `POST /projects/{id}/uploads`. HTTPS only; hosts that
  resolve to private addresses are refused. Private repos: send `access_token` with the scan request —
  it is held in Redis for one use and never stored in Postgres, scan config, task arguments or logs.
- **SCA:** Trivy (pinned v0.77.0, checksum-verified) scans every manifest/lockfile. One finding per
  (CVE, package, manifest), listing every installed version. `extra` carries `fixed_version`, `purl`,
  `epss`, `epss_percentile`, `kev`. SBOM: `GET /scans/{id}/sbom`. Filter known-exploited issues with
  `?kev=true`. The first scan downloads Trivy's database into the `trivy_cache` volume (~2–3 min).
- **SAST:** OpenGrep (pinned v2.1.0) with rules vendored at build time from `opengrep-rules` (pinned commit;
  see the licence note in the plan, §8.2) plus gitleaks for secrets. One finding per flagged line, shown under
  the CWE most rules agree on; low-confidence matches dropped unless high severity (`config.include_low_confidence`
  to keep them); vendored and test folders skipped (`config.include_tests` to scan tests). Secret values are never
  stored. With `JOVIAN_AI_API_KEY` set, the 50 most severe code findings get an AI verdict in
  `extra.ai_triage` (filter with `?ai_verdict=false_positive`); the verdict never closes a finding by itself.
- **DAST:** only targets on a domain the organization has verified (DNS TXT `_jovian-challenge.<domain>`
  covers subdomains; HTTP file `/.well-known/jovian-verification.txt` covers the exact host; valid 90 days;
  `POST /organizations/{id}/domains`, `POST /domains/{id}/verify`). Checked when queued and again when run.
  `passive` mode (default) never sends attack payloads; `active` adds ZAP active rules and nuclei CVE/injection
  templates and needs an org admin. Never: DoS, fuzzing, brute force, default-login attempts, or interactsh
  callbacks. Headless-browser crawl on by default (`ajax_spider: false` to skip). Private-area scans: send
  `auth_headers` (one-time secret, never stored). ZAP runs as the internal `zap` container and scans take turns.
  Lab target for testing: `docker compose --profile lab up -d juice-shop` with `JOVIAN_DAST_LAB_HOSTS=juice-shop`.
- **Threat modeling** (needs `JOVIAN_AI_API_KEY`): a `threat_model` scan reads the most important files
  (manifests, Dockerfiles, IaC, config, entry points, routes/auth code; secret files never sent, secrets
  masked), builds a validated architecture model and saves it as a new version, then generates STRIDE threats
  from a fixed catalogue (each with a CWE). Threats are findings identified by type + elements, so re-runs
  track new/fixed. View/edit: `GET`/`PUT /projects/{id}/threat-model`, versions at `.../threat-model/versions`;
  re-run threats on an edited version with `config: {"model_version": N}` (no code needed).
- **Login throttling:** 10 failures per email / 50 per IP in 15 minutes -> `429` with `Retry-After`.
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
