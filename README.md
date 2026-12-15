# Jovian — Application Security Platform

One place to run SAST, DAST, SCA and threat modeling against a repository or a live target.

## Repository layout

```
.
├── docker-compose.yml        # the whole local stack
├── .env.example              # copy to .env (core-api settings)
├── docs/
│   ├── architecture.md       # components, data model, APIs
│   ├── product-rebuild-plan.md  # rebuild plan, priorities, gap review
│   ├── improvements-roadmap.md
│   └── notes/                # older setup notes
├── frontend/                 # Angular 19 + Tailwind UI
│   └── src/app/
│       ├── platform/         # NEW UI at /app on the platform API (login, projects, scans, findings,
│       │                     #   threat model, domains); typed client generated with `npm run gen:api`
│       ├── core/             # API services, auth interceptor
│       ├── features/         # one folder per page (sast, sca, dast, threat-modling, ...)
│       ├── layout/           # shell, header, sidebars
│       └── shared/           # reusable components, models
└── services/
    ├── platform/             # NEW (Phase 1): FastAPI + Celery + PostgreSQL — see services/platform/README.md
    ├── core-api/             # Flask (legacy) — auth, projects, pipeline, SAST, threat modeling
    │   ├── app.py            # entry point, registers blueprints
    │   ├── models.py         # MongoEngine documents
    │   ├── routes/           # HTTP endpoints (Flask blueprints)
    │   ├── services/         # orchestration called by routes
    │   ├── engines/
    │   │   ├── sast/             # code parsing + AI vulnerability analysis
    │   │   ├── threat_modeling/  # STRIDE threats + C4 diagrams
    │   │   └── yaml_generation/  # repo -> architecture.yaml (prompts/ holds the LLM prompts)
    │   ├── assets/uml/       # PlantUML jar, C4/STRIDE templates, icons
    │   └── utils/            # config, auth decorator, mongo helpers
    ├── sca/                  # FastAPI — OWASP dependency-check
    └── dast/                 # FastAPI — ZAP, nuclei, CMSeeK, webanalyze
```

## Run it

Requires Docker (Docker Desktop / Rancher Desktop).

```powershell
Copy-Item .env.example .env                       # then fill JWT_SECRET, OPENROUTER_API_KEY
Copy-Item services/sca/.env.example services/sca/.env
Copy-Item services/dast/.env.example services/dast/.env
docker compose up -d --build
```

The SCA image bundles the OWASP dependency-check distribution from
`services/sca/dependency-check/`. Its NVD database (`data/odc.mv.db`, ~210 MB) is not in git:
dependency-check downloads it on the first scan, which needs `NVD_API_KEY` and can take a while.

The legacy DAST image installs ZAP, Go tooling and nuclei templates, so its first build takes a while.
The new platform's DAST uses the `zap` container plus nuclei in the platform image. To try it against a
deliberately vulnerable app: `docker compose --profile lab up -d juice-shop` (lab host `juice-shop`).
To start without it: `docker compose up -d --build mongo mongo-express core-api frontend sca`.

| Service        | URL                     |
|----------------|-------------------------|
| Frontend (new UI) | http://localhost:4200/app |
| Frontend (old UI) | http://localhost:4200/login |
| Core API (legacy) | http://localhost:5166   |
| Platform API   | http://localhost:8100/api/v1/docs |
| Mongo Express  | http://127.0.0.1:8081 (local only) |

SCA and DAST are internal: the browser reaches them only through core-api
(`/api/sca/*`, `/api/dast/*`), which checks login and ownership.
Every core-api route except `/api/Login`, `/api/Register` and `/api/health` needs a Bearer token.

Logs: `docker compose logs -f core-api`

## Tests

- Platform API: `docker compose run --rm platform-api pytest` (lint: `ruff check .`).
- Frontend build: `docker compose exec frontend npx ng build --configuration production`.
- Browser tests (Playwright, `frontend/e2e`) against the running stack. They create throwaway
  `@example.com` accounts in whatever database the stack uses, so run them on a dev database:

  ```powershell
  docker run --rm --ipc=host --network container:$(docker compose ps -q frontend) --volumes-from $(docker compose ps -q frontend) -w /app mcr.microsoft.com/playwright:v1.66.0-noble npx playwright test
  ```

  With Node and browsers installed locally, `cd frontend; npx playwright install chromium; npm run e2e` works too.
  CI (`.github/workflows/ci.yml`) runs the platform tests and the frontend build on every push.
