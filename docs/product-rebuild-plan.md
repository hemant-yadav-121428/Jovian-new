# Jovian — Product Rebuild Plan

Status: draft for planning · Written: 2026-12-15 · Based on a code review of commit `19aee67d`

**Goal:** keep the product idea (SAST, DAST, SCA and Threat Modeling in one platform, with AI as the differentiator) and rebuild everything around it to product grade: secure, reliable under concurrent use, accurate, and good to use.

**Approach:** incremental replacement (strangler pattern), not a big-bang rewrite. There is always a working app.

---

## Contents
1. [Current state assessment](#1-current-state-assessment)
2. [Target architecture](#2-target-architecture)
3. [Engine-by-engine plan](#3-engine-by-engine-plan)
4. [Frontend and UX plan](#4-frontend-and-ux-plan)
5. [Platform, security and operations](#5-platform-security-and-operations)
6. [Roadmap and phases](#6-roadmap-and-phases)
7. [Decisions needed](#7-decisions-needed)
8. [Gap review: is this plan enough?](#8-gap-review-is-this-plan-enough)
9. [Where the product lands after this plan](#9-where-the-product-lands-after-this-plan)
10. [Improvements beyond this plan](#10-improvements-beyond-this-plan)

---

## 1. Current state assessment

### 1.1 What works today
- Full stack runs with `docker compose up -d --build` (frontend :4200, core-api :5166, DAST :8000, SCA :9000, Mongo, Mongo Express).
- Register / login / dashboard / New Analysis modal work end to end.
- All four engines exist and are wired into one pipeline call (`POST /api/analysis/all`).
- Threat modeling (repo → architecture YAML → STRIDE threats → C4 diagram) is a real differentiator.

### 1.2 Critical — security holes in a security product
| # | Problem | Location |
|---|---|---|
| C1 | `POST /api/analysis/all` has **no authentication** and trusts `actor_id` from the request body — anyone can start scans as any user | `services/core-api/routes/pipeline.py:21` |
| C2 | **IDOR:** `/Infoes/by-actor/<actor_id>` checks the JWT but never compares `actor_id` with the token — any user reads anyone's results. `/InfoScan/by-actor/<actor_id>` has no auth at all | `routes/info.py:24`, `routes/info.py:78` |
| C3 | Endpoints without auth (read and write): `PATCH /Threats/update/<id>`, `GET /sast/by-info/<id>`, `PATCH /sast/update/comment/<id>` | `routes/threat.py:30`, `routes/sast.py:16,35` |
| C4 | SCA and DAST APIs have **no auth**, are published on host ports, and the browser calls them directly | `services/sca/app.py`, `services/dast/app/main.py` |
| C5 | DAST scans **any URL** submitted — no proof of ownership. As a product this is a liability (attacking third parties) | `services/dast/app/main.py:86` |
| C6 | SCA container mounts `/var/run/docker.sock` (root on the host) | `docker-compose.yml` |
| C7 | Flask runs with `debug=True` / `FLASK_DEBUG=1`; the Werkzeug debugger is remote code execution if reachable | `app.py:35`, `docker-compose.yml` |
| C8 | `CORS(app)` allows every origin | `app.py:14` |
| C9 | MongoDB has no authentication and is published on 27017; Mongo Express on 8081 | `docker-compose.yml` |
| C10 | Secrets were committed to git history (`.env`, NVD key, WPScan token); WPScan token still hardcoded in `services/dast/Dockerfile` | git history |
| C11 | Password hash stored in `Actor.description`; JWT in localStorage, 1 h expiry, no refresh, no logout invalidation; no frontend route guards | `routes/auth.py`, frontend |
| C12 | No upload size limit (`MAX_CONTENT_LENGTH` unset), no zip-bomb protection on extraction | `services/file_selection.py:131` |

### 1.3 Architecture — breaks under real use
| # | Problem | Impact |
|---|---|---|
| A1 | Scans run **inside the HTTP request** (`/analysis/all` blocks until all scans finish; SCA timeout 600 s) | Browser / proxy timeouts; one slow scan blocks a worker |
| A2 | Cleanup deletes **shared** `output/`, `reports/`, `extracted_repo/`; YAML always written to `output/architecture.yaml` | Two concurrent users corrupt each other's scans |
| A3 | One **global `model_lock`** around every LLM call | All users' AI work is serialized — throughput of one |
| A4 | **SAST only scans files an LLM selected** (`select_relevant_files`) and analyzes them one by one | Coverage gaps by design; slow |
| A5 | SAST is 100% LLM (GPT-4o via OpenRouter) | Non-deterministic, expensive, unreliable line numbers, vulnerable to prompt injection from repo content |
| A6 | No unified finding model — each engine stores its own shape | No dedupe, triage, trends, combined reports |
| A7 | Data models duplicated across three services and already drifted | Schema bugs between services |
| A8 | DAST is a shell script chaining unpinned "latest" tools; ~8 GB image | Builds break on upstream changes (happened: NucleiFuzzer rename) |
| A9 | Repo import supports only github.com / gitlab.com, only `main`/`master` branches | No Azure DevOps, no self-hosted, no branch/commit choice |
| A10 | Data model naming is confusing (`Info`, `InfoScan`, `Actor`, `/Infoes`); no real Project entity (frontend keeps `currentProjectId` etc. in localStorage) | Hard to extend; poor UX |

### 1.4 Code quality and operations
- `print()` mixed with logging; IST timezone hardcoded instead of storing UTC.
- Flask dev server in containers; no health checks.
- Tests: one frontend spec (toast), zero backend tests. No CI.
- Frontend imports `environment.prod.ts` everywhere (no dev/prod split); DAST page still contains dummy-data processing; large components (400+ lines); low-contrast dashboard heading.
- Core-api image installs the MS SQL ODBC driver and SQLAlchemy/MySQL deps that are unused (Mongo is the DB).
- Dead code: `engines/sast/file_handler.py` (imports FastAPI, never used).
- 85 MB of PlantUML icons committed in the repo.

---

## 2. Target architecture

```
                 ┌──────────────────────────────┐
  Browser ──────►│  Frontend (Angular 19)        │
                 └──────────────┬───────────────┘
                                │ HTTPS (cookie auth, OpenAPI client)
                 ┌──────────────▼───────────────┐
                 │  API (FastAPI)                │  auth · orgs · projects · scans · findings · reports
                 └───────┬──────────────┬───────┘
                         │ enqueue       │ SQL
                 ┌───────▼──────┐  ┌────▼─────────┐
                 │ Redis queue   │  │ PostgreSQL    │  (JSONB for raw scanner output)
                 └───────┬──────┘  └──────────────┘
                         │
                 ┌───────▼───────────────────────────────────────┐
                 │ Workers (Celery / arq) — one job per scan       │
                 │  ┌──────┐ ┌──────┐ ┌──────┐ ┌────────────────┐ │
                 │  │ SAST │ │ SCA  │ │ DAST │ │ Threat Model   │ │  each = plugin, runs in an
                 │  └──────┘ └──────┘ └──────┘ └────────────────┘ │  isolated, short-lived container
                 └───────────────────────┬───────────────────────┘
                                         │
                                 ┌───────▼───────┐
                                 │ AI gateway     │  provider abstraction · rate/concurrency limits ·
                                 └───────────────┘  caching · cost tracking · prompt versions
                 Object storage (S3/Azure Blob/MinIO): uploads, reports, diagrams
```

### 2.1 Key design decisions
- **API returns immediately.** `POST /scans` validates, stores a `Scan` row with status `queued`, enqueues a job, returns `202 + scan_id`. Progress is streamed via SSE.
- **Isolated per-scan workspace.** Every job gets its own temp directory (or container volume) keyed by `scan_id`; cleanup deletes only that. Fixes A2.
- **Scanner plugin interface:**
  ```python
  class Scanner(Protocol):
      kind: Literal["sast", "sca", "dast", "threat_model"]
      def run(self, target: ScanTarget, ctx: ScanContext) -> ScanResult: ...
  # ScanResult = findings: list[Finding] + artifacts (SBOM, diagram, raw output) + metrics
  ```
- **Unified `Finding` model** (SARIF-compatible):
  `id, project_id, scan_id, engine, rule_id, title, description, severity, cvss, cwe[], owasp[], location {file, line_start, line_end | url, parameter | package, version}, evidence, remediation, fingerprint, status (open / triaged / false_positive / accepted_risk / fixed), first_seen, last_seen, assignee`.
  The `fingerprint` enables dedupe across scans and "new since last scan".
- **PostgreSQL** for users, orgs, projects, scans, findings (relational, constraints, migrations via Alembic). JSONB holds raw engine output.
- **Object storage** for uploads, reports, diagrams instead of the container filesystem.
- **Containers per scan job** (Docker API from a dedicated, locked-down runner, or Kubernetes Jobs later) — removes the docker.sock mount from app services.

### 2.2 Domain model (new names)
`Organization` → `Project` (repo URL / target URL / settings) → `Scan` (engine, status, trigger, timings) → `Finding`.
`User` ↔ `Membership(role: owner | admin | member | viewer)` ↔ `Organization`.
`Target` (verified domain for DAST), `Integration` (Azure DevOps, GitHub, Jira), `AuditEvent`.

---

## 3. Engine-by-engine plan

### 3.1 SAST
| Now | Target |
|---|---|
| LLM picks files, LLM finds bugs | **Deterministic baseline:** Semgrep (multi-language rulesets), Bandit (Python), gitleaks (secrets), optionally CodeQL for supported languages |
| Sequential, one global lock | Parallel per file batch; per-scan concurrency limit |
| No reliable line numbers | Exact locations from tools |
| — | **AI layer on top:** triage (false-positive reduction with code context), plain-language explanation, fix suggestion / patch, vulnerability chaining (keep the existing chain logic idea) |
| — | Scan **all** source files; AI only prioritizes |
| — | Diff/PR mode: scan only changed files on a pull request |

### 3.2 SCA
| Now | Target |
|---|---|
| OWASP dependency-check on one uploaded file; 250 MB DB in repo | **Trivy** or **OSV-Scanner** over all lockfiles in the repo |
| — | **SBOM** generation (CycloneDX / SPDX) stored per scan |
| — | License detection and policy (e.g. block GPL in proprietary projects) |
| — | Reachability hints via AI (is the vulnerable function actually used?) |
| — | Fix version recommendation |

### 3.3 DAST
| Now | Target |
|---|---|
| Bash script chaining ZAP, NucleiFuzzer, CMSeeK, WPScan, webanalyze — unpinned | **Official ZAP container** (baseline + full + API scan with OpenAPI import) and **pinned nuclei** with curated templates |
| Any URL | **Target ownership verification** (DNS TXT record or `/.well-known/jovian-verify` file) before any active scan |
| No auth support | Authenticated scanning (login script / header / cookie) |
| No throttling | Rate limits, scan windows, max duration, scope rules (include/exclude paths) |
| 8 GB image | Separate slim images per tool, pulled per job |
| — | Passive-only "safe mode" for production targets |

### 3.4 Threat Modeling (differentiator — invest here)
| Now | Target |
|---|---|
| Repo → YAML → STRIDE → PlantUML diagram, one shot | Same pipeline, but the **architecture model is editable** in the UI (components, data flows, trust boundaries) |
| Static report | Re-run threats after edits; versioned models |
| Isolated from other engines | **Link threats to real findings** (e.g. "Spoofing on Auth service" ↔ SAST JWT finding ↔ SCA vulnerable `pyjwt`) |
| — | Map threats to mitigations and to OWASP ASVS controls |
| — | Export to Microsoft Threat Modeling Tool / OWASP Threat Dragon format |

### 3.5 AI gateway (shared by all engines)
- One client wrapper for OpenRouter / Azure OpenAI / self-hosted (Ollama/vLLM) — customers can choose where their code goes.
- Concurrency limits per org and per scan (replace global lock), retries with backoff, timeouts.
- Cache by `(prompt_version, model, content_hash)`.
- Token and cost accounting per scan/org; budget limits.
- Structured outputs (JSON schema), prompt versioning, prompt-injection hardening (treat repo content as data, never instructions).
- Evaluation harness (see §8).

---

## 4. Frontend and UX plan

Keep Angular 19 + Tailwind (team knowledge), rebuild the information architecture.

- **Navigation:** Dashboard → Projects → Project (overview · scans · findings · threat model · SBOM · settings) → Finding detail.
- **Unified findings table** across all engines: filter by severity, engine, status, CWE, file; bulk triage; assign; comments.
- **Scan experience:** new-scan wizard per project, live progress (SSE), cancel, retry, scan history and diff ("12 new, 3 fixed").
- **Dashboards:** risk score per project, severity trends, mean time to remediate, top CWEs.
- **Reports:** PDF executive report, technical report, SARIF, CSV, SBOM download.
- **Design system:** consistent components, dark + light themes, accessible contrast (fix invisible heading), empty states, loading skeletons, error toasts.
- **Engineering:** route guards, HTTP-only cookie auth with refresh, OpenAPI-generated typed client, `environment.ts` / `environment.prod.ts` split, feature modules < 300 lines, remove dummy data, unit tests + Playwright e2e.

---

## 5. Platform, security and operations

### 5.1 Identity and access
- Users table with argon2id/bcrypt hashes; email verification; password reset.
- Access token (short) + refresh token (HTTP-only, rotating); server-side session revocation.
- Organizations and RBAC; every query scoped by org (row-level checks in one place, not per route).
- SSO via OIDC (Azure AD / Google) — button already exists; MFA (TOTP).
- API tokens for CI integrations.
- Audit log of security-relevant actions.

### 5.2 Integrations
- **GitHub, GitLab and Azure DevOps**: repo import, PR checks, PR comments with findings, SARIF upload.
- Jira / Azure Boards ticket creation from findings.
- Slack / Teams / email notifications.
- Scheduled scans (nightly / weekly) and webhook-triggered scans.

### 5.3 Operations
- CI pipeline (GitHub Actions): lint, type-check (mypy, `tsc`), tests, image builds, **Trivy scan of our own images**, Semgrep on our own code.
- Pinned versions everywhere (Python lockfile via uv/pip-tools, `npm ci`, image digests, tool versions).
- Production servers: gunicorn/uvicorn workers; nginx serving built frontend; health/readiness endpoints.
- Structured JSON logs, OpenTelemetry traces, Sentry for errors, Prometheus metrics (queue depth, scan duration, LLM cost).
- Secrets in Azure Key Vault (or equivalent); nothing in images or git.
- Environments: dev (compose), staging, prod (compose → Kubernetes/AKS when needed).
- Backups and restore drills for Postgres and object storage.
- Data retention: customer source code deleted after scan by default; configurable retention for reports.

---

## 6. Roadmap and phases

Sizes are relative (S ≈ days, M ≈ 1–2 weeks, L ≈ 3–5 weeks for one developer) and should be re-estimated with the team.

### Phase 0 — Stop the bleeding on the current code (S) — code done 2026-12-15
- [ ] **Rotate all leaked secrets** (JWT secret, OpenRouter, NVD, WPScan) — *owner action, still open*.
- [x] WPScan token removed from `services/dast/Dockerfile` (comes from `services/dast/.env`); NVD key masked in SCA logs.
- [x] `@jwt_required` on every non-auth route; `actor_id` derived from the token, never from the request (C1–C3).
- [x] Ownership checks on all by-id reads/writes via `utils/access.py` (C2).
- [x] SCA and DAST no longer published; browser reaches them through `/api/sca/*` and `/api/dast/*` with auth + ownership. Mongo and Mongo Express bound to `127.0.0.1` (C4, C9). `docker.sock` mount removed from SCA (unused) (C6).
- [x] Flask debugger off (reloader kept for dev); CORS limited to `CORS_ORIGINS` (C7, C8).
- [x] `MAX_UPLOAD_MB`, `MAX_EXTRACTED_MB`, `MAX_ZIP_ENTRIES` limits; invalid ZIPs rejected with 400 (C12).
- [x] Pipeline cleanup deletes only its own workspaces; threat-model runs serialized with `tm_pipeline_lock` until Phase 1 gives each scan its own workspace (A2).
- [x] Frontend: route guard on the signed-in area, logout on 401, authenticated SCA file download.
- [x] Health endpoint `/api/health` + compose healthcheck.

**Done when:** an unauthenticated request to any data endpoint returns 401, user A cannot read user B's data, two scans can run simultaneously without corrupting each other.
**Verified:** 37/37 API security checks (unauthenticated access, two-user isolation, proxy, validation, CORS) passed twice on 2026-12-15; guard and 401 logout verified in the browser.

### Phase 1 — Foundation (L) — foundation built 2026-12-15 (`services/platform`)
- [x] New service `services/platform`: `api/`, `worker/`, `scanners/`, `findings/`, `ai/` in one package and image.
- [x] FastAPI app, PostgreSQL + Alembic migrations (enum CHECK constraints, reversible), domain model (§2.2).
- [x] Auth core: users (argon2id), organizations, roles (viewer < member < admin < owner), HTTP-only cookie
      access + rotating refresh tokens with reuse detection, Bearer support for API clients, audit events.
- [x] Redis + Celery worker, scan lifecycle (`queued → running → succeeded/failed/cancelled`), atomic claim,
      per-scan workspace, cancellation, SSE progress.
- [x] Unified `Finding` model + fingerprinting; new / fixed / reopened tracking; triage survives rescans.
- [x] AI gateway: provider abstraction, cache, concurrency limit, retries, usage recording.
- [x] Demo scanner proving the pipeline end to end.
- [x] CI pipeline (`.github/workflows/ci.yml`, GitHub Actions): platform lint + tests with Postgres/Redis, frontend build,
      legacy compile check. Repository moved to GitHub (private) on 2026-12-15 with secrets stripped from history.
- [ ] **Still open in Phase 1:** ~~confirm GitHub Actions passes~~ (green 2026-12-15); ~~login rate limiting~~ (done in Phase 2);
      email verification and password reset; ~~organization member invites~~ (done in Phase 3); AI budget limits per org.

**Verified 2026-12-15:** 41 tests (auth, tenant isolation, roles, scan lifecycle, rescans, cancellation,
fingerprints, AI gateway) pass; ruff clean; live run through API → Celery → Redis SSE → Postgres succeeded.

### Phase 2 — Engines on the plugin interface (L, one engine at a time)
1. [x] **SCA** with Trivy + SBOM — done 2026-12-15 in `services/platform`:
   - [x] Source input for all engines: git clone (GitHub, GitLab, Azure DevOps, any HTTPS git; branch choice;
         private repos via one-time token) and ZIP upload; HTTPS-only, no private hosts, safe extraction, size limits.
   - [x] Trivy over every lockfile; one finding per CVE/package/manifest with all installed versions; fix versions.
   - [x] CycloneDX SBOM per scan (`GET /scans/{id}/sbom`).
   - [x] EPSS + CISA KEV enrichment (pulled forward from §10.10), cached daily; `?kev=true` filter.
   - [x] Login rate limiting (open Phase 1 item).
   - **Verified live:** 50 CVEs from pinned vulnerable Python deps; upgrading PyYAML marked exactly its 2 CVEs
     fixed; real clone + scan of OWASP NodeGoat (96 findings). 84 tests pass.
   - [ ] Still open: license detection/policy; reachability (§10.1); upload retention/cleanup; move SBOMs to
         object storage; retire the legacy `services/sca` once the frontend uses the platform API.
2. [x] **SAST** — done 2026-12-15 in `services/platform`:
   - [x] OpenGrep engine (LGPL-2.1, fork of Semgrep CE) v2.1.0 + gitleaks v8.30.1, checksum-verified; rules
         vendored from `opengrep-rules` at a pinned commit (no registry calls at scan time).
   - [x] Noise control: security-category rules only; low-confidence matches dropped unless high severity;
         one finding per flagged line listing every rule/CWE; vendored and test folders excluded by default.
   - [x] Stable identity (file + source line) across code moves and rule changes; secrets identified by hash.
   - [x] Secrets via gitleaks: value never stored (redacted preview + SHA-256); duplicates across rules merged.
   - [x] AI triage through the gateway (verdict, explanation, fix), most severe 50 per scan, secrets never sent,
         code fenced as untrusted data, strict output schema; advisory only. `?ai_verdict=` filter.
   - **Verified live:** NodeGoat 19 findings in 14 s (incl. its eval injection and a committed private key);
     DVPWA found its SQL injection and MD5 password hashing; rescan stable (0 new / 0 fixed). 100 tests pass.
   - [x] Live AI triage (2026-12-17, Gemini `gemini-3.5-flash-lite` on a free AI Studio key): NodeGoat, 10 most
         severe issues reviewed at ~1 s each; flagged the bcrypt-hash and hand-written-CSRF-token hits as false
         positives with sound reasons, confirmed the `eval(req.body)` code injection.
   - [ ] Still open: precision/recall benchmark (§8.2); PR/diff mode; **rules licence before commercial launch** (see §8.2).
3. [x] **DAST** — done 2026-12-15 in `services/platform`:
   - [x] Domain ownership verification per organization (DNS TXT covers subdomains, HTTP file exact host,
         90-day validity); targets re-checked at run time; no IPs / private hosts; lab exception for dev only.
   - [x] ZAP 2.17.1 (official image, digest-pinned, internal API with key) + nuclei 3.11.1 with templates
         v10.5.4 (checksum-verified; no auto-update at scan time). Apache-2.0 / MIT: fine commercially.
   - [x] Safe `passive` default; `active` needs an org admin; never DoS/fuzz/brute-force/default-login/interactsh.
   - [x] Scope to the target origin, path exclusions, time cap, nuclei rate limit; headless-browser crawl default.
   - [x] Authenticated scans via one-time `auth_headers` (never stored; removed from ZAP after the scan).
   - [x] Findings: ZAP passive rules grouped per site (e.g. one CSP finding for 79 pages); page/parameter
         findings for injection rules; nuclei tech detections kept as inventory, not findings; EPSS/KEV for CVEs.
   - **Verified live** against OWASP Juice Shop (lab): unverified real domain refused; passive scan with browser
     crawl: 160 URLs, 361 raw ZAP alerts -> 9 findings; active scan with browser crawl (19 min) found Juice Shop's
     SQL injection in `/rest/products/search?q=` plus an exposed Prometheus `/metrics` endpoint; without the
     browser crawl the active phase found nothing (why it is now on by default). An earlier active run crashed
     Juice Shop (Node heap OOM) — a real reminder why active mode is opt-in and admin-only. 129 tests pass.
   - [ ] Still open: one ZAP for all scans (scans take turns) -> per-scan ZAP containers when load requires;
         OpenAPI/GraphQL import for API scanning; login-script authentication; scan scheduling windows.
4. [x] **Threat Modeling** — done 2026-12-15 in `services/platform` (live run pending an AI key):
   - [x] Deterministic file selection within a budget; secret files never sent; keys/tokens/passwords masked.
   - [x] Validated architecture model (components, data flows with auth/encryption, trust boundaries); large
         repos read in batches and merged; one automatic repair of invalid output; previous ids reused.
   - [x] Versioned, editable models (`GET`/`PUT /projects/{id}/threat-model`); re-run threats on any version.
   - [x] STRIDE threats from a fixed 28-type catalogue with CWEs; invalid/duplicate threats dropped; risk from
         likelihood x impact; stable identity so rescans show new/fixed.
   - [x] Mermaid data-flow diagram (replaces PlantUML PNGs and the 85 MB icon set).
   - [x] Live run (2026-12-17, Gemini): NodeGoat in ~16 s of AI time, 10 threats matching its known flaws
         (NoSQL injection, missing admin access control, mass assignment, insecure cookies, stored XSS, IDOR).
   - [ ] Still open: link threats to SAST/SCA/DAST findings (§10.1); design-time
         modeling from docs (§10.2); retire legacy `core-api` threat modeling once the frontend moves.

**Done when:** each engine passes its evaluation benchmark (§8.2) and writes unified findings.

### Phase 3 — New frontend (L) — first version built 2026-12-15 (`frontend/src/app/platform`, served at `/app`)
- [x] Same-origin `/api/v1` (dev proxy / nginx), HTTP-only cookie auth with one shared refresh on 401, route guard.
- [x] Typed API client generated from the platform's OpenAPI spec (`npm run gen:api`).
- [x] Projects → project (overview · scans · findings · threat model · settings); Domains page.
- [x] Scan wizard for all engines (repo / branch / private token, ZIP upload, DAST mode + limits + login header,
      threat model from code or from a model version); live progress over SSE; cancel; SBOM download.
- [x] Unified findings table with filters (severity, status, scanner, search, KEV, AI verdict) and a detail
      drawer with triage (reason required for false positive / accepted risk).
- [x] Threat model: Mermaid diagram (lazy-loaded), versions, JSON editor, re-run threats on a version.
- [x] Light/dark theme; Node 22 dev image; removed the Tailwind 2 CDN stylesheet (overrode the app's styles and
      was a third-party runtime dependency).
- **Verified in the browser:** register → project → SCA + SAST scans with live progress (96 + 19 issues) →
  filter → triage (validation + save) → domain add/verify (clear failure message) → threat-model diagram → light/dark.
  Production build 800 kB initial (budget 1 MB). Platform tests 148 pass.
- [x] Reports export (2026-12-15): findings CSV (formula-injection safe) and SARIF 2.1.0 (one run per engine,
      `security-severity`, stable fingerprints) honouring the current filters; PDF report (WeasyPrint, no network
      or file access while rendering) plus a printable HTML view; every export is audited.
- [x] Team management (2026-12-15): members list, role changes (only owners grant owner; last owner protected),
      remove / leave; single-use invite links (hash stored, 7-day expiry, email must match, revocable).
- [x] Trend chart (2026-12-15): open issues per week by severity on the project overview (validated one-hue
      ramp, light and dark; hover details; table view).
- [x] Playwright browser tests in CI (2026-12-15): sign-in, project → demo scan → triage → export, invite accept,
      domain verification instructions (`frontend/e2e`, CI job `e2e`). They caught a real bug: a signed-out visit
      lost the page being opened (`next=/`), which also broke invite links.
- [ ] Still open: frontend unit tests; send invite emails (today the admin copies the link); retire the old UI
      and `core-api` once teams have moved (team decision).

### VAPT accuracy track — next focus (2026-12-17, see [`vapt-review.md`](vapt-review.md))
Verdict: the vulnerability-assessment half is sound; the penetration-testing half (proof, logic flaws) and
accuracy measurement are missing. In order:
- [x] 1. Accuracy benchmark (2026-12-17): `python -m jovian.benchmark` with 6 suites (OWASP Benchmark x2,
      NodeGoat SAST + AI triage, SCA fixture, NodeGoat threat model, Juice Shop DAST lab); baseline in
      `benchmarks/baseline.json`; nightly CI job fails on a >2-point drop. First results and what they mean:
      `vapt-review.md` §5 (OWASP score 32.6%, 49.8% without the noise filter; NodeGoat recall 45%;
      AI triage dismissed 0 real issues). Still to add: WebGoat/DVPWA/Juice Shop SAST suites, DAST active suite.
  - [x] 1a. Quick wins found by the benchmark (2026-12-17): evidence-based low-confidence rule allowlist
        (OWASP score 32.6% -> 50.8%); 6 own JS rules with `opengrep test` files (NodeGoat recall 45% -> 77%);
        nuclei runs first with up to 40% of the time and is stopped gracefully (Juice Shop DAST 2 -> 3 of 5,
        finds `/metrics`); XSS/CSRF/open-redirect/password-storage threat types (threats
        10 -> 12 of 15); AI-dismissed findings hidden by default; credential findings masked and kept from AI;
        AI rate-limit waits. Details: `vapt-review.md` §5.
- [x] 2. Correlation (2026-12-18): one "fix these first" list (`jovian/findings/priority.py`,
      `GET /projects/{id}/priorities`, "Fix first" tab, top 5 on the overview, top 15 in the PDF/HTML report).
      Score 0-100 with one-line reasons:
      - severity, KEV, EPSS, fix available
      - direct or indirect dependency (Trivy `--list-all-pkgs`)
      - taint-tracked, rule confidence, AI verdict, test/vendored code
      - another engine confirming it
      Merged into issues:
      - all CVEs in a package -> one upgrade, with the version that fixes them all
      - same code rule in one file
      - same website check across URLs
      - code finding plus website finding of the same kind on a matching route
      - dependency CVE plus nuclei detecting it
      Threats are backed by code or website evidence of the same kind, and marked down when nothing backs them.
  - [ ] 2a. Still open:
    - reachability (step 4)
    - asset criticality per project
    - CVSS 4.0 vectors
    - a sort-by-priority option in the findings list
    - stronger code-to-route matching (route definitions instead of file names)
- [x] 3. DAST proof (2026-12-21): the website scan now shows its work.
      - **Proof of exploit:** when ZAP's active scanner confirms an issue (an attack payload did something),
        the confirming request and response are captured and attached as evidence; the finding is marked
        **proved**. Active-rule findings without a captured exchange are marked **unconfirmed**.
        Credentials and cookies are stripped from the captured request/response and Set-Cookie
        (`jovian/dast/proof.py`), before anything is written to the database.
      - **API scanning:** an OpenAPI/Swagger URL or a GraphQL endpoint is imported into ZAP so endpoints
        the crawler can't see get tested. The definition URL must be on the same verified host as the
        target. Verified against our own OpenAPI: ZAP learned 49 endpoints from the spec.
      - **Login check:** with a login header and a "logged-in" text/regex, the scan fetches the target with
        the header and records whether the session is actually valid (`authenticated_session_verified`).
      - **Ranking:** a proved finding ranks above an unconfirmed one (step 2).
      - **UI:** proof panel and "Proved"/"Unconfirmed" badges on findings; advanced scan options (API
        definitions, login check).
  - [ ] 3a. Still open:
    - A dedicated ZAP container per scan (today one ZAP is shared under a Redis lock, with a fresh session
      per scan). This is an infra change (dynamic container orchestration), deferred.
    - Form/OAuth login *flows* (filling a login form, token refresh): today we take a login header or
      verify a header-based session. ZAP's `authhelper`/`sequence` add-ons are installed for this later.
    - A safe confirming re-check for nuclei-detected and passive injection findings.
- [x] 4. SCA says what matters (2026-12-21). New package `jovian/sca/`.
      - **Malicious packages:** every package in the tree is checked against OSV; any with a `MAL-`
        advisory becomes a critical "Malicious package" finding (`sca/osv.py`). These are top of the
        "fix first" list. Trivy's CVE database doesn't carry `MAL-`.
      - **Reachability (import-level):** is the vulnerable package actually imported by your code?
        (`sca/reachability.py`). npm/JS/TS is confident (import name == package name), so a miss is
        "not imported" and ranks lower; Python confirms a hit but stays "unknown" on a miss (import name
        differs). `extra["reachable"]` = imported / not_imported / unknown.
      - **Licence policy:** a per-project policy (`projects.license_policy`) — denied categories
        (copyleft preset) and/or SPDX ids. Trivy's licence scanner runs when a policy is set, and each
        breaking dependency becomes a finding (`sca/licenses.py`).
      - **SBOM re-check:** `GET /projects/{id}/sca/recheck` re-queries OSV against the last scan's SBOM to
        surface new CVEs and newly-malicious packages without re-cloning (`sca/recheck.py`). On the
        settings tab.
      - **UI:** Malicious / Unused badges and reachability, malicious and licence details on findings; a
        licence-policy editor and a "Re-check now" button in settings.
  - [ ] 4a. Still open:
    - **Function-level reachability** and **govulncheck for Go** (needs the Go toolchain in the image).
    - **Container-image scanning** (`trivy image`): registry auth and image pulls are the real work.
    - A **scheduled** background re-check that alerts automatically (today it's on-demand).
    - Python import-name → package-name mapping, to make Python reachability confident too.
- [x] 5. Logic-flaw review (2026-12-21). New engine `logic` (`jovian/logic_review/`), needs the AI key.
      - An AI reads the routes, controllers, auth middleware and data models and reasons about **intent**:
        object-level authorization (IDOR), function-level authorization, mass assignment, CSRF, open
        redirects, broken auth / password reset / sessions, privilege escalation, missing rate limits,
        sensitive data in responses, business-logic bypasses. It is told NOT to report injection/XSS/crypto
        (other engines' job).
      - **Guided by the threat model:** the latest model's access-control / CSRF / redirect / mass-assignment
        threats are passed as hints to confirm or rule out — so the CSRF and open-redirect the threat model
        couldn't see in step 1 get found from the code here.
      - Every finding is **suspected** (`extra["suspected"]`, confidence): a lead to confirm, ranked just
        below a scanner hit, since the pass reasons rather than matches. Output is validated against a fixed
        catalogue; off-catalogue types and invented file paths are dropped. Code is untrusted data, fenced,
        with secrets redacted before the model sees it.
      - **UI:** a "Logic review" scan type, a Suspected badge, and a review panel on the finding.
  - [ ] 5a. Still open:
    - Confirm a suspected flaw automatically (e.g. drive the DAST proof flow against the route).
    - Link each logic finding to the threat it confirms, and back to the threat-model element.
    - Function-level data-flow to cut false positives on large codebases.
- [ ] 6. Threat-model loop: threats linked to findings; ASVS requirements and test cases; fact-checks vs SBOM/DAST.
- [ ] 7. VAPT-style report (scope, method, standards, evidence, reproduction, retest) and a retest button.
- [ ] Later: AI-assisted pentest agent (strict scope, validated exploits, human sign-off).

### Phase 4 — Product features (M each)
- [ ] Azure DevOps / GitHub PR integration, scheduled scans, notifications.
- [ ] Jira / Azure Boards, SSO, MFA, audit log.
- [ ] Executive reports, compliance mappings, trends.
- [ ] Multi-tenant hardening, billing/usage limits (if SaaS).

### Phase 5 — Differentiation (L)
- [ ] Cross-engine correlation and risk prioritization (§10.1).
- [ ] Threat modeling as flagship: design-time models, requirements/test generation, drift detection (§10.2).
- [ ] AI security assistant (§10.5).

### Phase 6 — Enterprise readiness (driven by first enterprise customer)
- [ ] Items in §10.6.

---

## 7. Decisions needed

| Decision | Options | Recommendation |
|---|---|---|
| Database | PostgreSQL vs stay on MongoDB | **Decided 2026-12-15: PostgreSQL** |
| Frontend framework | Keep Angular vs switch (React/Next) | **Keep Angular 19** — team knowledge, existing components |
| Backend framework | FastAPI vs keep Flask | **Chosen in Phase 1: FastAPI** |
| Queue | Celery vs arq vs RQ | **Chosen in Phase 1: Celery + Redis** |
| Deployment model | SaaS multi-tenant vs on-prem / single-tenant | Decide early — affects auth, data isolation, LLM choice |
| LLM provider | OpenRouter vs Azure OpenAI vs self-hosted | Abstract it; default **Azure OpenAI** for enterprise data terms, self-hosted option for on-prem |
| SAST baseline | Semgrep OSS vs CodeQL | **Semgrep** first (broad languages, simple); CodeQL optional |
| SCA engine | Trivy vs OSV-Scanner vs keep dependency-check | **Trivy** (SCA + SBOM + licenses + container scanning) |

---

## 8. Gap review: is this plan enough?

Second pass over the plan above, looking for things a product needs that are not covered yet.

### 8.1 Gaps found in the earlier (verbal) plan — now added above
- SAST coverage limited to LLM-selected files (A4) — added.
- Git provider limits: no Azure DevOps, only main/master (A9) — added.
- Flask debug, open CORS, unauthenticated Mongo (C7–C9) — added.
- Upload / zip limits (C12) — added.
- Prompt injection from scanned code — added to AI gateway.

### 8.2 Still missing — needed before calling it "product level"
| Area | What's needed | Why |
|---|---|---|
| **Accuracy measurement** | Benchmark suite: OWASP Benchmark, Juice Shop, WebGoat, DVWA, known-vulnerable dependency manifests. Track precision/recall per engine per release. Prompt regression tests. | Without numbers we can't claim the AI adds value or catch regressions when prompts/models change |
| **Data privacy for customer code** | Clear policy on what is sent to which LLM, DPA with provider, opt-out / self-hosted model option, code deleted after scan | Enterprise buyers will ask first |
| **Legal authorization for DAST** | Domain verification + terms the user accepts + audit trail of who scanned what | Scanning without permission is illegal in many jurisdictions |
| **Third-party tool licensing** | Review licenses before commercial distribution: CMSeeK (GPL-3.0), WPScan (API terms restrict commercial use), NucleiFuzzer, nuclei templates (MIT), ZAP (Apache-2.0). **SAST rules:** Semgrep Registry rules are internal-use only; `opengrep-rules` (used now) are LGPL-2.1 + Commons Clause, which forbids selling a product whose value derives substantially from them. Before selling Jovian: write our own rules, use permissively licensed sets, or license commercially. The OpenGrep engine itself (LGPL-2.1) is fine. | GPL / commercial-use terms can block shipping |
| **Finding lifecycle** | Baselines, suppression with justification and expiry, SLA by severity, re-open on regression | Teams need to manage findings over time, not just see them |
| **Compliance mapping** | Map findings to OWASP Top 10, ASVS, CWE Top 25, PCI DSS, ISO 27001 controls | Reports for auditors and management |
| **Usage limits and cost control** | Per-org scan quotas, LLM spend caps, max repo size, max scan duration | Protects margin and stability |
| **Multi-tenant isolation tests** | Automated tests proving org A can't access org B (API and storage) | Most damaging bug class for a security SaaS |
| **Disaster recovery** | Backups, restore tested, RPO/RTO defined | Basic operational maturity |
| **User documentation** | Getting started, per-engine docs, API docs, CI integration guides | Adoption |
| **Telemetry and feedback** | "Was this finding useful / false positive?" feedback feeding AI triage evaluation | Improves accuracy loop |
| **Accessibility** | WCAG 2.1 AA for the UI | Enterprise procurement requirement |

### 8.3 Optional / later
- Container image scanning (Trivy already supports it — cheap add-on).
- IaC scanning (Terraform, Kubernetes manifests, Dockerfiles) via Trivy/Checkov.
- Secrets scanning in git history (gitleaks full history mode).
- API security testing from OpenAPI specs (ZAP API scan).
- AI auto-fix pull requests.
- IDE plugin (VS Code) for pre-commit SAST.

### 8.4 Verdict
The phased plan (§6) is **enough to reach a solid, secure MVP** if Phase 0 is done first. To be **product-level** it also needs the items in §8.2 — the most important being **accuracy measurement**, **customer-code privacy**, **DAST authorization**, and **tool licensing review**. These should be scheduled into Phases 1–2, not left for later. §9 rates the resulting product level and §10 lists what goes beyond it.

---

## 9. Where the product lands after this plan

### 9.1 Maturity ladder
| Level | What it means | Jovian |
|---|---|---|
| 1. Proof of concept | Works in a demo, one user at a time, not safe to expose | **Today** |
| 2. Secure prototype | Safe for internal pilots; no obvious holes | After **Phase 0** |
| 3. MVP | Real users, concurrent scans, unified findings, deterministic scanners + AI on top, new UI | After **Phases 1–3** |
| 4. Commercial v1 (SMB / mid-market) | Integrations, reports, finding lifecycle, accuracy measured, privacy and licensing clean, docs | After **Phase 4 + §8.2** |
| 5. Enterprise-ready | Our own SOC 2 / ISO 27001, SCIM, HA with SLA, on-prem / air-gapped packaging, data residency, scale-tested, support organization | **Not covered** — see §10.6 |
| 6. Category leader | Unique intelligence and correlation competitors can't easily copy, ecosystem | **Not covered** — see §10.1–10.3 |

**Completing this plan gets Jovian to Level 4:** a credible, sellable unified AppSec platform for small and mid-size teams.

### 9.2 Honest positioning at Level 4
- **Parity, not advantage, on raw scanning.** Semgrep, Trivy, ZAP and nuclei are open source and used by many competing products. Running them well is table stakes, not a reason to buy.
- **Real differentiators:** AI threat modeling, AI triage that cuts false positives, and having all four views of one application in one place.
- **Weak spots versus established vendors:** depth of language/framework rules, curated vulnerability intelligence, proven scale, enterprise compliance, sales and support maturity.
- **Conclusion:** the plan builds a solid product; **winning** requires turning "four scanners in one UI" into "one answer about application risk" (§10.1–10.2).

### 9.3 Measurable targets for Level 4
| Metric | Target |
|---|---|
| Time from sign-up to first finding | < 10 minutes |
| SAST + SCA scan time, 100k-LOC repo (p95) | < 10 minutes |
| False-positive rate after AI triage (on benchmark suite) | < 20% |
| Findings with exact location and fix guidance | > 95% |
| API availability | ≥ 99.5% |
| Cross-tenant access defects | 0 (enforced by automated tests) |

---

## 10. Improvements beyond this plan

### 10.1 Make "four in one" pay off — correlation and prioritization (highest value)
- **One risk-ranked list per project** combining severity (CVSS), exploit likelihood (FIRST **EPSS**), known exploitation (**CISA KEV**), reachability (is the vulnerable code/package actually used), exposure (is the endpoint internet-facing, confirmed by DAST) and asset criticality. Output: "fix these 10 first, here's why".
- **SAST ↔ DAST confirmation:** SAST reports SQL injection on `/api/users`; DAST targets that endpoint; confirmed findings are marked **verified exploitable**.
- **SCA ↔ SAST reachability:** only flag a vulnerable library function as urgent if the code calls it.
- **Project risk score** with a plain explanation and trend.

### 10.2 Threat modeling as the flagship
- **Design-time threat modeling** from architecture docs, diagrams or user stories — before code exists (today it needs a repo, which is late in the lifecycle).
- More methodologies: LINDDUN (privacy), PASTA, attack trees, and **OWASP Top 10 for LLM applications** for AI features.
- Generate **security requirements and test cases** from threats, push them to Azure Boards / Jira, and verify them with later scans — a closed loop from design to proof.
- **Architecture drift detection:** alert when the code diverges from the approved threat model (new external call, new data store, removed auth).

### 10.3 Continuous security, not one-off scans
- **Continuous SBOM monitoring:** when a new CVE is published, alert affected projects immediately without rescanning.
- **Incremental scans** (only changed files / dependencies) for fast PR feedback.
- **Policy as code / quality gates:** e.g. "block merge on new critical", "no GPL in this project", per org and per project.

### 10.4 Developer experience
- **CLI** (`jovian scan`) for any CI system and local use; pre-commit hook.
- **Auto-fix pull requests** (promoted from §8.3) and grouped dependency upgrade PRs.
- Findings written for developers: exact code, fix diff, why it matters, how to test the fix.
- IDE plugin after the CLI.

### 10.5 AI security assistant
- Ask questions over a project's findings and threat model ("Are we exposed to the new OpenSSL issue?", "What changed in risk since last release?").
- Natural-language security review summary on each PR.
- Guardrails: answers cite findings and code locations; no unsupported claims.

### 10.6 Enterprise readiness (to reach Level 5)
- SOC 2 Type II / ISO 27001 for Jovian as a company and service.
- SCIM user provisioning, fine-grained roles, customer-managed encryption keys.
- High-availability deployment with an SLA; region choice for data residency.
- On-prem / air-gapped package: Helm chart, offline vulnerability databases, local LLM.
- Independent penetration test of Jovian itself; bug bounty program.

### 10.7 Business and product operations
- Pricing tiers and usage metering (scans, LOC, LLM usage).
- Self-serve onboarding and trial with a sample vulnerable project.
- Product analytics (activation, retention, feature use).
- Documentation site, release notes, versioned API, status page, support process.

### 10.8 Coverage expansion (only after the core is excellent)
Container images, IaC (Terraform, Kubernetes), cloud posture (CSPM), API discovery, mobile apps (MobSF), external attack-surface discovery. Each is effectively its own product; adding them early dilutes quality.

### 10.9 Risks to manage
| Risk | Mitigation |
|---|---|
| Scope too large for team size | Make two engines excellent before four are average; sequence strictly |
| Low moat (open-source engines) | Invest in §10.1 and §10.2 early |
| LLM cost and model changes | AI gateway budgets + evaluation harness gating every prompt/model change |
| Legal exposure (DAST, licenses, customer code) | Target verification, license review, privacy policy before first external customer |
| Rebuild stalls while the old app needs features | Strangler approach; freeze new features on the old code after Phase 0 |

### 10.10 Suggested additions to the roadmap
| Item | Pull into |
|---|---|
| EPSS + CISA KEV enrichment of SCA findings (cheap, high value) | Phase 2 |
| Quality gates and CLI | Phase 4 |
| Continuous SBOM monitoring | Phase 4 |
| SAST ↔ DAST confirmation, SCA reachability, project risk score | **Phase 5 — Differentiation** |
| Design-time threat modeling, requirements/test generation, drift detection | Phase 5 |
| AI assistant | Phase 5 |
| Enterprise readiness (§10.6) | Phase 6, driven by first enterprise customer |
