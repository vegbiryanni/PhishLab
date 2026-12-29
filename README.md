# PhishLab

PhishLab is an email threat-intelligence, phishing-detection and investigation platform. Analysts upload a suspicious email (`.eml`), PhishLab parses it **statically**, explains every risk contribution, extracts indicators of compromise (IOCs), correlates related emails into potential campaigns, optionally enriches indicators through allowlisted threat-intelligence providers, and produces PDF/JSON/CSV/STIX 2.1 reports.

## Contents

- [Windows localhost](#windows-localhost)
- [Highlights](#highlights)
- [Architecture](#architecture)
- [Technology stack](#technology-stack)
- [Repository layout](#repository-layout)
- [Quick start with Docker Compose](#quick-start-with-docker-compose)
- [Local development](#local-development)
- [Environment variables](#environment-variables)
- [Analysis model](#analysis-model)
- [Threat intelligence](#threat-intelligence)
- [Administration CLI](#administration-cli)
- [Tests, linting and security checks](#tests-linting-and-security-checks)
- [CI/CD](#cicd)
- [Security highlights](#security-highlights)
- [Validation status](#validation-status)
- [Documentation](#documentation)

## Highlights

| Area | What it does |
| --- | --- |
| Security Overview | Dashboard with risk trends, severity mix, top indicators/domains, campaign and workload summaries, all computed from stored analyses. |
| Email Analysis | Upload `.eml` files (multipart) for static analysis; duplicate files are rejected by default unless re-submission is requested. |
| Investigations | Searchable/filterable queue with eleven detail tabs: Overview, Email Details, Authentication, URL Intelligence, Domain Intelligence, Attachments, Content Analysis, IOCs, Timeline, Analyst Notes and Reports. |
| Risk engine | Explainable, weighted rule model with per-rule confidence, category caps, de-duplication, a confidence floor, proportional scaling at the score cap and configurable weights. |
| Threat Intelligence | Keyless providers (URLhaus, DNS, RDAP) plus keyed providers (VirusTotal, AbuseIPDB) configured through environment variables only. Lookups require explicit consent and use DB-backed caching. |
| IOC Explorer | Searchable indicator inventory with risk levels, enrichment state, occurrence counts and per-indicator drill-down. |
| Campaign Intelligence | Conservative correlation of investigations that share technical artifacts; graph view rendered with React Flow. |
| Reports | One-click generation of PDF, JSON, IOC CSV and STIX 2.1 bundles, stored outside the web root and downloaded through the authenticated API. |
| Audit & Access | Admin-only audit log, user/role management (admin, analyst, viewer), runtime settings and data-retention controls; authorisation is enforced on the server. |
| Global Search | Cross-entity search over investigations, indicators, campaigns, reports and notes; message bodies are never searched or stored in full. |

## Screenshots

Captured on 2026-12-25 with Playwright Chromium against the Docker Compose stack (PostgreSQL 16, Redis 7, Celery worker, API, nginx) seeded with the 21 synthetic samples. The login screen, dashboard, investigations queue, an investigation detail page and the email-analysis upload page are stored in `docs/screenshots/`.

| Security overview | Investigation detail |
| --- | --- |
| ![Security overview dashboard](docs/screenshots/dashboard.png) | ![Investigation detail](docs/screenshots/investigation-detail.png) |
| **Investigations queue** | **Email analysis upload** |
| ![Investigations queue](docs/screenshots/investigations.png) | ![Email analysis upload](docs/screenshots/email-analysis.png) |

## Architecture

```text
Browser (React 19 SPA)
   │  same-origin requests, HttpOnly session cookie + CSRF double-submit header
   ▼
nginx reverse proxy  ──►  FastAPI (/api/v1, Python 3.12)
   (serves SPA build)          │
                               ├── PostgreSQL 16 (system of record)
                               ├── Redis 7 ──► Celery worker (queued analysis, correlation tasks)
                               └── artifact volume  /var/lib/phishlab/{artifacts,reports,secret_key}
```

- The browser never talks to PostgreSQL, Redis or the artifact volume directly.
- Uploaded raw messages are stored as deduplicated, SHA-256-named files outside the web root; the API never serves the original message.
- All analysis is static and deterministic. Attachments are inspected by metadata, file signature and archive/macro/HTML indicators only: nothing is executed, extracted recursively, rendered or downloaded.
- API access requires a JWT session cookie. Unsafe methods additionally require a CSRF token that must match the double-submit cookie **and** the signed session claim.
- See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the component and data-flow details.

## Technology stack

| Layer | Technology |
| --- | --- |
| Backend | Python 3.12, FastAPI 0.168, Pydantic v2, SQLAlchemy 2, Alembic, psycopg 3, PyJWT, pwdlib (Argon2), httpx, dnspython, tldextract |
| Async tasks | Celery 5 with Redis; eager execution is available for development and tests |
| Frontend | React 19, TypeScript 5.9, Vite 7, Tailwind CSS 3.4, Radix UI primitives, TanStack Query 5, TanStack Table 8, React Router 7, Recharts, Lucide icons, `@xyflow/react` 13 |
| Frontend tests | Vitest 4, Testing Library, jsdom; Playwright is configured for optional end-to-end smoke journeys |
| Data stores | PostgreSQL 16 (production/Compose), SQLite (tests and default local development) |
| Packaging | Docker multi-stage images, Docker Compose (PostgreSQL, Redis, API, Celery worker, nginx) |
| Reports | In-tree PDF renderer (no third-party PDF runtime dependency), JSON, CSV, STIX 2.1 |
| CI | Jenkinsfile with linting, security scans, unit/integration tests, migration round-trip, frontend build and Docker Compose smoke tests |

## Repository layout

```text
.
├── backend/
│   ├── app/
│   │   ├── api/v1/endpoints/     # FastAPI routers (67 endpoints)
│   │   ├── core/                 # settings, database, security, middleware, rate limiting, errors
│   │   ├── integrations/         # threat-intelligence adapters and allowlisted HTTP client
│   │   ├── models/               # SQLAlchemy 2 models
│   │   ├── schemas/              # Pydantic request/response models
│   │   └── services/
│   │       ├── analysis/         # parser + analyzers + risk engine + IOC extractor
│   │       ├── intelligence_service.py, campaigns.py, reporting.py, pdf_render.py, ...
│   ├── migrations/               # Alembic environment and revisions
│   ├── tests/                    # pytest suite (75 tests)
│   ├── alembic.ini, pyproject.toml, requirements.txt, requirements-dev.txt
│   └── Dockerfile, docker-entrypoint.sh, .dockerignore
├── frontend/
│   ├── src/                      # pages, components, API client, formatting helpers, tests
│   ├── e2e/                      # Playwright smoke journeys (optional, not run in CI by default)
│   ├── nginx.conf, Dockerfile, .dockerignore, playwright.config.ts
│   └── package.json, package-lock.json, vite.config.ts, ...
├── samples/                      # 21 synthetic .eml files, manifest.json, generator script
├── docs/                         # architecture, API, security, deployment, contributing
├── docker-compose.yml
├── .env.example
├── Jenkinsfile
├── .gitignore / .gitattributes
└── README.md
```

## Quick start with Docker Compose

Prerequisites: Docker Engine with the Compose v2 plugin (`docker compose version`), `openssl` and `curl`. No host Python or Node installation is required.

1. Create the environment file and set strong, unique values:

   ```bash
   cp .env.example .env
   # Generate values and paste them into .env
   openssl rand -base64 48     # SECRET_KEY
   openssl rand -hex 24        # POSTGRES_PASSWORD (URL-safe characters)
   ```

   `POSTGRES_PASSWORD` and `SECRET_KEY` are mandatory; Compose refuses to start without them. Never commit `.env`.

2. Build and start the stack:

   ```bash
   docker compose up -d --build
   docker compose ps          # wait until backend and worker are healthy
   ```

3. Open <http://localhost:8080>. The entrypoint of the `backend` container applies Alembic migrations and bootstraps the first administrator when the `users` table is empty (`BOOTSTRAP_ADMIN_ENABLED=true`, username `admin` by default).

4. If `BOOTSTRAP_ADMIN_PASSWORD` was left empty, a strong password was generated and written once to the persistent data volume, readable only by the container user (uid 10001). It is never written to logs:

   ```bash
   docker compose exec backend cat /var/lib/phishlab/bootstrap_admin_password.txt
   ```

   Sign in with username `admin` and that password, then change it from **Profile**. After retrieving the file you may remove it:

   ```bash
   docker compose exec backend rm -f /var/lib/phishlab/bootstrap_admin_password.txt
   ```

   Setting `BOOTSTRAP_ADMIN_PASSWORD` explicitly in `.env` avoids the file; the value must satisfy the password policy and the password is not generated in that case.

5. Load the synthetic sample corpus (optional). The backend image does not bundle `samples/`, so copy it into the running container and call the CLI, or simply upload files through the **Email Analysis** page:

   ```bash
   docker compose cp samples backend:/samples
   docker compose exec backend python -m app.cli seed-demo --samples-dir /samples
   ```

6. Useful operations:

   ```bash
   docker compose logs -f backend worker
   docker compose down          # stop, keep data volumes
   docker compose down -v       # stop and delete PostgreSQL/Redis/artifact data
   ```

`frontend` listens on `${FRONTEND_BIND:-127.0.0.1}:${FRONTEND_PORT:-8080}` and proxies `/api/` to the API container. The API is also published on `127.0.0.1:${BACKEND_PORT:-8000}` for local debugging only.

## Windows localhost

For an existing installation, open PowerShell in the project folder and run:

```powershell
.\start-local.cmd
```

Open **http://localhost:8765** after startup. Leave the terminal open and use **Ctrl+C** to stop. If Windows asks whether to terminate the batch job, enter `Y`. After frontend changes, use `.\start-local.cmd --rebuild` instead. The launcher builds on first use, then reuses `backend/var/local-ui`. Use your existing local account. The separate sample preview on port 8080 has its own accounts.

This launcher binds to IPv4 loopback, uses `backend/phishlab.db` and `backend/var/`, and runs tasks in the API process. It needs no Docker, Redis or second terminal. Restarting invalidates local sessions. Keep using the same hostname for sign-in and all subsequent requests. Local HTTP is intended for a single trusted machine. For HTTPS and separate workers use the deployment guide.

### First setup on a new machine only

Install Python 3.12 and Node.js 24 with npm. In the repository root run:

```powershell
py -3.12 -m venv backend\.venv
.\backend\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
npm.cmd --prefix frontend ci
```

For a **new empty installation only**, ensure no environment or `.env` overrides point to another database. Initialize it once:

```powershell
cd backend
.\.venv\Scripts\python.exe -m app.cli init-db
cd ..
.\start-local.cmd
```

Use the first administrator credential from `backend\var\bootstrap_admin_password.txt` privately, then change it in Profile and remove the bootstrap file. Existing installations should skip initialization. The launcher never resets passwords.

## Local development

Prerequisites: Python 3.12, Node.js 24 (npm), and optionally PostgreSQL and Redis. SQLite and eager Celery tasks are sufficient to run the complete API locally.

### Backend

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt

# Default development database: SQLite file ./phishlab.db
# Default secrets: an ephemeral in-memory signing key; the first admin password is
# written to ./var/bootstrap_admin_password.txt.
.\.venv\Scripts\python.exe -m app.cli init-db

# Synchronous analysis (no Redis/Celery required)
$env:TASK_ALWAYS_EAGER = "true"
.\.venv\Scripts\python.exe -m uvicorn app.main:app --reload --port 8000
```

- API root: <http://localhost:8000/> · Interactive docs (development only): <http://localhost:8000/docs> · Health: <http://localhost:8000/api/v1/system/health>.
- On first start, sign in with `admin` (or `BOOTSTRAP_ADMIN_USERNAME`) and the password from `backend/var/bootstrap_admin_password.txt`.
- To use PostgreSQL, set `DATABASE_URL=postgresql+psycopg://user:password@localhost:5432/phishlab` and re-run `python -m app.cli init-db`.
- For asynchronous analysis, leave `TASK_ALWAYS_EAGER` unset, start Redis, and run a worker in another terminal:

  ```powershell
  .\.venv\Scripts\python.exe -m celery -A app.celery_app.celery_app worker --loglevel=INFO
  ```

- Load the 21 synthetic samples (uploads, analyses and campaign correlation):

  ```powershell
  .\.venv\Scripts\python.exe -m app.cli seed-demo --samples-dir ..\samples
  ```

### Frontend

```powershell
cd frontend
npm ci
npm run dev
```

Open <http://localhost:5173>. Vite proxies `/api` to `http://localhost:8000`, so run the backend on port 8000 concurrently. The development server runs over HTTP; production HTTPS requires `COOKIE_SECURE=true`.

## Environment variables

Configuration is read from process environment variables and, for local runs, from `.env` (current directory or `../.env`). Secrets are **never** accepted through the settings API.

| Variable | Default | Purpose |
| --- | --- | --- |
| `APP_ENV` | `development` | `production` disables API docs unless `DOCS_ENABLED=true` and is required for HSTS. |
| `LOG_LEVEL` | `INFO` | Root log level. Request bodies, headers and raw email content are never logged. |
| `DATABASE_URL` | `sqlite:///./phishlab.db` | SQLAlchemy URL. Compose sets `postgresql+psycopg://…@postgres:5432/phishlab`. |
| `REDIS_URL` | `redis://localhost:6379/0` | Celery broker/result backend. Compose uses `redis://redis:6379/0`. |
| `SECRET_KEY` | empty | JWT signing key. Required in Compose; when empty, `SECRET_FILE` is read or an ephemeral development key is generated (invalidates sessions on restart). |
| `SECRET_FILE` | `backend/var/secret_key` | File used to persist/read the signing key; its directory also hosts the generated bootstrap password file. Compose: `/var/lib/phishlab/secret_key`. |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | `480` | Session lifetime. |
| `COOKIE_SECURE` | `false` | Adds the `Secure` cookie flag and enables HSTS. Set `true` behind HTTPS. |
| `COOKIE_SAMESITE` | `lax` | `lax`, `strict` or `none`. |
| `CORS_ORIGINS` | `http://localhost:5173,http://localhost:8080` | Comma-separated allowed origins; empty disables CORS middleware. |
| `ALLOWED_HOSTS` | `*` | Comma-separated `Host` allowlist enforced by TrustedHost middleware; restrict in production (Compose does). |
| `ARTIFACT_DIR` | `backend/var/artifacts` | Deduplicated raw email storage outside the web root. Compose: `/var/lib/phishlab/artifacts`. |
| `REPORT_DIR` | `backend/var/reports` | Generated report storage. Compose: `/var/lib/phishlab/reports`. |
| `MAX_UPLOAD_MB` | `10` | Initial upload limit (1–100); runtime setting can be raised up to the same cap. |
| `TASK_ALWAYS_EAGER` | `false` | Run Celery tasks inline (tests/development). |
| `RATE_LIMIT_ENABLED` | `true` | In-process sliding-window limiter (login 20/5 min per IP; upload and re-analysis 60/10 min per user). |
| `BOOTSTRAP_ADMIN_ENABLED` | `true` | Create the first administrator when no users exist. |
| `BOOTSTRAP_ADMIN_USERNAME` / `BOOTSTRAP_ADMIN_EMAIL` | `admin` / `admin@phishlab.local` | Initial administrator identity. |
| `BOOTSTRAP_ADMIN_PASSWORD` | empty | Leave empty to generate a random password file; never logged. |
| `DOCS_ENABLED` | unset | Unset: enabled outside production, disabled in production. `true`/`false` overrides. |
| `VIRUSTOTAL_API_KEY` | empty | Enables the VirusTotal provider. |
| `ABUSEIPDB_API_KEY` | empty | Enables the AbuseIPDB provider. |
| `PASSWORD_HASH_TIME_COST` | `3` | Argon2 tuning (tests use `1`). |

Compose-only variables (see `.env.example`): `POSTGRES_DB`, `POSTGRES_USER`, `POSTGRES_PASSWORD` (required), `FRONTEND_PORT`, `BACKEND_PORT`, and `PHISHLAB_RUN_MIGRATIONS` (set to `1` for the API container and `0` for the worker by Compose itself).

## Analysis model

The engine (`backend/app/services/analysis/`) is deterministic and static:

1. **Parsing** – MIME structure, headers, text/HTML bodies (reduced to character/link counts, never persisted raw as a body field), attachments in memory, parser warnings.
2. **Header analysis** – From/Reply-To/Return-Path mismatches, display-name impersonation or embedded addresses, Message-ID and Received-chain anomalies.
3. **Authentication claims** – SPF/DKIM/DMARC results are parsed from message headers and clearly marked **unverified**. Their contributions are multiplied by `unverified_auth_factor` (default `0.5`) and never presented as verified checks.
4. **URL and domain analysis** – Static heuristics only (IP-literal hosts, punycode, mixed-script homographs, shorteners, misleading anchor text, embedded credentials, unusual ports, suspicious parameters, etc.). URLs are never visited or fetched; sensitive query values are redacted in stored/exported views.
5. **Attachment analysis** – Filename tricks (double extensions), declared MIME vs. detected type, signature mismatches, executables/scripts, macro-enabled documents, archive indicators, HTML attachments and unusually large files. Archive contents are not extracted; HTML is never rendered.
6. **Content analysis** – Social-engineering patterns: credential harvesting, urgency, threats, fake security alerts, IT-support impersonation, financial fraud/payment redirection, BEC indicators, secrecy requests, delivery/prize scams and macro-enabling instructions.
7. **Risk scoring** – 56 catalogued rules across 22 weighted categories. Representative default weights: DMARC fail 10, SPF/DKIM fail 8, From/Reply-To mismatch 12, IP-based URL 12, punycode 15, URL shortener 8, brand impersonation 20, credential-harvesting language 15, executable attachment 25, double extension 15, MIME mismatch 15, urgency 5, known-malicious TI IOC 30. Category caps, per-rule and per-feature de-duplication, a confidence floor (`0.30`) and proportional scaling at the score cap (100) prevent score inflation. Each finding retains its rule, evidence, confidence and contribution.

| Score | Severity band |
| --- | --- |
| 0–19 | Informational |
| 20–39 | Low |
| 40–59 | Medium |
| 60–79 | High |
| 80–100 | Critical |

Operational indicators (parser warnings, missing optional headers) are reported without implying maliciousness.

## Threat intelligence

| Provider | Key required | Used for | Notes |
| --- | --- | --- | --- |
| VirusTotal | `VIRUSTOTAL_API_KEY` | URLs, domains, IPv4, file hashes | Reports `not_configured` without a key. |
| AbuseIPDB | `ABUSEIPDB_API_KEY` | Globally routable public IPv4/IPv6 | Private/reserved addresses are rejected before any external call. |
| URLhaus | no | Hosts/domains/URLs | Malware URL lookup. |
| DNS | no | Domains | Resolver lookup, bounded response. |
| RDAP | no | Domains | Registration data; only a validated single redirect is followed. |

- Every lookup requires `consent: true` in the request (the UI asks for explicit confirmation). Without consent the API returns `422`.
- URL query strings are redacted before an indicator is sent to external providers.
- Outbound requests use an HTTPS-only client restricted to per-provider host allowlists, with size limits, timeouts, per-provider rate limits and sanitised error handling. Response bodies are never relayed raw.
- Results and verdicts are cached in `threat_intelligence_results`; `force: true` bypasses a cached result within provider limits.
- A provider verdict can add the `TI_KNOWN_MALICIOUS_IOC` finding (weight 30) when applied to an investigation. Absence of a listing is not proof of safety.

## Administration CLI

Run from `backend/` with the virtual environment active: `python -m app.cli <command>`.

| Command | Description |
| --- | --- |
| `init-db [--create-only] [--no-bootstrap]` | Apply Alembic migrations (or create tables from metadata with `--create-only`) and bootstrap the first administrator. |
| `create-admin --username U --email E [--password P]` | Create an administrator. Omit `--password` to be prompted or receive a generated password. |
| `reset-password --username U [--password P]` | Reset a password. Existing sessions remain valid until they expire (stateless JWT); deactivate the account to block it immediately. |
| `seed-demo [--samples-dir DIR] [--duplicates] [--no-analyze]` | Upload and analyse the synthetic corpus, then correlate campaigns. |
| `rebuild-campaigns [--threshold 0.55]` | Delete and rebuild all campaign groupings from stored investigations. |
| `retention-cleanup [--dry-run]` | Apply configured investigation and audit-log retention rules. |
| `list-users` / `users-count` | Inspect accounts. |

## Tests, linting and security checks

Run from the repository root.

### Backend (`cd backend`)

```powershell
.\.venv\Scripts\python.exe -m pytest -q
# CI variant with coverage and JUnit
.\.venv\Scripts\python.exe -m pytest -q --cov=app --cov-report=term-missing `
  --cov-report=xml:reports/coverage.xml --junitxml=reports/junit-backend.xml
.\.venv\Scripts\ruff.exe check app tests
.\.venv\Scripts\bandit.exe -r app -x app/data -f txt
.\.venv\Scripts\pip-audit.exe -r requirements.txt --progress-spinner off
.\.venv\Scripts\pip-audit.exe -r requirements-dev.txt --progress-spinner off
```

The suite uses an isolated temporary SQLite database and eager Celery tasks (no PostgreSQL, Redis or network access is required). It covers parsing, analyzers, the risk engine, authentication/CSRF/RBAC, investigations, notes, search, campaigns, reports (including PDF structure), settings/recalculation, retention, users and the sample corpus, with **79% line coverage** overall. Uncovered code paths include the CLI, bootstrap admin creation, real Celery worker execution, several provider branches, and some analyzer/endpoint fallback branches — see [docs/VERIFICATION.md](docs/VERIFICATION.md) for the coverage gaps, clean-install runs that exercise the CLI/bootstrap, and known limitations.

### Frontend (`cd frontend`)

```powershell
npm run lint
npm run typecheck
npm run test:run        # or npm run test:ci for a JUnit report in reports/
npm run build
npm audit --audit-level=high
```

### Optional Playwright end-to-end journeys

`frontend/e2e/smoke.spec.ts` contains browser-level smoke tests (unauthenticated redirect, health through the proxy, admin sign-in and user administration). They require a running stack and Chromium:

```powershell
# with the Compose stack running on http://localhost:8080
npm run e2e:list
npx playwright install chromium
$env:E2E_BASE_URL = "http://127.0.0.1:8080"
$env:E2E_ADMIN_USERNAME = "admin"
$env:E2E_ADMIN_PASSWORD = "<bootstrap password>"
npm run e2e
```

The authenticated journeys are skipped automatically when `E2E_ADMIN_USERNAME`/`E2E_ADMIN_PASSWORD` are not provided. They are **not** part of the default test suites. On 2026-12-25 all 5 tests passed in 3.6 s against the running Docker Compose stack (Chromium 1260 via Playwright); see [docs/VERIFICATION.md](docs/VERIFICATION.md).

## CI/CD

`Jenkinsfile` defines a declarative pipeline with no ignored failures (no `|| true`, no scanner ignore lists):

1. Toolchain check (Python 3.12, Node 24, Docker Compose).
2. Backend: create venv, install `requirements-dev.txt`, `ruff`, `bandit`, `pip-audit` (runtime and dev), pytest with coverage + JUnit, and an Alembic `upgrade → downgrade → upgrade` round-trip on a throwaway SQLite database with a freshly generated CI-only key.
3. Frontend: `npm ci`, ESLint, `npm audit --audit-level=high`, typecheck, Vitest with JUnit, production build.
4. Docker: generate an ephemeral `.env.ci` (random PostgreSQL password and `SECRET_KEY`), `docker compose config --quiet`, build both images, start the full stack with `--wait`, then smoke-test the nginx `/healthz`, SPA shell, proxied API health (status and database), disabled API docs in production, and the non-root API user (uid 10001).
5. Optional `RUN_PLAYWRIGHT_E2E` parameter runs the Playwright journeys against the running Compose stack using the generated bootstrap admin password.
6. `post` publishes coverage/JUnit artifacts and tears the stack and temporary files down.

Jenkins agent requirements: Linux with Python 3.12 + `venv`, Node.js 24 + npm, Docker Engine with Compose v2, `curl`, `openssl`; optional E2E runs need Chromium system dependencies installable by `playwright install --with-deps` (sudo/root or preinstalled).

## Security highlights

- Server-side RBAC on every endpoint: `admin`, `analyst`, `viewer`. Frontend route guards only improve UX; they are not the enforcement point.
- HttpOnly, SameSite session cookie carrying a signed JWT; CSRF double-submit token bound to the session claim on every unsafe request (including multipart uploads).
- Argon2 password hashing and password strength policy; deactivating an account blocks future requests immediately. Sessions are stateless JWTs: password changes/resets and logout do not revoke other already-issued tokens before expiry (see `docs/SECURITY.md`).
- Uploaded artifacts and generated reports are stored outside the web root under opaque names; original email files are never downloadable.
- Untrusted email content is never rendered, executed or fetched. Raw message bodies, credentials and full email content are not logged.
- Security headers (CSP, HSTS when applicable, `X-Content-Type-Options`, `X-Frame-Options`, referrer and permissions policies) on API responses and the nginx SPA; request-size limits in middleware and nginx.
- Threat-intelligence egress is allowlisted HTTPS with explicit consent, redaction, rate limiting and bounded parsing.
- Dependency pinning, clean `pip-audit`/`npm audit` results, and an in-tree PDF renderer to avoid a vulnerable imaging dependency (see `docs/SECURITY.md` for the supply-chain note).

Full details and production hardening guidance: [docs/SECURITY.md](docs/SECURITY.md).

## Validation status

Full commands, outputs, coverage gaps, security assumptions and the known-limitations list are in [docs/VERIFICATION.md](docs/VERIFICATION.md).

**Verified in this environment**

- Backend suite: `pytest -q` → **75 passed** (re-run 2026-12-25; coverage run 2026-12-24: 0 failures/errors/skips, 79% line coverage, 6781 statements, 1417 missed).
- Backend static checks: `ruff check app tests --no-cache` clean (re-run 2026-12-25), `bandit -r app -x app/data` 0 issues, `pip-audit` on `requirements.txt` and `requirements-dev.txt` → no known vulnerabilities.
- Backend clean install (fresh venv in a temporary copy, 2026-12-24): runtime requirements install, `init-db`, `seed-demo` (21 samples), live `uvicorn` + HTTP smoke (health/login/dashboard/report download), then dev requirements and **75 passed**; `pip-audit` clean.
- **Docker Compose stack (2026-12-25, Docker 29.7.2, Compose v5.5.1, Linux containers):** `docker compose build` exit 0 (125 s); `docker compose up -d --wait` exit 0 (32 s) with all five services healthy (`postgres`, `redis`, `backend`, `worker`, `frontend`). nginx `/healthz` → `200 ok`; SPA `/` → `200` containing `<div id="root"></div>`; proxied `/api/v1/system/health` → `200` with `"database":"ok"`; backend `/docs` → `404` with `DOCS_ENABLED=false`; API container runs as `uid=10001(phishlab)`. The first build attempt exposed a real bug: `frontend/.dockerignore` excluded `nginx.conf` while the Dockerfile copies it; that line was removed.
- **PostgreSQL 16 + Redis 7 + Celery worker (2026-12-25, Compose stack):** `python -m app.cli seed-demo --samples-dir /samples` inside the backend container → `Seeded 21 sample investigation(s); skipped 0 duplicate(s); 0 failed. Campaigns: 1.` in 3.9 s. After seeding: 21 investigations, 130 indicators, 16 potential campaigns (1 multi-member, 15 single-member); report generation for PHL-2026-000010 returned PDF (3 pages, 9,821 bytes), JSON (48,349 bytes), CSV (1,744 bytes) and STIX 2.1 (24 objects, 17,999 bytes) in 56 ms; the PDF was parsed with `pypdf` 7.4.2 (metadata and text intact). API checks on the same stack: viewer role → `403 insufficient_role` on report generation, investigation deletion and user listing; admin write without CSRF → `403 csrf_failed`.
- **Playwright E2E (2026-12-25):** `npx playwright test` against the Compose stack with `E2E_BASE_URL=http://127.0.0.1:8081` → **5 passed** in 3.6 s (unauthenticated redirect, no-nav-before-login, proxied health, admin sign-in → security overview, admin → users page). Screenshots from the running stack are in `docs/screenshots/`.
- Synthetic corpus through the API (SQLite + eager tasks, 2026-12-24; repeated on PostgreSQL + Redis + worker 2026-12-25): 21 investigations completed, 0 failed, scores 4–74; informational 3 / low 3 / medium 10 / high 5; 130 indicators, 139 findings, 11 attachments; campaign correlation built 16 campaigns: 1 multi-member campaign plus 15 single-member "awaiting correlation" clusters; PDF/JSON/CSV/STIX reports generated and downloaded (`200`); viewer RBAC checks returned the expected 200/403 codes.
- Frontend: ESLint clean, `tsc -b` clean, Vitest **204 passed (16 files)** (re-run 2026-12-25; the earlier 36 passed in 4 files was recorded on 2026-12-24 before the suite was expanded), `vite build` succeeds (also run inside the Docker image build), `npm audit --audit-level=high` → 0 vulnerabilities, `npm run e2e:list` discovers 5 Playwright tests.
- Frontend clean install (temporary copy, 2026-12-24: `npm ci` 421 packages → lint, typecheck, 36 tests at that time, build, audit, E2E list all exit 0).
- Alembic `upgrade head → downgrade base → upgrade head` on SQLite (in tests); the Compose entrypoint applied migrations to PostgreSQL 16 on first start.

**Not verified in this environment**

- Jenkins pipeline execution end-to-end: the Jenkinsfile stages were validated individually (the Compose smoke commands, seed, tests and E2E were run outside Jenkins), but no Jenkins controller or agents were available and the pipeline itself has not run.
- Live threat-intelligence calls with real API keys (unit tests use mocked HTTP transports; keyless providers are exercised only when invoked at runtime).
- TLS/HTTPS termination, `COOKIE_SECURE=true`/HSTS behaviour, external hosting and domain setup (the stack was run over local HTTP).
- Real-world email traffic, false-positive/false-negative rates, concurrent multi-user load and large-upload behaviour.

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — components, data model, analysis pipeline, risk engine, frontend structure.
- [docs/API_DOCUMENTATION.md](docs/API_DOCUMENTATION.md) — authentication, error envelope, rate limits and all 67 endpoints.
- [docs/SECURITY.md](docs/SECURITY.md) — security model, controls, supply-chain notes and hardening checklist.
- [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) — Compose operations, TLS, backups, scaling and CI agent setup.
- [docs/CONTRIBUTING.md](docs/CONTRIBUTING.md) — development workflow, conventions and extension guides.
- [docs/VERIFICATION.md](docs/VERIFICATION.md) — recorded verification results, untested paths, security assumptions and known limitations.
