# PhishLab Verification Report

The [December 30, 2026 evidence](../evidence/README.md) includes 76 backend tests, 269 frontend tests and five Playwright journeys. All five Compose services reported healthy. The [access and campaign results](../evidence/test-results/investigation.json) record the expected role and CSRF rejections and the three-message campaign.

The checkpoints below preserve the December 25 Compose run and December 24 installation, corpus and coverage results. The [December 29 release report](../frontend/reports/phase10-report.md) covers the desktop launcher and Edge checks.

## 0. Update — 2026-12-25: Docker Compose, PostgreSQL 16, Redis 7, Celery worker, Playwright E2E

Environment: Windows 11 host, Docker Engine 29.7.2, Docker Compose v5.5.1 (Linux containers), Playwright 1.66.1 with Chromium 1260, `pypdf` 7.4.2. The stack was started from a temporary env file (outside the repository, with random `POSTGRES_PASSWORD`/`SECRET_KEY` and an explicit bootstrap admin password) on alternate ports (`FRONTEND_PORT=8081`, `BACKEND_PORT=8001`, `APP_ENV=production`, `DOCS_ENABLED=false`) so the developer stack already running on 8080/8000 was untouched.

### 0.1 Root cause found and fixed: frontend Docker build

The first `docker compose build` failed in 15 s with:

```text
target frontend: failed to solve: ... failed to calculate checksum of ref ...: "/nginx.conf": not found
```

Cause: `frontend/.dockerignore` listed `nginx.conf`, but `frontend/Dockerfile` runs `COPY nginx.conf /etc/nginx/conf.d/default.conf` in the runtime stage. Fix: removed the `nginx.conf` line from `frontend/.dockerignore`. No other application code was changed for this run; documentation, `.gitignore` and `docs/screenshots/` were updated.

### 0.2 Compose build, start and smoke checks

| Step | Actual result |
| --- | --- |
| `docker compose --env-file <tmp> -p phishlab-verify build` (after the `.dockerignore` fix) | Exit 0 in **125 s**; `phishlab-backend:local` and `phishlab-frontend:local` built (multi-stage Dockerfiles with `dockerfile:1.7` frontend). |
| `docker compose --env-file <tmp> -p phishlab-verify up -d --wait --wait-timeout 240` | Exit 0 in **32 s**; `postgres`, `redis`, `backend`, `worker`, `frontend` all `Up ... (healthy)`. Published ports: `127.0.0.1:8001→8000` (backend, loopback only) and `8081→80` (nginx). |
| `GET http://127.0.0.1:8081/healthz` | `200`, body `ok`. |
| `GET http://127.0.0.1:8081/` | `200`, `1044` bytes, contains `<div id="root"></div>` and `<title>PhishLab</title>`. |
| `GET http://127.0.0.1:8081/api/v1/system/health` | `200`, `{"status":"ok","database":"ok","version":"1.0.0","timestamp":"2026-12-25T11:25:30.564370Z"}` (proxied through nginx to the API container). |
| `GET http://127.0.0.1:8001/docs` (backend direct) | `404` — API docs disabled because `APP_ENV=production` and `DOCS_ENABLED=false`. |
| `GET http://127.0.0.1:8081/api/v1/docs`, `/api/v1/openapi.json`, `/api/docs` | `404` (not served). |
| `docker compose exec -T backend id` | `uid=10001(phishlab) gid=10001(phishlab) groups=10001(phishlab)` — non-root API process. |
| `docker compose cp samples backend:/samples` + `docker compose exec -T backend python -m app.cli seed-demo --samples-dir /samples` | Exit 0 in **3.9 s**: `Seeded 21 sample investigation(s); skipped 0 duplicate(s); 0 failed. Campaigns: 1.` — real PostgreSQL 16 + Redis 7 + Celery worker path (no `TASK_ALWAYS_EAGER`). The entrypoint applied the Alembic migrations on first start. |

### 0.3 API checks against the Compose stack

| Check | Actual result |
| --- | --- |
| `POST /api/v1/auth/login` with the bootstrap admin | `200` in 87 ms; sets session + CSRF cookies. |
| `GET /api/v1/dashboard/overview?days=14` | `200` in 47 ms: `total_investigations=21`, `total_emails_analyzed=21`, `high_risk_emails=5`, `potential_campaigns=16`, `total_indicators=130`, `pending_jobs=0`, `failed_jobs=0`; risk bands informational 3 / low 3 / medium 10 / high 5 / critical 0. |
| `GET /api/v1/investigations?page=1&page_size=50` | `200` in 45 ms; `total=21`, 21 items; highest score 74 (`PHL-2026-000010`, high). |
| `GET /api/v1/investigations/{id}/overview` and `/iocs` | `200`; overview keys `investigation, artifact, risk, findings, module_summaries, campaign, latest_job`; IOCs keys `investigation_id, summary, items, total, available`. |
| `GET /api/v1/campaigns?page=1&page_size=50`, `GET /api/v1/search?q=paypal` | `200`; campaign list and grouped search results returned. |
| `POST /api/v1/reports/generate` with `formats=["pdf","json","csv","stix"]` for PHL-2026-000010 | `201` in 56 ms; four reports returned. |
| `GET /api/v1/reports/{id}/download` for each format | All `200` with `X-Content-Type-Options: nosniff`: PDF `9,821` bytes `application/pdf`; JSON `48,349` bytes (`report, investigation, risk, findings, authentication, urls, domains, attachments, content, indicators, notes, timeline`); CSV `1,744` bytes (12 lines, BOM + header); STIX `17,999` bytes, `bundle` 2.1 with 24 objects (`identity`, `indicator`, `relationship`, `report`). |
| PDF parsed with `pypdf` 7.4.2 | 3 pages, 8,201 extracted characters; metadata `Title=PhishLab Investigation PHL-2026-000010`, `Author/Creator=PhishLab`, `Producer=PhishLab PDF renderer`. |
| Viewer account (created earlier on the dev stack, same database schema) | Login `200`; `GET /api/v1/dashboard/overview` `200`; `POST /api/v1/reports/generate` → `403 insufficient_role`; `DELETE /api/v1/investigations/{id}` → `403 insufficient_role`; `GET /api/v1/users` → `403 insufficient_role`. |
| Admin `POST /api/v1/reports/generate` without `X-CSRF-Token` | `403 csrf_failed` (`CSRF validation failed`). |

### 0.4 Playwright end-to-end journeys

```powershell
cd frontend
npx playwright install chromium      # Chromium 1260, headless shell, ffmpeg, winldd downloaded for this run
$env:E2E_BASE_URL = "http://127.0.0.1:8081"
$env:E2E_ADMIN_USERNAME = "admin"
$env:E2E_ADMIN_PASSWORD = "<bootstrap password>"
npx playwright test
```

Result: **5 passed (3.6 s)**, exit 0:

1. unauthenticated access → redirects a protected route to the sign-in page (412 ms);
2. unauthenticated access → does not render the workspace navigation before sign-in (344 ms);
3. unauthenticated access → serves the backend health probe through the frontend proxy (23 ms);
4. authenticated administrator journey → signs in and reaches the security overview (1.1 s);
5. authenticated administrator journey → opens the users administration page (923 ms).

Screenshots captured from the same stack with Playwright Chromium (1440×900): `docs/screenshots/login.png`, `dashboard.png`, `investigations.png`, `investigation-detail.png`, `email-analysis.png`.

### 0.5 Unit and static checks on 2026-12-25

| Check | Actual result |
| --- | --- |
| Backend `pytest -q` | **75 passed**, exit 0 (53.9 s). |
| Backend `ruff check app tests --no-cache` | `All checks passed!`, exit 0. |
| Frontend `npm run lint` / `npm run typecheck` | Both exit 0. |
| Frontend `npm run test:run` | **204 passed (16 test files)**, exit 0 (27.6 s). The 2026-12-24 sections below record 36 tests in 4 files because the suite was expanded after that run. |
| Frontend `npm audit --audit-level=high` | `found 0 vulnerabilities`. |

### 0.6 Checks for the target environment

Review the [operations checklist](DEPLOYMENT.md) for agent setup, TLS, hostnames, bootstrap credentials and provider configuration. Check upload limits and concurrent requests against the intended workload.

## 1. December 24, 2026 installation environment

| Component | Value |
| --- | --- |
| OS / shell | Windows, PowerShell 5.1 |
| Python | 3.12.3 (backend virtualenv `.venv`), pip 26.3.1 |
| Node.js / npm | v24.12.0 / 11.6.2 |
| Docker tooling | Docker 29.7.2, Compose v5.5.1 |
| Database | Temporary SQLite files for the clean-install and corpus runs |
| Package sources | PyPI and npm for clean installs and audits |

## 2. Changes made during this verification pass

No application functionality was changed except two non-functional string/lint corrections required for accurate docs and CI:

1. `backend/tests/test_migrations.py` — import block reordered (`alembic` before `sqlalchemy`; `app` separated). `ruff check app tests` only passed earlier because of a stale `.ruff_cache`; `ruff check --no-cache` exposed `I001`. After the fix, `ruff check app tests --no-cache` passes in both the repository and the clean-install copy.
2. `backend/app/cli.py` — `reset-password --help` text changed from claiming it revokes existing sessions to stating that sessions remain valid until they expire (matches actual behaviour; stateless JWT without token versioning). The runtime output already said this. No logic changed.

Also added/updated during the documentation pass: `README.md`, `docs/ARCHITECTURE.md` (removed inaccurate `token_version` references), `docs/API_DOCUMENTATION.md`, `docs/SECURITY.md`, `docs/DEPLOYMENT.md`, `docs/CONTRIBUTING.md` and this file. `docker-compose.yml`, Dockerfiles, nginx config and `Jenkinsfile` were **not** modified in this pass (the frontend Dockerfile already contained a `HEALTHCHECK` for `/healthz`).

## 3. Backend test suite (repository virtualenv)

Commands run from `backend/`:

```powershell
.\.venv\Scripts\python.exe -m pytest -q -p no:warnings `
  --cov=app --cov-report=term-missing --cov-report=xml:reports/coverage.xml `
  --junitxml=reports/junit-backend.xml
.\.venv\Scripts\python.exe -m pytest -q -p no:warnings        # final re-run after the CLI help text edit
.\.venv\Scripts\ruff.exe check app tests --no-cache
.\.venv\Scripts\bandit.exe -r app -x app/data -f txt
.\.venv\Scripts\pip-audit.exe -r requirements.txt --progress-spinner off
.\.venv\Scripts\pip-audit.exe -r requirements-dev.txt --progress-spinner off
```

| Check | Actual result |
| --- | --- |
| Pytest with coverage + JUnit | **75 passed**, 0 failed, 0 errors, 0 skipped; JUnit time 45.66 s; `reports/junit-backend.xml`, `reports/coverage.xml` written. |
| Coverage | **79%** overall — 6781 statements, 1417 missed (`app/services/reporting.py` 88%, `pdf_render.py` 94%, risk engine/analysis modules listed below). |
| Final Pytest re-run (after CLI help edit) | **75 passed**, exit 0. |
| Ruff (`--no-cache`) | `All checks passed!`, exit 0 (after the import-order fix in section 2). |
| Bandit (`-r app -x app/data -f txt`) | 0 issues (High 0, Medium 0, Low 0, Undefined 0), exit 0. |
| pip-audit runtime requirements | `No known vulnerabilities found`, exit 0. |
| pip-audit dev requirements | `No known vulnerabilities found`, exit 0. |

One known non-failing test warning: Starlette's `TestClient` emits an upstream `StarletteDeprecationWarning` about httpx; tests pass. It does not affect runtime behaviour.

## 4. Clean-installation verification

To verify the application works from a clean installation without relying on the repository's `.venv`, `node_modules`, caches or pre-built `dist`, copies were made to temporary directories and installed from scratch.

### 4.1 Backend clean install (`%TEMP%\phishlab_clean_check`)

Steps and actual results:

1. Copied `backend/{app,migrations,tests,alembic.ini,pyproject.toml,requirements*.txt}` and `samples/` to a fresh directory (no `.venv`, caches or `var/`).
2. Created a fresh virtualenv with system Python 3.12.3 (`python -m venv .venv`).
3. Installed **runtime requirements only** (`pip install -r requirements.txt`, quiet, exit 0).
4. With a fresh SQLite database and temporary artifact/report/secret directories:
   - `python -m app.cli init-db` → applied `0001_initial`, output `Database migrated to head ...`, created initial administrator `admin` from `BOOTSTRAP_ADMIN_PASSWORD` (exit 0).
   - `python -m app.cli seed-demo --samples-dir <clean>/samples` → `Seeded 21 sample investigation(s); skipped 0 duplicate(s); 0 failed. Campaigns: 1.` (this CLI counter reports the clusters created in the seeding step; the persisted campaign rows after correlation are 16, see section 5).
5. Started `uvicorn app.main:app` on `127.0.0.1:8765` from the clean venv and ran an HTTP smoke script (standard library + `httpx` from runtime requirements):
   - `GET /api/v1/system/health` → `200 ok ok` (status, database)
   - `POST /api/v1/auth/login` → `200`, user `admin`
   - `GET /api/v1/dashboard/overview` → `200`, `investigations=21`, `analyzed=21`, `potential_campaigns=16`
   - `GET /api/v1/investigations?page_size=1` → `200`, total 21
   - `GET /` → `200`, `PhishLab`; `GET /docs` → `200` (development docs enabled)
   - `POST /api/v1/reports/generate` → `201`; `GET /api/v1/reports/{id}/download` → `200`, PDF 9193 bytes starting `%PDF-`, JSON 36791 bytes.
6. Installed dev requirements (`pip install -r requirements-dev.txt`, exit 0) and ran:
   - `pytest -o addopts="" -q -p no:warnings` → **75 passed in 35.31 s**, exit 0.
   - `ruff check app tests --no-cache` → `All checks passed!`, exit 0 (after copying the import-order fix; the initial clean run was the one that exposed `I001`).
   - `pip-audit -r requirements.txt` and `-r requirements-dev.txt` → `No known vulnerabilities found`, exit 0 for both.

This installation used an environment-supplied bootstrap password. Section 0 covers PostgreSQL, Redis and the Celery worker.

### 4.2 Frontend clean install (`%TEMP%\phishlab_clean_frontend`)

Copied the frontend sources/config (no `node_modules`, `dist`, `reports`) and ran with Node 24.12.0 / npm 11.6.2:

| Step | Actual result |
| --- | --- |
| `npm ci --no-audit --no-fund` | Added 421 packages in 23 s, exit 0. Emitted non-fatal `EBADENGINE` warnings: `jsdom@31.3.0` and `w3c-xmlserializer@6.0.0` declare `node ^22.22.2 || ^24.15.0 || >=26.0.0`; current 24.12.0 is below the declared minimum but everything ran. Also an npm deprecation notice for `eslint@9.39.5`. |
| `npm run lint` | exit 0 |
| `npm run typecheck` | exit 0 |
| `npm run test:run` | **36 passed / 36** (4 files), 7.20 s, exit 0 |
| `npm run build` | Built in 11.88 s, exit 0 |
| `npm audit --audit-level=high` | `found 0 vulnerabilities`, exit 0 |
| `npm run e2e:list` | `Total: 5 tests in 1 file`, exit 0 |

### 4.3 Frontend checks in the repository

Re-run in `frontend/` with the existing `node_modules`:

| Step | Actual result |
| --- | --- |
| `npm run lint` | exit 0 |
| `npm run typecheck` | exit 0 |
| `npm run test:ci` | **36 passed / 36** in 5.56 s, exit 0; JUnit written to `frontend/reports/junit-frontend.xml` |
| `npm run build` | Built in 9.29 s, exit 0 |
| `npm audit --audit-level=high` | `found 0 vulnerabilities`, exit 0 |
| `npm run e2e:list` | 5 tests in `e2e/smoke.spec.ts` discovered, exit 0 |

`npm audit --omit=dev --audit-level=high` was also run earlier in the session: 0 vulnerabilities.

## 5. Synthetic corpus through the application (21 samples)

The corpus `samples/eml/` contains 21 synthetic `.eml` messages declared in `samples/manifest.json`. It was exercised three ways:

1. `pytest tests/test_corpus.py` (part of the 75-test suite) — manifest expectations (risk band bounds, required rule IDs, finding explanation fields, dedup rules) and determinism for a repeated analysis.
2. CLI `seed-demo` against a fresh SQLite database using eager Celery (`TASK_ALWAYS_EAGER=true`) — uploads, analyzes and correlates all samples. Also re-run in the clean-install environment (section 4.1).
3. API workflow script (FastAPI `TestClient`) against the seeded database with admin authentication: login/CSRF cookies, `/auth/me` permissions, `/dashboard/overview`, investigation list/detail and all 9 data tabs, note creation, report generation and downloads for all 4 formats, campaign list/graph, indicator list, provider status, search, and a viewer-role RBAC check. All assertions completed without exception (exit 0).

### 5.1 Per-sample results (actual seeded database)

| Sample | Investigation | Score | Severity | Findings | Indicators | Attachments |
| --- | --- | ---: | --- | ---: | ---: | ---: |
| `01-legitimate-newsletter.eml` | PHL-2026-000001 | 4 | informational | 2 | 7 | 0 |
| `02-invoice-pdf.eml` | PHL-2026-000002 | 10 | informational | 3 | 11 | 1 |
| `03-payroll-bec.eml` | PHL-2026-000003 | 73 | high | 8 | 9 | 0 |
| `04-microsoft-credential-phish.eml` | PHL-2026-000004 | 72 | high | 10 | 10 | 0 |
| `05-paypal-punycode-phish.eml` | PHL-2026-000005 | 73 | high | 14 | 9 | 0 |
| `06-amazon-gift-card.eml` | PHL-2026-000006 | 56 | medium | 8 | 9 | 0 |
| `07-dhl-shortener.eml` | PHL-2026-000007 | 50 | medium | 8 | 9 | 0 |
| `08-docusign-html-attachment.eml` | PHL-2026-000008 | 43 | medium | 6 | 11 | 1 |
| `09-executable-attachment.eml` | PHL-2026-000009 | 49 | medium | 6 | 11 | 1 |
| `10-double-extension.eml` | PHL-2026-000010 | 74 | high | 7 | 13 | 1 |
| `11-macro-document.eml` | PHL-2026-000011 | 58 | medium | 7 | 11 | 1 |
| `12-password-archive.eml` | PHL-2026-000012 | 17 | informational | 4 | 11 | 1 |
| `13-html-credential-form.eml` | PHL-2026-000013 | 46 | medium | 6 | 11 | 1 |
| `14-fake-security-alert.eml` | PHL-2026-000014 | 22 | low | 5 | 10 | 0 |
| `15-it-support-impersonation.eml` | PHL-2026-000015 | 53 | medium | 8 | 11 | 0 |
| `16-wire-transfer-bec.eml` | PHL-2026-000016 | 61 | high | 7 | 9 | 0 |
| `17-campaign-cluster-a.eml` | PHL-2026-000017 | 43 | medium | 7 | 13 | 1 |
| `17-campaign-cluster-b.eml` | PHL-2026-000018 | 43 | medium | 7 | 13 | 1 |
| `18-campaign-cluster-b.eml` | PHL-2026-000019 | 43 | medium | 7 | 13 | 1 |
| `19-lottery-scam.eml` | PHL-2026-000020 | 22 | low | 4 | 9 | 0 |
| `20-payroll-archive.eml` | PHL-2026-000021 | 34 | low | 5 | 11 | 1 |

- All 21 investigations had `analysis_status = completed`; 0 failed; 0 skipped duplicates on first seed.
- Score range 4–74. Severity distribution: informational 3, low 3, medium 10, high 5, critical 0. (No sample is designed to be critical; the critical band 80–100 is covered by risk-engine unit tests, not by this corpus.)
- Totals after analysis: 189 analysis result rows, 139 findings, 130 linked indicators (types seen via API: `domain`, `sha1`, `sha256`), 11 attachments.
- Dashboard (`GET /dashboard/overview`) after seeding: `total_emails_analyzed=21`, `total_investigations=21`, `critical_threats=0`, `high_risk_emails=5`, `suspicious_urls=3`, `suspicious_domains=10`, `flagged_attachments=7`, `open_investigations=21`, `resolved_investigations=0`, `potential_campaigns=16`, `confirmed_campaigns=0`, `total_indicators=130`, `pending_jobs=0`, `failed_jobs=0`.

### 5.2 Correlation/campaign results

- 18 of 21 investigations (those with risk ≥ 20) were grouped. The three informational samples (scores 17, 10, 4) were excluded as designed.
- **One multi-member campaign**: `CMP-2026-0030` "Shared-link phishing cluster" (medium) with PHL-2026-000017, PHL-2026-000018 and PHL-2026-000019 (each score 43), membership confidence 0.5 / 0.8 / 0.8.
- **15 single-member campaigns** titled `Cluster tied to <domain>` for the other risk ≥ 20 investigations, marked potential "awaiting correlation". This is the designed behaviour, but it means the "potential campaigns" count (16) overstates actual multi-message clusters (1) — documented as a limitation.
- `GET /campaigns/{id}/graph` returned `200` with `nodes`, `edges`, `legend`, `note` keys.

### 5.3 Reports, search, providers, RBAC

- Reports generated for the highest-risk investigation (PHL-2026-000010, score 74): `POST /reports/generate` with `["pdf","json","csv","stix"]` → `201`. Each `GET /reports/{id}/download` → `200`: PDF 9,868 bytes (`%PDF-` header, `application/pdf`), JSON 49,746 bytes, CSV 1,744 bytes, STIX 17,999 bytes.
- The downloaded PDF was independently parsed with `pypdf` 7.4.2 (installed outside the project): **3 pages**, metadata `Title=PhishLab Investigation PHL-2026-000010`, `Author/Creator=PhishLab`, `Producer=PhishLab PDF renderer`, 9,388 extracted characters, footer brand present and `Page 1` footer present; page text lengths 2,790 / 3,466 / 3,130.
- `GET /search?q=invoice` → `200` with `{query, groups, total, note}` (search groups structure returned; the script's generic list-count check did not apply to group dicts).
- `GET /intelligence/providers` → 200 with five providers: `virustotal` configured `false`, `abuseipdb` configured `false`, `urlhaus` `true`, `dns` `true`, `rdap` `true` (matches environment: no API keys set; keyless providers configured by default).
- RBAC using a viewer account created via the API (`corpus_viewer` with a valid policy-compliant password; creation returned `201`; a repeat creation returned `409`, and a `.test` email was rejected `422` by email validation):
  - viewer login `200`; `GET /investigations` → `200`;
  - `POST /analysis/upload` → `403`; `GET /settings` → `403`; `GET /audit-logs` → `403`; `POST /indicators/lookup` → `403`;
  - `POST /auth/change-password` **without** `X-CSRF-Token` → `403` with `error.code = "csrf_failed"`.
- Note creation as admin (`POST /investigations/{id}/notes` with `content`) → `201` (a first attempt using the wrong field name `body` correctly returned `422 validation_error`).
- Password policy observed in practice: the CLI rejected `CorpusCheck!Admin2026` (`422`-style `ValidationAppError`) because it contained the username/mailbox (`admin`); a policy-compliant password succeeded.

### 5.4 Rate limiter (manual check)

Tests disable rate limiting (`RATE_LIMIT_ENABLED=false`), so a dedicated run was made with `RATE_LIMIT_ENABLED=true` against a temporary SQLite schema:

- 20 consecutive failed `POST /auth/login` requests returned `401`; the **21st returned `429`** with header `Retry-After: 300` and body `{"error":{"code":"rate_limited","message":"Too many requests. Wait a moment and try again.","details":{"retry_after_seconds":300}}}`.
- After `limiter.reset()`, the next attempt returned `401` again instead of `429`.
- **Answer to "when does the limit reset":** the limiter is a per-key sliding window. Each request expires `window_seconds` after it was made; a blocked request's `Retry-After` is the number of seconds until the oldest recorded request in that window expires (plus 1, minimum 1). Login = 20 requests / 300 s per client IP; upload and re-analyze = 60 requests / 600 s per user. Counters reset immediately on API process restart; there is no scheduled wall-clock reset.

## 6. Migrations

- `tests/test_migrations.py::test_alembic_upgrade_head_and_downgrade_base` ran as part of the passing 75-test suites: builds an Alembic `Config` from `backend/`, runs `upgrade head`, verifies the expected tables exist and `alembic_version` is set, then `downgrade base` and verifies tables are removed, against a throwaway SQLite database.
- The clean-install `python -m app.cli init-db` applied revision `0001_initial` against a fresh SQLite database and reported success.
- On December 25 the Compose entrypoint applied Alembic migrations to PostgreSQL 16 during startup. The SQLite environment uses batch mode.

## 7. Docker Compose configuration

- Generated a temporary env file with random `POSTGRES_PASSWORD`/`SECRET_KEY` (ephemeral; deleted afterwards) and ran `docker compose --env-file <tmp> config --quiet` → exit 0.
- `docker compose --env-file <tmp> config --services` → `postgres`, `redis`, `backend`, `frontend`, `worker`.
- Verified LF line endings in `docker-compose.yml`, `backend/Dockerfile`, `backend/docker-entrypoint.sh`, `frontend/Dockerfile`, `frontend/nginx.conf`, `Jenkinsfile`, `.env.example`.
- See section 0 for image builds and service startup. The [December 30 log](../evidence/execution-logs/compose.txt) covers the most recent integration run.

## 8. Coverage and follow-up cases

The December 24 backend coverage run measured 79% across 6,781 statements, with 1,417 missed. The last column identifies follow-up cases from that run. Later integration results are recorded separately.

| Area | Coverage | Follow-up cases |
| --- | ---: | --- |
| `app/cli.py` | 0% (pytest) | Manual checks covered `init-db`, `seed-demo`, `users-count` and `list-users`. Add cases for `create-admin`, `reset-password`, `rebuild-campaigns`, retention cleanup, seeding options, prompts and errors. |
| `app/services/bootstrap.py` | 0% (pytest) | Manual initialization used an environment-supplied password. Check the generated file, mode `0600` and read-back separately. |
| `app/tasks.py` | 61% | Task failure and retry handling for investigation analysis, campaign rebuilds and reprocessing. Section 0 records the worker seed run. |
| `app/integrations/providers.py` | 64% | Several provider response parsing branches, health checks, VirusTotal/AbuseIPDB keyed branches and error/summary paths. |
| `app/integrations/base.py` | 79% | Some redirect validation, rate-limit wait and error-mapping branches. |
| `app/services/intelligence_service.py` | 70% | Enrichment/auto-enrich, cache-expiry/force branches and parts of lookup orchestration (`lines 408, 449-509`, etc.). |
| `app/api/v1/endpoints/intelligence.py` | 65% | Provider health-check endpoint and some results filtering. |
| `app/api/v1/endpoints/indicators.py` | 71% | Enrich/delete/lookup edge paths and some list filters. |
| `app/api/v1/endpoints/investigations.py` | 77% | Some filters, compare edge cases, delete/reassign/status branches and timeline options. |
| `app/api/v1/endpoints/users.py` | 77% | Endpoint handling of self-demotion, last-admin changes and deletion safeguards. |
| `app/api/v1/endpoints/system.py` | 72% | Retention status/cleanup endpoint, reprocess-pending, system info branches at the API layer. |
| `app/main.py` | 55% | App factory error handlers, CORS/TrustedHost branches, lifespan startup/shutdown under real servers, docs-disabled production path. |
| `app/core/rate_limit.py` | 58% | Sliding-window eviction, `retry_after` arithmetic beyond the single manual 429 check, and cleanup branch. |
| `app/core/middleware.py` | 82% | Assert HTTP 413 for both oversized and streamed uploads. Check content-length handling and HTTP 415 for unsupported content types. |
| `app/core/security.py` | 82% | Malformed tokens and password length and character requirements. |
| `app/services/analysis/attachment_analyzer.py` | 69% | Many attachment-type/signature branches (archives, specific executable/macro/HTML edge cases). |
| `app/services/analysis/email_parser.py` | 73% | Malformed MIME/multipart edge cases, encodings and parser warnings paths. |
| `app/services/analysis/url_analyzer.py` | 84% | Some URL obfuscation/redaction edge branches. |
| `app/services/analysis/header_analyzer.py` | 80% | Some Received-chain and header anomaly branches. |
| `app/services/analysis/orchestrator.py` | 82% | Some fallback/aggregation branches. |
| `app/services/reporting.py` | 88% | Some error branches and format edge cases (e.g. empty evidence sections). |
| `app/services/maintenance.py` | 83% | Some retention cleanup and maintenance branches. |
| Frontend | Separate suite | The December 24 run covered 36 tests in four files. The [December 30 JUnit report](../evidence/test-results/frontend.xml) records 269 cases in 27 files. |

For system-level checks, compare the [Compose health record](../evidence/test-results/health.json) and [browser journeys](../evidence/test-results/browser.xml) with the deployment checklist.

## 9. Security assumptions and controls

1. **`SECRET_KEY` strength and secrecy**: HS256 JWT security depends on an unguessable `SECRET_KEY`. Compose requires it to be set but does not enforce length/entropy; operators must generate it as documented.
2. **No immediate token revocation**: assumed acceptable that password change/reset/logout does not invalidate other existing sessions until JWT expiry (default 8 h) or key rotation. Deactivation is checked on every request. A stolen token remains usable until expiry.
3. **CSRF relies on the signed `csrf` claim and cookie**: every unsafe route using the standard dependencies enforces header = cookie = signed claim. Routes bypassing those dependencies would need their own CSRF check; `POST /auth/logout` is intentionally exempt. Tests verify missing-CSRF rejection on a protected route and the manual viewer check covered `/auth/change-password`; not every individual route was tested for CSRF rejection.
4. **Proxy/forwarded-header trust**: the backend container starts uvicorn with `--proxy-headers --forwarded-allow-ips *`, assuming only nginx on the private Compose network can reach `backend:8000`. The API port is published on `127.0.0.1:8000` by default; if exposed more broadly, or if untrusted clients can reach the container, they could spoof client IPs (affecting login rate limiting and audit IPs) and Host.
5. **`ALLOWED_HOSTS`**: TrustedHost is only enabled when not `*`. Compose defaults to `localhost,127.0.0.1,backend,frontend`; production hostnames must be added or requests fail.
6. **Cookie security in production**: `COOKIE_SECURE` defaults to `false` in `.env.example`/Compose for local HTTP; without TLS termination and `COOKIE_SECURE=true`, cookies travel without the `Secure` flag. Terminate HTTPS at a trusted proxy and enable secure cookies there and in the application.
7. **Upload validation assumptions**: accepting a file does not guarantee it is benign; analysis is heuristic and static. The parser/analyzers run on untrusted bytes in-process; there is no sandbox around the Python parser or archive inspection (no extraction is attempted). Memory/CPU exhaustion by extremely large or complex MIME structures is bounded only by size limits not stress-tested.
8. **Archive/HTML/macro handling**: the system never extracts archives, renders HTML or executes attachments; any detection is signature/name/header-based and can be evaded. HTML attachments are flagged, not rendered.
9. **URL/TI egress**: URLs in emails are never fetched during analysis. Explicit consent is required in the API for provider lookups; the frontend must ask the user. Keyless providers (URLhaus, DNS, RDAP) send outbound requests when invoked. The allowlist client restricts hosts/schemes and caps response size/time, but egress firewalling and DNS resolver behavior are deployment responsibilities.
10. **File-storage boundary**: raw artifacts are assumed to be outside any web root and reachable only by the API and worker containers through the shared volume. If an operator serves `ARTIFACT_DIR`/`REPORT_DIR` directly with another web server, originals could be exposed. Report downloads enforce `Content-Disposition` and `nosniff`; originals have no download route.
11. **Generated report/serving safety**: PDF generation is in-tree and ASCII-sanitised; filenames are server-generated. Email/report content is untrusted text rendered into reports and UI; React escapes it; PDF text escaping strips/transliterates non-ASCII. Correctness for malicious Unicode control characters in UI/PDF was not fuzz-tested.
12. **Validation/error leakage**: Pydantic validation errors omit input values; provider errors are sanitised; unexpected exceptions are logged without bodies. Audit logs record the failed-login identifier (which could be an email address) and IP; this is assumed acceptable.
13. **Database** · Use parameterized SQLAlchemy queries. Restrict database privileges and protect the Compose `DATABASE_URL`, which contains credentials. The application does not use row-level security.
14. **Container privileges** · The backend runs as UID 10001 and writes to the data volume. Check ownership, permissions and SELinux or AppArmor policy on the host. nginx uses its stock image privileges.
15. **Email-validator special-use domains**: `.test` addresses were rejected by `EmailStr`; tests use `@phishlab.example`/`.example.com`. Production users must use deliverable/valid domains as accepted by `email-validator`.
16. **Bootstrap credentials** · Restrict access to the container user. Check file mode 0600, directory mode 0700 and the corresponding Windows ACLs for Windows installations.
17. **Rate limiter**: in-memory, per-process; not a defence against distributed credential stuffing; client IP spoofing if the API is directly reachable. Assumed acceptable behind a trusted proxy/single replica.
18. **Dependencies** · Audit results reflect advisory databases at execution time. Review base images separately. The December 24 jsdom installation reported an engine warning on Node 24.12.0 and requested Node 24.15.0 or later.

## 10. Known limitations and unfinished features

**Operational / deployment**
1. The Compose stack includes nginx, PostgreSQL 16, Redis 7, the API and a Celery worker. See section 0 and the [December 30 service log](../evidence/execution-logs/services.txt).
2. Use a TLS-terminating proxy and verify HSTS and Secure cookie attributes over HTTPS.
3. Single-replica API design: in-process rate limiter, no shared cache/session state, synchronous report generation in request handlers. Horizontal scaling needs a Redis-backed limiter and possibly shared artifact storage (current volume is local/shared only on one host).
4. Backups/restore, monitoring/metrics endpoints and alerting are not implemented (documented manual `pg_dump` and volume backup only).
5. Remove the generated bootstrap password file manually after the first sign-in.
6. No database-level encryption at rest, no secret manager integration (env vars only), no SSO/OIDC/MFA.
7. No email-gateway/mailbox ingestion, webhooks, SIEM/CSV export of audit logs beyond API access, or message reply/quarantine actions.

**Security**
8. No server-side session revocation on password change/reset/logout for already-issued JWTs (no token version/denylist); relies on expiry, deactivation, or key rotation.
9. Password policy is basic (no breached-password corpus beyond four common values); only current-password reuse is checked; no password history.
10. Rate limiting only for login (per IP), upload and re-analysis (per user); no general API throttling, no account lockout after repeated failures.
11. `--forwarded-allow-ips *` in the container trusts proxy headers; safe only on an isolated network.
12. No antivirus/sandbox/detonation or deep archive inspection; static heuristics can miss or be evaded.

**Functional / product**
13. VirusTotal, AbuseIPDB, URLhaus, DNS and RDAP provide threat intelligence. Lookups require consent. Automatic enrichment defaults to off and requires keys.
14. Authentication results from headers are unverified claims (SPF/DKIM/DMARC), not real mailbox verification.
15. Campaign correlation is a conservative heuristic; single-member "awaiting correlation" clusters inflate the campaign count (16 potential vs. 1 multi-member cluster with the sample corpus). No attribution conclusions should be drawn. Correlation quality on real-world mail is unmeasured.
16. Global search is simple substring matching across a handful of fields; no full-text indexing, saved searches, or faceted filtering across all entities.
17. Reports are PDF/JSON/CSV/STIX only, generated on demand; PDF layout is basic (Helvetica, ASCII-sanitised text, 3–4 pages for the sample reports) with page-break cosmetics and no charts/images; no scheduled or emailed reports.
18. Browser checks cover protected navigation, health, administrator sign-in, overview and user administration. Check visual rendering and assistive technology separately on target devices.
19. No organization/tenancy separation: all users share one workspace; roles are global (`admin`/`analyst`/`viewer`). No per-investigation assignment-based access control (assignment is informational; all roles can read all investigations).
20. Notes: author or admin editing/deleting only; no rich text, mentions, attachments or threaded comments. Soft/hard delete semantics are basic.
21. No email notification, comment/@mention, case-closure workflow automation or SLA tracking beyond status/priority/tags fields.
22. Sample corpus is synthetic and relatively small (21 messages, no critical-band sample); real-world false-positive/negative rates are unknown.
23. The [integration workflow](../.github/workflows/integration-evidence.yml) runs the five Playwright journeys, including two authenticated cases, against Docker Compose.
24. SQLite and PostgreSQL differ in JSON filtering, locking and migration DDL. Check these operations on the target database.
25. Use Node 24.15.0 or later in the Node 24 series to satisfy the recorded jsdom engine requirement.
26. Benchmark upload size, concurrent users, investigation volume, report generation latency and provider rate limits against the intended workload.

## 11. Re-running the verification

```powershell
# Backend (from backend/)
.\.venv\Scripts\python.exe -m pytest -q -p no:warnings --cov=app --cov-report=term-missing `
  --cov-report=xml:reports/coverage.xml --junitxml=reports/junit-backend.xml
.\.venv\Scripts\ruff.exe check app tests --no-cache
.\.venv\Scripts\bandit.exe -r app -x app/data -f txt
.\.venv\Scripts\pip-audit.exe -r requirements.txt --progress-spinner off
.\.venv\Scripts\pip-audit.exe -r requirements-dev.txt --progress-spinner off

# Frontend (from frontend/)
npm run lint; npm run typecheck; npm run test:ci; npm run build
npm audit --audit-level=high; npm run e2e:list

# Corpus end-to-end with a throwaway SQLite database + eager tasks
# (set DATABASE_URL, SECRET_KEY, ARTIFACT_DIR, REPORT_DIR, SECRET_FILE, BOOTSTRAP_ADMIN_* and TASK_ALWAYS_EAGER=true)
python -m app.cli init-db
python -m app.cli seed-demo --samples-dir ..\samples

# Compose static validation with a temporary env file (put real values in the file)
docker compose --env-file .env config --quiet
```

For the full integration sequence, run `bash evidence/scripts/compose.sh` from the repository root using the [documented prerequisites](../evidence/README.md).
