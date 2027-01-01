# PhishLab

**[Test evidence · 350 passing tests, access checks and campaign graph](evidence/README.md)**

**[Live project site · GitHub Pages](https://vegbiryanni.github.io/PhishLab/)** — static showcase of features, screenshots, architecture and setup. No login credentials or secrets are published.

**Static phishing-email triage with explainable risk scores, evidence-linked investigations and forensic exports.**

PhishLab turns raw `.eml` files into structured investigations. It parses messages safely, explains every risk contribution, traces indicators, correlates related emails into campaigns and exports findings as PDF, JSON, CSV and STIX 2.1.

Built for SOC analysts, incident responders and security learners, PhishLab is defensive by design: links are never visited, attachments are never executed and HTML is never rendered.

> **Scope:** PhishLab is a static analysis and investigation workspace — not a mail gateway, malware sandbox or blocklist oracle. Scores are decision support, never proof that a message is safe or malicious.

[Project site](https://vegbiryanni.github.io/PhishLab/) · [Screenshots](#screenshots) · [Features](#what-it-does) · [Quick start](#quick-start) · [Architecture](#architecture) · [Security](#security-posture) · [Documentation](#documentation)

## Screenshots

Dark theme, synthetic sample corpus.

| Security overview | Investigation detail |
| --- | --- |
| ![Security overview dashboard](docs/screenshots/dashboard.png) | ![Investigation detail with explainable risk breakdown](docs/screenshots/investigation-detail.png) |
| **Investigation workspace** | **Campaign graph** |
| ![Investigations queue with filters and risk scores](docs/screenshots/investigations.png) | ![Shared-link phishing campaign graph](docs/screenshots/campaign-graph.png) |
| **Email analysis** | **Reports center** |
| ![Email analysis upload page](docs/screenshots/email-analysis.png) | ![Generated PDF, JSON, CSV and STIX reports](docs/screenshots/reports.png) |

## What it does

- **Explainable risk scoring** — 56 catalogued rules across 22 weighted categories, with per-rule evidence, confidence, category caps and proportional scaling. Nothing is an opaque score bump.
- **Safe email analysis** — MIME, header, authentication-claim, URL, domain, attachment and social-engineering checks. Header SPF/DKIM/DMARC claims are clearly marked *unverified* and discounted.
- **Investigation workspace** — searchable and filterable queue with role-aware views, eleven detail tabs, notes, timeline, workflow status, comparison, compact tables and keyboard quick navigation (`Alt+J`).
- **Threat-intelligence enrichment** — optional URLhaus, DNS and RDAP lookups plus keyed VirusTotal and AbuseIPDB providers. Lookups require explicit consent, redact query strings and use allowlisted HTTPS with bounded responses.
- **Correlation and graphing** — conservative campaign correlation from shared technical artifacts, with an interactive campaign graph.
- **Forensic exports** — PDF, JSON, IOC CSV and STIX 2.1 reports generated from stored evidence and downloaded through the authenticated API.
- **Administration and audit** — server-enforced `admin`, `analyst` and `viewer` roles, user management, runtime settings, retention controls and an admin audit log.

## How analysis works

1. **Parse in memory** — inspect MIME structure, headers, text/HTML indicators and attachments without opening or executing them.
2. **Score transparently** — apply deterministic rules for impersonation, authentication claims, risky URLs, dangerous attachments and social-engineering language. Every finding keeps its rule, evidence and contribution.
3. **Trace and correlate** — extract IOCs, redact sensitive URL values and group investigations that share technical artifacts.
4. **Export and act** — review the case, add notes and generate reports for handoff.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the data model and pipeline, and [docs/REFERENCE.md](docs/REFERENCE.md#analysis-model) for rule groups and scoring bands.

## Quick start

### Windows localhost (recommended for one machine)

Requires **Python 3.12** and **Node.js 24** with npm.

First-time setup from PowerShell in the project folder:

```powershell
py -3.12 -m venv backend\.venv
.\backend\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
npm.cmd --prefix frontend ci
cd backend
.\.venv\Scripts\python.exe -m app.cli init-db
cd ..
.\start-local.cmd
```

Open **<http://localhost:8765>** and sign in with the administrator account using the one-time password written to `backend\var\bootstrap_admin_password.txt` on first run. Change that password from **Profile** and delete the bootstrap file. The password is generated locally, git-ignored and never committed or published.

For everyday use, only these two commands are needed:

```powershell
cd "C:\path\to\PhishLab"
.\start-local.cmd
```

- The launcher builds the frontend on first run, reuses `backend\var\local-ui` afterwards and serves the API on the same origin.
- It uses `backend\phishlab.db`, needs no Docker, Redis or second terminal, and never resets passwords.
- After frontend changes, rebuild with `.\start-local.cmd --rebuild`.
- Press `Ctrl+C` to stop. Each run generates an ephemeral signing key, so restarting signs users out.
- Local HTTP is intended for a single trusted machine. The database and `backend\var\` are created on first run and should stay private.

### Docker Compose

Requires Docker Engine with Compose v2. Copy `.env.example` to `.env`, set strong values for `POSTGRES_PASSWORD` and `SECRET_KEY`, then run:

```bash
docker compose up -d --build
```

Open **<http://localhost:8080>**. If `BOOTSTRAP_ADMIN_PASSWORD` is empty, retrieve the generated password once:

```bash
docker compose exec backend cat /var/lib/phishlab/bootstrap_admin_password.txt
```

Load the synthetic sample corpus (optional):

```bash
docker compose cp samples backend:/samples
docker compose exec backend python -m app.cli seed-demo --samples-dir /samples
```

The UI and API bind to loopback by default. For TLS termination, external hosting, backups, logging and scaling, follow [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md). Full environment variables, CLI commands and local development instructions are in [docs/REFERENCE.md](docs/REFERENCE.md).

## Architecture

```text
React 19 SPA
   |  same-origin API calls; HttpOnly session cookie + CSRF double-submit header
   v
FastAPI (/api/v1, Python 3.12)
   +-- SQLite (local development) or PostgreSQL 16 (Compose)
   +-- Celery task runner: inline locally, Redis-backed worker in Compose
   +-- Private storage: deduplicated artifacts, generated reports
```

The browser never receives raw uploaded message files. Artifacts and reports live outside the web root under opaque names. Unsafe requests require a CSRF token bound to the signed session claim.

## Technology

| Layer | Stack |
| --- | --- |
| Backend | FastAPI, Pydantic v2, SQLAlchemy 2, Alembic, PyJWT, Argon2 via pwdlib, httpx, dnspython |
| Frontend | React 19, TypeScript, Vite, Tailwind CSS, Radix UI, TanStack Query and Table, React Router, Recharts, React Flow |
| Data and tasks | PostgreSQL 16 or SQLite; Redis and Celery in Compose, eager tasks locally |
| Quality | pytest, Vitest, Testing Library, Playwright, Ruff, Bandit, pip-audit, npm audit |
| Packaging | Docker multi-stage builds, Docker Compose, Windows localhost launcher |

## Security posture

- Every API endpoint enforces role authorization on the server; UI guards are only a convenience.
- Argon2 password hashing, password policy, login and upload rate limits, strict request validation and security headers.
- Untrusted email content is never rendered, executed or fetched. HTML and archives are not opened; URLs are not visited during analysis.
- Threat-intelligence egress is HTTPS-only, allowlisted, consent-gated, redacted and bounded. Absence of a provider listing is not proof of safety.
- Generated reports and stored artifacts require authenticated access; original uploaded messages are not downloadable.
- Audit events record administrative actions without logging raw message bodies or secrets.

Sessions are stateless JWTs: changing or resetting a password does not revoke already-issued sessions before expiry. Deactivating an account blocks future requests immediately. See [docs/SECURITY.md](docs/SECURITY.md) for the threat model, assumptions and production hardening checklist.

## Verification

**Terminal screenshots** · [Bandit](evidence/screenshots/bandit.png) · [Backend](evidence/screenshots/backend.png) · [Frontend](evidence/screenshots/frontend.png) · [Playwright](evidence/screenshots/playwright.png) · [Docker Compose](evidence/screenshots/compose.png)

The [December 30 test run](evidence/README.md#terminal-results) covers Bandit, pytest, Vitest, Playwright and Compose. The December 29 release checks also cover the launcher, database and Edge browser sessions.

| Check | Result |
| --- | --- |
| Backend | 76 tests passed; Ruff and `pip check` clean; Bandit no findings; `pip-audit --local` no known vulnerabilities |
| Frontend | 269 tests across 27 files passed; ESLint, TypeScript and production build clean; production `npm audit` zero advisories |
| Browser | 322 checks across three roles, light/dark themes and desktop/mobile widths; 110 distinct screenshots with verified hashes |
| Launcher | Build and cached-start paths verified against a disposable database; fresh build reproduced all 46 served files |
| Database safety | Original local database SHA-256, size and modification time unchanged; no SQLite sidecars left behind |
| Docker Compose and Playwright | All five services healthy, database health OK, five Chromium journeys passed with zero retries |

[JUnit reports and reproduction steps](evidence/README.md) cover 76 backend, 269 frontend and five Chromium tests. The [Phase 9](frontend/reports/phase9-report.md) and [Phase 10](frontend/reports/phase10-report.md) reports describe the separate Edge checks. Automated checks complement manual security and accessibility reviews.

## Project site (GitHub Pages)

The static showcase at **<https://vegbiryanni.github.io/PhishLab/>** is published from `site/` by [`.github/workflows/pages.yml`](.github/workflows/pages.yml). It presents the feature overview, screenshots, architecture, security posture, verification results and local setup commands.

- GitHub Pages hosts static files only; the authenticated FastAPI workspace is not deployed there. Run it locally or on your own infrastructure.
- The published site contains no login credentials, API keys, `.env` files, databases or uploaded message data. The workflow refuses secret-like files and hardcoded credential values before upload.
- To enable or update hosting: **Settings → Pages → Build and deployment → Source: GitHub Actions**, then push to `main` or run the workflow manually.

## Repository layout

```text
backend/               FastAPI app, static analysis engine, migrations and tests
frontend/              React SPA, Vitest suite and optional Playwright journeys
samples/               21 synthetic .eml messages for demos and tests
docs/                  architecture, API, security, deployment, reference and screenshots
evidence/              Test instructions, reports, execution logs and screenshots
site/                  static GitHub Pages showcase (features, screenshots, setup guide)
.github/workflows/     integration evidence and GitHub Pages deployment workflows
docker-compose.yml     PostgreSQL, Redis, API, worker and nginx stack
```

## Documentation

- [Technical reference](docs/REFERENCE.md) — local development, environment variables, analysis model, threat intelligence, CLI and checks.
- [Architecture](docs/ARCHITECTURE.md) — components, data model, scoring pipeline and frontend structure.
- [API documentation](docs/API_DOCUMENTATION.md) — authentication, error format, rate limits and endpoints.
- [Security](docs/SECURITY.md) — controls, trust boundaries, limitations and hardening checklist.
- [Deployment](docs/DEPLOYMENT.md) — Compose operations, TLS, backups, scaling and logging guidance.
- [Contributing](docs/CONTRIBUTING.md) — ground rules, workflow and extension guides.
- [Verification](docs/VERIFICATION.md) — dated results, commands, coverage and operational checks.

## Known limits

- Static analysis can miss novel or highly targeted phishing and can flag legitimate bulk mail; treat findings as evidence to review, not verdicts.
- Header authentication results are claims made by the sending infrastructure; PhishLab does not perform live SPF, DKIM or DMARC validation.
- The local launcher uses HTTP on loopback for one trusted machine. For network exposure, terminate TLS and follow the deployment and security guides.
- GitHub Pages hosts only the static project showcase. The interactive workspace requires the FastAPI backend and is not deployed there.
- The AI assistant is outside this release. Threat-intelligence lookups require explicit consent and may send indicator data to external providers.
