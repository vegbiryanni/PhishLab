# Contributing to PhishLab

Thanks for helping improve PhishLab. This project handles hostile email content and runs with real security boundaries, so contributions are expected to preserve the security properties described in [docs/SECURITY.md](SECURITY.md) and the explainability of every risk contribution.

## 1. Ground rules

- **No fake functionality, data or results.** If something is not implemented, say so in docs/UI instead of returning placeholder "success" data.
- **Never execute or fetch email content.** URLs are not visited; attachments are not executed, rendered, extracted from archives or opened by external tools; HTML is never rendered in the app.
- **Untrusted headers are never treated as verified.** SPF/DKIM/DMARC results parsed from message headers stay marked unverified and discounted by `unverified_auth_factor`.
- **Every risk contribution must be explainable.** A finding needs a rule ID from the catalog, evidence, confidence, weight and a deterministic score path. Do not add opaque score bumps.
- **Enforce authorization server-side.** Hiding UI is not access control. Every API route uses the role dependencies.
- **No hardcoded credentials or real secrets.** Use environment variables, generated CI values or the synthetic samples only.
- **No suppressed failures.** Do not add `|| true`, scanner ignore lists, `continue-on-error`, or skip tests to make CI pass. Fix the underlying issue.
- **No raw email bodies or secrets in logs, audit details, API validation errors or reports.** Redact sensitive URL query values in stored/exported data.
- **No unnecessary changes to passing code.** Keep diffs focused; preserve existing behaviour and API shapes unless the change requires it.

## 2. Development setup

Prerequisites: Python 3.12, Node.js 24 (npm). Docker is optional (no PostgreSQL/Redis needed for local dev/tests; SQLite + eager Celery tasks work).

### Backend

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --disable-pip-version-check -r requirements-dev.txt

# Local database + first admin (SQLite by default; password written to ./var/bootstrap_admin_password.txt)
.\.venv\Scripts\python.exe -m app.cli init-db

# Run API with synchronous analysis
$env:TASK_ALWAYS_EAGER = "true"
.\.venv\Scripts\python.exe -m uvicorn app.main:app --reload --port 8000
```

- Docs (development only by default): <http://localhost:8000/docs>
- Health: <http://localhost:8000/api/v1/system/health>
- Seed the synthetic corpus: `.\.venv\Scripts\python.exe -m app.cli seed-demo --samples-dir ..\samples`
- Tests: `.\.venv\Scripts\python.exe -m pytest -q`
- To run with real async workers, leave `TASK_ALWAYS_EAGER` unset, start Redis, and run `.\.venv\Scripts\python.exe -m celery -A app.celery_app.celery_app worker --loglevel=INFO`.

### Frontend

```powershell
cd frontend
npm ci
npm run dev        # http://localhost:5173, proxies /api to http://localhost:8000
```

Scripts: `npm run lint`, `npm run typecheck`, `npm run test:run` (or `npm run test:ci` for JUnit output in `reports/`), `npm run build`, `npm run e2e:list`, `npm run e2e` (requires a running stack and Playwright browsers).

## 3. Repository conventions

### Backend layout

- `app/core/`: configuration, database, security primitives, middleware, rate limiting, error classes. No business logic.
- `app/models/`: SQLAlchemy 2 typed models using UUID PKs, generic `JSON` columns (PostgreSQL/SQLite compatible) and string status/severity/role columns. Export new models via `app/models/__init__.py` so Alembic autogenerate and tests see them.
- `app/schemas/`: Pydantic v2 request/response models. Use `Literal` enums for closed value sets, bounded field lengths and explicit validation. Response fields must not expose storage internals or secrets.
- `app/services/analysis/`: deterministic analysis modules. `orchestrator.analyze_email_raw(raw, risk_config)` is pure; persistence lives in `process_investigation_analysis`.
- `app/services/`: domain services (artifacts storage, audit, bootstrap, campaigns, comparison, intelligence, maintenance, reporting, pdf_render, settings).
- `app/integrations/`: outbound provider adapters and the allowlisted HTTPS client. No network calls from analysis modules.
- `app/api/v1/endpoints/`: thin HTTP layer — authentication/authorization dependencies, validation, service calls, audit logging. All new routes must use `require_admin`, `require_analyst` or `require_any_role` (which include CSRF enforcement), or `get_current_user` for read-only endpoints.
- Errors: raise `NotFoundError`, `ConflictError(code=...)`, `ForbiddenError(..., code=...)`, `UnauthorizedError`, `ValidationAppError`, `PayloadTooLargeError`, `UnsupportedMediaTypeError`, `ProviderError` etc. from `app.core.errors`. They render the standard envelope; never return ad-hoc error dicts.

### Adding a risk rule

1. Add the rule to `RULE_CATALOG` in `app/services/analysis/risk_rules.py` (`weight`, `category`, `label`, `severity`, module metadata).
2. Emit a finding from the relevant analyzer with `rule_id`, human-readable `description`/`evidence`, `confidence`, and `recommended_action`. Use deterministic evidence; do not include unredacted secrets or full email bodies.
3. Add a category cap if the rule belongs to a high-volume group (`DEFAULT_CATEGORY_CAPS`), and make sure duplicate suppression by rule/feature still works.
4. Add unit tests for the positive signal, a negative control, and score/explanation assertions (`contribution = weight × confidence × modifiers`, cap behaviour).
5. If the rule needs updating existing investigations, use `POST /api/v1/settings/recalculate-risk` (implemented by the settings service) — no ad-hoc DB edits.
6. Update `docs/ARCHITECTURE.md`, `docs/API_DOCUMENTATION.md` if the settings schema changes, and the README weight summary if you changed representative weights.

### Adding an API endpoint

- Put it in the matching `app/api/v1/endpoints/` module, add Pydantic schemas, and keep the service in `app/services/`.
- Use `Depends(require_*)`; never read the role from the JWT claim for authorization.
- Log mutating actions with `log_activity` (no bodies or secrets).
- Add an integration test in `backend/tests/test_api_integration.py` or `test_api_workflows.py` covering success, validation failure, authorization denial and any conflict codes.
- Update `docs/API_DOCUMENTATION.md`.

### Database changes

- Change models, then create an Alembic revision in `backend/migrations/versions/` (linear history; the initial revision is dialect-agnostic and must keep working on both SQLite and PostgreSQL).
- Use portable column types (`Uuid`, generic `JSON`, `String`, `Text`, `Float`, `Boolean`, `DateTime(timezone=True)`); avoid dialect-specific types unless guarded.
- Verify round-trip: `alembic upgrade head`, `alembic downgrade base`, `alembic upgrade head` on SQLite (tests in `tests/test_migrations.py` cover this) and, when possible, PostgreSQL.
- The app performs no `metadata.create_all()` at runtime; `init-db` runs Alembic.

### Frontend

- React 19 + TypeScript, Vite, Tailwind, Radix-based primitives in `src/components/ui.tsx`, shared widgets in `src/components/shared.tsx`, formatting helpers in `src/lib/format.ts`.
- API calls go through `src/lib/api.ts` (adds `credentials: 'include'` and the CSRF header; throws typed `ApiError`). Do not call `fetch` directly from components.
- Server state belongs in TanStack Query hooks; invalidate related keys after mutations.
- Route-level pages are lazy-loaded in `src/App.tsx`; add new routes there and to navigation in `src/components/Layout.tsx` with role/permission gating (UX only), and to the lazy map.
- Use the existing UI primitives and CSS classes (`card`, `table-wrap`, `data-table`, `field-input`, `badge`, etc.) rather than one-off styles. Use `formatDate`/`formatRelative`/score and severity helpers from `src/lib/format.ts`.
- Never render email HTML; never use `dangerouslySetInnerHTML`.
- Tests use Vitest + Testing Library + jsdom, mocking the API client; add tests under `src/test` or alongside the feature (see existing 4 test files). Keep tests deterministic; no network access.

### Threat-intelligence providers

- Add an adapter in `app/integrations/providers.py` implementing the `ThreatIntelProvider` contract (`name`, `supported_types`, `is_configured`, `lookup`, `health`).
- Route all HTTP through the allowlist client in `app/integrations/base.py`; secrets come only from settings/env. Never return raw provider bodies or the API key.
- Register the provider in `all_providers()`; document its environment variable and supported indicator types.
- Tests must mock HTTP transports/DNS; never call live external services from tests.

### Sample corpus

`samples/eml/` contains 21 synthetic `.eml` messages generated by `samples/generate_samples.py`; `samples/manifest.json` lists each sample's title and expected risk band(s) plus optional `must_include` rule IDs. When you add a sample:

1. Keep it synthetic (no real brands' live domains, no real credentials, no malicious payloads); use `.example`/`.test`-style reserved domains as the generator does.
2. Add an entry to `manifest.json` with `synthetic: true` and expected band constraints.
3. Run `pytest -q tests/test_corpus.py`; `test_sample_matches_manifest_expectations` validates every sample's band and required rules, and `test_corpus_has_at_least_fifteen_synthetic_samples` enforces the minimum corpus size.

## 4. Testing and checks before submitting

Run from the repository root (from `backend/` and `frontend/` respectively):

```powershell
# Backend
cd backend
.\.venv\Scripts\ruff.exe check app tests
.\.venv\Scripts\bandit.exe -r app -x app/data -f txt
.\.venv\Scripts\pip-audit.exe -r requirements.txt --progress-spinner off
.\.venv\Scripts\pip-audit.exe -r requirements-dev.txt --progress-spinner off
.\.venv\Scripts\python.exe -m pytest -q

# Frontend
cd ..\frontend
npm run lint
npm run typecheck
npm run test:run
npm run build
npm audit --audit-level=high
```

All commands must exit 0; do not silence findings. If you add Python dependencies, pin exact versions in `requirements.txt`/`requirements-dev.txt` and ensure both `pip-audit` runs stay clean; update `docs/SECURITY.md` if the dependency posture changes. For frontend dependencies use `npm install --save-exact`/`--save-dev --save-exact` or keep the caret ranges consistent with existing entries and commit `package-lock.json`.

There is no enforced code formatter for TS/CSS beyond ESLint; match surrounding style (2-space indentation, single quotes in TS, trailing commas in multiline objects). Backend follows Ruff's rules (line length 120, import sorting).

## 5. Commit and PR hygiene

- Keep commits focused; describe *why* in the message.
- Never commit `.env`, `.env.ci`, real API keys, database files (`*.db`), generated artifacts (`backend/var/`), `node_modules`, `dist`, `reports`, or Playwright output — these are git-ignored; verify with `git status` before committing.
- Include tests for behaviour changes and update docs for user-visible/API/config changes.
- In pull requests, list what was actually executed and any checks you could not run (for example Docker stack tests without a daemon).

## 6. Documentation

- `docs/ARCHITECTURE.md` — system and data-flow design, analysis pipeline, risk engine, frontend structure.
- `docs/API_DOCUMENTATION.md` — endpoint reference, auth/CSRF, error codes, rate limits.
- `docs/SECURITY.md` — security model, controls, assumptions, limitations, hardening checklist.
- `docs/DEPLOYMENT.md` — Compose operations, TLS, backups, CI, troubleshooting.
- `docs/VERIFICATION.md` — recorded verification results and known limitations/unfinished items.
- `README.md` — overview, quick start, environment variables, testing, validation status.
