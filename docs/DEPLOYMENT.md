# PhishLab Deployment

PhishLab ships as a Docker Compose stack:

| Service | Image | Purpose | Health check |
| --- | --- | --- | --- |
| `postgres` | `postgres:16-alpine` | System of record | `pg_isready` |
| `redis` | `redis:7-alpine` | Celery broker/result backend | `redis-cli ping` |
| `backend` | built from `backend/Dockerfile` | FastAPI API on port 8000; runs migrations and bootstrap at start | `GET /api/v1/system/health` |
| `worker` | same image as `backend` | Celery worker (`--concurrency=2`) for queued analysis/re-analysis | `celery inspect ping` |
| `frontend` | built from `frontend/Dockerfile` | nginx serving the SPA and proxying `/api/` to `backend:8000` | `GET /healthz` |

> **Verification status (updated 2026-12-25).** The stack in this file was built and started locally on Docker Engine 29.7.2 / Compose v5.5.1: `docker compose build` (125 s), `docker compose up -d --wait` (32 s, 5/5 services healthy), nginx `/healthz` `200 ok`, SPA `/` `200`, proxied `/api/v1/system/health` `200` with `"database":"ok"`, `/docs` `404` in production mode, seed-demo of 21 samples over PostgreSQL 16 + Redis 7 + Celery worker, report downloads, and the 5 Playwright E2E journeys. The first build exposed a bug (`frontend/.dockerignore` excluded `nginx.conf`), which was removed. TLS termination, external hosting and the Jenkins pipeline are still unverified; see `docs/VERIFICATION.md` section 0.

## 1. Prerequisites

- Docker Engine with Compose v2 (`docker compose version`), on Linux (recommended) or Docker Desktop.
- `openssl` for secret generation; `curl` for smoke checks.
- Outbound HTTPS access only if you want to build images (Docker Hub base images, PyPI, npm) and for optional TI provider calls at runtime.

## 2. Configure `.env`

```bash
cp .env.example .env
openssl rand -base64 48      # SECRET_KEY
openssl rand -hex 24         # POSTGRES_PASSWORD (URL-safe, embedded in DATABASE_URL)
```

Edit `.env` and set at least:

| Variable | Notes |
| --- | --- |
| `POSTGRES_PASSWORD` | **Required.** URL-safe characters only (`A-Za-z0-9_-`); it is embedded in the `DATABASE_URL` interpolation. |
| `SECRET_KEY` | **Required.** Random, at least 32 characters. Rotating it invalidates all sessions. |
| `ALLOWED_HOSTS` | Add the hostnames users type in the browser (comma-separated, no ports), e.g. `phishlab.example.com,localhost,127.0.0.1,backend,frontend`. Compose defaults reject unknown Host headers. |
| `CORS_ORIGINS` | Normally the browser origin, e.g. `https://phishlab.example.com`. Same-origin SPA → nginx → API does not need CORS beyond this; keep it exact. |
| `COOKIE_SECURE` | `true` when users access the site over HTTPS. |
| `FRONTEND_BIND`, `FRONTEND_PORT`, `BACKEND_PORT` | Defaults: `127.0.0.1:8080` for the UI and `127.0.0.1:8000` for API debugging. |
| `MAX_UPLOAD_MB` | Initial upload size limit (1–100). Runtime setting can adjust within 1–100. |
| `BOOTSTRAP_ADMIN_*` | First admin identity; leave `BOOTSTRAP_ADMIN_PASSWORD` empty to generate a random one written to the data volume. |
| `DOCS_ENABLED` | Keep `false` in production. |
| `VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY` | Optional; empty disables those providers. Never commit real keys. |

All other variables from `.env.example` (`APP_ENV`, `LOG_LEVEL`, `ACCESS_TOKEN_EXPIRE_MINUTES`, `RATE_LIMIT_ENABLED`, provider intervals) have working defaults. Compose reads `.env` automatically from the project directory; the file is git-ignored.

`.env` values are interpolated by Compose; secrets are passed only as container environment variables, never baked into images.

## 3. Build and start

```bash
docker compose build
docker compose up -d --wait --wait-timeout 240
docker compose ps
```

- `backend` receives `PHISHLAB_RUN_MIGRATIONS=1`; its entrypoint runs `python -m app.cli init-db`, which applies Alembic migrations (`upgrade head`) and creates the first administrator if the `users` table is empty. The worker has `PHISHLAB_RUN_MIGRATIONS=0`, so migrations are never run concurrently by two containers.
- `worker` and `frontend` wait for `backend` to become healthy; `backend` waits for PostgreSQL and Redis health.
- The `backend` container runs as non-root user `phishlab` (uid/gid 10001). Persistent data lives in the `phishlab_data` volume mounted at `/var/lib/phishlab`: `artifacts/` (uploaded raw emails, hash-named), `reports/` (generated report files), `secret_key` (only if file-based key storage is used) and `bootstrap_admin_password.txt`. The directory is created `0700`.
- PostgreSQL data is in `postgres_data`; Redis AOF data is in `redis_data`.

## 4. First sign-in

If `BOOTSTRAP_ADMIN_PASSWORD` was empty, the generated password is stored once in the persistent volume:

```bash
docker compose exec backend cat /var/lib/phishlab/bootstrap_admin_password.txt
```

Sign in at `http://<host>:8080` as `admin` (or `BOOTSTRAP_ADMIN_USERNAME`) with that password, change it in **Profile**, then remove the file:

```bash
docker compose exec backend rm -f /var/lib/phishlab/bootstrap_admin_password.txt
```

If you set `BOOTSTRAP_ADMIN_PASSWORD`, it must satisfy the password policy: 12–200 characters, at least three of lower/upper/digit/symbol, and must not contain the username or the email mailbox name (e.g. avoid `admin` and `admin@...`). A non-compliant value makes `init-db` fail and the backend container will not start; check `docker compose logs backend`.

## 5. Loading sample data

The backend image does not include `samples/`. To load the 21 synthetic `.eml` files inside Compose:

```bash
docker compose cp samples backend:/samples
docker compose exec backend python -m app.cli seed-demo --samples-dir /samples
```

Or upload files through **Email Analysis** in the UI. `seed-demo` uploads/analyses every sample (deduplicated) and rebuilds campaign correlation. It is intended for demos/evaluation; do not load synthetic data into a production case database.

## 6. HTTPS and reverse proxy

The bundled nginx listens on plain HTTP port 80 (published as `FRONTEND_PORT`). For production:

1. Terminate TLS at a load balancer or reverse proxy (nginx, Caddy, Traefik, cloud LB) in front of `FRONTEND_PORT`.
2. Keep the public listener on the TLS proxy. For an off-host proxy, explicitly set `FRONTEND_BIND` to a private interface and restrict inbound traffic to the proxy. Forward `Host`, `X-Forwarded-For` and `X-Forwarded-Proto`. The bundled nginx and Uvicorn access logs are disabled to keep case IDs and search terms out of logs. Configure the external proxy to omit request URLs, query strings, cookies and bodies from logs. Application audit events remain enabled.
3. Set `COOKIE_SECURE=true` and set `ALLOWED_HOSTS`/`CORS_ORIGINS` to the public HTTPS origin.
4. Keep `BACKEND_PORT` bound to loopback (default) or remove the port mapping entirely.

The backend adds `Strict-Transport-Security` when `APP_ENV=production` or `COOKIE_SECURE=true`; the SPA sets a strict CSP (`script-src 'self'`), `X-Frame-Options: DENY`, `nosniff`, referrer/permissions policies and COOP. API responses get a stricter CSP.

## 7. Post-start checks

```bash
curl -fsS http://127.0.0.1:8080/healthz                         # -> ok
curl -fsS http://127.0.0.1:8080/api/v1/system/health           # -> {"status":"ok","database":"ok",...}
curl -fsS http://127.0.0.1:8080/ | grep '<div id="root"></div>'
test "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8000/docs)" = "404"
docker compose exec backend id -u                               # -> 10001
docker compose ps                                               # all services healthy/running
```

These are the same checks the Jenkins pipeline runs in its Docker stack smoke-test stage (not executed locally here).

## 8. Operations

### Logs and status

```bash
docker compose ps
docker compose logs -f backend worker
docker compose logs --tail=200 frontend postgres redis
```

Logs never include request bodies, raw email content or secrets. The bootstrap password is written only to the file under `/var/lib/phishlab`, not to logs.

### Stop, restart, upgrade

```bash
docker compose restart backend worker
docker compose down                      # stop, preserve data volumes
docker compose down -v                   # stop and delete PostgreSQL, Redis and artifact volumes (destructive)
```

Upgrades: pull/new source, then `docker compose build && docker compose up -d --wait`. The backend entrypoint applies any new Alembic migrations. Back up first.

### Backups

- **PostgreSQL**: `docker compose exec -T postgres pg_dump -U "$POSTGRES_USER" "$POSTGRES_DB" > phishlab-$(date +%F).sql` (or `pg_dumpall`); restore into an empty database before starting the backend against it.
- **Artifact/report volume**: `docker run --rm -v phishlab_phishlab_data:/data -v "$PWD":/backup alpine tar czf /backup/phishlab_data.tgz -C /data .` (adjust volume name to Compose project prefix if not `phishlab`). Losing this volume loses raw artifacts and report files; investigations remain in PostgreSQL but raw emails become unavailable.
- Back up before upgrades and before running retention cleanup or deleting investigations. Restore is not automated.

### Scaling and workers

- `worker` can be scaled (`docker compose up -d --scale worker=2`) for more analysis throughput; migrations run only in `backend`, so additional workers are safe. Workers share the artifact volume.
- `backend` is intended as a single replica in this Compose file. The rate limiter is in-process; multiple API replicas would each keep their own counters. For horizontal API scaling, add a Redis-backed limiter or proxy-level limits. SSE/long-polling is not used; reports are generated synchronously in the request.
- SQLite is intended for local development/tests only; PostgreSQL is required for Compose/production.

### Maintenance tasks

- Data retention: `docker compose exec backend python -m app.cli retention-cleanup --dry-run` then without `--dry-run`; or admin UI/API `/api/v1/system/retention/cleanup`.
- Rebuild campaigns: `docker compose exec backend python -m app.cli rebuild-campaigns` or admin `POST /api/v1/campaigns/rebuild`.
- Re-queue stuck analyses: admin `POST /api/v1/system/reprocess-pending`.
- Inspect Celery: `docker compose exec worker celery -A app.celery_app.celery_app inspect active`.

### Redis and Celery notes

- Redis runs with AOF (`--appendonly yes`) and `noeviction`; it is storage for queued tasks only. Task arguments carry IDs, not raw email bytes. `TASK_ALWAYS_EAGER=false` in Compose so analysis runs on workers.
- If Redis is lost, queued (not yet started) tasks are lost; the admin `reprocess-pending` action can requeue investigations that are still marked pending.
- Analysis tasks still rely on `artifact_dir` shared between the API (writes) and workers (reads); both mount `phishlab_data`.

## 9. CI/CD (Jenkinsfile)

`Jenkinsfile` is a declarative pipeline with **no suppressed failures** (no `|| true`, no scan ignore lists, no `catchError`).

Agent requirements: Linux with Python 3.12 + `venv`, Node.js 24 + npm, Docker Engine with Compose v2, `curl`, `openssl`. The optional Playwright stage additionally needs Chromium and its system libraries (installed via `npx playwright install --with-deps chromium`, which may require root/sudo on the agent).

Pipeline stages:

1. Toolchain versions.
2. Backend: create venv, install `requirements-dev.txt`, `ruff check app tests`, `bandit -r app -x app/data -f txt`, `pip-audit` for runtime and dev requirements, `pytest` with coverage (`reports/coverage.xml`, `junit-backend.xml`), and an Alembic round-trip (`upgrade head → downgrade base → upgrade head`) on a throwaway SQLite database with a generated CI-only `SECRET_KEY`.
3. Frontend: `npm ci`, `npm run lint`, `npm audit --audit-level=high`, `npm run typecheck`, `npm run test:ci` (JUnit in `reports/junit-frontend.xml`), `npm run build`.
4. Docker: generate an ephemeral `.env.ci` (`umask 077`, random `POSTGRES_PASSWORD`/`SECRET_KEY`, `COOKIE_SECURE=false`, localhost origins), `docker compose --env-file .env.ci config --quiet`, `docker compose --env-file .env.ci build`.
5. Docker stack smoke test: `up -d --wait`, then check `/healthz`, SPA root markup, API health status/database through nginx, docs 404 in production, API container uid `10001`, and `docker compose ps`.
6. Optional (parameter `RUN_PLAYWRIGHT_E2E`, default `false`): install Chromium and run `npm run e2e` against the stack with the bootstrap admin credentials, with shell tracing disabled (`set +x`) so the password is not echoed into the build log.
7. `post { always }`: archive reports, publish JUnit results, `docker compose down -v --remove-orphans`, delete `.env.ci` and temporary migration files.

The Jenkinsfile and Jenkins agent setup were **not executed** in this environment. Commands inside it were individually exercised where possible (pytest coverage/JUnit, npm CI, compose config).

## 10. Troubleshooting

| Symptom | Likely cause / fix |
| --- | --- |
| Backend container exits at start | Invalid `BOOTSTRAP_ADMIN_PASSWORD` (policy), unreachable database, or migration error. Check `docker compose logs backend`. |
| `POSTGRES_PASSWORD must be set` / `SECRET_KEY must be set` from Compose | Missing required value in `.env`. |
| Login works via `127.0.0.1:8000` but not through the domain | `ALLOWED_HOSTS` missing the hostname, wrong `CORS_ORIGINS`, or cookies not sent (`COOKIE_SECURE=true` on plain HTTP). |
| `403 csrf_failed` after signing in | Cookie blocked/expired or stale tab after cookie rotation; reload the page. Check HTTPS/SameSite/cookie settings. |
| Analysis stays queued | Worker down/unhealthy or Redis unreachable. `docker compose ps`, `docker compose logs worker redis`. |
| Upload `413 payload_too_large` | File exceeds `max_upload_mb` runtime setting (1–100), or proxy `client_max_body_size` (110m). |
| Browser 400 "Invalid host header" on `/healthz` | `ALLOWED_HOSTS` applies only to the API; this is from the API when Host is not allowed — add it to `ALLOWED_HOSTS`. |
| `docker compose up --wait` times out | A service failed health checks; inspect logs of postgres/redis/backend/worker/frontend. |

## 11. What is verified vs. unverified

- **Verified locally (2026-12-25):** Docker image builds for backend and frontend, `docker compose up -d --wait` with all five services healthy, container health checks, non-root API user (`uid=10001`), nginx SPA and API proxying, docs disabled in production mode, Alembic migrations on PostgreSQL 16, `seed-demo` over PostgreSQL + Redis + the real Celery worker, report generation/download in four formats, viewer RBAC and CSRF rejection, all 5 Playwright E2E journeys, plus the application tests, lint, audits, frontend build, SQLite migrations and clean-environment installs recorded in `docs/VERIFICATION.md` section 0.
- **Not verified locally:** Jenkins pipeline execution end-to-end (no Jenkins controller/agents), TLS termination / `COOKIE_SECURE=true` / HSTS over real HTTPS, external hostnames, generated-bootstrap-password file path in a container, live threat-intelligence calls with real API keys, multi-user load and large-upload behaviour.
