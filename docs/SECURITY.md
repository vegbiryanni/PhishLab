# PhishLab Security

This document describes the security model, implemented controls, trust boundaries, **security assumptions that have not been tested**, and production-hardening guidance. Security-relevant limitations are repeated in [Known limitations](#10-known-limitations-and-open-items) and `docs/VERIFICATION.md`.

## 1. Threat model and scope

PhishLab processes hostile input: untrusted email messages (`.eml`) with attacker-controlled headers, bodies, URLs and attachments. The primary goals are:

1. Never execute, fetch, render or follow anything contained in an email.
2. Prevent uploaded content from becoming an injection vector (SQL, HTML/XSS, command, log, template, path traversal) or a data-exfiltration pivot.
3. Ensure only authenticated, authorised users can access investigations and stored data; viewers are read-only; only admins manage users/settings and see audit logs.
4. Limit the impact of compromised credentials, malicious threat-intelligence responses and dependency vulnerabilities.
5. Keep secrets and raw email content out of source control, images, API validation errors and logs.

Out of scope: host/OS hardening, container runtime security, network firewalls, TLS termination (see [docs/DEPLOYMENT.md](DEPLOYMENT.md)), email ingestion direct from a mail server (uploads are manual in the current UI/API), and malware sandbox detonation.

## 2. Trust boundaries

| Boundary | Input | Controls |
| --- | --- | --- |
| Browser → nginx | HTTP requests from users | TLS expected in front (not bundled), request body limit (`client_max_body_size 110m`), SPA security headers, `/api/` proxied to the API. |
| nginx → FastAPI | Proxied API requests | Body-size limits, `TrustedHostMiddleware` when `ALLOWED_HOSTS` is restricted (Compose sets it), CORS allowlist, CSP/security headers, validation on every payload. |
| FastAPI → PostgreSQL | Query parameters via SQLAlchemy | ORM parameter binding (no raw SQL string interpolation with user input). |
| FastAPI → Redis | Celery task/job metadata | Authenticated internal network only; no secrets in task arguments (IDs only). |
| FastAPI → filesystem | Hash-named artifacts and reports | Stored outside the web root and never statically served; generated names only; uploads deduplicated by SHA-256. |
| FastAPI → external TI providers | Redacted indicator values | Explicit consent flag, HTTPS-only allowlist, redirect restrictions, size/time caps, per-provider rate limits, sanitised errors. |
| API → browser | JSON responses / report downloads | Security headers on API and SPA, `Content-Disposition` downloads with `nosniff`, CSP on the SPA (`script-src 'self'`); no raw email body fields exist in API responses. |

## 3. Authentication, sessions and CSRF

### Passwords

- Argon2id hashing via `pwdlib` (`Argon2Hasher`; `PASSWORD_HASH_TIME_COST` default 3, tests use 1). Plaintext passwords are never stored or logged.
- Password policy (`validate_password_strength` in `backend/app/core/security.py`): 12–200 characters; at least three of lowercase, uppercase, digits, symbols; cannot contain the username or email mailbox name; rejects a short list of common passwords (`password`, `password123`, `phishlab123!`, `changeme123!`). Enforced on user creation, password change, user-admin reset and CLI `create-admin`/`reset-password`.
- Failed login responses do not reveal whether the username exists; the same `Invalid username or password.` message is returned.
- Login rate limit: 20 attempts / 5 minutes per client IP (`429` + `Retry-After`).

### Bootstrap and no default credentials

- No credentials are hardcoded in source, images or Compose files. `docker-compose.yml` requires `POSTGRES_PASSWORD` and `SECRET_KEY` from the environment/`.env` (git-ignored).
- The first administrator is created only when the users table is empty and `BOOTSTRAP_ADMIN_ENABLED=true`. If `BOOTSTRAP_ADMIN_PASSWORD` is unset, a random strong password is generated and written once to `/var/lib/phishlab/bootstrap_admin_password.txt` inside the persistent data volume (directory mode `0700`, owned by uid 10001; the file is created with restrictive permissions). It is never written to logs. Retrieve it with `docker compose exec backend cat ...` and delete the file after first sign-in.
- The CLI `reset-password`/`create-admin` generate or prompt for passwords; generated passwords are shown once on stdout.

### Session tokens

- Stateless HS256 JWT in the HttpOnly `phishlab_session` cookie (SameSite configurable, default `lax`; `Secure` when `COOKIE_SECURE=true`). `SECRET_KEY` must be a strong random value in production; Compose refuses to interpolate an empty value.
- Decoding pins the algorithm (`HS256`), requires `sub`, `exp`, `iat`, `csrf`, `type`, checks `type == "session"`, and rejects expired tokens.
- The signed `role` claim is informational; each request loads the user from the database and uses the stored role and `is_active`. A deactivated or deleted account is rejected immediately with `401`.
- **Revocation limitation:** tokens are stateless. Password changes/resets and logout do **not** invalidate other already-issued tokens; a copied token remains usable until it expires (default 8 hours; configurable) or until `SECRET_KEY` is rotated (which invalidates all sessions). Password change re-issues cookies for the requesting client only. Deactivating a user is the immediate revocation mechanism.

### CSRF

- Double-submit token: random `phishlab_csrf` token is embedded in the signed JWT as the `csrf` claim and set as a readable cookie. Every unsafe method (`POST`/`PUT`/`PATCH`/`DELETE`) on protected routes must send `X-CSRF-Token` equal to both the cookie and the signed claim; comparison uses `hmac.compare_digest`.
- The check runs for JSON and multipart uploads; it is enforced by the shared route dependencies (`enforce_csrf` via `require_*` and directly in auth routes), so new routes that use the standard dependencies inherit it.
- `POST /auth/logout` intentionally requires no CSRF and simply clears cookies. `POST /auth/login` has no session yet.
- SameSite=Lax plus the double-submit token provides defence in depth for cross-site requests. Setting `COOKIE_SAMESITE=none` requires `COOKIE_SECURE=true` (HTTPS) and is discouraged.
- CORS (`CORS_ORIGINS`) is an explicit allowlist with `allow_credentials=true`, limited methods/headers; empty disables CORS. Compose defaults to the local frontend origin.

## 4. Authorization (RBAC)

- `admin`, `analyst`, `viewer` roles are enforced server-side by `require_admin`, `require_analyst`, `require_any_role` on every route (see the table in `docs/API_DOCUMENTATION.md`).
- Client-side permission checks (`/auth/me.permissions`, route guards, hidden nav items) are UX only. A viewer calling write endpoints directly receives `403 insufficient_role`.
- Ownership rules: notes can only be modified/deleted by their author or an admin (`409 note_not_owned`). Only the note author can be blocked from deletion by `user_has_notes`.
- Self-protection: admins cannot delete themselves, deactivate themselves, demote themselves, or remove/deactivate the last active administrator.
- Demo/verification checks: a viewer session read investigations (`200`) and was denied upload (`403`), settings (`403`), audit logs (`403`), TI lookup (`403`), and a state-changing request without CSRF (`403 csrf_failed`); see `docs/VERIFICATION.md`.

## 5. Input handling and upload safety

- **Static analysis only**: no URL fetching, no attachment execution, no archive extraction, no HTML rendering, no macro execution. HTML attachments are flagged, not rendered.
- **File type/size**: uploads are `.eml` multipart files, validated by content type and size. JSON request bodies over 2 MiB and oversized uploads are rejected with `413 payload_too_large` (middleware for `Content-Length`; the upload handler enforces the runtime byte limit while streaming; nginx enforces `client_max_body_size 110m` for the SPA entry point). Runtime `max_upload_mb` is configurable 1–100 by admins.
- **Storage**: uploaded bytes are stored under `ARTIFACT_DIR` with SHA-256-derived names, deduplicated physically, and are **never exposed** through an API or static route. Original email files cannot be downloaded. Generated reports are served only via the authenticated download endpoint with `Content-Disposition` and `X-Content-Type-Options: nosniff`.
- **Parser safety**: Python's bounded `email` parser (`BytesParser`) handles MIME; malformed messages produce parser warnings rather than crashes. Bodies are kept out of stored analysis results (only character/link counts and structural metadata); sensitive URL query values are redacted in persisted findings/indicators/exports.
- **Injection resistance**: React escapes all rendered strings; there is no `dangerouslySetInnerHTML`, `innerHTML`, `eval` or `new Function` in the frontend source. SQLAlchemy parameter binding is used throughout. Report filenames are server-generated.
- **Error hygiene**: validation errors return only field locations, messages and types (input values omitted). Unexpected exceptions are logged by method/path/type only and returned as a generic `500`.
- **File upload validation assumptions**: the upload content-type check trusts the browser-provided part content type for acceptance; analysis parses the bytes regardless of the declared type. This is acceptable because nothing is executed; see untested paths.

## 6. Threat-intelligence egress

- Environment-only secrets: `VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY`. Keys are read from settings, never accepted via API, never returned by the API (provider serializers expose only `configured`, `enabled`, `env_var` name, etc.), and never logged.
- **Consent**: lookups and enrichment require `consent: true` in the request; missing consent returns `422`.
- **Allowlist**: outbound HTTP goes through `app/integrations/base.py`, which permits only `https` URLs on the provider's allowlisted hosts, rejects embedded credentials, caps response size (750,000 bytes default) and timeouts (8 s default), and disallows redirects except a single validated redirect for RDAP (still restricted to allowed public hosts). Response JSON is parsed defensively and only summary fields are stored/serialized.
- **Redaction**: URL query strings/sensitive parts are redacted before values are sent to providers or stored in indicators/findings.
- **Rate limiting/backoff**: per-provider minimum intervals (`VIRUSTOTAL_MIN_INTERVAL` etc.) raise `ProviderRateLimited`; HTTP 429 is handled without retry storms.
- **Caching**: results and verdicts are cached in `threat_intelligence_results`; `force=true` bypasses cached data within provider limits.
- Keyless providers (URLhaus, DNS/RDAP via dnspython/HTTP) still make outbound network calls at runtime; tests mock HTTP transports and DNS where applicable. Real outbound lookups were **not** exercised in this environment (no keys, no deterministic network).
- DNS lookups use `dnspython`; labels/values sent to DNS and RDAP are derived from user-supplied indicators. This is inherent to TI lookup and requires operator consent/egress policy; private/reserved IPs are rejected for AbuseIPDB.

## 7. Transport, headers and browser protections

- **API** (`SecurityHeadersMiddleware`): on every response — `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy` disabling camera/mic/geolocation/payment/usb, `Cross-Origin-Opener-Policy: same-origin`, `Cache-Control: no-store`, and a strict API CSP `default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'` (documentation paths get a docs-specific CSP only when docs are enabled). HSTS (`max-age=31536000; includeSubDomains`) is added when `APP_ENV=production` or `COOKIE_SECURE=true`.
- **SPA via nginx** (`frontend/nginx.conf`): CSP `default-src 'self'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'; object-src 'none'; img-src 'self' data: blob:; font-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'`; `nosniff`, frame deny, referrer and permissions policies, COOP. `/api/` responses hide backend copies of these headers and re-add a single API CSP so responses are consistent. `server_tokens off`; hashed `/assets` cached 1 year; `index.html` not cached.
- `TrustedHostMiddleware` is active when `ALLOWED_HOSTS` is not `*`. Compose sets `ALLOWED_HOSTS=localhost,127.0.0.1,backend,frontend` by default — **operators must add their real hostnames** or browser requests will be rejected.
- API documentation is disabled by default in production (`APP_ENV=production` + `DOCS_ENABLED` unset/false), returning 404. It can be enabled explicitly with `DOCS_ENABLED=true`.
- TLS is not terminated by the bundled stack; put Compose behind a TLS-terminating proxy/load balancer and set `COOKIE_SECURE=true`. Without HTTPS, cookies lack `Secure`.

## 8. Logging and audit trail

- Audit events are stored in `activity_logs` (actor, action, description, optional investigation reference, JSON metadata) and exposed only to admins via `/api/v1/audit-logs`.
- Recorded events include login success/failure/blocked, logout, profile update, password change/reset, user creation/update/deletion, uploads, analysis completion/failure, investigation updates/deletion, note changes, campaign rebuild/membership changes, report generation/deletion, settings changes, retention cleanup, TI lookups and demo seeding.
- Raw email bodies, attachment bytes, passwords, JWTs, CSRF tokens and API keys are never written to logs or audit details. Failed logins record the client IP and the submitted identifier (truncated) for detection.
- Request logging should be configured at the proxy/uvicorn level with care: URL paths may contain IDs, and query strings for search are user input. Do not enable debug logging of request bodies in production.
- Retention: audit logs older than `audit_log_retention_days` (default 365) and investigations older than `retention_days` (default 90) can be purged via the admin endpoints or `python -m app.cli retention-cleanup`.

## 9. Supply chain and dependency notes

- Runtime and dev Python dependencies are pinned in `backend/requirements.txt` and `backend/requirements-dev.txt`. Frontend dependencies are locked in `frontend/package-lock.json` and installed with `npm ci` in CI/images.
- Local audit results (2026-12-24): `pip-audit -r requirements.txt` and `-r requirements-dev.txt` report **no known vulnerabilities**; `npm audit --audit-level=high` reports **0 vulnerabilities**. CI runs the same checks with no ignore lists.
- **PDF rendering is in-tree** (`backend/app/services/pdf_render.py`) with no third-party PDF/imaging runtime dependency. ReportLab/Pillow were removed after Pillow 13.0.0 had an unfixed advisory (`GHSA-rr9w-vmjp-9cg9`, published 2026-12-22, no patched release). The in-house writer emits a constrained PDF 1.4 layout (Helvetica, ASCII-sanitised text, tables, page breaks, footer).
- Notable pinned runtime versions: FastAPI 0.168.4, Starlette 1.11.2 (transitive), PyJWT 2.15.1, python-multipart 0.0.37, dnspython 2.9.2, SQLAlchemy 2.0.40, Alembic 1.15.2, Celery 5.5.2, httpx 0.28.1, pydantic 2.11.4.
- Frontend install emits `EBADENGINE` warnings on Node 24.12.0 because `jsdom@31.3.0` (and `w3c-xmlserializer@6.0.0`) declare `node ^22.22.2 || ^24.15.0 || >=26.0.0`; installation and tests still pass on Node 24.12.0 (non-fatal npm warnings). Use a newer Node 24.x in CI/production if strict engine compliance is required; JSX runtime tests were verified under the current environment.
- Container images use `python:3.12-slim`, `node:24-alpine`, `nginx:1.27-alpine`; both project images were built and run locally on 2026-12-25 (Compose stack healthy, smoke and E2E checks passed). Dockerfile linting/image scanning (e.g. Trivy on the built images) is not part of `Jenkinsfile` and was not performed for PhishLab, so base-image CVEs are not assessed here.

## 10. Known limitations and open items

See `docs/VERIFICATION.md` for the consolidated list with test status. Security-relevant highlights:

1. **No server-side session revocation on password change/reset/logout** for already-issued JWTs (stateless). Mitigate with shorter `ACCESS_TOKEN_EXPIRE_MINUTES`, account deactivation, or key rotation; a token-version/denylist mechanism in Redis is a planned enhancement.
2. **In-process rate limiter** — not shared across workers/replicas; resets on restart. Login limiting keys on the client IP as resolved by the app/proxy; behind an untrusted proxy, IP spoofing via forwarding headers is possible if uvicorn's proxy trust is misconfigured (`--forwarded-allow-ips *` is used in the container; ensure only your reverse proxy can reach the API container port).
3. **Bootstrap password file** remains on the persistent volume until deleted manually after first sign-in.
4. **CORS + CSRF**: when deploying the SPA and API on different origins, set `CORS_ORIGINS` exactly and keep `COOKIE_SAMESITE` compatible; cross-site cookies require `SameSite=None; Secure`.
5. **No password-history/MFA/SSO**; password reuse is only checked against the current password.
6. **Analysis coverage**: static heuristics only; no sandbox detonation, no archive extraction, no attachment content disassembly. Archive macro/embedded-file detection is signature/name based and can be evaded by crafted files.
7. **Authentication-claim findings are unverified**: SPF/DKIM/DMARC are read from attacker-controlled headers and discounted (`unverified_auth_factor=0.5`), never presented as actual verification results. Real DMARC validation requires receiving the message from a trusted MTA boundary.
8. **Threat-intelligence**: only two keyed providers plus keyless URLhaus/DNS/RDAP; verdicts are advisory, absence of a listing is not evidence of safety, and live provider calls were untested here. External lookups send redacted indicator values to third parties when an analyst consents.
9. **No real-time ingestion, email gateway integration, SIEM/webhook export, or multi-tenancy.** Reports are manual.
10. **Campaign correlation is heuristic** (shared artifacts/metadata similarity); single-member campaigns are intentionally created for higher-risk investigations "awaiting correlation", so campaign counts overstate confirmed campaigns. No attribution claims should be inferred.
11. **Global search is substring-based** over key text fields, not a full-text index; raw bodies are not searchable.
12. **Docker/Compose runtime is verified only on a single local host over HTTP** (2026-12-25: 5/5 services healthy, PostgreSQL 16 + Redis 7 + Celery worker, nginx proxying, seed-demo, API checks). TLS/HSTS/Secure cookies, external hosting and the Jenkins pipeline were not exercised; see `docs/VERIFICATION.md` section 0.
13. **Automated browser coverage is limited**: the 5 Playwright smoke journeys pass against the Compose stack (2026-12-25), but they cover only redirect, health, admin sign-in/overview and the users page. Frontend unit tests cover 16 files / 204 tests with jsdom; the remaining pages, visual regression, responsive layout and accessibility are unverified.

## 11. Production hardening checklist

- [ ] Put the stack behind HTTPS; set `COOKIE_SECURE=true`, `COOKIE_SAMESITE=lax` (or `strict`), and `ALLOWED_HOSTS`/`CORS_ORIGINS` to real hostnames.
- [ ] Generate unique `SECRET_KEY` (≥32 random bytes) and `POSTGRES_PASSWORD`; keep them out of shell history and CI logs; rotate on exposure.
- [ ] Delete `/var/lib/phishlab/bootstrap_admin_password.txt` after first sign-in; change the bootstrap admin password; optionally disable bootstrap after initial provisioning.
- [ ] Restrict `BACKEND_PORT` to loopback/admin networks (default) and firewall all public access except the frontend entry point; terminate TLS before nginx.
- [ ] Keep `DOCS_ENABLED=false` in production.
- [ ] Configure backup/restore for PostgreSQL and the `phishlab_data` volume; test restore.
- [ ] Configure log aggregation without request bodies; set `LOG_LEVEL=INFO` (avoid debug in production).
- [ ] Replace the in-process rate limiter with a Redis-backed limiter or proxy rate limits before scaling horizontally.
- [ ] Review retention periods; run scheduled `retention-cleanup`.
- [ ] Rebuild images regularly to pick up base-image security fixes; run image scanning and `pip-audit`/`npm audit` in CI.
- [ ] Add a token revocation/version mechanism or shorten session lifetime if immediate password-change revocation is required.
- [ ] Ensure the reverse proxy overwrites `X-Forwarded-For`/`Host`; restrict the API container so only the proxy can connect.
