# PhishLab API Documentation

All API routes are mounted under `/api/v1` (67 operations). The interactive OpenAPI UI is available only when API docs are enabled (`DOCS_ENABLED=true`, or automatically outside `APP_ENV=production`):

- Swagger UI: `/docs`
- ReDoc: `/redoc`
- Schema: `/openapi.json`

In the Docker Compose stack `APP_ENV=production` and `DOCS_ENABLED=false`; the docs endpoints return `404`. The API container also exposes a loopback-only port (`127.0.0.1:8000` by default) alongside the public nginx entry point (`:8080`).

## 1. Authentication

PhishLab uses a stateless JWT session in an **HttpOnly cookie** plus a **double-submit CSRF token**.

| Cookie | Flags | Purpose |
| --- | --- | --- |
| `phishlab_session` | `HttpOnly`, `SameSite` from `COOKIE_SAMESITE` (default `lax`), `Path=/`, `Secure` when `COOKIE_SECURE=true`, `Max-Age` = token lifetime | Signed HS256 JWT (`sub`, `role`, `csrf`, `type="session"`, `iat`, `exp`, `jti`). `Authorization: Bearer <token>` is also accepted. |
| `phishlab_csrf` | Readable by JavaScript, same lifetime/path/SameSite | Random CSRF token that is also embedded as the `csrf` claim of the JWT. |

### Sign in

`POST /api/v1/auth/login` with `{"username": "<username or email>", "password": "..."}`.

- Sets both cookies and returns `200` with `{"user": {...}, "csrf_token": "...", "expires_at": "..."}`.
- The username lookup is case-insensitive.
- Failed, inactive-account and successful logins are recorded in the audit log (`login_failed`, `login_blocked`, `login`).
- Rate limit: **20 login attempts per 5-minute sliding window per client IP** (HTTP `429 rate_limited`, `Retry-After` header and `error.details.retry_after_seconds`). See [Rate limits](#4-rate-limits).

### CSRF requirements

Every unsafe request (`POST`, `PUT`, `PATCH`, `DELETE`) must send the CSRF token in the **`X-CSRF-Token`** header. The server checks that:

1. the header value equals the `phishlab_csrf` cookie, and
2. the header value equals the signed `csrf` claim inside the session JWT.

The comparison is constant-time. Missing or mismatched tokens return:

```json
{"error": {"code": "csrf_failed", "message": "CSRF validation failed. Reload the application and try again."}}
```

with HTTP `403`. This applies to JSON and `multipart/form-data` uploads alike. `POST /auth/logout` is the only unsafe route that does not require CSRF validation (it always clears cookies and is idempotent).

The frontend reads `phishlab_csrf` from `document.cookie` and adds the header automatically for every non-GET request. When `GET /auth/me` returns a `csrf_token`, it matches the current cookie.

### Session lifetime and revocation

- Sessions expire after `ACCESS_TOKEN_EXPIRE_MINUTES` (default 480 minutes / 8 hours). Expired or malformed tokens return `401 unauthorized`.
- Tokens are stateless: **changing or resetting a password does not revoke other already-issued sessions**. They remain valid until expiry (the current client receives fresh cookies after a password change). Deactivating an account takes effect immediately because every request re-checks `users.is_active`. Rotating `SECRET_KEY` invalidates all sessions.
- Signing in after logout or password change issues a new CSRF token; the frontend re-reads the cookie.

### Current user and permissions

`GET /api/v1/auth/me` returns the public user profile plus:

- `csrf_token` — current CSRF token.
- `permissions` — capability map used by the frontend for navigation/controls (the server still enforces roles on every endpoint):

| Permission | admin | analyst | viewer |
| --- | --- | --- | --- |
| `manage_users` | yes | no | no |
| `manage_settings` | yes | no | no |
| `view_audit_logs` | yes | no | no |
| `upload_email` | yes | yes | no |
| `update_investigations` | yes | yes | no |
| `write_notes` | yes | yes | no |
| `run_intelligence_lookup` | yes | yes | no |
| `generate_reports` | yes | yes | no |
| `manage_campaigns` | yes | yes | no |
| `delete_data` | yes | no | no |

## 2. Roles and authorization

| Role | Capabilities |
| --- | --- |
| `admin` | Everything an analyst can do, plus user management, runtime settings, audit logs, retention/reprocessing, campaign rebuild, provider health checks, deleting investigations, indicators and campaigns. |
| `analyst` | Upload/re-analyze email, update investigations, write/edit/delete notes, run threat-intelligence lookups, generate/delete reports, manage campaigns and campaign members. |
| `viewer` | Read-only access to dashboards, investigations and their tabs, indicators, campaigns, reports, search and system info. |

- Role checks are enforced **server-side** by dependencies (`require_admin`, `require_analyst`, `require_any_role` in `backend/app/api/deps.py`). The role used is loaded from the database user record on every request, not trusted from the JWT claim alone.
- Insufficient role: HTTP `403` with `error.code = "insufficient_role"`.
- Missing/invalid/expired session or deactivated account: HTTP `401 unauthorized`.
- Notes: only the note author or an administrator can edit or delete a note (`409 note_not_owned`).
- Users cannot delete themselves (`self_delete`), deactivate themselves (`self_deactivation`), demote their own admin role (`self_demotion`), or remove/deactivate the last active administrator (`last_admin`). A user who still has authored notes cannot be deleted (`user_has_notes`).

## 3. Error envelope

All errors use a consistent JSON envelope:

```json
{
  "error": {
    "code": "machine_readable_code",
    "message": "Human readable explanation.",
    "details": "optional — object, array or string"
  }
}
```

- Validation failures (`422`) never echo raw input values. `details` is a list of `{field, message, type}` derived from Pydantic's error locations.
- Unexpected exceptions return `500 internal_error` with a generic message; the log records only method, path and exception type (never bodies, headers or query strings).

### Common status and error codes

| HTTP | `error.code` | Meaning |
| --- | --- | --- |
| 400 | `bad_request`, `application_error` | Malformed request or generic application error. |
| 401 | `unauthorized` | Not signed in, invalid/expired session. |
| 401 | `invalid_current_password` | Wrong current password on `POST /auth/change-password`. |
| 403 | `forbidden`, `insufficient_role` | Request forbidden; `insufficient_role` when authenticated but the role is not allowed. |
| 403 | `csrf_failed` | Missing/mismatched `X-CSRF-Token`. |
| 404 | `not_found` | Resource does not exist (or does not belong to the referenced parent). |
| 405 | `method_not_allowed` | HTTP method unsupported for the path. |
| 409 | `duplicate_email` | Uploaded email content already exists and `duplicate_action` was not `new`. `details` includes `duplicate_action: "new"` and the existing investigation reference. |
| 409 | `username_taken`, `email_taken` | Unique constraint conflict when creating/updating a user or changing profile email. |
| 409 | `conflict` | Generic conflict when a more specific code is not set. |
| 409 | `analysis_not_complete` | Report generation or campaign membership requires a completed analysis. |
| 409 | `artifact_missing` | Re-analysis requested but the stored email artifact is missing. |
| 409 | `report_file_missing` | Report download requested but the stored file is missing. |
| 409 | `analysis_in_progress` | Re-analysis requested while the investigation is already queued/running. |
| 502 | `task_dispatch_failed` | Analysis task could not be dispatched (e.g. Redis/broker unavailable); the request fails rather than silently queuing nothing. |
| 409 | `already_grouped`, `already_member` | Campaign membership conflicts. |
| 409 | `self_demotion`, `last_admin`, `self_deactivation`, `self_delete`, `user_has_notes` | User administration safeguards. |
| 409 | `note_not_owned` | Note edit/delete attempted by someone other than the author or an admin. |
| 409 | `password_reused` | New password equals the current password. |
| 409 | `indicator_in_use` | Indicator still referenced and cannot be deleted. |
| 413 | `payload_too_large` | Request exceeds the JSON (2 MiB) or upload limit (`MAX_UPLOAD_MB` + multipart overhead; also enforced while streaming the upload). |
| 415 | `unsupported_media_type` | Uploaded file is not an accepted `.eml` message. |
| 422 | `validation_error` | Request validation failed; `details` lists fields and messages. |
| 429 | `rate_limited` | Rate limit exceeded. `Retry-After` header and `details.retry_after_seconds`. |
| 502 | `provider_error` | Threat-intelligence provider call failed (sanitised). |
| 500 | `internal_error` | Unexpected server error. |

All server responses include `Cache-Control: no-store` and security headers (see `docs/SECURITY.md`).

## 4. Rate limits

Rate limiting is an in-process sliding-window limiter (`backend/app/core/rate_limit.py`), enabled by `RATE_LIMIT_ENABLED=true`.

| Scope | Key | Limit | Window |
| --- | --- | --- | --- |
| `POST /auth/login` | `login:<client IP>` | 20 requests | 300 seconds (5 min) |
| `POST /analysis/upload` | `upload:<user id>` | 60 requests | 600 seconds (10 min) |
| `POST /analysis/{id}/analyze` | `reanalyze:<user id>` | 60 requests | 600 seconds (10 min) |

**When does the limit reset?** The window is a sliding window, not a fixed bucket. Every request is recorded with a timestamp; the oldest requests expire **exactly `window_seconds` after they were made**. A blocked request (HTTP `429`) includes `Retry-After: <seconds>` and `error.details.retry_after_seconds`; the value is `floor(window - (now - oldest_timestamp)) + 1`, i.e. the time until the oldest request in the window expires, after which one more request is allowed. For example, a login blocked at 3 minutes 20 seconds after the oldest attempt will reset within about 101 seconds — not at a wall-clock 5-minute boundary. The counters reset immediately if the API process restarts.

The limiter is per-process and in-memory; with multiple API workers or replicas, each process keeps its own counters. Replace it with a Redis-backed limiter or enforce equivalent limits at the reverse proxy for horizontally scaled deployments.

## 5. Conventions

- IDs are UUID strings. Timestamps are ISO-8601 UTC (`...Z`).
- Paginated list endpoints accept `page` (1-based) and `page_size` (bounded by the endpoint) and return `items` plus `total` (and pagination metadata where noted).
- Original uploaded emails and stored report files are never served as static files. Report content is available only through the authenticated `GET /reports/{id}/download` endpoint. Uploaded raw emails are not downloadable at all.
- Sensitive URL query values, redacted indicator values and never-echoed validation errors are enforced across the API.
- All endpoints except `/system/health` and `/auth/login` / `/auth/logout` require a valid session; unauthenticated calls receive `401 unauthorized`.

## 6. Endpoint reference

Role legend: **Public** = no session required; **Any** = any authenticated role (`admin`, `analyst`, `viewer`); **Analyst+** = `admin` or `analyst`; **Admin** = `admin` only. All unsafe methods require CSRF unless noted.

### 6.1 Authentication — `/api/v1/auth`

| Method | Path | Role | Description |
| --- | --- | --- | --- |
| POST | `/login` | Public | Sign in. Body `LoginRequest{username, password}`. Sets session/CSRF cookies; returns `{user, csrf_token, expires_at}`. Rate limited 20/5 min per IP. |
| POST | `/logout` | Public | Clear session and CSRF cookies. Logs `logout` if the token was valid. No CSRF required. |
| GET | `/me` | Any | Current user profile + `csrf_token` + `permissions`. |
| PATCH | `/profile` | Any + CSRF | Body `UpdateProfileRequest{email}`. Updates own email; `409 email_taken`. Returns updated public user. |
| POST | `/change-password` | Any + CSRF | Body `ChangePasswordRequest{current_password, new_password}`. Verifies current password, enforces policy, rejects reuse (`409 password_reused`), rotates cookies for this client. Other sessions remain valid until expiry. |

### 6.2 Users & Access — `/api/v1/users` (Admin, CSRF on writes)

| Method | Path | Description |
| --- | --- | --- |
| GET | `/users?q=&role=&is_active=` | List users. `role` in `admin|analyst|viewer`; `is_active` boolean. Returns `{users, total}`. |
| POST | `/users` | Create user. Body `UserCreate{username (3–64, [A-Za-z0-9._-]), email, password (12–200, policy), role=viewer}`. `201` with public user; `409 username_taken|email_taken`; `422` for policy violations. |
| GET | `/users/{user_id}` | Get a user. |
| PATCH | `/users/{user_id}` | Update email, role, `is_active`, or reset `password` (`UserUpdate`). Conflicts: `email_taken`, `self_demotion`, `self_deactivation`, `last_admin`. |
| DELETE | `/users/{user_id}` | Delete a user. Conflicts: `self_delete`, `last_admin`, `user_has_notes`. Returns `{message}`. |

### 6.3 Email Analysis — `/api/v1/analysis`

| Method | Path | Role | Description |
| --- | --- | --- | --- |
| POST | `/upload` | Analyst+ + CSRF | `multipart/form-data`: `file` (`.eml`, required) and optional `duplicate_action` (`reject` default, or `new`). Stores the artifact (deduplicated by SHA-256), creates an investigation and enqueues analysis. `201`. Duplicate content: `409 duplicate_email` with `details.duplicate_action = "new"`. Content-type is validated; oversized uploads `413`, non-email files `415`. Rate limited 60/10 min per user. |
| POST | `/{investigation_id}/analyze` | Analyst+ + CSRF | Queue re-analysis of an existing investigation. `202`. `409 analysis_in_progress` while already queued/running. Rate limited 60/10 min per user. |
| GET | `/jobs?limit=25&status=` | Any | Recent analysis jobs (`limit` 1–100). |
| GET | `/{investigation_id}/status` | Any | Current analysis job status/progress for an investigation. |

### 6.4 Investigations — `/api/v1/investigations`

| Method | Path | Role | Description |
| --- | --- | --- | --- |
| GET | `/?page=&page_size=&q=&severity=&status=&analysis_status=&priority=&sender_domain=&campaign_id=&assigned=&created_after=&created_before=&sort=&order=` | Any | List/filter investigations. `sort` defaults to `created_at`, `order` to `desc`. `severity` in `informational|low|medium|high|critical`; `status` in `new|triage|investigating|resolved|false_positive|closed`; `priority` in `low|medium|high|urgent`; `assigned` accepts a user ID. |
| GET | `/compare?left_id=&right_id=` | Any | Side-by-side comparison of two investigations (risk, indicators, findings). |
| GET | `/{investigation_id}` | Any | Investigation detail: investigation, risk, findings, attachments, artifact, campaign, latest job. |
| PATCH | `/{investigation_id}` | Analyst+ + CSRF | Update `status`, `priority`, `assigned_user_id`, `tags`, `closure_reason` (`InvestigationUpdate`). |
| DELETE | `/{investigation_id}` | Admin + CSRF | Delete an investigation and cascade its analysis/results/notes/links/reports, cleaning up files. |
| GET | `/{investigation_id}/overview` | Any | Overview tab payload (risk breakdown, summary). |
| GET | `/{investigation_id}/email` | Any | Email metadata, headers and MIME structure (no raw body). |
| GET | `/{investigation_id}/authentication` | Any | Header-reported SPF/DKIM/DMARC claims, explicitly marked **unverified**. |
| GET | `/{investigation_id}/urls` | Any | Extracted URLs with static heuristic signals and redacted values. |
| GET | `/{investigation_id}/domains` | Any | Sender/URL/domain intelligence with static signals. |
| GET | `/{investigation_id}/attachments` | Any | Attachment metadata, detected types, hashes and risk signals. |
| GET | `/{investigation_id}/content` | Any | Social-engineering content matches and indicators. |
| GET | `/{investigation_id}/iocs` | Any | Indicators linked to the investigation. |
| GET | `/{investigation_id}/notes` | Any | Analyst notes (newest first). |
| POST | `/{investigation_id}/notes` | Analyst+ + CSRF | Create note. Body `NoteCreate{content (1–20000)}`. `201`. |
| GET | `/{investigation_id}/timeline?limit=200` | Any | Merged activity/job/audit timeline (`limit` 1–500). |
| PATCH | `/notes/{note_id}` | Analyst+ + CSRF | Edit note. Body `NoteUpdate{content}`. Author or admin only (`409 note_not_owned`). |
| DELETE | `/notes/{note_id}` | Analyst+ + CSRF | Delete note. Author or admin only (`409 note_not_owned`). |

### 6.5 Indicators / IOC Explorer — `/api/v1/indicators`

| Method | Path | Role | Description |
| --- | --- | --- | --- |
| GET | `/?page=&page_size=&indicator_type=&risk_level=&enrichment_status=&q=&investigation_id=&sort=&order=` | Any | Paginated indicator inventory with occurrence counts and risk/enrichment state. |
| GET | `/types` | Any | Supported indicator types and metadata. |
| GET | `/{indicator_id}` | Any | Indicator detail: linked investigations, redacted value, enrichment results. |
| POST | `/lookup` | Analyst+ + CSRF | Look up an indicator value. Body `IndicatorLookupRequest{indicator_type (url|domain|ipv4|ipv6|sha256|sha1|md5|email|filename), value (1–4096), consent=false, force=false, investigation_id?, providers?}`. **Requires `consent: true`** (422 otherwise). Lookup only — does not create a new indicator unless linked to an investigation; results cached in `threat_intelligence_results`. |
| POST | `/{indicator_id}/enrich` | Analyst+ + CSRF | Enrich an existing indicator. Body `EnrichRequest{consent (must be true), force=false, ...}`. Optional `investigation_id` links a resulting malicious verdict finding. |
| DELETE | `/{indicator_id}` | Admin + CSRF | Delete an indicator (and its TI results). `409 indicator_in_use` when it cannot be removed. |

### 6.6 Threat Intelligence — `/api/v1/intelligence`

| Method | Path | Role | Description |
| --- | --- | --- | --- |
| GET | `/providers` | Any | Provider status list. Each item includes `provider`, `configured`, `enabled`, `requires_api_key`, `env_var`, `configuration_reference`, `supported_types`, `cache_ttl_seconds`, `data_leaves_environment`, `last_health_status`, `last_health_message`, `last_health_check`. The two keyed providers report `configured: false` when their environment variable is empty. |
| POST | `/providers/{provider}/health` | Admin + CSRF | Run/record a provider health check (`provider` in `virustotal|abuseipdb|urlhaus|dns|rdap`). |
| GET | `/results?limit=50&provider=&verdict=` | Any | Recent cached provider results (`limit` 1–200). |

### 6.7 Campaigns — `/api/v1/campaigns`

| Method | Path | Role | Description |
| --- | --- | --- | --- |
| GET | `/?page=&page_size=&q=&status=&severity=&sort=last_seen&order=desc` | Any | List correlated campaigns with member counts and severity. |
| POST | `/rebuild` | Admin + CSRF | Delete all campaigns and rebuild groupings from stored investigations using the runtime correlation threshold. |
| GET | `/{campaign_id}` | Any | Campaign detail with members and reasons. |
| GET | `/{campaign_id}/graph` | Any | Graph payload (`nodes`, `edges`, `legend`, `note`, identifiers) for the campaign graph view. |
| PATCH | `/{campaign_id}` | Analyst+ + CSRF | Update campaign metadata (name/description/status; see `CampaignUpdate`). |
| DELETE | `/{campaign_id}` | Analyst+ + CSRF | Delete a campaign (its investigations remain). |
| POST | `/{campaign_id}/members` | Analyst+ + CSRF | Add an investigation. Body `CampaignMemberAdd`. `409 already_grouped|already_member` conflicts. |
| DELETE | `/{campaign_id}/members/{investigation_id}` | Analyst+ + CSRF | Remove an investigation from the campaign. |

### 6.8 Reports — `/api/v1/reports`

| Method | Path | Role | Description |
| --- | --- | --- | --- |
| POST | `/generate` | Analyst+ + CSRF | Generate report files. Body `ReportGenerateRequest{investigation_id, formats?}` where `formats` is a subset of `["pdf","json","csv","stix"]` (default all four). `201`. One `reports` row is created per format. |
| GET | `/?page=&page_size=&investigation_id=&report_type=` | Any | List reports with `formats` and `type_counts` summaries. |
| GET | `/{report_id}` | Any | Report metadata: `{report, metadata}`. |
| GET | `/{report_id}/download` | Any | Stream the stored report with `Content-Disposition` and `X-Content-Type-Options: nosniff`. Report content is never served statically. |
| DELETE | `/{report_id}` | Analyst+ + CSRF | Delete a report row and its stored file; audit `report_deleted`. |

### 6.9 Security Overview — `/api/v1/dashboard`

| Method | Path | Role | Description |
| --- | --- | --- | --- |
| GET | `/?days=14` | Any | Dashboard root payload (summary stats/trends). `days` bounded (1–365). |
| GET | `/overview?days=14` | Any | Overview payload with `stats`, `trends`, `trend_days`, `risk_bands`, `severity_distribution`, `status_distribution`, `threat_categories`, `top_indicators`, `top_sender_domains`, `recent_campaigns`, `recent_investigations`, `definitions`, `generated_at`. All counts come from the database. |

### 6.10 Audit Logs — `/api/v1/audit-logs`

| Method | Path | Role | Description |
| --- | --- | --- | --- |
| GET | `/?page=1&page_size=25&action=&user_id=&investigation_id=&q=&date_from=&date_to=` | Admin | Paginated audit trail with filters. Never contains raw email bodies. |

### 6.11 Global Search — `/api/v1/search`

| Method | Path | Role | Description |
| --- | --- | --- | --- |
| GET | `/?q=&limit=5` | Any | Cross-entity search over investigations, indicators, campaigns, reports and analyst notes. Returns `{query, groups, total, note}`. Empty `q` returns an empty result with a note. Message bodies are never stored or searched. |

### 6.12 Settings — `/api/v1/settings` (Admin, CSRF on writes)

| Method | Path | Description |
| --- | --- | --- |
| GET | `/settings` | Current runtime settings (max upload MB, score cap, unverified-auth factor, correlation threshold, auto-enrich, retention days, audit log retention, risk weights) plus the rule catalog and score bands. |
| PUT | `/settings` | Update settings. Body `SettingsUpdate` (all fields optional): `max_upload_mb` 1–100, `score_cap` 1–100, `unverified_auth_factor` 0–1, `correlation_threshold` 0.3–1, `auto_enrich`, `retention_days` 1–3650, `audit_log_retention_days` 1–3650, `risk_weights` (rule ID → 0–100). |
| POST | `/settings/reset` | Reset runtime settings to defaults. |
| POST | `/settings/recalculate-risk` | Re-score all stored investigations using current weights/caps/factors (does not re-run parsing or change uploaded artifacts). Returns a summary of updated investigations. |

Secrets (API keys, `SECRET_KEY`, database password) cannot be managed through this API; they come from environment variables only.

### 6.13 System — `/api/v1/system`

| Method | Path | Role | Description |
| --- | --- | --- | --- |
| GET | `/health` | Public | Liveness and database check. Returns `{status: "ok", database: "ok", version, timestamp}` or a non-ok status with HTTP 503. Used by container health checks. |
| GET | `/info` | Any | Non-secret system info: version, environment, limits and configured services status. |
| GET | `/retention` | Admin | Retention status: counts and oldest records relative to the configured retention periods. |
| POST | `/retention/cleanup` | Admin + CSRF | Apply retention cleanup (investigations and audit logs older than configured retention). Returns deletion summary. |
| POST | `/reprocess-pending` | Admin + CSRF | Re-queue analyses for investigations stuck in `queued`/`running` states. Returns a summary. |

### 6.14 Non-API routes

| Method | Path | Description |
| --- | --- | --- |
| GET | `/` | Service info JSON (name, version, API prefix, docs path or `null`, health path, timestamp). |
| GET | `/docs`, `/redoc`, `/openapi.json` | Interactive API docs; only available when docs are enabled (404 in production Compose configuration). |
| GET | `/healthz` | Served by the frontend nginx container; returns `ok`. |

## 7. Data shapes (selected)

These are the stable request/response shapes. Extra fields may be present for forward compatibility.

### Public user (`user_public`)

```json
{
  "id": "uuid",
  "username": "analyst1",
  "email": "analyst1@example.com",
  "role": "analyst",
  "is_active": true,
  "last_login_at": "2026-12-24T08:00:00Z",
  "created_at": "2026-12-01T10:00:00Z",
  "updated_at": "2026-12-24T08:00:00Z"
}
```

### Risk explanation (`risk`)

```json
{
  "score": 73,
  "severity": "high",
  "confidence": 0.82,
  "raw_score": 78,
  "cap_applied": false,
  "breakdown": [
    {"rule_id": "CONTENT_BEC", "category": "content", "label": "...", "evidence": "...",
     "confidence": 0.8, "weight": 15, "contribution": 12.0, "unverified": false}
  ],
  "excluded": [...],
  "category_totals": {...},
  "catalog_version": "1"
}
```

Every value in `breakdown` is explained; the final score equals the sum of contributions (after scaling when `cap_applied` is true). Rule weights and caps are visible in `GET /settings`.

### Report generation request

```json
POST /api/v1/reports/generate
X-CSRF-Token: <csrf>
{
  "investigation_id": "uuid",
  "formats": ["pdf", "json", "csv", "stix"]
}
```

Response (`201`): a list/collection of created report objects (`report_public`) containing `id`, `investigation_id`, `investigation_number`, `investigation_subject`, `report_type`, `generated_by`, `metadata`, `created_at`, `download_url` (e.g. `/api/v1/reports/{id}/download`).

### Indicator lookup request

```json
POST /api/v1/indicators/lookup
X-CSRF-Token: <csrf>
{
  "indicator_type": "domain",
  "value": "suspicious.example",
  "consent": true,
  "force": false,
  "investigation_id": null,
  "providers": null
}
```

`consent` must be `true`; provider selection is restricted to providers that support the indicator type. URL query strings are stripped/redacted before leaving the server.

## 8. Versioning and compatibility

- The current API version is `v1`, mounted at `/api/v1`. Breaking changes would introduce a new prefix; additive fields may appear within `v1`.
- The OpenAPI schema generated at runtime (when docs are enabled) is the authoritative machine-readable reference for field-level types; this document is the human-oriented guide.
