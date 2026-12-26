# PhishLab Architecture

This document describes how PhishLab is put together: runtime topology, backend layering, the analysis pipeline and risk engine, data storage, reporting, threat-intelligence egress, campaign correlation and the frontend application.

## 1. Runtime topology

```text
                         ┌────────────────────────────────────────────┐
                         │  Browser (React 19 SPA, Vite build)        │
                         └───────────────────┬────────────────────────┘
                                             │ HTTP(S), same origin
                         ┌───────────────────▼────────────────────────┐
                         │  frontend container: nginx 1.27            │
                         │  - serves /assets/* and index.html         │
                         │  - SPA history fallback                    │
                         │  - /api/ → http://backend:8000             │
                         │  - /healthz, security headers, 110m limit  │
                         └───────────────────┬────────────────────────┘
                                             │
                         ┌───────────────────▼────────────────────────┐
                         │  backend container: FastAPI + Uvicorn      │
                         │  - /api/v1 (67 endpoints), /health check   │
                         │  - JWT cookie auth + CSRF, RBAC, audit log │
                         │  - entrypoint runs Alembic + bootstrap     │
                         │  - runs as uid 10001                       │
                         └───────┬─────────────────────┬──────────────┘
                                 │                     │
             ┌───────────────────▼──────┐   ┌──────────▼──────────────┐
             │ PostgreSQL 16            │   │ Redis 7 (broker)        │
             │ system of record         │   │         │               │
             └──────────────────────────┘   │         ▼               │
                                            │ Celery worker (same     │
                                            │ image, concurrency 2)   │
                                            └──────────┬──────────────┘
                                                       │ shared volume
                                     ┌─────────────────▼─────────────────┐
                                     │ phishlab_data:/var/lib/phishlab    │
                                     │  artifacts/  reports/  secret_key  │
                                     └───────────────────────────────────┘
```

- **Compose services**: `postgres`, `redis`, `backend`, `worker`, `frontend` on a private bridge network. Only `frontend:80` (published as `8080`) and loopback-bound `backend:8000` are reachable from the host.
- **Migrations**: only the `backend` container runs `python -m app.cli init-db` (entrypoint guard `PHISHLAB_RUN_MIGRATIONS=1`). The worker shares the image with `PHISHLAB_RUN_MIGRATIONS=0` and waits for the API to become healthy.
- **Health checks**: PostgreSQL `pg_isready`, Redis `redis-cli ping`, API `GET /api/v1/system/health` (checks database connectivity), worker `celery inspect ping`, frontend `GET /healthz`.

Local development can run the API alone with a SQLite database (`sqlite:///./phishlab.db` by default) and `TASK_ALWAYS_EAGER=true`, which executes Celery tasks inline.

## 2. Backend structure

```text
backend/app/
├── main.py                  # app factory, middleware wiring, error handlers, lifespan startup
├── celery_app.py            # Celery application, queue "phishlab", eager mode switch
├── tasks.py                 # analyze_investigation, rebuild_campaigns, reanalyze_pending
├── cli.py                   # administrative CLI (init-db, seed-demo, users, retention, ...)
├── core/
│   ├── config.py            # pydantic-settings configuration (env only)
│   ├── database.py          # engine, session factory, get_db dependency
│   ├── security.py          # Argon2 hashing, JWT session tokens, CSRF tokens, password policy
│   ├── middleware.py        # body-size limits + security headers
│   ├── rate_limit.py        # in-process sliding-window limiter
│   ├── errors.py            # AppError hierarchy + error envelope helpers
│   └── time.py              # UTC helpers
├── api/
│   ├── deps.py              # current user, CSRF enforcement, role guards
│   └── v1/
│       ├── router.py        # mounts the 12 endpoint modules under /api/v1
│       └── endpoints/       # auth, dashboard, analysis, investigations, notes, indicators,
│                            # intelligence, campaigns, reports, audit, search, settings,
│                            # system, users
├── models/                  # SQLAlchemy 2 declarative models
├── schemas/                 # Pydantic v2 request/response models
├── integrations/
│   ├── base.py              # HTTP allowlist client, rate limiter, ProviderResult contract
│   └── providers.py         # VirusTotal, AbuseIPDB, URLhaus, DNS, RDAP adapters
└── services/
    ├── analysis/            # static analysis modules + risk engine
    ├── artifacts.py         # hash-addressed storage outside the web root
    ├── audit.py             # activity/audit log writer
    ├── bootstrap.py         # first-administrator creation
    ├── campaigns.py         # correlation + campaign persistence
    ├── comparison.py        # investigation comparison
    ├── intelligence_service.py  # provider orchestration, caching, TI findings
    ├── maintenance.py       # retention cleanup, pending reprocessing
    ├── reporting.py         # evidence package + PDF/JSON/CSV/STIX renderers
    ├── pdf_render.py        # dependency-free PDF 1.4 writer
    ├── sequence.py          # human-readable investigation numbers
    ├── serializers.py       # public JSON shapes (never exposes storage internals)
    └── settings_service.py  # runtime settings (weights, caps, retention, threshold)
```

### Request lifecycle

1. nginx forwards `/api/*` to Uvicorn, preserving `Host` and forwarding client information.
2. `BodySizeLimitMiddleware` rejects oversized JSON bodies and multipart uploads before route handling (upload limit = runtime `max_upload_mb` + 512 KiB multipart overhead).
3. `SecurityHeadersMiddleware` adds CSP, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-Opener-Policy` and HSTS when applicable.
4. Authentication dependencies resolve the session cookie (or Bearer token) to a JWT, load the active user from the database and reject deactivated accounts. Authorization uses the database role, not the JWT role claim.
5. Unsafe methods (`POST`/`PUT`/`PATCH`/`DELETE`) pass through `enforce_csrf`, which requires `X-CSRF-Token` header == `phishlab_csrf` cookie == signed `csrf` claim.
6. Role dependencies (`require_any_role`, `require_analyst`, `require_admin`) enforce authorisation in the backend.
7. Errors are rendered as `{"error": {"code", "message", "details"?}}`; unexpected exceptions return a generic 500 without echoing input and are logged by method/path/type only.

## 3. Data model

All primary keys are UUIDs; JSON payloads use SQLAlchemy's generic `JSON` type so the same models run on PostgreSQL and SQLite.

| Table | Purpose |
| --- | --- |
| `users` | Accounts: username, email, Argon2 hash, role (`admin`, `analyst`, `viewer`), active flag, last login timestamp. Sessions are stateless JWTs; deactivation is checked on every request. |
| `activity_logs` | Audit trail: actor, action, description, optional investigation reference, JSON metadata. |
| `investigations` | Case record: investigation number, sender/recipient metadata, subject, risk score/severity/confidence, analysis status, triage status, priority, assignment, tags, campaign link. |
| `email_artifacts` | Hash-addressed original message references (deduplicated physically on disk). |
| `analysis_jobs` | Queued/running/completed analysis jobs and errors. |
| `analysis_results` | Per-module persisted output: email metadata, authentication, URLs, domains, attachments, content, IOCs, risk. |
| `findings` | Individual rule findings with severity, evidence, confidence, risk contribution, recommended action. |
| `attachments` | Attachment metadata, hashes, detected type, risk level; no executable content is retained for download. |
| `analyst_notes` | Investigation notes with author, timestamps and soft-delete/update tracking. |
| `indicators` / `investigation_indicators` | Normalized IOC catalogue (`value_hash = sha256(type:normalized_value)`), redacted display value, enrichment state, risk; many-to-many links to investigations. |
| `threat_intelligence_results` | Provider responses, verdicts, cache TTL and linkage to indicator/investigation. |
| `integrations` | Per-provider enabled/configured status derived from environment configuration. |
| `campaigns` / `campaign_investigations` | Correlated campaign clusters and membership with confidence and reason. |
| `reports` | Report metadata (type, size, SHA-256, generator, storage reference). |
| `system_settings` | Runtime settings JSON (weights, caps, threshold, retention, auto-enrich, max upload). |
| `counters` | Monotonic sequences for human-readable identifiers (e.g. `PHL-YYYY-NNNNNN`). |

Alembic migrations live in `backend/migrations/`; SQLite batch mode is enabled automatically for offline/online SQLite runs, and the single initial revision supports both `upgrade head` and `downgrade base`.

## 4. Analysis pipeline

Entry points: `POST /api/v1/analysis/upload` (stores the artifact, creates the investigation, enqueues analysis) and `POST /api/v1/analysis/{id}/analyze` (re-analysis). Tasks run inline when `TASK_ALWAYS_EAGER=true`, otherwise on the Celery `phishlab` queue.

```text
raw .eml (bytes)
   │
   ├─► storage: hash-named artifact (deduplicated)
   │
   ▼
email_parser ──► metadata, headers, MIME structure, sanitized preview stats, attachments (in memory)
   │
   ├─► header_analyzer ────────┐
   ├─► authentication_analyzer │  (header-claim results, explicitly "unverified")
   ├─► url_analyzer ───────────┤
   ├─► domain_analyzer ────────┤──► findings (rule_id, category, severity, confidence, evidence)
   ├─► attachment_analyzer ────┤
   ├─► content_analyzer ───────┘
   ├─► ioc_extractor ──────────► indicators (redacted values, normalized keys)
   │
   ▼
risk_engine ──► weighted score, severity band, breakdown, exclusions, confidence
   │
   ▼
persistence: analysis_results, findings, attachments, indicators, investigation fields
   │
   ├─► campaign correlation (if risk >= 20)
   ├─► optional auto-enrichment (off by default; requires configured providers)
   └─► audit log: analysis_completed (or failure recorded on the job/investigation)
```

Key properties:

- `analyze_email_raw(raw, risk_config)` is pure with respect to external state and returns a complete result dictionary; the API layer persists it via `process_investigation_analysis`.
- The parser never writes full raw bodies to `analysis_results`; only character/link counts and structural metadata are kept. Bodies are never included in logs.
- URLs are tokenised statically; they are never requested, resolved or rendered. Sensitive query values are redacted in stored findings and indicators.
- Attachments are processed in memory; extensions/macros/archives are inferred from names, declared MIME types, signatures and bounded header inspection. Archive contents are not extracted and HTML attachments are not rendered.
- Analysis failures are recorded on the investigation/job and audited; the API returns an error envelope rather than partial success.

### Risk engine

Implemented in `risk_rules.py` (catalog, weights, caps) and `risk_engine.py` (evaluation):

1. **Catalog**: 56 rules across 22 categories, each with a default weight, severity, category, label and source module. Rule IDs from email headers/URLs/content carry a confidence.
2. **De-duplication**: at most one contribution per rule and per shared feature (strongest occurrence wins).
3. **Category caps** limit related-rule inflation (e.g. `suspicious_url` 40, `malicious_attachment` 45, `brand_impersonation` 24, `authentication` 14, `url_obfuscation` 15, `header_anomaly` 20).
4. **Unverified authentication discount**: `AUTH_*` rules derived from header claims are multiplied by `unverified_auth_factor` (default `0.5`).
5. **Confidence floor**: findings below `0.30` confidence (or with zero weight) are excluded from scoring but remain visible in the breakdown as excluded.
6. **Global cap**: when the weighted total exceeds `score_cap` (default 100), contributions are scaled proportionally and `cap_applied` is recorded; the explanation always adds up to the final score.
7. **Bands**: 0–19 informational, 20–39 low, 40–59 medium, 60–79 high, 80–100 critical.
8. **Runtime tuning**: admins can change rule weights (0–100), score cap, unverified-auth factor and correlation threshold through `PUT /api/v1/settings`; existing investigations can be rescored with `POST /api/v1/settings/recalculate-risk`.

The same configuration is persisted in `system_settings` and applied to new analyses and recalculations.

## 5. Campaign correlation

`services/campaigns.py` groups investigations that likely belong to the same phishing effort:

- Only investigations with `risk_score >= 20` participate.
- Two investigations are compared using weighted similarity over shared technical features (indicator overlap such as URLs/domains/hashes, sender domain, subject/body-template similarity, attachment hints) and metadata. The runtime `correlation_threshold` (default `0.55`) decides whether an edge exists.
- Connected components become campaigns; each investigation belongs to at most one campaign.
- High-risk investigations without a correlated peer are kept in single-member campaigns marked as awaiting correlation, so analysts can see unclustered threats.
- Every membership stores a confidence and readable reason; the graph endpoint returns nodes (investigations) and edges (shared evidence) for the React Flow view.
- Analysts can rename/update campaigns or add/remove members; admins can rebuild all campaigns from scratch (`POST /api/v1/campaigns/rebuild` or the `rebuild-campaigns` CLI). Grouping is presented as a correlation hypothesis, never attribution.

## 6. Threat-intelligence subsystem

- `integrations/base.py` provides an allowlist-only HTTPS JSON client: host allowlist per provider, no embedded credentials in URLs, limited redirects (a single redirect only for RDAP when it stays on an allowed host and is not a redirector), response-size caps, no raw error-body relay, and a per-provider minimum-interval limiter that raises `ProviderRateLimited`.
- `integrations/providers.py` implements five adapters with a shared `ProviderResult` shape (`provider`, `status`, `verdict`, `summary`, `data`, `error`, `supported_types`):
  - **VirusTotal** (`VIRUSTOTAL_API_KEY`) for URLs, domains, IPv4 and hashes.
  - **AbuseIPDB** (`ABUSEIPDB_API_KEY`) for globally routable public IPs only.
  - **URLhaus** (keyless) for hosts/domains/URLs.
  - **DNS** (keyless) via `dnspython`.
  - **RDAP** (keyless) via `rdap.org` with redirect validation.
- Keyed providers report `configured=false` / `status="not_configured"` when no key is set; the platform remains fully functional without keys.
- `services/intelligence_service.py` requires `consent=true`, validates and redacts indicator values before external calls, selects supporting providers, persists results in `threat_intelligence_results` (served from cache unless `force=true`), records provider health, and can convert "malicious" verdicts into the `TI_KNOWN_MALICIOUS_IOC` finding on an investigation (weight 30).
- Enrichment is manual by default (`auto_enrich=false`); admins can enable auto-enrichment in runtime settings when at least one provider is configured.

## 7. Reporting

`services/reporting.py` builds an evidence package from persisted results (investigation metadata, risk breakdown, unverified authentication claims, findings, content matches, URLs, domains, attachments, indicators with redacted secrets, notes and timeline) and renders four formats:

| Format | Renderer | Notes |
| --- | --- | --- |
| `pdf` | `services/pdf_render.py` | Text-focused A4 PDF 1.4 generated in-tree: Helvetica regular/bold, wrapped paragraphs, ruled tables with repeated header rows, page breaks, page-number footer, metadata. No third-party PDF or imaging dependency. |
| `json` | `render_json` | Complete machine-readable evidence package. |
| `csv` | `render_csv` | Indicator export (IOC-focused), redacted values. |
| `stix` | `render_stix` | STIX 2.1 bundle with deterministic UUIDv5 identifiers and indicator patterns. |

Each generated format creates one `reports` row pointing to a file stored by `artifacts.get_storage().save_report(...)` under `REPORT_DIR`. Files are served only through `GET /api/v1/reports/{id}/download` with a role check, `Content-Disposition` and `X-Content-Type-Options: nosniff`; deleting a report removes both the row and the stored file.

## 8. Frontend structure

```text
frontend/src/
├── main.tsx                 # QueryClientProvider → BrowserRouter → AuthProvider → App
├── App.tsx                  # route table, RequireAuth / RequireAdmin / RequirePermission, lazy pages
├── components/
│   ├── Layout.tsx           # sidebar/topbar shell, global search, role-aware navigation, Suspense outlet
│   ├── AuthProvider.tsx     # /auth/me session loading, login/logout, auth-expired event handling
│   ├── ui.tsx               # design-system primitives (buttons, cards, modal, tabs, select, table pieces…)
│   ├── shared.tsx           # badges, stat cards, severity helpers, risk score badges
│   └── SummaryGrid.tsx      # summary tiles for investigations/indicators
├── lib/
│   ├── api.ts               # typed fetch client: credentials include, CSRF header, FormData uploads, blob downloads
│   ├── auth-context.ts      # auth context contract with permission helper
│   ├── format.ts            # formatting and severity/status helpers
│   └── cn.ts
├── pages/                   # one component per top-level page
│   └── investigation/       # InvestigationDetailPage + 11 tabs
└── test/                    # Vitest setup
```

### Routes

| Path | Page | Access gate (UX; server enforces) |
| --- | --- | --- |
| `/login` | Sign in | Public |
| `/` | Security Overview dashboard | Authenticated |
| `/analysis` | Email Analysis (upload) | `upload_email` permission |
| `/investigations` | Investigation queue | Authenticated |
| `/investigations/:id` | Investigation detail (index → OverviewTab) | Authenticated |
| `/investigations/:id/email` | EmailTab | Authenticated |
| `/investigations/:id/authentication` | AuthenticationTab | Authenticated |
| `/investigations/:id/urls` | UrlsTab | Authenticated |
| `/investigations/:id/domains` | DomainsTab | Authenticated |
| `/investigations/:id/attachments` | AttachmentsTab | Authenticated |
| `/investigations/:id/content` | ContentTab | Authenticated |
| `/investigations/:id/iocs` | IocsTab | Authenticated |
| `/investigations/:id/timeline` | TimelineTab | Authenticated |
| `/investigations/:id/notes` | NotesTab | Authenticated |
| `/investigations/:id/reports` | ReportsTab | Authenticated |
| `/intelligence` | Threat Intelligence | Authenticated |
| `/iocs` and `/iocs/:indicatorId` | IOC Explorer and indicator detail | Authenticated |
| `/campaigns` and `/campaigns/:campaignId` | Campaign Intelligence and graph/detail | Authenticated |
| `/reports` | Reports library | Authenticated |
| `/audit-logs` | Audit logs | Admin |
| `/users` | Users & Access | Admin |
| `/settings` | Runtime settings | Admin |
| `/profile` | Profile & password | Authenticated |
| `/search` | Global search | Authenticated |
| `*` | 404 page | Authenticated (unauthenticated users are redirected to `/login`) |

- Pages are lazy-loaded per route with `React.lazy` and a `Suspense` fallback inside the layout, keeping the initial bundle small (Vite `manualChunks` splits React, TanStack Query, charts, React Flow, UI and table vendors).
- `AuthProvider` loads `/api/v1/auth/me` once on mount. The API client attaches `credentials: 'include'` and reads `phishlab_csrf` into `X-CSRF-Token` for every unsafe method, including multipart uploads. A 401 on a non-auth endpoint dispatches `phishlab:auth-expired` to clear the session.
- TanStack Query manages server state (default `staleTime` 15 s, no refetch on window focus, single retry for non-4xx errors); mutations invalidate related keys.
- Visualisation: Recharts on the dashboard (risk trends and distributions), TanStack Table for sortable/filterable lists where used, `@xyflow/react` for campaign graphs, Radix primitives for accessible menus/dialogs/tabs/tooltips/switches.
- Navigation hides links the signed-in role cannot use; the backend remains the source of truth and returns `403 insufficient_role` if called directly.

## 9. Design decisions and trade-offs

- **SQLite-compatible models** keep local development and tests dependency-free while PostgreSQL remains the production store in Compose.
- **Generic JSON columns** for analysis payloads avoid dialect-specific JSONB migrations while retaining indexable scalar columns for filtering and sorting.
- **Synchronous SQLAlchemy** inside FastAPI dependencies keeps the code simple and deterministic; long-running analysis is offloaded to Celery in production.
- **In-process rate limiter**: adequate for a single API replica; for horizontal scaling, replace `SlidingWindowLimiter` with a Redis-backed implementation (public `check` signature is stable) or enforce equivalent limits at the reverse proxy.
- **In-tree PDF writer**: avoids shipping an imaging library (Pillow), which recently had an unpatched advisory with no fixed release, and keeps the API image small. It deliberately supports only the report subset (Helvetica fonts, ASCII-sanitised text, tables, page breaks).
- **Artifact deduplication**: identical uploaded messages share a physical file; deleting the last investigation referencing an artifact is handled by storage cleanup. Investigation deletion cascades findings, notes, links and reports while audit history remains.
- **Client IP handling**: rate limits key on the client address resolved from proxy headers; deploy behind a trusted reverse proxy only and configure the proxy to overwrite client-supplied forwarding headers.
