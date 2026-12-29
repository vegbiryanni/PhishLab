# Phase 10 — Defensive hardening and release checks

Session expiry now clears the query and mutation caches. A late profile response cannot restore an expired identity. API requests and report downloads disallow caching and redirects. A download 401 triggers the same expiry handling. The existing CSRF, authorization and checksum checks remain in place.

The Windows launcher serves the compiled UI and API on IPv4 loopback, with strict local cookies, a per-process signing secret, trusted hosts, same-origin requests and production browser policy. It skips automatic administrator creation and uses the existing SQLite workspace with eager tasks. `README.md` covers startup, rebuilding and first installation.

Container defaults publish the UI on loopback and omit nginx and Uvicorn access logs containing case URLs. The frontend image now includes `public/` for the theme bootstrap and local fonts. Compose configuration resolved to `127.0.0.1:8080`. The Docker engine was unavailable; image builds and container runtime checks remain unverified. Before external deployment, follow `docs/DEPLOYMENT.md`, configure TLS, protected secrets, proxy logging and backups, and run the Compose smoke tests.

## Evidence

- Tested both the build and cached launcher paths against a disposable database. No administrative test used the user's local database or the sample review database.
- Python: 76 tests passed with one Starlette test-client deprecation warning. Ruff and `pip check` passed. The configured Bandit run returned no findings. `pip-audit` reported no known vulnerabilities in the installed environment. The npm production audit reported zero advisories. These checks do not certify security.
- Verified all 46 files served by the independent demo preview against the demo build. Browser manifests, dependency reports and screenshots remain local and excluded from Git.
- Frontend: 269 tests, lint, typecheck and production build passed. A fresh local build reproduced all 46 launcher files. Edge completed 322 checks with 110 distinct screenshot hashes verified against the manifest. No page errors, unexpected origins or CSP violations were recorded.
- After shutdown the original database SHA-256 remained `06ca095cb02acdbb37e3b2b3fe8c567e9e645e732ffb31db4ad402167ba2ffba`, with unchanged size and modification time and no SQLite sidecars.
