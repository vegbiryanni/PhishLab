# Phase 8 — Settings, profile and global search

Configuration and searchable risk weights share a draft. Review shows each changed field and its saved and proposed values. Enabling automatic enrichment calls out external transfers. A detected change to the loaded settings prevents saving a stale draft. The API has no atomic version check. Maintenance uses saved settings and is disabled during unsaved edits. System status remains read-only.

Profile separates account security and effective permissions. Password checks provide immediate feedback; the server enforces the full policy. Search category selection persists in the URL. Account results link to a filtered directory. The existing search limit of 15 results per category and report integrity checks remain in place.

The sample preview explicitly sets `VITE_DEMO_MODE=true` at build time. Other builds omit the label by default. The font stack still prefers Moulin and serves Ysabeau Office as the licensed fallback.

## Verification

Headless Edge exercised administrator, analyst and viewer sessions in dark and light themes at 1440×900 and 390×844, with the nginx content security policy. Mobile checks use viewport emulation. The browser run used disposable data for settings saves, password changes and profile updates. The seeded `.local` address failed API validation on resubmission; a valid example.org address confirmed recovery. The sample preview accounts were excluded from these tests.

No retention cleanup, bulk reset, risk recalculation, pending-job dispatch or external enrichment was executed. No backend, schema, dependency or authentication configuration changed.

Combined results: 261 tests across 25 files, 163 production browser checks and 74 verified screenshot hashes. Lint, type checking and production compilation passed. No uncaught page errors, unexpected origins or CSP violations were recorded. The local preview served matching HTML, scripts, styles and WOFF2 files. The original database retained SHA-256 `06ca095cb02acdbb37e3b2b3fe8c567e9e645e732ffb31db4ad402167ba2ffba`, size and modification time, with no sidecars.
