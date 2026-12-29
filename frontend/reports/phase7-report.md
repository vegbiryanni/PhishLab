# Phase 7 — Administration and audit

The directory summarizes the filtered results. Select a username or Details to inspect the account, review its sign-in history, edit access or reset another user's password. View activity filters events by the acting user. The role matrix documents the current fixed roles; authorization stays on the server.

Deletion requires confirmation. A rejected deletion returns to the directory with the server's explanation. For an author of analyst notes, deactivate the account under Edit access. Self-service password changes go through Profile.

Audit filters include actor, investigation ID, action, text, UTC dates and page size. The URL preserves the applied filters. Frequent actions use global counts. Event details separate actor, target and recorded changes; sensitive metadata keys are masked recursively. A resolved username reflects the current directory unless the event recorded a name. The audit API provides no tamper-resistance guarantee.

## Verification

Used a disposable SQLite copy on loopback ports 8006 and 8086. Browser checks covered account creation, role change, deactivation, reset, deletion, audit attribution, self-deletion protection and restricted routes. Regression tests also cover deletion conflicts, reset confirmation, identity links, role information and nested metadata redaction. Last-admin and note-author enforcement remain server responsibilities; no last-admin removal was attempted.

Local evidence: `phase78.json`, `phase78-screenshots/` and `run78.mjs` in this folder. See the Phase 8 report for shared verification details.
