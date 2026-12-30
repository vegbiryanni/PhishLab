# PhishLab — Phase 6: Reports and forensic exports

## 1. Status

Ready for review on `phase-6-reports-forensic-exports`. Implementation `8770ce5` builds on Phase 5 checkpoint `6d16e96`. No merge or push.

## 2. Scope

Reports Center, guided generation, download integrity, report details, upload-first sign-in and home navigation. No backend, schema, report renderer, integration or dependency changes. Phase 7 and AI assistance remain outside scope.

## 3. Entry and home navigation

After ordinary sign-in, admins and users with upload access land on Email Analysis with the file chooser available. Viewers land on Security Overview. Requested deep links retain their path, query and fragment. The sidebar brand links to `/` and closes mobile navigation. A current session stays on its requested route.

## 4. Report inventory

`/reports` displays global format counts separately from the filtered result total. Format, investigation, page and page size persist in the URL. The API orders results newest first. Each row links to its investigation and exposes the recorded author, time, size, severity and risk when available.

## 5. Guided generation

The investigation picker searches stored investigations with server pagination. Generation requires completed analysis, including completion with warnings, and at least one format. The dialog disables submission while pending, reports API errors and links to the investigation’s reports after confirmation. The existing workspace generator remains available.

## 6. Export contents

PDF summarizes analysis, JSON provides structured evidence, CSV contains indicators, and STIX 2.1 uses a JSON bundle. The existing backend excludes raw attachments and email bodies. Results can contain sensitive information. Review before sharing and import CSV fields as text. Renderer changes and spreadsheet sanitization were outside scope.

## 7. Evidence details

The details dialog shows stored metadata, including finding and indicator counts, media type and copyable SHA-256 when present. Values are snapshots at generation time. Absent fields remain unavailable.

## 8. Download integrity

The Reports Center, investigation tab and search downloads use the same authenticated download helper. Web Crypto checks the received bytes against the recorded digest before offering a file. A mismatch blocks saving. Missing or malformed digests and unsupported browser contexts allow an explicitly unverified download. The server can log delivery before the local comparison. A match does not prove origin, custody or subsequent on-disk integrity.

## 9. Permissions and deletion

Viewers can inspect and download. Generation and confirmed deletion require report management access. Deletion removes one file and record while retaining the investigation. Existing session, CSRF and audit endpoints remain in use.

## 10. Design and accessibility

Semantic dark and light themes, responsive rows, labeled inputs, keyboard-accessible controls, focus-managed dialogs and status messages. Checks included Escape, clipboard and navigation from the mobile drawer. Dense lists can scroll vertically. No physical-device, screen-reader or formal accessibility certification.

## 11. Automated checks

Baseline: 243 tests. Final: 250/250 tests across 22 files. `npm run lint`, `npm run typecheck`, `npm run test:run` and `npm run build` passed. A separate production output directory kept verification independent of the active preview. Final HTML SHA-256: `a39711b82769781f38dc7b34ac6eac43122d65d30788be4b92a84a27c7b30478`.

## 12. Browser verification

168/168 checks passed in headless Edge 159.0.4402.78 with nginx-equivalent CSP. Admin, analyst and viewer exercised dark and light themes at 1440×900 and emulated 390×844. No unexpected console or runtime errors, external browser requests, CSP violations or document overflow observed. Expected responses: three pre-login 401s and two 503s from browser error cases.

## 13. Report downloads and browser error handling

On the isolated backend an analyst generated four reports in one request. Independent checks matched file size and SHA-256 for PDF (11,077 bytes), JSON (51,226), CSV (2,025) and STIX (21,005). Basic file structure was checked; no full schema validation. Viewer and investigation downloads, admin deletion and cancellation were exercised. The browser checks supplied mismatched and missing checksums and an HTTP 503 response to exercise warnings and recovery.

## 14. Artifacts

The Phase 6 review verified 51 screenshots, covering the initial empty state, generation, downloads, filtering, paging, deletion and error handling. The final pass retained the initial exports and generated another set. See the [Reports Center](../../docs/screenshots/reports.png).

## 15. Isolation and handoff

Verification used `verify-phase6.db` and separate artifact and report directories. Verification listeners on 8006/8086 stopped. The existing local review session on 8000/8080 remains available with its separate sample database. The original database retained SHA-256 `06ca095cb02acdbb37e3b2b3fe8c567e9e645e732ffb31db4ad402167ba2ffba`, size 1,929,216 bytes and mtime_ns `1798124538280474700`, without sidecars.
