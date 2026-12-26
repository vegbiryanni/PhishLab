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

168/168 checks passed in headless Edge 159.0.4402.78 with nginx-equivalent CSP. Admin, analyst and viewer exercised dark and light themes at 1440×900 and emulated 390×844. No unexpected console or runtime errors, external browser requests, CSP violations or document overflow observed. Expected responses: three pre-login 401s and two simulated 503s.

## 13. Live and simulated evidence

On the isolated backend an analyst generated four reports in one request. Independent checks matched file size and SHA-256 for PDF (11,077 bytes), JSON (51,226), CSV (2,025) and STIX (21,005). Basic file structure was checked; no full schema validation. Viewer and investigation downloads, admin deletion and cancellation were exercised. Browser interception simulated a mismatch, missing checksum and list outage with recovery. Global search download was not separately browser-tested.

## 14. Artifacts

[Results and hash manifest](phase6-screenshots/phase6-live-results.json) · [51 verified screenshots](phase6-screenshots/). Captures and JSON stay local. The empty state came from the first pass on the same build, before generation. The final pass retained those initial exports and generated another set.

- [Upload landing](phase6-screenshots/analyst-1440-dark-upload.png), [empty](phase6-screenshots/analyst-1440-dark-empty.png), [center](phase6-screenshots/analyst-1440-dark-center.png), [mobile details](phase6-screenshots/viewer-390-light-details.png)
- [Generation](phase6-screenshots/analyst-1440-dark-generate.png), [confirmation](phase6-screenshots/analyst-1440-dark-success.png), [verified download](phase6-screenshots/analyst-1440-dark-verified.png), [workspace](phase6-screenshots/analyst-1440-dark-workspace.png)
- [Filter](phase6-screenshots/admin-390-dark-filtered.png), [paging](phase6-screenshots/viewer-1440-dark-paging.png), [delete confirmation](phase6-screenshots/admin-1440-dark-delete.png), [deleted](phase6-screenshots/admin-1440-dark-deleted.png)
- Simulated: [mismatch](phase6-screenshots/analyst-1440-dark-simulated-mismatch.png), [missing checksum](phase6-screenshots/analyst-1440-dark-simulated-no-checksum.png), [outage](phase6-screenshots/analyst-1440-dark-simulated-outage.png)

## 15. Isolation and handoff

Verification used `verify-phase6.db` and separate artifact and report directories. Verification listeners on 8006/8086 stopped. The existing local review session on 8000/8080 remains available with its separate sample database. The original database retained SHA-256 `06ca095cb02acdbb37e3b2b3fe8c567e9e645e732ffb31db4ad402167ba2ffba`, size 1,929,216 bytes and mtime_ns `1798124538280474700`, without sidecars.
