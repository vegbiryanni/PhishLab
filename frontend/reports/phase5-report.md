# PhishLab — Phase 5: Campaign Intelligence and Relationship Graph

## 1. Review status

Ready for review on `phase-5-campaign-intelligence`. Source checkpoint `ee77bca` follows Phase 4 commit `41e6fb6`. The branch remains local and unmerged.

## 2. Scope

Updated campaign routes, layout theme selection, tests and documentation. The existing backend, database schema, correlation algorithm, authentication, CSRF handling, audit behavior and dependencies remain unchanged. Phase 6 and AI assistance are outside this work.

## 3. Baseline

Before implementation, lint, typecheck and 234 tests passed. The isolated data set began with 19 campaigns, including a three-investigation cluster and 18 single-member groups.

## 4. Campaign queue

`/campaigns` supports search by name, number or description, severity and status filters, sort order, paging and URL persistence. Status counts cover the inventory; matching totals follow the active filters. The saved threshold comes from the API. Each row links to the overview and graph.

## 5. Overview and interpretation

The overview ranks up to five investigations by risk and displays the backend risk summary. Comparison signals describe a stored match at grouping time. Membership can subsequently change. A single-member group shows “Awaiting corroboration” because a seed can contain self-comparison signals. Shared infrastructure alone cannot identify an attacker.

## 6. Relationship graph

`/campaigns/:campaignId?view=graph` loads `/campaigns/{id}/graph` on demand. React Flow lays out campaign, investigation and shared indicator nodes in three columns. Edges use API source and target IDs. The verification cluster contained 16 nodes and 38 edges, including 12 shared indicators.

## 7. Inspection

Selection highlights direct connections and opens an inspector with evidence and internal navigation. Search includes matches and their immediate neighbors. Type filtering limits indicator nodes. Zoom, pan, fit, browser-supported fullscreen and a relationship table provide alternate ways to inspect the data. Graph search uses the returned graph fields, which can contain shortened subjects and values.

## 8. Membership and shared indicators

Investigations show membership confidence, recorded reasons, available signals, risk and workflow. Seed, manual, correlated, stale and unspecified records have distinct labels. The graph endpoint caps shared indicators at 24. The separate shared indicators view uses every row supplied by campaign detail, with links to member cases and IOC records. Copy uses the API display value.

## 9. Timeline

The timeline orders valid campaign creation, current investigation creation and recorded manual addition timestamps. Delivery times, removed members and complete change history cannot be reconstructed from these responses.

## 10. Management

Viewers can inspect evidence. Analysts and administrators can edit campaign metadata, add eligible completed investigations, remove members and delete groups. Removing the last member deletes the campaign. Confirmation dialogs explain the consequences. Successful changes invalidate affected queries.

Only administrators can rebuild all campaigns. The dialog warns that names, descriptions and statuses reset and membership links may be lost. A run-specific threshold must be between 0.3 and 1.0; leaving it blank uses the saved setting.

## 11. Presentation and accessibility

Both routes use semantic themes and local fonts. The graph supports keyboard selection and a table alternative. The inspector stacks below the canvas on narrow screens. At mobile fit scale, dense labels can require zoom or the table. Wide evidence tables scroll internally. The browser used reduced motion. Physical devices, screen readers and formal WCAG conformance were outside verification.

## 12. Automated checks

`npm run lint`, `npm run typecheck`, `npm run test:run` (243/243 across 21 files), `npm run build` and Git whitespace checks passed. Production `dist/index.html` SHA-256: `2824fc299e311a786c2c10a937933833f946fa9c295b30ca37a63639ff49471e`.

## 13. Production browser results

298/298 checks passed in headless Microsoft Edge 159.0.4402.78 through a local static proxy matching nginx CSP. Admin, analyst and viewer used dark and light themes at 1440×900 and emulated 390×844. The run exercised keyboard selection, filtering, table navigation, internal destinations, queue paging and all five views. Desktop checks included zoom, fit and fullscreen. No unexpected console or runtime errors, external browser requests, CSP violations or document overflow were observed.

Analyst actions covered edits, duplicate membership (409), addition, removal, last-member removal and deletion. An administrator rebuilt the campaigns. The viewer issued no writes. Browser retry checks supplied two HTTP 503 responses before retrying the backend. Three pre-login session checks returned the expected HTTP 401.

## 14. Evidence

The Phase 5 checks verified 116 screenshot hashes covering the queue, filters, graph, timeline, membership actions and recovery. See the [current campaign graph](../../evidence/screenshots/campaign.png) and [membership results](../../evidence/test-results/investigation.json).

## 15. Data integrity and cleanup

The verification backend used `verify-phase5.db`, a disposable copy of Phase 4 test data. The rebuild replaced fixture campaign IDs; replay requires a fresh copy of the original fixture. Both services stopped and ports 8000 and 8080 had no listeners. `backend/phishlab.db` retained SHA-256 `06ca095cb02acdbb37e3b2b3fe8c567e9e645e732ffb31db4ad402167ba2ffba`, size 1,929,216 bytes and mtime_ns `1798124538280474700`, with no sidecars. Work stops for review.
