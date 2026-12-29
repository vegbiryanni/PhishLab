# Phase 9 — Workspace navigation and accessibility

The header now includes **Jump to** (Alt+J). Typing filters pages locally using the same permission filters as the sidebar. Enter opens the first match, Tab reaches individual links and Escape closes the dialog. `/` and Ctrl/Cmd+K still focus global search. The keyboard shortcut handler yields to dialogs and menus.

The skip link targets the main content. Route titles and announcements use section names without search terms or case identifiers. Keyboard focus is visible on shared controls and within table rows. The back-to-top action appears after one viewport of scrolling and returns focus to the main content.

Compact tables are optional. The local preference affects shared data tables on fine-pointer devices; touch layouts keep the original spacing. Global search keeps keystroke updates inside its own component. The desktop sidebar is memoized. The login resource trace confirmed the bundled font loaded while charts, graph and administrative chunks stayed deferred.

Verification used headless Microsoft Edge, dark and light themes, three roles, 1440×900 and 390×844 viewports and reduced motion. These are browser checks, with no physical-device, screen-reader or formal WCAG certification. Local evidence is in `phase910.json`, `phase910-login.json` and `phase910-screenshots/`.
