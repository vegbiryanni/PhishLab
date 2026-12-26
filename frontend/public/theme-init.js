/* Applies the persisted color theme before first paint. The storage key must
   stay in sync with frontend/src/lib/theme.ts. It is served as an external
   file because the frontend CSP disallows inline scripts. */
(function () {
  var theme = 'dark';
  try {
    var stored = window.localStorage.getItem('phishlab.theme');
    if (stored === 'light' || stored === 'dark') theme = stored;
  } catch (error) {
    /* Storage may be blocked by browser policy; dark stays the default. */
  }
  document.documentElement.setAttribute('data-theme', theme);
})();
