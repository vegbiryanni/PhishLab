/* Applies the persisted color theme before first paint and marks the document
   as script-enabled. Storage key matches the PhishLab web app. */
(function () {
  var root = document.documentElement;
  root.classList.add('js');
  var theme = 'dark';
  try {
    var stored = window.localStorage.getItem('phishlab.theme');
    if (stored === 'light' || stored === 'dark') theme = stored;
  } catch (error) {
    /* Storage may be blocked by browser policy; dark stays the default. */
  }
  root.setAttribute('data-theme', theme);
})();
