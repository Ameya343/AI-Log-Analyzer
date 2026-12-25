/* Runs before the page is drawn, so that a chosen light or dark theme does not flash. "auto" follows the system. */
(function () {
  "use strict";
  const KEY = "ala-theme";
  const read = () => { try { return localStorage.getItem(KEY) || "auto"; } catch (e) { return "auto"; } };
  function apply(mode) {
    if (mode === "light" || mode === "dark") document.documentElement.dataset.theme = mode;
    else delete document.documentElement.dataset.theme;
  }
  apply(read());
  window.ALATheme = { get: read, set(mode) { try { localStorage.setItem(KEY, mode); } catch (e) { /* private window */ } apply(mode); } };
})();
