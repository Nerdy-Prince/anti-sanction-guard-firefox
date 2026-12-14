// ================================================================
// AntiSanction Guard v2 — inject-loader.js (ISOLATED world)
// NOTHING executes on load. Background imports spoof.js via importScripts
// then chrome.scripting.executeScript({func: installSpoofs, args:[cfg], world:'MAIN'}).
// This loader only exists to satisfy manifest content_scripts contract;
// no message bridge, no postMessage, no injection.
// ================================================================

(function () {
  "use strict";

  // Loader is a no-op in v2. The actual spoof installation happens via
  // chrome.scripting.executeScript from the background service worker,
  // which calls the exported installSpoofs(cfg) function from spoof.js.
  // This file remains to satisfy manifest v3 content_scripts requirement
  // and avoid regressions in test harness that expects this file.

  console.log("[ASG] inject-loader loaded (v2: no-op, installSpoofs via executeScript)");
})();