// ================================================================
// AntiSanction Guard (Firefox) — fx-compat.js
// ================================================================
// Firefox implements the promise-based `browser.*` API and exposes the
// callback-based `chrome.*` alias for Chrome compatibility. The shared UI
// engine (popup.js / options.js) was written for Chrome and both `await`s
// some calls and passes callbacks to others.
//
// In Firefox the `chrome.*` alias is CALLBACK-ONLY: `await chrome.runtime
// .sendMessage(...)` (no callback) resolves to `undefined` immediately, so
// every awaited call silently loses its result. This shim makes the few
// awaited surfaces promise-correct while leaving the callback call-sites
// exactly as they are.
//
// It is loaded before popup.js / options.js and only fills gaps; it never
// removes behaviour that already works.
(function () {
  "use strict";

  const browserApi = (typeof globalThis.browser !== "undefined" && globalThis.browser) || null;
  const chromeApi = (typeof globalThis.chrome !== "undefined" && globalThis.chrome) || null;

  // If only `browser` exists (no chrome alias), expose it as `chrome` too so
  // the shared engine's `chrome.*` references resolve.
  if (!chromeApi && browserApi) {
    try { globalThis.chrome = browserApi; } catch (e) {}
  }

  const api = globalThis.browser || globalThis.chrome;
  if (!api) return;

  // Wrap a callback/promise method so that calling it WITHOUT a callback
  // returns a promise, and calling it WITH a callback behaves as before.
  function promisify(obj, name) {
    if (!obj || typeof obj[name] !== "function") return;
    const orig = obj[name].bind(obj);
    obj[name] = function (...args) {
      const hasCallback = args.length && typeof args[args.length - 1] === "function";
      if (hasCallback) return orig(...args);
      return new Promise((resolve, reject) => {
        try {
          const maybe = orig(...args, (result) => {
            const le = api.runtime && api.runtime.lastError;
            if (le) { reject(new Error(le.message || String(le))); return; }
            resolve(result);
          });
          // Some Firefox APIs return a promise even with a callback; if so,
          // prefer it so we never settle twice.
          if (maybe && typeof maybe.then === "function") maybe.then(resolve, reject);
        } catch (e) { reject(e); }
      });
    };
  }

  try {
    promisify(api.runtime, "sendMessage");
    if (api.storage && api.storage.local) {
      promisify(api.storage.local, "get");
      promisify(api.storage.local, "set");
    }
    if (api.tabs) {
      promisify(api.tabs, "query");
      promisify(api.tabs, "create");
    }
  } catch (e) {
    console.warn("[ASG] fx-compat shim failed:", e);
  }
})();
