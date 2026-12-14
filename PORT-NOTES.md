# AntiSanction Guard — Firefox `background.js` port notes

This file records exactly what changed when the Chrome MV3 build
(`anti-sanction-guard-v3`) was ported to Firefox, and why. The engine, the
geo-profile database, the page-side spoof and the UI are shared; only the
platform layer differs.

The guiding rule: **lay the first brick straight.** Where Chrome's model was
a workaround (a text PAC, a guessed-at system proxy), Firefox offered the
real API, so the port uses it rather than emulating the workaround.

---

## 1. Proxy routing: PAC → `proxy.onRequest`

| | Chrome build | Firefox build |
|---|---|---|
| Mechanism | generate a PAC string, `chrome.proxy.settings.set({mode:"pac_script", pacScript:{data, mandatory:true}})` | `browser.proxy.onRequest` returns a `ProxyInfo` (or `undefined`) per request |
| Fail-closed lever | `mandatory:true` (a bad PAC refuses DIRECT, fires `onProxyError`) | an invalid entry is a **thrown error**, not a silent DIRECT; the kill-switch DNR block is the fail-closed layer |
| The `socks5://…` leak class | a PAC entry written as a URL parsed as an unknown keyword → empty proxy list → silent DIRECT | impossible: routing returns a typed object |
| System route | fall back to `chrome.proxy` `mode:"system"` | return `undefined` → "no opinion", Firefox uses the browser/OS proxy |

The routing **decision is identical**, in the same order, so behaviour is
preserved. `routingDecisionForHost(host, route)` mirrors `FindProxyForURL`:

1. Iranian domain (`IRANIAN_DOMAINS`) or `.ir` TLD → DIRECT
2. compat site (only when compat mode is on) → DIRECT
3. user bypass entry → DIRECT
4. IPv6 literal: `::1` DIRECT, any other literal → tunnel
5. plain host name (no dot) → DIRECT (intranet)
6. private IPv4 literal (10/8, 172.16/12, 192.168/16, 127/8, 169.254/16) → DIRECT
7. everything else → the tunnel proxy

The live snapshot the listener reads is `proxyRoute`, rebuilt by `applyAll`
on every cycle. The listener never touches storage, so it stays synchronous
and cheap.

`proxyInfoForProxy()` maps the stored config to Firefox's `ProxyInfoData`
shape: `socks5 → type:"socks"`, `socks4 → "socks4"`, `http → "http"`,
`https → "https"`, and SOCKS always sets `proxyDNS:true` so DNS is resolved
at the proxy (no resolver leak).

---

## 2. System proxy / system VPN detection — the core of this port

Chrome had **no** way to read the OS proxy; the original code documented
this at length (a Windows `v2rayN`/Clash "system proxy" installs no adapter
and does not appear in `chrome.system.network`). Firefox does expose it:
`browser.proxy.settings.get()` returns the live `network.proxy.type` pref.

`effectiveProxyConfig()` classifies it:

| `proxyType` | meaning | counts as a route? |
|---|---|---|
| `none` | no proxy | no |
| `manual` | explicit http/ssl/socks host:port | **yes** |
| `autoConfig` | a PAC URL | **yes** |
| `autoDetect` | WPAD | **yes** |
| `system` | "use system/OS proxy" — **also the factory default** | **no** (not on its own) |

Plus `levelOfControl === "controlled_by_other_extensions"` → **yes** (another
extension, e.g. a proxy/VPN manager, owns the route).

This is exactly the split the Chrome build wanted: a positively-configured
proxy is a real route; a bare `system` (which every user has) is not proof
of anything, so the **exit-IP probe** remains the universal backstop.

### Behaviour that follows

- A detected system proxy makes the extension **defer** (return `undefined`
  per request) instead of layering its own proxy on top — no double-hop.
- `detectSystemVPN()` returns the OS proxy **host:port** (from the `socks`
  or `http` field), so the popup can show the user exactly what Firefox is
  routing through — "system proxy treated like an ordinary port proxy".
- `vpnMethod` becomes one of: `manual-proxy`, `pac`, `wpad`, `system`,
  `none`, `system-proxy-extension`, `system-proxy-leak`,
  `system-proxy-unverified`, or `exit-ip`.

---

## 3. Kill-switch (declarativeNetRequest)

The DNR kill-switch, the Accept-Language rule and the UA rule port with two
Firefox-specific fixes:

- **Resource types**: Firefox's `ResourceType` enum has no `webtransport`
  or `webbundle`; an unknown value rejects the **whole** rule. The list is
  pinned to Firefox's schema (`main_frame … beacon, json, other`).
- **Canonical domains**: Firefox rejects `excludedInitiatorDomains` (and
  `excludedRequestDomains`) values that are not plain canonical domains — an
  IP literal, a wildcard or an extension id invalidates the entire update,
  which would silently drop the block. `canonicalDomains()` filters the
  exempt set, and the old `excludedInitiatorDomains:[extension-id]` entry was
  removed (the positive probe-allow rule already covers recovery).

Everything else (the block rule, the probe-allow rule at higher priority,
the idempotence guard, the minimal-exemption fallback) is unchanged.

---

## 4. Events and permissions

| Purpose | Chrome | Firefox |
|---|---|---|
| PAC/config error → seal | `chrome.proxy.onProxyError` | `browser.proxy.onError` |
| Proxy auth | `onAuthRequired` `["asyncBlocking"]` | `onAuthRequired` `["blocking"]` (perm `webRequestBlocking`) |
| Network interfaces | `chrome.system.network` (ChromeOS-only) | not present — replaced by `proxy.settings` |
| Geolocation pref | `privacy.network.geolocationEnabled` | **not a Firefox pref** — geo modes are enforced in `spoof.js` only |
| WebRTC pref | `privacy.network.webRTCIPHandlingPolicy` | same pref, same values (ports unchanged) |

Manifest changes: `background.service_worker` → `background.scripts`
(persistent event page), `options_page` → `options_ui`, added
`browser_specific_settings.gecko` (`strict_min_version` 142.0, which is when
`data_collection_permissions` was introduced), permissions
`webRequestBlocking` + `declarativeNetRequestWithHostAccess`, and
`host_permissions:["<all_urls>"]`.

---

## 5. The `chrome.*` vs `browser.*` trap

Firefox ships a **callback-only** `chrome.*` alias, while `browser.*` is
promise-based. The shared engine was written in Chrome style with both
`await`s and callbacks, so:

- `background.js` routes every awaited API through the `fapi.*` promise
  wrappers (tolerant of either API shape).
- `fx-compat.js` (loaded before `popup.js`/`options.js`) promisifies the few
  UI calls that were `await`ed (`runtime.sendMessage`, `tabs.query`,
  `storage.local.get/set`) without disturbing the callback call-sites.

---

## 6. What is deliberately unchanged

- The geo-profile database, `effectiveProfile`, `alignProfileToHost`,
  `buildLanguages`/`acceptLanguageHeader`, the exit-probe endpoints and the
  RDAP/exit-quality logic.
- `spoof.js` (the page-world patch set) and its one-shot `__asgBootstrap`
  config slot, delivered by `browser.scripting.executeScript({world:"MAIN"})`.
- The protection-level presets and the settings/runtime schemas.

`osAlign` (default on) keeps the host's real OS family and swaps in a
matched GPU/platform triple, so the port does not claim a Windows UA over a
Linux host on a Linux machine.

---

## 7. Verification

- `node test/firefox-routing-test.js` — 34 checks: routing parity, the
  ProxyInfo shape, system-proxy classification, fail-closed kill-switch and
  Firefox DNR validity (a shim that rejects invalid rules, proving the engine
  never emits one).
- `node test/privacy-audit.js` — 28 checks (unchanged).
- `node test/spoof-harness-test.js` — 95 checks (unchanged).
- `node test/firefox-smoke.mjs` — real Firefox via `web-ext`: the extension
  installs as a temporary add-on (manifest + permissions accepted).
- `npm run lint` — `web-ext lint` reports 0 errors.

---

## 8. Post-port fix: the config slot expired before the background delivered

**Found in a real Firefox, not by the unit tests.** A verification page that
dumps the page-visible identity showed the *host's* timezone (`Asia/Tehran`)
and language (`en-US`) instead of the measured exit's — i.e. the spoof never
applied, a hard leak on exactly the fingerprint this extension exists to align.

### Root cause

`spoof.js` runs at `document_start` (MAIN world) and arms a one-shot setter
on `window.__asgBootstrap`. The background delivers the config by assigning
that slot. But the background **cannot** deliver at `document_start`: it has
to (a) start up, (b) finish the first exit probe / geo round trip, (c) write
runtime, and only then (d) broadcast. On a cold start that is several seconds
— far longer than the **3 s** timer `spoof.js` used to delete the slot at:

```js
setTimeout(() => { if (bootPending) { bootPending = false; delete window[BOOT_SLOT]; } }, 3000);
```

So the slot was always gone before the config arrived. The injected delivery
stub found no setter and silently did nothing. (The unit harness never caught
it because it delivers the config synchronously, within microseconds of load.)

Diagnostic proof from a real Firefox, read out of the extension's own
`storage.local`:

```
slot=false ready=complete tzBefore=Asia/Tehran tzAfter=Asia/Tehran lang=en-US
```

### Fix

The slot now lives for the document's lifetime and is removed on real unload
(`pagehide` / `beforeunload`), with a long (120 s) last-resort sweep for
documents whose lifecycle events never fire. It therefore never outlives the
page and never expires while the page is still live, so a config delivered
seconds after load still lands:

```js
const removeSlot = () => { bootPending = false; try { delete window[BOOT_SLOT]; } catch (e) {} };
window.addEventListener("pagehide", removeSlot, { once: true });
window.addEventListener("beforeunload", removeSlot, { once: true });
setTimeout(removeSlot, 120000);
```

Re-verified in the same real Firefox:

```
slot=true ready=complete tzBefore=Asia/Tehran tzAfter=Europe/Berlin lang=de-DE
```

### Locking test

`test/spoof-harness-test.js` gained a "late config delivery" case: it waits
3.5 s after load, asserts the slot is still armed, then delivers the config
and asserts the timezone is spoofed. 95 → 97 checks.
