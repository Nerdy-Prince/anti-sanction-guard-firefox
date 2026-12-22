# AntiSanction Guard (Firefox)

![AntiSanction Guard — popup main flow](docs/demo.gif)

A Manifest V3 WebExtension for **Firefox** — a fail-closed anti-sanction
tunnel that recognizes both a **normal proxy port** and a **system proxy /
system VPN**, aligns every browser fingerprint with the measured exit
country, and blocks all traffic the moment a configured route goes down so
there is never a silent real-IP leak.

This is the Firefox sibling of `anti-sanction-guard-v3` (Chrome). The
engine, the geo-profile database, the page-world spoof and the UI are
shared; only the platform layer differs. See [`PORT-NOTES.md`](PORT-NOTES.md)
for the complete port rationale.

[▶ Watch the 10s main-flow clip (MP4)](docs/demo.mp4)

> Built by **[@Nerdy-Prince](https://github.com/Nerdy-Prince)** — Nerdy Prince security architecture and visual identity.
> **Version 3.4.0** · MITNC-1.0 (MIT + NO CLAUDE) licensed · no telemetry.

> [!NOTE]
> **License:** this project is licensed under **MITNC-1.0 (MIT + NO CLAUDE)** — MIT terms for everyone except Anthropic/Claude and its derivatives/AI training. Prior MIT releases remain MIT for existing copies (see [LICENSE-MIT-PREVIOUS.txt](LICENSE-MIT-PREVIOUS.txt)).

## What makes the Firefox build different (and better)

- **No PAC.** Firefox exposes a real per-request proxy API
  (`proxy.onRequest` returning a `ProxyInfo`). The Chrome build generated a
  text PAC and was exposed to a whole class of PAC parsing bugs (a
  `socks5://…` entry silently fell back to DIRECT). That class is gone here.
- **Real system-proxy detection.** `proxy.settings.get()` reports the live
  `network.proxy.type`. A `manual`, `autoConfig` (PAC), `autoDetect` (WPAD)
  proxy, or one owned by another extension, is a real route; a bare
  `system` (the factory default) is not taken as proof on its own — the
  exit-IP probe is the backstop. The detected host:port is shown in the
  popup, so a system proxy is as concrete as a manually typed port.
- **System routes win.** When a system proxy/VPN is carrying traffic, the
  extension **defers** (returns no opinion per request) instead of layering
  its own proxy on top — no double-hop, no broken OS route.

## Fail-closed kill-switch

A `declarativeNetRequest` block rule (with a higher-priority allow rule for
the recovery probes) seals the browser whenever the user intends a tunnel (a configured
proxy mode, or a system tunnel seen this session) and
the tunnel is not proven up. It lifts automatically on the first successful
probe. The rule set is pinned to Firefox's DNR schema (resource-type enum
and canonical domains), because Firefox rejects a whole rule on one invalid
field.

## Protection levels (1–10)

A ten-step preset dial, identical to the Chrome build (`protectionPreset` /
`applyProtectionPreset` in `background.js`). The shipped default is level **5**
(balanced, site-safe). Level **8** is the recommended safest-coherent state:
every layer on, the compat DIRECT hole closed, zero-leak kill-switch forced,
WebRTC masked and non-proxied UDP blocked — while geolocation still rides the
proxy and strictMode stays off, so nothing breaks on strict sites. Level **10**
is the paranoid maximum.

## Fingerprint alignment

Timezone, language / `Accept-Language` (header and `navigator.languages`
kept byte-identical), geolocation, WebGL vendor/renderer, screen, hardware,
platform — all derived from the **measured** exit, with per-install noise so
no two machines share one canvas identity. `osAlign` keeps the host's real
OS family, so a Linux host never claims a Windows UA next to a Linux GPU.

Iranian domains (including `.ir` and Iranian `.com` hosts such as
`digikala.com`) always route DIRECT and never get the foreign identity.

## Install

### Permanent (recommended — this is what makes it a normal add-on)

Firefox only installs a permanent add-on if it is **signed by Mozilla**. A
signed build is produced with `web-ext sign` against AMO API credentials, and
is then installed once and kept across restarts:

1. Grab the signed `.xpi` (from the GitHub Release assets).
2. Open it in Firefox, or go to `about:addons` → gear icon → **Install Add-on
   From File…** → pick the `.xpi`.
3. Confirm. It now stays installed and updates like any add-on — no more
   `about:debugging` reloads.

`web-ext` also submits updates automatically every time it is run with the
same add-on ID, so future versions replace the old one in place.

### Sign it yourself (maintainers)

```
WEB_EXT_API_KEY=user:NNNNNN:NN \
WEB_EXT_API_SECRET=xxxx… \
bash scripts/sign-and-publish.sh          # CHANNEL=unlisted by default
CHANNEL=listed bash scripts/sign-and-publish.sh   # to also list on AMO
```

Get the credentials at <https://addons.mozilla.org/developers/addon/api/key/>.
The CI workflow in `.github/workflows/release.yml` does the same on every tag
using the `WEB_EXT_API_KEY` / `WEB_EXT_API_SECRET` repository secrets.

### Temporary (developers only)

`about:debugging#/runtime/this-firefox` → **Load Temporary Add-on…** → pick
`manifest.json`. Temporary installs vanish when Firefox closes.

### Run from source via web-ext

```
npm i -g web-ext
web-ext run --source-dir .
```

## Develop & verify

```
npm test            # routing + privacy + spoof suites (Node, no browser)
npm run test:live   # loads the extension into a throwaway real Firefox
npm run lint        # web-ext lint (expects 0 errors)
npm run build       # produce dist/anti-sanction-guard-firefox-3.4.0.zip
```

Requires Firefox **142+** (`browser_specific_settings.gecko.strict_min_version`).

> [!NOTE]
> On a snap-packaged Firefox the throwaway profile must live under
> `~/snap/firefox/common/`; the smoke test handles this automatically.

## Project layout

| File | Role |
|---|---|
| `manifest.json` | MV3 manifest (Firefox flavour) |
| `background.js` | engine: routing, detection, kill-switch, headers, probes |
| `spoof.js` | page-world (MAIN) fingerprint patch set |
| `inject-loader.js` | no-op ISOLATED content script (kept for the harness) |
| `fx-compat.js` | `chrome.*` → promise shim for the UI pages |
| `popup.*` / `options.*` / `theme.*` | UI |
| `test/firefox-routing-test.js` | Firefox engine harness (Node vm) |
| `test/firefox-smoke.mjs` | real-Firefox install smoke test |

## Project location

`/home/nerdy-prince/Documents/Default Project/anti-sanction-guard-firefox`

---

**Crafted with NP Developer by Nerdy Prince.**

---

<!-- np-star -->
## ⭐ Like this project?

If this project was useful to you, please consider leaving a **⭐ star** on GitHub.

- ⭐ **Star on GitHub:** [https://github.com/Nerdy-Prince/anti-sanction-guard-firefox](https://github.com/Nerdy-Prince/anti-sanction-guard-firefox)
- 🐦 **Follow on X:** [@Nerdy_Prince1](https://x.com/Nerdy_Prince1)
- 💻 **More of my projects:** [github.com/Nerdy-Prince](https://github.com/Nerdy-Prince)
