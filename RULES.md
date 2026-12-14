# AntiSanction Guard — Firefox Rules

## Project location (hard rule)

Every project on this machine lives under:

`/home/nerdy-prince/Documents/Default Project/`

This includes this extension (`anti-sanction-guard-firefox`). Never create or
keep a project copy under `.gemini/antigravity/scratch/` — that is only for
throwaway work. The Antigravity artifact dir is for reports, not for projects.

## Layout

- `Documents/Default Project/anti-sanction-guard-v3`        ← Chrome MV3 build (source of truth for the engine)
- `Documents/Default Project/anti-sanction-guard-firefox`   ← this Firefox port
- `Documents/Default Project/ad-blocker`                    (anti-redirect-shield)

## Running it in a real Firefox (this machine)

- Firefox here is the **snap** package (`/snap/firefox/current/...`). A snap
  Firefox can only read a profile under its own writable dirs, i.e.
  `~/snap/firefox/common/`. A profile in `/tmp` makes Firefox fail to start
  with a `connect ECONNREFUSED` on the debugger port — that is a profile-path
  problem, not an extension problem.
- `test/firefox-smoke.mjs` already prefers `~/snap/firefox/common/.asg-fx-smoke`
  for the throwaway profile.
- `node_modules` for the tests may not be local; `web-ext` is used via
  `WEB_EXT_BIN=/tmp/asg-work/node_modules/.bin/web-ext` in this checkout.
- Never disturb the user's default profile. A second, isolated profile is fine.

## Platform rules (do not regress)

- Proxy routing is `proxy.onRequest` returning a `ProxyInfo` — **never** a PAC.
- `proxy.settings.get()` is the system-proxy/system-VPN signal;
  `proxyType:"none"` and a bare `"system"` are **not** route evidence on their
  own, the exit-IP probe is the backstop.
- Any awaited extension API must go through the `fapi.*` wrappers (background)
  or `fx-compat.js` (UI): Firefox's `chrome.*` alias is callback-only.
- DNR rules must use only Firefox "ResourceType" values and canonical domains;
  a bad field rejects the whole rule (and would drop the kill-switch).

See `PORT-NOTES.md` for the full rationale.
