// ================================================================
// AntiSanction Guard v3 - FIREFOX background event page
// Version 3.3.0-fx
//
// This is the Firefox port of the Chrome MV3 build. The engine, the
// geo-profile database, the spoof broadcast and the fail-closed
// kill-switch are shared; only the platform layer differs.
//
// FIREFOX PLATFORM DIFFERENCES (the reason this file is not identical):
//  - Proxy is NOT applied with a PAC script. Firefox exposes a real,
//    per-request dynamic proxy API: proxy.onRequest returns a ProxyInfo
//    (or nothing). That is strictly better than Chrome's PAC: no
//    re-serialisation, no "unknown keyword -> DIRECT" leak class, and a
//    DIRECT decision per host is explicit rather than parsed.
//  - System proxy / system VPN detection is done through
//    proxy.settings.get(), which reports the EFFECTIVE browser proxy
//    configuration (network.proxy.type): none / manual / system /
//    autoConfig (PAC) / autoDetect (WPAD). "system" is exactly the OS
//    proxy the Chrome build could only guess at. This is the "system
//    proxy like an ordinary port proxy" requirement.
//  - chrome.system.network does not exist. Interface-based VPN hints are
//    replaced by the proxy-config signal above plus the exit-IP probe,
//    which is the reliable cross-platform detector anyway.
//  - geolocation is not a privacy-controllable pref in Firefox; the page
//    layer handles geo modes, so the privacy.network.geolocationEnabled
//    call is dropped (it never worked here).
//  - background is a persistent event page (background.scripts), so we
//    may use top-level globals and callbacks freely.
//
// Single source of truth = storage.local "settings".
// Runtime state (probe results, tunnel state, measured exit geo)
// lives in storage.local "runtime" so the popup reads the same values
// this page applies.
//
// Design principles (unchanged):
//  - FAIL-CLOSED: a route is configured + tunnel down => block ALL
//    browser traffic (DNR dynamic rule) until probes succeed again.
//  - Iranian domains always route DIRECT (never tunneled).
//  - The spoof profile (timezone/locale/geo) is derived from the
//    MEASURED exit country, never from a hardcoded default.
//  - No extension tunnel => hand control to the system proxy; never a
//    hard "direct", which would override (and break) a system proxy.
//  - VPN/system-proxy detection takes precedence over the configured
//    proxy when a system route is active.
//  - scripting.executeScript installs spoof via the __asgBootstrap slot
//    in MAIN world (one-shot closure, no message bridge).
// ================================================================

"use strict";

// ================================================================
// FIREFOX COMPATIBILITY SHIM
// ================================================================
// Firefox implements the promise-based `browser.*` API and ALSO exposes a
// callback-based `chrome.*` alias. The shared engine was written against
// `chrome.*` with callbacks (e.g. chrome.storage.local.get(key, cb)); we
// keep that spelling where Firefox honours it and route through `browser`
// wherever a promise or a Firefox-only shape is required.
//
// IMPORTANT: Firefox's `chrome.*` alias does NOT return promises for every
// method the way `browser.*` does, so any code that `await`s an API must go
// through the `fapi` helpers below rather than relying on chrome.*.
const browser = (typeof globalThis.browser !== "undefined" && globalThis.browser) ||
  (typeof globalThis.chrome !== "undefined" && globalThis.chrome) || null;
// `chrome` already exists as the callback alias in Firefox; make sure the
// shared engine's `chrome.*` references always resolve.
const chrome = globalThis.chrome || browser;

// ================================================================
// DNR RULE-BUILDING HELPERS
// ================================================================
// Firefox's dNR does NOT accept a non-canonical domain (or an extension id)
// in excludedInitiatorDomains/initiatorDomains - it rejects the entire update.
// That is fatal for a BLOCK rule: the kill-switch would simply not install.
// The exempt-set only ever needs request- and initiator-side matching for
// native domains, so both lists are filtered to plain domains here.

// A string that is exactly one canonical domain form: "a" or "a.b" etc., all
// lowercase, no wildcard, no scheme, no port, no IP literal.
const CANONICAL_DOMAIN_RE = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/;
function isCanonicalDomain(d) {
  return typeof d === "string" && d.length > 0 && d.length <= 253 && CANONICAL_DOMAIN_RE.test(d);
}
function canonicalDomains(list) {
  return (Array.isArray(list) ? list : []).filter(isCanonicalDomain);
}

// Promise wrappers around the Firefox APIs the engine awaits. Each tolerates
// either a promise-returning browser.* or a callback-style chrome.*.
const fapi = {
  storageGet(area, keys) {
    return new Promise((resolve) => {
      try {
        const p = browser.storage[area].get(keys);
        if (p && typeof p.then === "function") { p.then(resolve, () => resolve({})); return; }
      } catch (e) { /* fall through to callback form */ }
      try { browser.storage[area].get(keys, (r) => resolve(r || {})); }
      catch (e) { resolve({}); }
    });
  },
  storageSet(area, obj) {
    return new Promise((resolve) => {
      try {
        const p = browser.storage[area].set(obj);
        if (p && typeof p.then === "function") { p.then(() => resolve(), () => resolve()); return; }
      } catch (e) {}
      try { browser.storage[area].set(obj, () => resolve()); }
      catch (e) { resolve(); }
    });
  },
  storageRemove(area, keys) {
    return new Promise((resolve) => {
      try {
        const p = browser.storage[area].remove(keys);
        if (p && typeof p.then === "function") { p.then(() => resolve(), () => resolve()); return; }
      } catch (e) {}
      try { browser.storage[area].remove(keys, () => resolve()); }
      catch (e) { resolve(); }
    });
  },
  dnrUpdate(options) {
    return new Promise((resolve, reject) => {
      try {
        const p = browser.declarativeNetRequest.updateDynamicRules(options);
        if (p && typeof p.then === "function") { p.then(resolve, reject); return; }
      } catch (e) {}
      try {
        browser.declarativeNetRequest.updateDynamicRules(options, () => {
          const le = browser.runtime.lastError;
          if (le) reject(new Error(le.message || String(le))); else resolve();
        });
      } catch (e) { reject(e); }
    });
  },
  proxyGet() {
    return new Promise((resolve, reject) => {
      try {
        const p = browser.proxy.settings.get({});
        if (p && typeof p.then === "function") { p.then(resolve, reject); return; }
      } catch (e) {}
      try { browser.proxy.settings.get({}, resolve); }
      catch (e) { reject(e); }
    });
  },
  proxySet(value) {
    return new Promise((resolve, reject) => {
      try {
        const p = browser.proxy.settings.set({ value });
        if (p && typeof p.then === "function") { p.then(resolve, reject); return; }
      } catch (e) {}
      try {
        browser.proxy.settings.set({ value }, () => {
          const le = browser.runtime.lastError;
          if (le) reject(new Error(le.message || String(le))); else resolve();
        });
      } catch (e) { reject(e); }
    });
  },
  scriptingExecute(injection) {
    return new Promise((resolve) => {
      try {
        const p = browser.scripting.executeScript(injection);
        if (p && typeof p.then === "function") { p.then(resolve, () => resolve([])); return; }
      } catch (e) { resolve([]); return; }
      try { browser.scripting.executeScript(injection, (r) => resolve(r || [])); }
      catch (e) { resolve([]); }
    });
  },
  tabsQuery(q) {
    return new Promise((resolve) => {
      try {
        const p = browser.tabs.query(q);
        if (p && typeof p.then === "function") { p.then(resolve, () => resolve([])); return; }
      } catch (e) {}
      try { browser.tabs.query(q, (r) => resolve(r || [])); }
      catch (e) { resolve([]); }
    });
  },
  webNavGetAllFrames(filter) {
    return new Promise((resolve) => {
      try {
        const p = browser.webNavigation.getAllFrames(filter);
        if (p && typeof p.then === "function") { p.then(resolve, () => resolve(null)); return; }
      } catch (e) {}
      try { browser.webNavigation.getAllFrames(filter, (r) => resolve(r || null)); }
      catch (e) { resolve(null); }
    });
  },
  notify(id, options) {
    try {
      const p = browser.notifications.create(id, options);
      if (p && typeof p.then === "function") p.catch(() => {});
    } catch (e) {}
  }
};

// Firefox's proxy model. `effectiveProxyConfig` is the single place that
// reads the browser's real proxy configuration and classifies it, so both
// the UI and the routing layer agree on what "system proxy" means here.
//
// PROXY_TYPES (network.proxy.type) -> proxy.settings.value.proxyType:
//   none       : no proxy at all (DIRECT)
//   manual     : an explicit http/ssl/socks proxy is configured
//   system     : "Use system proxy settings" (OS / desktop-environment
//                proxy, or a VPN client that sets it) <- the requirement
//   autoConfig : a PAC (autoConfigUrl) is configured
//   autoDetect : WPAD auto-detection
const FIREFOX_PROXY_TYPES = ["none", "manual", "system", "autoConfig", "autoDetect"];

// Snapshot of the browser proxy configuration. Never throws: an unavailable
// API returns { available:false } and the caller treats it as "unknown",
// which keeps the routing layer on its safe (system) default.
async function effectiveProxyConfig() {
  try {
    if (!browser?.proxy?.settings?.get) return { available: false };
    const cur = await fapi.proxyGet();
    const value = (cur && cur.value) || {};
    const proxyType = FIREFOX_PROXY_TYPES.includes(value.proxyType) ? value.proxyType : null;
    // levelOfControl tells us WHO owns the setting. In Firefox it is one of
    // not_controllable / controlled_by_other_extensions /
    // controllable_by_this_extension / controlled_by_this_extension.
    const levelOfControl = (cur && cur.levelOfControl) || null;
    return {
      available: true,
      proxyType: proxyType || "none",
      http: value.http || null,
      ssl: value.ssl || null,
      socks: value.socks || null,
      socksVersion: value.socksVersion ?? null,
      httpProxyAll: value.httpProxyAll === true,
      proxyDNS: value.proxyDNS === true,
      autoConfigUrl: value.autoConfigUrl || null,
      passthrough: value.passthrough || null,
      levelOfControl,
      // The system setting is a real route, whoever set it: the OS, a
      // desktop-environment proxy, or a VPN client. "manual" and
      // "autoConfig"/"autoDetect" also mean "the user has a proxy".
      isSystem: (proxyType || "none") === "system",
      isManual: (proxyType || "none") === "manual",
      isPac: (proxyType || "none") === "autoConfig",
      isAutoDetect: (proxyType || "none") === "autoDetect",
      // True when the browser is doing ANY proxying we did not configure.
      hasAnyProxy: !!proxyType && proxyType !== "none",
      controlledByOther: levelOfControl === "controlled_by_other_extensions"
    };
  } catch (e) {
    return { available: false, error: String(e) };
  }
}

// Parse a "host:port" string from a Firefox ProxyConfig field.
function parseHostPort(s) {
  if (typeof s !== "string" || !s.length) return null;
  let host = s, port = null;
  const m = s.match(/^(.*):(\d{1,5})$/);
  if (m) { host = m[1]; port = Number(m[2]); }
  host = host.replace(/^\[|\]$/g, "");
  return { host, port };
}

const SETTINGS_KEY = "settings";
const RUNTIME_KEY = "runtime";
const SETTINGS_VERSION = 3;
// One random string, minted once per installation and never sent anywhere.
// It is mixed into the page-side noise seed so two machines that happen to
// share the same exit country do not share the exact same canvas/audio
// perturbation (a stable value derived from the exit alone would be a
// cross-user identifier, not just a cross-profile one).
const INSTALL_ID_KEY = "asg-install-id";

const DNR_BLOCK_ID = 100;
const DNR_AL_ID = 101;
const DNR_UA_ID = 102;
// Explicit allow rules for the probe endpoints. The block rule exempts the
// extension's own requests via excludedInitiatorDomains, but that semantics is
// not something this project can verify from here, and a block that also stops
// the recovery probes is unrecoverable by design (the tunnel can never be seen
// as healthy again). A dedicated allow rule with a higher priority than the
// block makes recovery independent of who the initiator is reported to be.
const DNR_PROBE_ALLOW_ID = 103;
const PROBE_DOMAINS = [
  "ipapi.co", "ipwho.is", "ipinfo.io", "ifconfig.me", "api.ipify.org",
  "cloudflare.com", "www.cloudflare.com"
];
const PROBE_ALARM = "asg-probe";
const VPN_CHECK_ALARM = "asg-vpn-check";

// Firefox dNR ResourceType enum. It differs from Chrome's: there is no
// "webtransport" or "webbundle", and "beacon"/"json"/"speculative" exist
// instead. An unknown value invalidates the WHOLE rule (Firefox refuses the
// update), which would silently drop the kill-switch block - so this list is
// pinned to Firefox's own schema (toolkit .../declarative_net_request.json).
const DNR_LOCAL_ALLOW_ID_BASE = 200;
const DNR_LOCAL_ALLOW_REGEXES = [
  // loopback + RFC1918 + link-local IPv4 literals, any port/creds/path
  "^https?://(?:10\\.[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}|172\\.(?:1[6-9]|2[0-9]|3[01])\\.[0-9]{1,3}\\.[0-9]{1,3}|192\\.168\\.[0-9]{1,3}\\.[0-9]{1,3}|127\\.[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}|169\\.254\\.[0-9]{1,3}\\.[0-9]{1,3})(?::[0-9]+)?(?:[/?#]|$)",
  // IPv6 loopback
  "^https?://\\[::1\\](?::[0-9]+)?(?:[/?#]|$)",
  // plain single-label hostname (local intranet), e.g. a bare router name
  "^https?://[^./:?#]+(?::[0-9]+)?(?:[/?#]|$)"
];
function localAllowRules() {
  return DNR_LOCAL_ALLOW_REGEXES.map((re, i) => ({
    id: DNR_LOCAL_ALLOW_ID_BASE + i,
    priority: 100002,
    action: { type: "allow" },
    condition: { regexFilter: re, resourceTypes: DNR_RESOURCE_TYPES }
  }));
}
function localAllowRuleIds() {
  return DNR_LOCAL_ALLOW_REGEXES.map((_, i) => DNR_LOCAL_ALLOW_ID_BASE + i);
}

const DNR_RESOURCE_TYPES = [
  "main_frame", "sub_frame", "stylesheet", "script", "image", "font",
  "object", "object_subrequest", "xmlhttprequest", "ping", "beacon",
  "csp_report", "media", "websocket", "xslt", "json", "other"
];

const PROXY_SCHEMES = ["socks5", "socks4", "http", "https"];
const WEBRTC_POLICIES = [
  "default",
  "default_public_and_private_interfaces",
  "default_public_interface_only",
  "disable_non_proxied_udp"
];
const GEO_MODES = ["proxy", "block", "allow"];
const TUNNEL_MODES = ["system", "proxy"];

// ================================================================
// COMPREHENSIVE GEO-PROFILE DATABASE
// Maps exit country -> complete fingerprint profile
// ================================================================


const GEO_PROFILES = {
  // Germany (primary target)
  DE: {
    timezone: "Europe/Berlin",
    locale: "de-DE",
    acceptLanguage: "de-DE,de;q=0.9,en-DE;q=0.8,en;q=0.7",
    coordinates: { lat: 52.5200, lng: 13.4050 }, // Berlin
    city: "Berlin",
    country: "Germany",
    countryCode: "DE",
    ispPatterns: ["Deutsche Telekom", "Vodafone", "Telefonica", "1&1", "Colt", "Level3", "Cogent", "Hetzner", "Contabo"],
    asnPatterns: ["3320", "3209", "6805", "8422", "8928", "12389", "24940", "60068"],
    webglVendor: "Google Inc. (NVIDIA)",
    webglRenderer: "ANGLE (NVIDIA, NVIDIA GeForce GTX 1060 Direct3D11 vs_5_0 ps_5_0, D3D11)",
    screenResolution: [1920, 1080],
    devicePixelRatio: 1,
    colorDepth: 24,
    hardwareConcurrency: 8,
    deviceMemory: 8,
    platform: "Win32",
    cpuClass: "x64"
  },

  // United States
  US: {
    timezone: "America/New_York",
    locale: "en-US",
    acceptLanguage: "en-US,en;q=0.9",
    coordinates: { lat: 40.7128, lng: -74.0060 }, // New York
    city: "New York",
    country: "United States",
    countryCode: "US",
    ispPatterns: ["Comcast", "Verizon", "AT&T", "Charter", "Cox", "Level3", "Cogent", "DigitalOcean", "Vultr", "Linode", "AWS", "Google Cloud", "Microsoft Azure"],
    asnPatterns: ["7922", "7018", "20115", "20001", "22773", "16509", "15169", "8075", "63949", "63956", "395113", "394406"],
    webglVendor: "Google Inc. (NVIDIA)",
    webglRenderer: "ANGLE (NVIDIA, NVIDIA GeForce RTX 3070 Direct3D11 vs_5_0 ps_5_0, D3D11)",
    screenResolution: [1920, 1080],
    devicePixelRatio: 1,
    colorDepth: 24,
    hardwareConcurrency: 12,
    deviceMemory: 8,
    platform: "Win32",
    cpuClass: "x64"
  },

  // Netherlands
  NL: {
    timezone: "Europe/Amsterdam",
    locale: "nl-NL",
    acceptLanguage: "nl-NL,nl;q=0.9,en-NL;q=0.8,en;q=0.7",
    coordinates: { lat: 52.3676, lng: 4.9041 }, // Amsterdam
    city: "Amsterdam",
    country: "Netherlands",
    countryCode: "NL",
    ispPatterns: ["KPN", "Ziggo", "T-Mobile", "LeaseWeb", "NFOrce", "WorldStream", "DigitalOcean", "Vultr", "Hetzner"],
    asnPatterns: ["286", "6830", "1239", "60781", "43350", "20473", "14061", "395113"],
    webglVendor: "Google Inc. (NVIDIA)",
    webglRenderer: "ANGLE (NVIDIA, NVIDIA GeForce RTX 3080 Direct3D11 vs_5_0 ps_5_0, D3D11)",
    screenResolution: [1920, 1080],
    devicePixelRatio: 1,
    colorDepth: 24,
    hardwareConcurrency: 8,
    deviceMemory: 8,
    platform: "Win32",
    cpuClass: "x64"
  },

  // France
  FR: {
    timezone: "Europe/Paris",
    locale: "fr-FR",
    acceptLanguage: "fr-FR,fr;q=0.9,en-FR;q=0.8,en;q=0.7",
    coordinates: { lat: 48.8566, lng: 2.3522 }, // Paris
    city: "Paris",
    country: "France",
    countryCode: "FR",
    ispPatterns: ["Orange", "SFR", "Bouygues", "Free", "OVH", "Scaleway", "Online.net"],
    asnPatterns: ["3215", "15557", "5410", "12322", "16276", "12876", "212238"],
    webglVendor: "Google Inc. (NVIDIA)",
    webglRenderer: "ANGLE (NVIDIA, NVIDIA GeForce GTX 1070 Direct3D11 vs_5_0 ps_5_0, D3D11)",
    screenResolution: [1920, 1080],
    devicePixelRatio: 1,
    colorDepth: 24,
    hardwareConcurrency: 8,
    deviceMemory: 8,
    platform: "Win32",
    cpuClass: "x64"
  },

  // United Kingdom
  GB: {
    timezone: "Europe/London",
    locale: "en-GB",
    acceptLanguage: "en-GB,en;q=0.9",
    coordinates: { lat: 51.5074, lng: -0.1278 }, // London
    city: "London",
    country: "United Kingdom",
    countryCode: "GB",
    ispPatterns: ["BT", "Virgin Media", "Sky", "TalkTalk", "EE", "Vodafone", "DigitalOcean", "Linode", "AWS"],
    asnPatterns: ["2856", "5089", "5607", "9143", "13285", "15830", "16509", "395113"],
    webglVendor: "Google Inc. (NVIDIA)",
    webglRenderer: "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)",
    screenResolution: [1920, 1080],
    devicePixelRatio: 1,
    colorDepth: 24,
    hardwareConcurrency: 8,
    deviceMemory: 8,
    platform: "Win32",
    cpuClass: "x64"
  },

  // Switzerland
  CH: {
    timezone: "Europe/Zurich",
    locale: "de-CH",
    acceptLanguage: "de-CH,de;q=0.9,en-CH;q=0.8,en;q=0.7,fr-CH;q=0.6,it-CH;q=0.5",
    coordinates: { lat: 47.3769, lng: 8.5417 }, // Zurich
    city: "Zurich",
    country: "Switzerland",
    countryCode: "CH",
    ispPatterns: ["Swisscom", "Sunrise", "Salt", "Init7", "Infomaniak", "Nexanet"],
    asnPatterns: ["3303", "6730", "21069", "210026", "34288"],
    webglVendor: "Google Inc. (NVIDIA)",
    webglRenderer: "ANGLE (NVIDIA, NVIDIA GeForce RTX 3080 Direct3D11 vs_5_0 ps_5_0, D3D11)",
    screenResolution: [2560, 1440],
    devicePixelRatio: 1,
    colorDepth: 24,
    hardwareConcurrency: 12,
    deviceMemory: 8,
    platform: "Win32",
    cpuClass: "x64"
  },

  // Sweden
  SE: {
    timezone: "Europe/Stockholm",
    locale: "sv-SE",
    acceptLanguage: "sv-SE,sv;q=0.9,en-SE;q=0.8,en;q=0.7",
    coordinates: { lat: 59.3293, lng: 18.0686 }, // Stockholm
    city: "Stockholm",
    country: "Sweden",
    countryCode: "SE",
    ispPatterns: ["Telia", "Tele2", "Telenor", "Bahnhof", "Com Hem", "Binero"],
    asnPatterns: ["3301", "1257", "2119", "8473", "39651", "49605"],
    webglVendor: "Google Inc. (NVIDIA)",
    webglRenderer: "ANGLE (NVIDIA, NVIDIA GeForce RTX 3070 Direct3D11 vs_5_0 ps_5_0, D3D11)",
    screenResolution: [1920, 1080],
    devicePixelRatio: 1,
    colorDepth: 24,
    hardwareConcurrency: 8,
    deviceMemory: 8,
    platform: "Win32",
    cpuClass: "x64"
  },

  // Singapore
  SG: {
    timezone: "Asia/Singapore",
    locale: "en-SG",
    acceptLanguage: "en-SG,en;q=0.9,zh-SG;q=0.8,ms-SG;q=0.7,ta-SG;q=0.6",
    coordinates: { lat: 1.3521, lng: 103.8198 }, // Singapore
    city: "Singapore",
    country: "Singapore",
    countryCode: "SG",
    ispPatterns: ["Singtel", "StarHub", "M1", "ViewQwest", "DigitalOcean", "Vultr", "Linode", "AWS"],
    asnPatterns: ["7473", "10091", "38065", "13335", "395113", "394406", "63949"],
    webglVendor: "Google Inc. (NVIDIA)",
    webglRenderer: "ANGLE (NVIDIA, NVIDIA GeForce RTX 3080 Direct3D11 vs_5_0 ps_5_0, D3D11)",
    screenResolution: [1920, 1080],
    devicePixelRatio: 1,
    colorDepth: 24,
    hardwareConcurrency: 12,
    deviceMemory: 8,
    platform: "Win32",
    cpuClass: "x64"
  },

  // Japan
  JP: {
    timezone: "Asia/Tokyo",
    locale: "ja-JP",
    acceptLanguage: "ja-JP,ja;q=0.9,en-JP;q=0.8,en;q=0.7",
    coordinates: { lat: 35.6762, lng: 139.6503 }, // Tokyo
    city: "Tokyo",
    country: "Japan",
    countryCode: "JP",
    ispPatterns: ["NTT", "SoftBank", "KDDI", "IIJ", "Sakura", "GMO", "Conoha", "Linode", "Vultr", "AWS"],
    asnPatterns: ["2516", "17676", "2518", "2497", "9371", "7684", "395113", "394406"],
    webglVendor: "Google Inc. (NVIDIA)",
    webglRenderer: "ANGLE (NVIDIA, NVIDIA GeForce RTX 3080 Direct3D11 vs_5_0 ps_5_0, D3D11)",
    screenResolution: [1920, 1080],
    devicePixelRatio: 1,
    colorDepth: 24,
    hardwareConcurrency: 8,
    deviceMemory: 8,
    platform: "Win32",
    cpuClass: "x64"
  },

  // Canada
  CA: {
    timezone: "America/Toronto",
    locale: "en-CA",
    acceptLanguage: "en-CA,en;q=0.9,fr-CA;q=0.8",
    coordinates: { lat: 43.6532, lng: -79.3832 }, // Toronto
    city: "Toronto",
    country: "Canada",
    countryCode: "CA",
    ispPatterns: ["Bell", "Rogers", "Telus", "Shaw", "Videotron", "Cogeco", "DigitalOcean", "Vultr", "AWS"],
    asnPatterns: ["577", "6327", "855", "6407", "5645", "395113", "394406", "16509"],
    webglVendor: "Google Inc. (NVIDIA)",
    webglRenderer: "ANGLE (NVIDIA, NVIDIA GeForce RTX 3070 Direct3D11 vs_5_0 ps_5_0, D3D11)",
    screenResolution: [1920, 1080],
    devicePixelRatio: 1,
    colorDepth: 24,
    hardwareConcurrency: 8,
    deviceMemory: 8,
    platform: "Win32",
    cpuClass: "x64"
  },

  // Australia
  AU: {
    timezone: "Australia/Sydney",
    locale: "en-AU",
    acceptLanguage: "en-AU,en;q=0.9",
    coordinates: { lat: -33.8688, lng: 151.2093 }, // Sydney
    city: "Sydney",
    country: "Australia",
    countryCode: "AU",
    ispPatterns: ["Telstra", "Optus", "TPG", "Vocus", "Aussie Broadband", "DigitalOcean", "Vultr", "AWS"],
    asnPatterns: ["1221", "4804", "7545", "10143", "133618", "16509", "395113"],
    webglVendor: "Google Inc. (NVIDIA)",
    webglRenderer: "ANGLE (NVIDIA, NVIDIA GeForce RTX 3080 Direct3D11 vs_5_0 ps_5_0, D3D11)",
    screenResolution: [1920, 1080],
    devicePixelRatio: 1,
    colorDepth: 24,
    hardwareConcurrency: 8,
    deviceMemory: 8,
    platform: "Win32",
    cpuClass: "x64"
  },

  // Russia (common exit node)
  RU: {
    timezone: "Europe/Moscow",
    locale: "ru-RU",
    acceptLanguage: "ru-RU,ru;q=0.9,en-RU;q=0.8,en;q=0.7",
    coordinates: { lat: 55.7558, lng: 37.6173 }, // Moscow
    city: "Moscow",
    country: "Russia",
    countryCode: "RU",
    ispPatterns: ["Rostelecom", "MTS", "Beeline", "Megafon", "Yota", "Selectel", "Timeweb", "Reg.ru"],
    asnPatterns: ["12389", "8342", "8402", "31133", "208722", "49505", "9123", "34665", "210644"],
    webglVendor: "Google Inc. (NVIDIA)",
    webglRenderer: "ANGLE (NVIDIA, NVIDIA GeForce RTX 3070 Direct3D11 vs_5_0 ps_5_0, D3D11)",
    screenResolution: [1920, 1080],
    devicePixelRatio: 1,
    colorDepth: 24,
    hardwareConcurrency: 8,
    deviceMemory: 8,
    platform: "Win32",
    cpuClass: "x64"
  }
};

// Fallback profiles for countries not in GEO_PROFILES
const TZ_BY_COUNTRY = {
  RU: "Europe/Moscow", UA: "Europe/Kyiv", BY: "Europe/Minsk", DE: "Europe/Berlin",
  AT: "Europe/Vienna", CH: "Europe/Zurich", NL: "Europe/Amsterdam", BE: "Europe/Brussels",
  FR: "Europe/Paris", ES: "Europe/Madrid", IT: "Europe/Rome", PT: "Europe/Lisbon",
  GB: "Europe/London", IE: "Europe/Dublin", SE: "Europe/Stockholm", NO: "Europe/Oslo",
  FI: "Europe/Helsinki", DK: "Europe/Copenhagen", PL: "Europe/Warsaw", CZ: "Europe/Prague",
  RO: "Europe/Bucharest", GR: "Europe/Athens", TR: "Europe/Istanbul", AM: "Asia/Yerevan",
  GE: "Asia/Tbilisi", KZ: "Asia/Almaty", AZ: "Asia/Baku", IL: "Asia/Jerusalem",
  AE: "Asia/Dubai", SA: "Asia/Riyadh", EG: "Africa/Cairo", IN: "Asia/Kolkata",
  PK: "Asia/Karachi", SG: "Asia/Singapore", HK: "Asia/Hong_Kong", TW: "Asia/Taipei",
  JP: "Asia/Tokyo", KR: "Asia/Seoul", CN: "Asia/Shanghai", AU: "Australia/Sydney",
  NZ: "Pacific/Auckland", US: "America/New_York", CA: "America/Toronto",
  BR: "America/Sao_Paulo", AR: "America/Argentina/Buenos_Aires", MX: "America/Mexico_City",
  CL: "America/Santiago", CO: "America/Bogota", ZA: "Africa/Johannesburg"
};

const LANG_BY_COUNTRY = {
  RU: "ru-RU", UA: "uk-UA", BY: "be-BY", DE: "de-DE", AT: "de-DE", CH: "de-CH",
  NL: "nl-NL", BE: "nl-BE", FR: "fr-FR", ES: "es-ES", IT: "it-IT", PT: "pt-PT",
  GB: "en-GB", IE: "en-IE", SE: "sv-SE", NO: "nb-NO", FI: "fi-FI", DK: "da-DK",
  PL: "pl-PL", CZ: "cs-CZ", RO: "ro-RO", GR: "el-GR", TR: "tr-TR", AM: "hy-AM",
  GE: "ka-GE", KZ: "kk-KZ", AZ: "az-AZ", IL: "he-IL", AE: "ar-AE", SA: "ar-SA",
  EG: "ar-EG", IN: "en-IN", PK: "en-PK", SG: "en-SG", HK: "zh-HK", TW: "zh-TW",
  JP: "ja-JP", KR: "ko-KR", CN: "zh-CN", AU: "en-AU", NZ: "en-NZ", US: "en-US",
  CA: "en-CA", BR: "pt-BR", AR: "es-AR", MX: "es-MX", CL: "es-CL", CO: "es-CO", ZA: "en-ZA"
};

// Legacy fallback
const LEGACY_TZ_BY_COUNTRY = { ...TZ_BY_COUNTRY };
const LEGACY_LANG_BY_COUNTRY = { ...LANG_BY_COUNTRY };

// Iranian domain patterns - ALWAYS DIRECT
const IRANIAN_TLDS = [".ir", ".ir."];
const IRANIAN_DOMAINS = [
  "ir", "gov.ir", "ac.ir", "sch.ir", "id.ir", "co.ir", "net.ir", "org.ir",
  "snapp.ir", "digikala.com", "divar.ir", "tapsi.ir", "alibaba.ir",
  "bamilo.com", "torob.com", "sheypoor.com", "hamrahcard.com",
  "mellatbank.ir", "samanbank.ir", "parsianbank.ir", "pasargadbank.ir",
  "tejaratbank.ir", "saderatbank.ir", "sepahbank.ir", "maskanbank.ir",
  "keshavarzbank.ir", "postbank.ir", "enbank.ir", "ayandehbank.ir",
  "iran.gov.ir", "president.ir", "majlis.ir", "mfa.ir", "moi.ir",
  "police.ir", "army.ir", "irna.ir", "isna.ir", "farsnews.ir",
  "tasnimnews.com", "khabaronline.ir", "mashreghnews.ir", "yjc.ir",
  "varzesh3.com", "footballi.net", "persianfootball.com",
  "namnak.com", "khabarvarzeshi.com", "metalnews.ir",
  "zoomit.ir", "techrasa.com", "irantech.ir", "pegahtech.ir",
  "hamshahrionline.ir", "donya-e-eqtesad.com", "eghtesadonline.com",
  "donya-e-eghtesad.com", "eqtesadnews.com", "bourse.ir", "cbi.ir",
  "tsetmc.com", "codal.ir", "farabourse.com", "rahavard365.com"
];

// Default settings
// ================================================================
// PROTECTION LEVELS (1..10)
// ================================================================
// One dial with ten small steps. Each step turns on exactly one more layer
// than the step below, so "a bit more protection" is never a cliff - that is
// the whole reason the old all-or-nothing switch is gone.
//
// Two anchors are guaranteed by construction and asserted in
// test/background-test.js:
//   * the MIDDLE of the scale (5, the default) does not break sites. It keeps
//     the alignment that actually matters (timezone/language/geo/header) and
//     adds only the two noise layers no site can notice (canvas + audio);
//     nothing that changes the GPU string or the screen geometry is switched
//     on until 6/7, and the strict probe tolerance only appears at 9/10.
//   * the TOP of the scale (10) leaves nothing to fingerprint: every spoof
//     layer on, strictest probe tolerance, geolocation blocked, zero-leak mode,
//     and the compat DIRECT hole closed.
//
// A level only ever sets toggles the user can also set by hand; it is a preset,
// not a hidden second configuration. Because of that, DEFAULT_SETTINGS below is
// *derived* from the default level, so the two can never drift apart.
const DEFAULT_PROTECTION_LEVEL = 5;

const PROTECTION_PRESETS = [
  // level 1 - تونل و هویت، بدون هیچ نویزی
  { level: 1, name: "سبک", blurb: "تونل و هویت هم‌تراز؛ بدون هیچ نویزی", webrtcMask: false, canvasNoise: false, audioNoise: false,
    clientRectsNoise: false, fontNoise: false, webglSpoof: false, screenSpoof: false,
    geolocation: "proxy", failTolerance: 4, probeIntervalSec: 60,
    enforceProfile: false, zeroLeakMode: false, strictMode: false, compatForcedOff: false },
  // level 2 - + ماسک کاندیداهای WebRTC
  { level: 2, name: "سبک+", blurb: "ماسک کاندیداهای WebRTC تا آدرس محلی لو نرود", webrtcMask: true, canvasNoise: false, audioNoise: false,
    clientRectsNoise: false, fontNoise: false, webglSpoof: false, screenSpoof: false,
    geolocation: "proxy", failTolerance: 4, probeIntervalSec: 60,
    enforceProfile: false, zeroLeakMode: false, strictMode: false, compatForcedOff: false },
  // level 3 - + نویز کانواس
  { level: 3, name: "پایه", blurb: "نویز کانواس؛ اثر انگشت رندر یکتا می‌شود", webrtcMask: true, canvasNoise: true, audioNoise: false,
    clientRectsNoise: false, fontNoise: false, webglSpoof: false, screenSpoof: false,
    geolocation: "proxy", failTolerance: 3, probeIntervalSec: 45,
    enforceProfile: false, zeroLeakMode: false, strictMode: false, compatForcedOff: false },
  // level 4 - + نویز صدا
  { level: 4, name: "پایه+", blurb: "نویز صدا؛ AudioContext هم یکتا می‌شود", webrtcMask: true, canvasNoise: true, audioNoise: true,
    clientRectsNoise: false, fontNoise: false, webglSpoof: false, screenSpoof: false,
    geolocation: "proxy", failTolerance: 3, probeIntervalSec: 40,
    enforceProfile: false, zeroLeakMode: false, strictMode: false, compatForcedOff: false },
  // level 5 - پیش‌فرض: + الزام هم‌خوانی پروفایل (بدون شکستن سایت)
  { level: 5, name: "متعادل", blurb: "همخوانی اجباری پروفایل؛ امن، ولی بدون شکستن سایت", webrtcMask: true, canvasNoise: true, audioNoise: true,
    clientRectsNoise: false, fontNoise: false, webglSpoof: false, screenSpoof: false,
    geolocation: "proxy", failTolerance: 2, probeIntervalSec: 30,
    enforceProfile: true, zeroLeakMode: false, strictMode: false, compatForcedOff: false },
  // level 6 - + اسپوف WebGL
  { level: 6, name: "متعادل+", blurb: "اسپوف WebGL؛ رشتهٔ کارت گرافیک استتار می‌شود", webrtcMask: true, canvasNoise: true, audioNoise: true,
    clientRectsNoise: false, fontNoise: false, webglSpoof: true, screenSpoof: false,
    geolocation: "proxy", failTolerance: 2, probeIntervalSec: 30,
    enforceProfile: true, zeroLeakMode: false, strictMode: false, compatForcedOff: false },
  // level 7 - + اسپوف رزولوشن صفحه
  { level: 7, name: "قوی", blurb: "اسپوف WebGL و رزولوشن صفحه؛ پیکربندی نمایشگر هم استتار می‌شود", webrtcMask: true, canvasNoise: true, audioNoise: true,
    clientRectsNoise: false, fontNoise: false, webglSpoof: true, screenSpoof: true,
    geolocation: "proxy", failTolerance: 2, probeIntervalSec: 30,
    enforceProfile: true, zeroLeakMode: false, strictMode: false, compatForcedOff: false },
  // level 8 - + بستن حفرهٔ compat + کیلسوییچ اجباری
  { level: 8, name: "قوی+", blurb: "بستن حفرهٔ سازگاری (بدون مسیر DIRECT) و کیلسوییچ اجباری", webrtcMask: true, canvasNoise: true, audioNoise: true,
    clientRectsNoise: false, fontNoise: false, webglSpoof: true, screenSpoof: true,
    geolocation: "proxy", failTolerance: 2, probeIntervalSec: 30,
    enforceProfile: true, zeroLeakMode: true, strictMode: false, compatForcedOff: true },
  // level 9 - + بلاک جئولوکیشن + تحمل یک خطا
  { level: 9, name: "حداکثری", blurb: "بلاک جئولوکیشن و تحمل یک خطا در کاوش تونل", webrtcMask: true, canvasNoise: true, audioNoise: true,
    clientRectsNoise: false, fontNoise: false, webglSpoof: true, screenSpoof: true,
    geolocation: "block", failTolerance: 2, probeIntervalSec: 30,
    enforceProfile: true, zeroLeakMode: true, strictMode: false, compatForcedOff: true },
  // level 10 - پارانویا: + حالت سخت
  // NOTE on failTolerance: it is deliberately 2, not 1, at BOTH 9 and 10. A
  // bare probe TIMEOUT is ambiguous - through a chained exit (home -> relay ->
  // exit) a single 6 s miss is routine, not proof the tunnel is dead. Sealing
  // the whole browser on that one miss armed the DNR block-all mid-navigation,
  // so a request to a strict site returned ERR_BLOCKED_BY_CLIENT, which reads
  // exactly like a failed bot challenge; the next cycle unblocked and the next
  // blip re-blocked. `strictMode` still gives the paranoid level zero tolerance
  // where it matters: a CONFIRMED proxy failure (onProxyError, or a proxy-error
  // on a document) seals on the very first event (see noteProxyFailure/sealNow).
  // The mandatory PAC already fails closed on its own during any blip, so the
  // one-miss seal added no real protection - only the flap.
  { level: 10, name: "پارانویا", blurb: "حالت سخت: اولین خطای واقعی پروکسی کل شبکه را می‌بندد", webrtcMask: true, canvasNoise: true, audioNoise: true,
    clientRectsNoise: false, fontNoise: false, webglSpoof: true, screenSpoof: true,
    geolocation: "block", failTolerance: 2, probeIntervalSec: 30,
    enforceProfile: true, zeroLeakMode: true, strictMode: true, compatForcedOff: true }
];

function protectionPreset(level) {
  const n = Math.round(Number(level));
  const clamped = Number.isFinite(n) ? Math.min(PROTECTION_PRESETS.length, Math.max(1, n)) : DEFAULT_PROTECTION_LEVEL;
  return PROTECTION_PRESETS[clamped - 1];
}

// Turn a level into concrete settings. This is the only place a level is
// translated into toggles; everything downstream keeps reading the ordinary
// spoof/webrtc/tunnel/advanced flags, so the PAC, the kill-switch, the DNR
// rules and the injected config need no knowledge of levels at all.
function applyProtectionPreset(settings, level) {
  const p = protectionPreset(level);
  const s = deepMerge(settings || {}, {});
  s.protection = { ...(s.protection || {}), level: p.level };
  s.spoof = {
    ...(s.spoof || {}),
    canvasNoise: p.canvasNoise,
    audioNoise: p.audioNoise,
    clientRectsNoise: p.clientRectsNoise,
    fontFingerprintNoise: p.fontNoise,
    webglSpoof: p.webglSpoof,
    screenResolutionSpoof: p.screenSpoof,
    geolocation: p.geolocation
  };
  // Level 8+ closes the one hole a level may close on its own: compat sites
  // leave the tunnel (DIRECT) while their page keeps reporting the exit's
  // locale. That is a real-IP leak, which the top of the scale does not allow.
  if (p.compatForcedOff) s.spoof.compatMode = false;
  s.webrtc = { ...(s.webrtc || {}), maskCandidates: p.webrtcMask, spoofExit: p.webrtcMask };
  s.tunnel = { ...(s.tunnel || {}), probeIntervalSec: p.probeIntervalSec, failTolerance: p.failTolerance };
  s.advanced = {
    ...(s.advanced || {}),
    enforceProfileConsistency: p.enforceProfile,
    zeroLeakMode: p.zeroLeakMode,
    strictMode: p.strictMode,
    // Blocking non-proxied UDP is the WebRTC leak guard itself; it is not a
    // level knob, it stays on so no level can open a STUN path.
    blockNonProxiedUDP: true
  };
  return s;
}

// The plain, non-level parts of the configuration plus the concrete toggles of
// the default level. It is written out (not derived) so a reader - and
// test/privacy-audit.js, which scans this literal - can see exactly what ships;
// test/background-test.js asserts that it stays equal to preset 5, so the
// literal and the table cannot drift apart unnoticed.
const DEFAULT_SETTINGS = {
  version: SETTINGS_VERSION,
  enabled: true,
  vpnAutoAdapt: true,
  tunnel: {
    mode: "system",
    killSwitch: true,
    notify: true,
    probeIntervalSec: 30,
    failTolerance: 2
  },
  proxy: {
    scheme: "socks5",
    host: "127.0.0.1",
    port: 10808,
    username: "",
    password: ""
  },
  bypass: [
    "*.ir", "*.gov.ir", "*.ac.ir", "*.sch.ir",
    "snapp.ir", "digikala.com", "divar.ir", "tapsi.ir",
    "localhost", "127.0.0.1", "::1"
  ],
  protection: {
    level: DEFAULT_PROTECTION_LEVEL,
    // Per-host relaxation for the "this site broke" button: it drops the
    // aggressive JS noise for one host but never touches the tunnel, the
    // timezone, the language or the geolocation, so the host keeps seeing one
    // consistent identity. Unlike compat mode it can never send a request
    // DIRECT.
    hostOverrides: {}
  },
  spoof: {
    autoProfile: true,
    timezone: "",
    language: "",
    // These five are not level knobs: they are the identity alignment itself and
    // stay on at every level. They are listed here (rather than left undefined)
    // so the options page renders their checkboxes from real values instead of
    // guessing at a missing key.
    timezoneSpoof: true,
    languageSpoof: true,
    platformSpoof: true,
    hardwareConcurrencySpoof: true,
    deviceMemorySpoof: true,
    // Keep the HOST's OS family instead of claiming the country profile's
    // Windows triple. A Windows UA over the Linux font set is the classic
    // bot-check tell; the OS is not a region signal, so aligning it costs no
    // privacy and removes the contradiction (see alignProfileToHost).
    osAlign: true,
    // Level 5 toggles: canvas + audio noise only. Nothing that changes layout,
    // geometry or GPU strings - that is what keeps the middle of the scale from
    // breaking sites.
    canvasNoise: true,
    audioNoise: true,
    clientRectsNoise: false,
    fontFingerprintNoise: false,
    webglSpoof: false,
    screenResolutionSpoof: false,
    geolocation: "proxy",
    // Compat mode is a breach in the uniform story (listed sites go DIRECT and
    // keep the real Accept-Language), so it is off unless the user asks for it.
    compatMode: false
  },
  webrtc: {
    policy: "disable_non_proxied_udp",
    maskCandidates: true,
    spoofExit: true
  },
  advanced: {
    // Off by default: one dropped probe must not seal the network, since a
    // 4 s timeout on a slow link would block everything on a blip.
    strictMode: false,
    blockNonProxiedUDP: true,
    enforceProfileConsistency: true,
    zeroLeakMode: false
  }
};

// ================================================================
// UTILITY FUNCTIONS
// ================================================================

function deepMerge(target, source) {
  const out = { ...target };
  for (const k of Object.keys(source)) {
    if (source[k] && typeof source[k] === "object" && !Array.isArray(source[k])) {
      out[k] = deepMerge(target[k] || {}, source[k]);
    } else {
      out[k] = source[k];
    }
  }
  return out;
}

function validTz(tz) {
  try { Intl.DateTimeFormat(undefined, { timeZone: tz }); return true; } catch (e) { return false; }
}
function validPort(p) { const n = Number(p); return Number.isInteger(n) && n > 0 && n < 65536; }
function validHost(h) { return /^([a-z0-9.-]+|\[[0-9a-f:]+\])$/i.test(h); }
function validLang(l) { try { new Intl.Locale(l); return true; } catch (e) { return false; } }

function normalizeBypass(raw) {
  return String(raw || "")
    .split(/[\r\n,]+/)
    .map(s => s.trim())
    .filter(s => s.length)
    .map(s => s.replace(/^\*\./, ""));
}

function hostMatches(host, pattern) {
  if (!pattern) return false;
  if (pattern.startsWith("*.")) {
    const suffix = pattern.slice(2);
    return host === suffix || host.endsWith("." + suffix);
  }
  return host === pattern;
}

function isIranianHost(host) {
  const h = host.toLowerCase();
  for (const d of IRANIAN_DOMAINS) {
    if (h === d || h.endsWith("." + d)) return true;
  }
  for (const tld of IRANIAN_TLDS) {
    if (h.endsWith(tld)) return true;
  }
  return false;
}

// ================================================================
// PROXY ROUTING (Firefox-native: proxy.onRequest, no PAC)
// ================================================================
// Chrome routed with a generated PAC string. Firefox does not need one and
// is in fact better off without it: proxy.onRequest lets us decide per
// request and return a real ProxyInfo object, so the entire class of bugs
// Chrome's text-PAC carried ("socks5://..." parsed as an unknown keyword and
// silently leaked DIRECT) cannot occur here - an invalid entry is a thrown
// error, not a silent DIRECT.
//
// The decision itself is IDENTICAL to the old FindProxyForURL, in the same
// order, so routing behaviour is preserved:
//   1. Iranian domain / .ir TLD                -> DIRECT
//   2. compat site (only when compat mode on)  -> DIRECT
//   3. user bypass entry                       -> DIRECT
//   4. IPv6 literal: loopback DIRECT else tunnel
//   5. plain host name (intranet)              -> DIRECT
//   6. private IPv4 literal                    -> DIRECT
//   7. everything else                         -> the tunnel proxy
//
// Returning `undefined` from the listener means "no opinion": Firefox then
// uses the browser's own proxy configuration (proxy.settings / the OS
// proxy / a system VPN). That is how the extension DEFERS to a system
// proxy or VPN instead of overriding it - the Firefox equivalent of the
// Chrome build falling back to chrome.proxy mode:"system".

// The live routing snapshot the onRequest listener reads synchronously. It
// is rebuilt by applyAll on every cycle; the listener never touches storage.
//   kind: "defer"  -> return undefined for every request (system/OS route)
//         "proxy"  -> route non-exempt hosts through `proxy`
//         "off"    -> same as defer (extension not in charge)
let proxyRoute = {
  kind: "defer",
  proxy: null,          // { scheme, host, port, username, password } when kind==="proxy"
  iranian: new Set(),   // exact Iranian host set
  bypass: new Set(),    // user bypass host set
  compat: new Set(),    // compat host set (opt-in)
  ts: 0
};

// Build the routing snapshot from settings + the live system-proxy picture.
// `vpnAdapterActive` mirrors the Chrome build's flag: a live system tunnel
// already carries every connection, so layering our own proxy on top would
// double-hop and defeat the exit the profile is built for.
//
// NN cycle 2 (intent parity with the Chrome build): in system mode the
// extension's own proxy is only ever a FALLBACK for when no live system
// route exists. While an OS route is positively configured, or a system
// tunnel is known active, the extension proxy must not be routed through
// at all - otherwise a shape-valid but dead default proxy (127.0.0.1:10808,
// listening on nothing) turns `kind:"proxy"` and every request errors
// through it while the OS tunnel would have carried it. Chrome decides this
// with proxyIsRoute()/desiredRouteKind(); here the defer is read directly
// from the live systemInfo snapshot plus the latched adapter flag.
function buildProxyRoute(settings, systemInfo, vpnAdapterActive, enabled, tunnelMode) {
  const proxy = (settings && settings.proxy) || {};
  const usable = proxyConfigValid(proxy);
  const systemRouteActive = !!(systemInfo && systemInfo.available && systemInfo.hasAnyProxy);
  const optInCompat = compatSitesFor(settings && settings.spoof);

  let effectiveProxy = null;
  if (enabled) {
    if (tunnelMode === "proxy") {
      // Explicit proxy mode: always use the configured proxy when valid.
      effectiveProxy = usable ? proxy : null;
    } else {
      // System mode: a live system route (OS proxy, PAC, or a VPN adapter)
      // takes precedence; only when there is none does the extension's own
      // proxy apply. `systemRouteActive` is the Firefox-detected OS/browser
      // proxy; vpnAdapterActive is the exit-IP-derived tunnel signal.
      effectiveProxy = (systemRouteActive || vpnAdapterActive) ? null
        : (usable ? proxy : null);
    }
  }

  return {
    kind: effectiveProxy ? "proxy" : (enabled ? "defer" : "off"),
    proxy: effectiveProxy,
    // Pre-split into Sets so the per-request path is a hash lookup, never a
    // scan of the full Iranian list on every request.
    iranian: new Set(IRANIAN_DOMAINS.map(d => d.toLowerCase())),
    bypass: new Set(pacSafeDomains(settings && settings.bypass)),
    compat: new Set(pacSafeDomains(optInCompat)),
    ts: Date.now()
  };
}

// The routing decision for one host, mirroring FindProxyForURL exactly.
// Returns { direct: true } or { direct: false, proxy: {...} }.
function routingDecisionForHost(host, route) {
  const h = String(host || "").toLowerCase();
  const r = route || proxyRoute;

  // Iranian domains ALWAYS direct (exact host or subdomain).
  if (h) {
    for (const d of r.iranian) {
      if (h === d || h.endsWith("." + d)) return { direct: true, reason: "iranian" };
    }
    if (h.endsWith(".ir") || h === "ir") return { direct: true, reason: "iranian-tld" };
  }
  // Compat sites (opt-in) direct.
  for (const d of r.compat) {
    if (h === d || h.endsWith("." + d)) return { direct: true, reason: "compat" };
  }
  // User bypass direct.
  for (const d of r.bypass) {
    if (h === d || h.endsWith("." + d)) return { direct: true, reason: "bypass" };
  }
  // IPv6 literal: only loopback is local; a public IPv6 rides the tunnel.
  if (h.indexOf(":") !== -1) {
    if (h === "::1" || h === "[::1]") return { direct: true, reason: "loopback" };
    return { direct: false, reason: "ipv6" };
  }
  // Plain host name (no dot) -> local intranet.
  if (h && !h.includes(".")) return { direct: true, reason: "intranet" };
  // Private IPv4 literals -> direct. Only IPv4 literals are tested, so no
  // DNS is leaked for arbitrary host names.
  if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(h)) {
    const oct = h.split(".").map(Number);
    if (oct.some(n => n > 255)) return { direct: false, reason: "ipv4" };
    const [a, b] = oct;
    if (a === 10 || a === 127 || (a === 172 && b >= 16 && b <= 31) ||
        (a === 192 && b === 168) || (a === 169 && b === 254)) {
      return { direct: true, reason: "private-ipv4" };
    }
    return { direct: false, reason: "ipv4" };
  }
  // Everything else stays on the tunnel (fail-closed: no DIRECT fallback).
  return { direct: false, reason: "tunnel" };
}

// Convert our stored proxy config into a Firefox ProxyInfo object.
// PAC_KEYWORD equivalent: Firefox proxy types are the ProxyInfoData `type`
// values direct/http/https/socks/socks4/masque.
function proxyInfoForProxy(p) {
  const scheme = String((p && p.scheme) || "").toLowerCase();
  const type = scheme === "socks5" ? "socks"
    : scheme === "socks4" ? "socks4"
    : scheme === "https" ? "https"
    : scheme === "http" ? "http"
    : scheme === "socks" ? "socks"
    : "http";
  const info = {
    type,
    host: String(p.host || ""),
    port: Number(p.port)
  };
  if (p.username) info.username = String(p.username);
  if (p.password) info.password = String(p.password);
  // SOCKS should resolve DNS at the proxy so a DNS leak cannot name the
  // real resolver. This mirrors the remote-DNS behaviour the Chrome build
  // relied on implicitly.
  if (type === "socks" || type === "socks4") info.proxyDNS = true;
  return info;
}

// The single per-request entry point. Firefox calls this for every request
// the extension may proxy. It is deliberately synchronous and allocation-
// light: it reads the in-memory snapshot only.
function proxyRequestListener(details) {
  try {
    const route = proxyRoute;
    if (!route || route.kind === "defer" || route.kind === "off" || !route.proxy) {
      // No opinion -> the browser's own proxy configuration applies.
      return undefined;
    }
    let host = "";
    try { host = new URL(details.url).hostname; } catch (_) { host = ""; }
    const decision = routingDecisionForHost(host, route);
    if (decision.direct) return { type: "direct" };
    return proxyInfoForProxy(route.proxy);
  } catch (e) {
    // Never throw inside the filter: a throw makes Firefox fall back to the
    // browser default (which may be DIRECT). On any unexpected error, defer
    // rather than risk a silent leak or a hard failure.
    return undefined;
  }
}

// Register the listener once, at top level. It must be present before the
// first request so the very first navigation is already classified.
if (browser?.proxy?.onRequest?.addListener) {
  try {
    browser.proxy.onRequest.addListener(proxyRequestListener, { urls: ["<all_urls>"] });
  } catch (e) {
    console.warn("[ASG] proxy.onRequest registration failed:", e);
  }
}

// ================================================================
// PRIVACY SETTING HELPERS (Firefox privacy.* is promise-shaped)
// ================================================================
// privacy.network.webRTCIPHandlingPolicy maps to the media.peerconnection
// pref and accepts the same values the Chrome build used, so the WebRTC leak
// guard ports directly. Firefox reports and requires a `scope` too; "regular"
// is the normal (non-private) window set.

function settingSet(area, name, value) {
  return new Promise((resolve, reject) => {
    try {
      const setting = browser?.privacy?.[area]?.[name];
      if (!setting || typeof setting.set !== "function") { resolve(false); return; }
      const p = setting.set({ value });
      if (p && typeof p.then === "function") { p.then(() => resolve(true), reject); return; }
      setting.set({ value }, () => {
        const le = browser.runtime.lastError;
        if (le) reject(new Error(le.message || String(le))); else resolve(true);
      });
    } catch (e) { reject(e); }
  });
}

function settingClear(area, name) {
  return new Promise((resolve) => {
    try {
      const setting = browser?.privacy?.[area]?.[name];
      if (!setting || typeof setting.clear !== "function") { resolve(false); return; }
      const p = setting.clear({});
      if (p && typeof p.then === "function") { p.then(() => resolve(true), () => resolve(false)); return; }
      setting.clear({}, () => resolve(true));
    } catch (e) { resolve(false); }
  });
}

function setWebRtcPolicy(policy) {
  return settingSet("network", "webRTCIPHandlingPolicy", policy);
}

function clearWebRtcPolicy() {
  return settingClear("network", "webRTCIPHandlingPolicy");
}

// ================================================================
// COMPAT MODE (opt-in)
// ================================================================
// One decision, one place. Every consumer - PAC routing, the Accept-Language
// DNR rule, the kill-switch exemptions and the per-site spoof config - must ask
// this function. Compat sites step back from the tunnel (DIRECT) and relax
// canvas/WebGL/WebRTC, but they are still spoofed for timezone/language/geo, so
// the header rewrite must keep covering them. If even one consumer kept using
// the raw list while the others went strict, a site would see a strict
// fingerprint arriving on a direct connection, or the reverse: the exact
// contradiction this project exists to rule out. Returns [] when compat mode is
// off, which is the default.
function compatSitesFor(spoof) {
  const s = spoof || {};
  if (s.compatMode !== true) return [];
  const list = Array.isArray(s.compatSites) && s.compatSites.length
    ? s.compatSites
    : DEFAULT_COMPAT_SITES;
  return list.filter(d => typeof d === "string" && d.length > 0);
}

// Hosts whose page is served natively, so the browser's own Accept-Language is
// the truthful value on the wire. This has to be exactly the set that
// computeSiteCfg() refuses to spoof (isIranianHost), and nothing more:
//   - compat hosts are still spoofed for timezone/language/geo, so they must
//     carry the spoofed language;
//   - "bypass" entries only skip the tunnel, they still get the full page spoof,
//     so they must carry the spoofed language too.
// The old code derived this set from the bypass list with a ".ir" substring
// test. digikala.com is an Iranian host with a .com name: the page ran native
// (real locale in JS) while the same request carried ja-JP in the header, a
// one-line contradiction any site can check.
function headerExemptDomains() {
  const out = new Set(IRANIAN_DOMAINS);
  // The .ir TLD itself: DNR matches a listed domain and its subdomains, which is
  // what makes the single entry "ir" cover every *.ir host.
  out.add("ir");
  return [...out];
}

// Domain-shape sanitiser. Kept from the Chrome build: it normalises a list of
// user/bypass/compat entries into plain lowercase domain names, stripping a
// leading "*." so routing and the kill-switch agree on what an entry means.
// The Chrome build also used this to make values safe to interpolate into a
// text PAC; here it only guarantees well-formed host matching.
function pacSafeDomains(list) {
  const out = new Set();
  for (const raw of Array.isArray(list) ? list : []) {
    const d = String(raw == null ? "" : raw).trim().toLowerCase().replace(/^\*\./, "");
    if (!d || d.length > 253) continue;
    if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/.test(d)) continue;
    out.add(d);
  }
  return [...out];
}

// ================================================================
// GEO PROFILE RESOLUTION
// ================================================================

// The wire Accept-Language a country's profile must emit. It is ALWAYS derived
// from the same language list the page advertises (buildLanguages(locale) ->
// acceptLanguageHeader), so the header and navigator.languages can never
// disagree. The hand-written `acceptLanguage` strings stored in GEO_PROFILES
// carried tails (e.g. DE "…en-DE;q=0.8,en;q=0.7") that buildLanguages never
// puts in navigator.languages ("de-DE","de","en-US") - a language the JS list
// omits is exactly the contradiction a bot check reads, and it made the early
// seal (which read the static string) alternate with the measured profile
// (which derived its own), so the SAME German exit emitted two different
// headers on successive requests. geoAcceptLanguage() is the single source.
function geoAcceptLanguage(cc) {
  const key = String(cc || "").toUpperCase();
  const geo = GEO_PROFILES[key];
  const locale = (geo && geo.locale) || LANG_BY_COUNTRY[key] || "en-US";
  return acceptLanguageHeader(buildLanguages(locale));
}

function getGeoProfile(countryCode) {
  const cc = (countryCode || "").toUpperCase();
  if (GEO_PROFILES[cc]) {
    // Derive acceptLanguage from the locale so every consumer of a geo profile
    // (effectiveProfile, preProfileSeal, the options preview) emits one value.
    const base = GEO_PROFILES[cc];
    return { ...base, acceptLanguage: acceptLanguageHeader(buildLanguages(base.locale)) };
  }

  // Fallback: build minimal profile from legacy maps
  const tz = TZ_BY_COUNTRY[cc] || "UTC";
  const lang = LANG_BY_COUNTRY[cc] || "en-US";
  return {
    timezone: tz,
    locale: lang,
    acceptLanguage: acceptLanguageHeader(buildLanguages(lang)),
    coordinates: { lat: 0, lng: 0 },
    city: "Unknown",
    country: cc,
    countryCode: cc,
    ispPatterns: [],
    asnPatterns: [],
    webglVendor: "Google Inc. (NVIDIA)",
    webglRenderer: "ANGLE (NVIDIA, NVIDIA GeForce GTX 1060 Direct3D11 vs_5_0 ps_5_0, D3D11)",
    screenResolution: [1920, 1080],
    devicePixelRatio: 1,
    colorDepth: 24,
    hardwareConcurrency: 8,
    deviceMemory: 8,
    platform: "Win32",
    cpuClass: "x64"
  };
}

function buildLanguages(primaryLang) {
  // navigator.languages must be a list of DISTINCT tags, most preferred first.
  // Building it as [locale, "en-US"] produced ["en-US","en-US"] whenever the
  // exit country's locale WAS en-US - a duplicated entry that no stock Chrome
  // ever reports and a one-line "you are spoofing" tell. De-duplicate and fall
  // back to the language's base tag so the list is always valid.
  const prim = validLang(primaryLang) ? primaryLang : "en-US";
  const base = prim.split("-")[0];
  const out = [prim];
  if (base && base !== prim && !out.includes(base)) out.push(base);
  if (!out.includes("en-US")) out.push("en-US");
  // Real Chrome on a non-English system ends the list with the base "en"
  // (a de-DE Chrome reports ["de-DE","de","en-US","en"] and sends ",en;q=0.7").
  // Stopping at en-US made the fabricated list miss the universal trailing
  // "en" - a realism tell present on every non-English exit. The wire header is
  // derived from this same array (acceptLanguageHeader), so both move together.
  if (!out.includes("en")) out.push("en");
  return [...new Set(out)];
}

function buildAcceptLanguage(primaryLang) {
  const base = primaryLang.split("-")[0];
  const region = primaryLang.split("-")[1] || "";
  const variants = [primaryLang];
  if (region) {
    const variant = `${base}-${region.toUpperCase()}`;
    if (variant !== primaryLang) variants.push(variant);
  }
  if (base !== primaryLang) variants.push(base);
  variants.push("en");
  // Remove duplicates while preserving order
  const unique = [...new Set(variants)];
  // First entry has no q-value, rest get decreasing q-values
  return unique.map((v, i) => i === 0 ? v : `${v};q=${(1.0 - i * 0.1).toFixed(1)}`).join(",");
}

// Serialise a languages ARRAY into an Accept-Language header. The header and
// navigator.languages are two views of the same fact and MUST agree: a site (or
// Cloudflare) that reads navigator.languages=["de-DE","de","en-US"] while the
// wire header says "de-DE,de;q=0.9,en-DE;q=0.8" sees a language the JS claims
// to accept that the header omits - a one-line spoofing tell. Deriving both
// from one array makes that contradiction impossible.
function acceptLanguageHeader(languages) {
  const list = Array.isArray(languages) && languages.length ? languages : ["en-US"];
  return list.map((v, i) => i === 0 ? v : `${v};q=${(1.0 - i * 0.1).toFixed(1)}`).join(",");
}

// ---------------------------------------------------------------------------
// OS-FAMILY ALIGNMENT
// ---------------------------------------------------------------------------
// The GPU strings in GEO_PROFILES are all Windows/D3D11 renderers. Presenting
// one on a Linux/macOS host produces the single most damaging fingerprint
// contradiction there is: a "Windows" UA + navigator.platform="Win32" sitting
// over the host browser's OWN font set (font width probing enumerates the OS,
// and no Windows core font is installed here). Cloudflare's challenge tests
// exactly this. Worse, it buys nothing against sanctions - the OS family is not
// a region signal.
//
// With osAlign on (the default), the profile keeps the HOST's real OS family and
// swaps in a GPU/platform triple that family actually produces, so fonts, UA,
// navigator.platform, userAgentData.platform and the WebGL renderer all name ONE
// machine. Set spoof.osAlign = false to keep the country profile's Windows triple
// (only sensible on a Windows host).
function hostOsFamily() {
  let ua = "";
  try { ua = String((typeof navigator !== "undefined" && navigator.userAgent) || ""); } catch (e) {}
  if (/Windows NT/i.test(ua)) return "windows";
  if (/Macintosh|Mac OS X/i.test(ua)) return "macos";
  if (/CrOS/i.test(ua)) return "chromeos";
  return "linux";
}

// A GPU/platform triple each real family actually reports (a stock ANGLE string
// for that family - never a hardware name on macOS/Linux, which is what real
// Chrome emits there).
const FAMILY_GPU = {
  windows: {
    platform: "Win32",
    webglVendor: "Google Inc. (NVIDIA)",
    webglRenderer: "ANGLE (NVIDIA, NVIDIA GeForce GTX 1060 Direct3D11 vs_5_0 ps_5_0, D3D11)"
  },
  macos: {
    platform: "MacIntel",
    webglVendor: "Google Inc. (Apple)",
    webglRenderer: "ANGLE (Apple, ANGLE Metal Renderer: Apple M1, Unspecified Version)"
  },
  linux: {
    platform: "Linux x86_64",
    webglVendor: "Google Inc. (Intel)",
    webglRenderer: "ANGLE (Intel, Mesa Intel(R) Graphics (RPL-U), OpenGL 4.6)"
  },
  chromeos: {
    platform: "Linux x86_64",
    webglVendor: "Google Inc. (Intel)",
    webglRenderer: "ANGLE (Intel, Intel(R) UHD Graphics (Comet Lake), OpenGL 4.5)"
  }
};

// To avoid the cross-user "herd" tell (every user of a host family reporting
// the SAME GPU string is a low-entropy cluster a correlator can group), the
// exact pick inside the family is salted by the per-install id (mirror of
// Chrome). Every member is a real machine that actually reports it, so no
// combination is impossible - only the choice is unique per install, and
// stable within one install.
const FAMILY_GPU_POOL = {
  windows: [
    { platform: "Win32", webglVendor: "Google Inc. (NVIDIA)", webglRenderer: "ANGLE (NVIDIA, NVIDIA GeForce GTX 1060 Direct3D11 vs_5_0 ps_5_0, D3D11)" },
    { platform: "Win32", webglVendor: "Google Inc. (NVIDIA)", webglRenderer: "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)" },
    { platform: "Win32", webglVendor: "Google Inc. (Intel)", webglRenderer: "ANGLE (Intel, Intel(R) UHD Graphics 630 Direct3D11 vs_5_0 ps_5_0, D3D11)" },
    { platform: "Win32", webglVendor: "Google Inc. (AMD)", webglRenderer: "ANGLE (AMD, AMD Radeon RX 580 Direct3D11 vs_5_0 ps_5_0, D3D11)" }
  ],
  linux: [
    { platform: "Linux x86_64", webglVendor: "Google Inc. (Intel)", webglRenderer: "ANGLE (Intel, Mesa Intel(R) Graphics (RPL-U), OpenGL 4.6)" },
    { platform: "Linux x86_64", webglVendor: "Google Inc. (Intel)", webglRenderer: "ANGLE (Intel, Mesa Intel(R) UHD Graphics 620 (KBL GT2), OpenGL 4.6)" },
    { platform: "Linux x86_64", webglVendor: "Google Inc. (AMD)", webglRenderer: "ANGLE (AMD, AMD Radeon RX 6600 (RADV NAVI23), OpenGL 4.6)" }
  ],
  macos: [
    { platform: "MacIntel", webglVendor: "Google Inc. (Apple)", webglRenderer: "ANGLE (Apple, ANGLE Metal Renderer: Apple M1, Unspecified Version)" },
    { platform: "MacIntel", webglVendor: "Google Inc. (Apple)", webglRenderer: "ANGLE (Apple, ANGLE Metal Renderer: Apple M2, Unspecified Version)" }
  ],
  chromeos: [
    { platform: "Linux x86_64", webglVendor: "Google Inc. (Intel)", webglRenderer: "ANGLE (Intel, Intel(R) UHD Graphics (Comet Lake), OpenGL 4.5)" }
  ]
};
// A stable 32-bit hash of the install id (djb2), used only to index the pool.
function saltHash32(str) {
  let h = 5381;
  const s = String(str || "");
  for (let i = 0; i < s.length; i++) h = (((h << 5) + h) ^ s.charCodeAt(i)) >>> 0;
  return h >>> 0;
}

// Rewrite a profile's OS-identifying fields to the host family, so nothing on
// the machine contradicts the claim. No-op unless osAlign is on.
function alignProfileToHost(profile, sp, installId) {
  if (!profile || sp.osAlign === false) return profile;
  if (!profile.platformSpoof && !profile.webglSpoof) return profile;
  const famKey = hostOsFamily();
  const pool = FAMILY_GPU_POOL[famKey] || FAMILY_GPU_POOL.windows;
  const fam = pool[saltHash32(installId) % pool.length] || FAMILY_GPU[famKey] || FAMILY_GPU.windows;
  if (profile.platformSpoof) profile.platform = fam.platform;
  if (profile.webglSpoof) {
    profile.webglVendor = fam.webglVendor;
    profile.webglRenderer = fam.webglRenderer;
  }
  return profile;
}


function effectiveProfile(settings, measuredExit, installId) {
  const sp = settings.spoof || {};
  const adv = settings.advanced || {};
  // Zero-leak mode narrows the user's "allow" choice down to the exit
  // coordinates: exposing the real geolocation is the leak the mode exists
  // to prevent.
  const geoMode = adv.zeroLeakMode === true && sp.geolocation === "allow" ? "proxy" : sp.geolocation;
  const webrtcMask = settings.webrtc?.maskCandidates !== false;
  // If autoProfile and we have measured exit, use geo profile
  if (sp.autoProfile && measuredExit && measuredExit.countryCode) {
    const geo = getGeoProfile(measuredExit.countryCode);
    // Prefer what the exit itself reported. The country->capital fallback is
    // only used when the provider returned no zone/coordinates, because an IP
    // in Los Angeles claiming America/New_York (the capital's zone) is exactly
    // the contradiction this extension exists to avoid.
    const measuredTz = measuredExit.timezone && validTz(measuredExit.timezone)
      ? measuredExit.timezone : null;
    const mLat = Number.isFinite(measuredExit.lat) ? measuredExit.lat : null;
    const mLng = Number.isFinite(measuredExit.lng) ? measuredExit.lng : null;
    const hasCoords = mLat !== null && mLng !== null && !(mLat === 0 && mLng === 0);
    const spotLat = hasCoords ? mLat : (geo.coordinates ? geo.coordinates.lat : null);
    const spotLng = hasCoords ? mLng : (geo.coordinates ? geo.coordinates.lng : null);
    // autoProfile means "derive the identity from the measured exit". A stale
    // manual timezone/language left in storage must never outrank the exit's
    // own zone and locale: the popup clock, the page clock and the wire header
    // would then describe two different places. Manual values are only read
    // in the explicit manual branch below.
    return alignProfileToHost({
      timezone: measuredTz || geo.timezone,
      language: geo.locale,
      languages: buildLanguages(geo.locale),
      // One source for both the JS list and the wire header (see
      // acceptLanguageHeader): a header that omits a language navigator.languages
      // advertises is a direct contradiction a bot check can read.
      acceptLanguage: acceptLanguageHeader(buildLanguages(geo.locale)),
      geolocation: geoMode,
      geoLat: geoMode === "proxy" ? spotLat : null,
      geoLng: geoMode === "proxy" ? spotLng : null,
      geoMode,
      webrtcMask,
      canvasNoise: sp.canvasNoise !== false,
      webglSpoof: sp.webglSpoof !== false,
      webglVendor: sp.webglSpoof !== false ? geo.webglVendor : null,
      webglRenderer: sp.webglSpoof !== false ? geo.webglRenderer : null,
      audioNoise: sp.audioNoise !== false,
      clientRectsNoise: sp.clientRectsNoise !== false,
      fontFingerprintNoise: sp.fontFingerprintNoise !== false,
      screenResolutionSpoof: sp.screenResolutionSpoof !== false,
      screenWidth: sp.screenResolutionSpoof !== false ? geo.screenResolution[0] : null,
      screenHeight: sp.screenResolutionSpoof !== false ? geo.screenResolution[1] : null,
      devicePixelRatio: sp.screenResolutionSpoof !== false ? geo.devicePixelRatio : null,
      colorDepth: sp.screenResolutionSpoof !== false ? geo.colorDepth : null,
      timezoneSpoof: sp.timezoneSpoof !== false,
      languageSpoof: sp.languageSpoof !== false,
      platformSpoof: sp.platformSpoof !== false,
      platform: sp.platformSpoof !== false ? geo.platform : null,
      hardwareConcurrencySpoof: sp.hardwareConcurrencySpoof !== false,
      hardwareConcurrency: sp.hardwareConcurrencySpoof !== false ? geo.hardwareConcurrency : null,
      deviceMemorySpoof: sp.deviceMemorySpoof !== false,
      deviceMemory: sp.deviceMemorySpoof !== false ? geo.deviceMemory : null,
      // Also include screenResolution array for backward compatibility
      screenResolution: sp.screenResolutionSpoof !== false ? geo.screenResolution : null,
      // Measured exit info for verification
      measuredExit: measuredExit
    }, sp, installId);
  }
  // Manual profile - fallback to neutral defaults when no geo
  const tz = sp.timezone || "UTC";
  const lang = sp.language || "en-US";
  return alignProfileToHost({
    timezone: validTz(tz) ? tz : "UTC",
    language: validLang(lang) ? lang : "en-US",
    languages: buildLanguages(validLang(lang) ? lang : "en-US"),
    acceptLanguage: acceptLanguageHeader(buildLanguages(validLang(lang) ? lang : "en-US")),
    geolocation: geoMode,
    geoLat: null, geoLng: null,
    geoMode,
    webrtcMask,
    canvasNoise: sp.canvasNoise !== false,
    webglSpoof: sp.webglSpoof !== false,
    webglVendor: sp.webglSpoof !== false ? "Google Inc. (NVIDIA)" : null,
    webglRenderer: sp.webglSpoof !== false ? "ANGLE (NVIDIA, NVIDIA GeForce GTX 1060 Direct3D11 vs_5_0 ps_5_0, D3D11)" : null,
    audioNoise: sp.audioNoise !== false,
    clientRectsNoise: sp.clientRectsNoise !== false,
    fontFingerprintNoise: sp.fontFingerprintNoise !== false,
    screenResolutionSpoof: sp.screenResolutionSpoof !== false,
    screenWidth: sp.screenResolutionSpoof !== false ? 1920 : null,
    screenHeight: sp.screenResolutionSpoof !== false ? 1080 : null,
    devicePixelRatio: sp.screenResolutionSpoof !== false ? 1 : null,
    colorDepth: sp.screenResolutionSpoof !== false ? 24 : null,
    timezoneSpoof: sp.timezoneSpoof !== false,
    languageSpoof: sp.languageSpoof !== false,
    platformSpoof: sp.platformSpoof !== false,
    platform: sp.platformSpoof !== false ? "Win32" : null,
    hardwareConcurrencySpoof: sp.hardwareConcurrencySpoof !== false,
    hardwareConcurrency: sp.hardwareConcurrencySpoof !== false ? 8 : null,
    deviceMemorySpoof: sp.deviceMemorySpoof !== false,
    deviceMemory: sp.deviceMemorySpoof !== false ? 8 : null,
    screenResolution: sp.screenResolutionSpoof !== false ? [1920, 1080] : null
  }, sp, installId);
}

// ================================================================
// EXIT-PROBE TIMING
// ================================================================

// Exit probes are raced in parallel, so the worst case is one deadline
// instead of four sequential ones.
// Through a chained exit (home node -> relay -> internet) a 2.5 s deadline is
// regularly missed on the first request after idle. That used to look like "no
// geo data" and, at worst, like a dead tunnel. Four seconds still fails fast.
const EXIT_PROBE_TIMEOUT_MS = 6000;
// Geo refresh from the popup uses a much shorter deadline: the popup is
// answered from the persisted measurement immediately and this deadline only
// bounds the background re-measurement. A slow provider costs the UI nothing.
const FAST_GEO_TIMEOUT_MS = 900;
// A measured exit stays usable for this long. The probe alarm re-measures
// every few seconds anyway; this only exists so a toggle or popup open
// never has to wait for a network round trip. Kept short (2 min, down from
// 10) because a user who switches server would otherwise see the previous
// country's timezone/language on the page for up to the old TTL.
const EXIT_CACHE_TTL_MS = 2 * 60 * 1000;

// VPN / SYSTEM-PROXY DETECTION (Firefox)
// ================================================================
// Firefox has no chrome.system.network API, so there is no interface scan.
// It does have something strictly more useful: proxy.settings.get(), which
// reports the browser's EFFECTIVE proxy configuration (the live
// network.proxy.type pref). That is the exact signal the Chrome build
// wished it had ("system proxy" was invisible there).
//
// Classification of network.proxy.type:
//   none       -> no proxy at all.
//   manual     -> an explicit proxy host:port is configured      [POSITIVE]
//   autoConfig -> a PAC (autoConfigUrl) is configured            [POSITIVE]
//   autoDetect -> WPAD auto-detection is on                      [POSITIVE]
//   system     -> "use system/OS proxy settings". This is ALSO the
//                 factory default for users who have no proxy, so on its
//                 own it is NOT proof of a route - exactly like Chrome's
//                 mode:"system". Whether an OS proxy or VPN client is
//                 really carrying traffic is decided by the exit-IP probe.
//   controlled_by_other_extensions -> another extension governs the proxy.
//                 POSITIVE evidence a proxy/VPN manager owns the route.
//
// So a "system proxy" in the sense the user means it (a VPN client such as
// v2rayN/Clash/Hiddify that sets the OS proxy, or Firefox's own manual/PAC
// proxy) is detected here when it is positively configured, and the
// exit-IP probe is the universal backstop - the same split the Chrome build
// documented, now with a real proxy-config read on top.

// Cache the proxy-config read so a busy probe cycle does not re-read the
// pref on every tick. Invalidated on network change and on fresh triggers.
let vpnDetectionCache = {
  timestamp: 0,
  result: null,
  ttl: 5000 // short: the proxy pref can change under us at any moment
};

// Triggers that must observe the live network instead of the cache.
const VPN_FRESH_TRIGGERS = new Set([
  "startup", "install", "update", "vpn-change", "vpn-exit-change", "geo-refresh", "manual-apply"
]);

// Last measured exit and when it was measured, for instant re-application.
let lastKnownVPNExit = null;
let lastKnownVPNExitAt = 0;
// The exit above must survive a background restart: without this, every
// restart wiped the cache and the first non-fresh applyAll re-probed -
// and during a blip could drop a healthy tunnel back to warm-up under
// the kill-switch. Persist the last exit in SESSION storage (in-memory,
// cleared on browser close - a new browser session should re-measure)
// and re-hydrate it before any cache read. Mirror of the Chrome build's
// persistExitCache/hydrateExitCache (NN cycle 4).
let exitCacheHydrated = false;
async function hydrateExitCache() {
  if (exitCacheHydrated) return;
  exitCacheHydrated = true;
  try {
    const d = await browser.storage.session.get("asg-last-exit");
    const a = d && d["asg-last-exit"];
    if (a && a.exit && typeof a.at === "number" && !lastKnownVPNExit) {
      lastKnownVPNExit = a.exit;
      lastKnownVPNExitAt = a.at;
    }
  } catch (e) {}
}
function persistExitCache() {
  try {
    const p = browser.storage.session.set({
      "asg-last-exit": { exit: lastKnownVPNExit, at: lastKnownVPNExitAt }
    });
    if (p && typeof p.catch === "function") p.catch(() => {});
  } catch (e) {}
}

// Human-readable label for a proxy-config classification, used by the UI and
// the checks list so the popup can say HOW a route was recognised.
function proxyTypeLabel(systemInfo) {
  if (!systemInfo || !systemInfo.available) return "unknown";
  switch (systemInfo.proxyType) {
    case "manual": return "manual-proxy";
    case "autoConfig": return "pac";
    case "autoDetect": return "wpad";
    case "system": return "system";
    case "none": return "none";
    default: return systemInfo.proxyType || "unknown";
  }
}

// Does the proxy configuration positively show a proxy we did not set?
// "system" is deliberately excluded: it is the default for everyone.
function hasPositiveProxy(systemInfo) {
  if (!systemInfo || !systemInfo.available) return false;
  return systemInfo.isManual || systemInfo.isPac || systemInfo.isAutoDetect ||
    systemInfo.controlledByOther === true;
}

// Detector shaped like the Chrome build's detectSystemVPN so the rest of the
// engine (applyAllInner, buildChecks, the popup's vpnMethod) needs no
// rework. "detected" now means "a proxy is positively configured (or
// controlled by another extension) AND/OR the exit-IP probe confirms a
// foreign egress"; the interface concept is gone.
async function detectSystemVPN(forceFresh = false) {
  if (!forceFresh && vpnDetectionCache.result &&
      (Date.now() - vpnDetectionCache.timestamp) < vpnDetectionCache.ttl) {
    return vpnDetectionCache.result;
  }
  try {
    const systemInfo = await effectiveProxyConfig();
    const positive = hasPositiveProxy(systemInfo);
    const result = {
      detected: positive,
      // Report the OS proxy host:port when we can see it, so a user on a
      // manual system proxy is told exactly what Firefox is routing
      // through - the "system proxy like an ordinary port proxy" ask.
      systemProxy: systemInfo.available ? {
        proxyType: systemInfo.proxyType,
        host: (parseHostPort(systemInfo.socks) || parseHostPort(systemInfo.http) || {}).host || null,
        port: (parseHostPort(systemInfo.socks) || parseHostPort(systemInfo.http) || {}).port || null,
        http: systemInfo.http,
        ssl: systemInfo.ssl,
        socks: systemInfo.socks,
        socksVersion: systemInfo.socksVersion,
        autoConfigUrl: systemInfo.autoConfigUrl,
        levelOfControl: systemInfo.levelOfControl
      } : null,
      method: positive ? proxyTypeLabel(systemInfo) : "none",
      systemInfo,
      // Retained for shape-compatibility with the Chrome result object.
      interfaces: [],
      primaryInterface: null
    };
    vpnDetectionCache = { timestamp: Date.now(), result, ttl: 5000 };
    return result;
  } catch (e) {
    console.warn("[ASG] Proxy/VPN detection failed:", e);
    return { detected: false, interfaces: [], primaryInterface: null, method: "none", error: String(e) };
  }
}

// Invalidate the proxy-detection cache (call when the network changes).
function invalidateVPNCache() {
  vpnDetectionCache = { timestamp: 0, result: null, ttl: 5000 };
}

// Backwards-compatible alias kept for the applyAllInner decision tree. In
// the Firefox build the positive-proxy signal comes straight from
// effectiveProxyConfig, so this simply surfaces it under the name the
// engine already calls.
async function detectSystemProxyControl() {
  try {
    const systemInfo = await effectiveProxyConfig();
    return {
      available: systemInfo.available,
      levelOfControl: systemInfo.levelOfControl || null,
      proxyType: systemInfo.proxyType || null,
      mode: systemInfo.proxyType || null,
      controlledByOther: systemInfo.controlledByOther === true,
      hasPositiveProxy: hasPositiveProxy(systemInfo),
      systemInfo
    };
  } catch (e) {
    return { available: false, error: String(e) };
  }
}

// Exit-geo endpoints, richest first. Every one of them is asked for its own
// timezone now: the country a provider reports is not the same as the zone the
// exit actually sits in (an IP in Los Angeles is not "America/New_York"), and
// the coarser country->capital guess was the main reason a measured profile
// could contradict the exit it was measured from. ipify is last because it only
// reports the address, which cannot identify a country on its own.
const EXIT_ENDPOINTS = [
  {
    url: "https://ipapi.co/json/",
    parse: (d) => (d && d.error ? {} : ({ cc: d.country_code || d.countryCode, country: d.country_name, city: d.city, ip: d.ip, isp: d.org || d.isp, lat: d.latitude, lng: d.longitude, tz: d.timezone }))
  },
  {
    url: "https://ipwho.is/",
    parse: (d) => (d && d.success === false ? {} : ({
      cc: d.country_code, country: d.country, city: d.city, ip: d.ip,
      isp: d.connection && d.connection.isp, lat: d.latitude, lng: d.longitude,
      tz: (d.timezone && d.timezone.id) || d.timezone
    }))
  },
  {
    // api.ip.sb answers a plain JSON geo record with country_code AND the
    // exit's own IANA timezone + coordinates, and does not rate-limit or
    // 403 the way ipinfo/ipapi do from datacenter/Tor exits. It is the most
    // reliable of the set, so it sits high in the priority order. (Mirror of
    // the Chrome build's endpoint list - NN cycle 6.)
    url: "https://api.ip.sb/geoip",
    parse: (d) => ({ cc: d.country_code, country: d.country, city: d.city, ip: d.ip, isp: d.isp || d.organization, lat: d.latitude, lng: d.longitude, tz: d.timezone })
  },
  {
    url: "https://ipinfo.io/json",
    parse: (d) => {
      const loc = String(d.loc || "").split(",");
      return { cc: d.country, country: d.country, city: d.city, ip: d.ip, isp: d.org, lat: loc[0], lng: loc[1], tz: d.timezone };
    }
  },
  {
    url: "https://ifconfig.me/all.json",
    parse: (d) => ({ cc: d.country_code, country: d.country, city: d.city, ip: d.ip_addr, isp: d.isp, lat: d.latitude, lng: d.longitude, tz: d.timezone })
  },
  // Address-only last resort: the country is resolved for the returned address.
  { url: "https://api.ipify.org?format=json", parse: (d) => ({ ip: d.ip }) },
  { url: "https://api.country.is/", parse: (d) => ({ cc: d.country, ip: d.ip, country: d.country }) }
];

// ================================================================
// EXIT-NODE QUALITY: registered country + registry name
// ================================================================
// A site can tell a commercial VPN exit from a clean residential line long
// before it looks at the fingerprint. The two cheapest, most damning signals
// are PUBLIC and cost nothing to check:
//
//   1. "registered country" - the country the IP BLOCK is legally registered
//      under (WHOIS/RDAP). It follows the owning company's head office, not the
//      server. Mozilla's Firefox VPN block, for example, is registered in the
//      US while the exit sits in Munich: a geo DB that reports the registry
//      country (freeipapi.com does) then says "United States" for an IP every
//      other DB places in Germany - exactly the mismatch a user sees as
//      "some sites think I'm American".
//   2. the registry name / hostname - "MOZILLA-FIREFOX-VPN" or
//      "ip-N-N-N-N.vpn.firefox.com" names the provider outright.
//
// None of this can be hidden from inside the browser: it is a property of the
// IP itself. The extension can only measure it and tell the user their exit is
// cheap and well-known. That is what this section does.

// name -> ISO code, for RDAP responses that carry a country NAME rather than a
// two-letter code (ARIN returns codes; RIPE sometimes returns names).
const NAME_TO_ISO = {
  "united states": "US", "united states of america": "US", "deutschland": "DE",
  "germany": "DE", "united kingdom": "GB", "great britain": "GB", "netherlands": "NL",
  "france": "FR", "switzerland": "CH", "sweden": "SE", "singapore": "SG", "japan": "JP",
  "canada": "CA", "australia": "AU", "russia": "RU", "russian federation": "RU",
  "iran": "IR", "italy": "IT", "spain": "ES", "poland": "PL", "finland": "FI",
  "norway": "NO", "denmark": "DK", "belgium": "BE", "austria": "AT", "ireland": "IE",
  "turkey": "TR", "india": "IN", "brazil": "BR", "south korea": "KR", "hong kong": "HK"
};

// Walk an RDAP document and pull the registration country. The country lives in
// different shapes depending on the registry, so try the top-level field first,
// then recurse into entities looking for a country field or a vCard address
// whose last line is a country name.
function registeredCountryFromRdap(doc) {
  if (!doc || typeof doc !== "object") return null;
  if (typeof doc.country === "string" && /^[A-Za-z]{2}$/.test(doc.country)) {
    return doc.country.toUpperCase();
  }
  const found = [];
  const walk = (o) => {
    if (!o || typeof o !== "object") return;
    if (Array.isArray(o)) { o.forEach(walk); return; }
    if (typeof o.country === "string") found.push(o.country);
    if (typeof o.label === "string") found.push(o.label);
    for (const k of Object.keys(o)) walk(o[k]);
  };
  walk(doc.entities);
  for (const s of found) {
    if (/^[A-Za-z]{2}$/.test(s)) return s.toUpperCase();
    const lines = String(s).split("\n").map((x) => x.trim()).filter(Boolean);
    const last = lines[lines.length - 1];
    if (last && NAME_TO_ISO[last.toLowerCase()]) return NAME_TO_ISO[last.toLowerCase()];
  }
  return null;
}

// The five IANA RIRs. Each serves RDAP at a known path and returns
// access-control-allow-origin: *, so the in-browser fetch can read the record
// directly. Asking rdap.org instead cost an extra cross-registry 302 that the
// proxy round trip did not follow, which silently emptied this check.
async function rdapGet(base, ip, timeoutMs) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const resp = await fetch(base + encodeURIComponent(ip), {
      headers: { accept: "application/rdap+json" }, signal: controller.signal,
      cache: "no-store", credentials: "omit"
    });
    if (!resp.ok) return null;
    return await resp.json();
  } catch (e) {
    // fetch() rejects only for a transport-level failure (DNS, TLS,
    // connection refused, or the shared deadline). The caller consults
    // probeDiag.responses before calling a blank cycle a down tunnel.
    probeDiag.transportErrors++;
    return null;
  } finally {
    clearTimeout(timer);
  }
}

// Ask RDAP for the registration facts of an IP. The five RIRs are tried in a
// fixed order; the one that owns the block answers 200, the others 404 (or the
// wrong record), so the first parseable document wins. Every registry reflects
// the live record and needs no API key.
async function probeRegistry(ip, timeoutMs = EXIT_PROBE_TIMEOUT_MS) {
  if (!ip) return null;
  const RIRS = [
    "https://rdap.arin.net/registry/ip/",
    "https://rdap.db.ripe.net/ip/",
    "https://rdap.apnic.net/ip/",
    "https://rdap.lacnic.net/rdap/ip/",
    "https://rdap.afrinic.net/rdap/ip/"
  ];
  const docs = await Promise.all(RIRS.map((b) => rdapGet(b, ip, timeoutMs)));
  for (const doc of docs) {
    if (!doc) continue;
    const parsed = {
      name: typeof doc.name === "string" ? doc.name : null,
      handle: typeof doc.handle === "string" ? doc.handle : null,
      country: registeredCountryFromRdap(doc),
      source: "rdap"
    };
    // A document with a name or a country is the real owner's answer.
    if (parsed.name || parsed.country) return parsed;
  }
  return null;
}

// Pull an ASN / company name out of the geo endpoints the extension already
// uses. ipwho.is exposes connection.org/isp; ipapi.co exposes org. This is the
// "who owns the IP" string a site reads as well.
async function probeCompany(ip, timeoutMs = EXIT_PROBE_TIMEOUT_MS) {
  if (!ip) return null;
  const probes = [
    { url: "https://ipwho.is/" + encodeURIComponent(ip),
      parse: (d) => (d && d.success === false ? null : ((d.connection || {}).org || (d.connection || {}).isp || null)) },
    { url: "https://ipapi.co/" + encodeURIComponent(ip) + "/json/",
      parse: (d) => (d && !d.error ? (d.org || d.asn || null) : null) }
  ];
  const results = await Promise.all(probes.map(async (p) => {
    const c = new AbortController();
    const t = setTimeout(() => c.abort(), timeoutMs);
    try {
      const r = await fetch(p.url, { signal: c.signal, cache: "no-store", credentials: "omit" });
      if (!r.ok) return null;
      return p.parse(await r.json());
    } catch (e) { return null; } finally { clearTimeout(t); }
  }));
  return results.find((x) => typeof x === "string" && x) || null;
}

// Heuristics a site would use on the registry/hostname/company strings. Each is
// a small, explainable flag rather than a black-box score, so the popup can say
// WHY an exit looks commercial.
const VPN_NAME_HINTS = ["vpn", "proxy", "tunnel", "hide", "anonymous", "nord", "express",
  "surfshark", "cyberghost", "mullvad", "proton", "windscribe", "privateinternetaccess",
  "datacenter", "hosting", "cloud", "server", "m247", "leaseweb", "digitalocean", "vultr",
  "linode", "ovh", "hetzner", "contabo", "choopa", "sharktech", "quadranet"];
const DATACENTER_HINTS = ["digitalocean", "vultr", "linode", "ovh", "hetzner", "contabo",
  "m247", "leaseweb", "choopa", "quadranet", "amazon", "aws", "google cloud", "microsoft",
  "azure", "oracle", "fastly", "cloudflare", "akamai", "limelight"];

function classifyExitQuality(reg, company, host) {
  const hay = [(reg && reg.name) || "", company || "", host || ""].join(" ").toLowerCase();
  const flags = {
    registryNamesVpn: VPN_NAME_HINTS.some((h) => hay.includes(h)),
    datacenterOrg: DATACENTER_HINTS.some((h) => hay.includes(h)),
    // A *.vpn.* / *.proxy.* PTR is a one-line giveaway.
    hostnameNamesVpn: /(^|\.)(vpn|proxy|tunnel|relay)\./i.test(String(host || ""))
  };
  return flags;
}

// Which known-strict sites are likely to challenge this exit? This is the
// practical read of the flags: an IP whose registry/hostname/owner names a VPN,
// or a plain datacenter range, is what Cloudflare Turnstile and Reddit's own
// bot check act on - independent of the browser fingerprint. The mapping is
// based on the live 25-site reaction test (Google/Amazon/... did NOT challenge
// a commercial exit; Cloudflare-fronted sites and Reddit did).
const CHALLENGE_PRONE_ID = ["cloudflare", "cloudflare-turnstile", "reddit", "stackoverflow", "indeed"];
function challengeRisk(flags, reg, exitCountry) {
  const commercial = !!(flags && (flags.registryNamesVpn || flags.hostnameNamesVpn)) ||
    !!(flags && flags.datacenterOrg);
  const regMismatch = !!(reg && reg.country && exitCountry && reg.country !== exitCountry);
  // The two facts that predicted a challenge in the live run were: (a) the exit
  // is a known commercial VPN/datacenter, and (b) the registry country does not
  // match where it geolocates. Either raises the odds on Cloudflare/Reddit.
  const level = commercial && regMismatch ? "high" : commercial ? "medium" : regMismatch ? "medium" : "low";
  return {
    level,
    // Only name the sites when the odds are actually raised; otherwise the panel
    // stays quiet about sites that never challenged in the test.
    watch: level === "low" ? [] : CHALLENGE_PRONE_ID,
    reason: commercial
      ? "the exit is a commercial VPN / datacenter address"
      : regMismatch
        ? "the registered country differs from the geolocated country"
        : "no commercial signal found on the exit"
  };
}

// Full exit-node quality snapshot for an IP, used by the popup button. Built to
// never throw: a failed sub-check returns null and the popup shows "unknown".
async function exitNodeQuality(ip, exitCountry = null) {
  if (!ip) return { ok: false, error: "no exit ip" };
  const [reg, company] = await Promise.all([probeRegistry(ip), probeCompany(ip)]);
  const flags = classifyExitQuality(reg, company, ip);
  const risk = challengeRisk(flags, reg, exitCountry);
  return {
    ok: true,
    ip,
    registeredCountry: reg ? reg.country : null,
    registryName: reg ? reg.name : null,
    registryHandle: reg ? reg.handle : null,
    company: company || null,
    flags,
    risk,
    checkedAt: Date.now()
  };
}


// Country-only lookup for the one case a full provider list cannot cover: every
// rich endpoint failed and only the address endpoint answered.
async function lookupCountryForIp(ip, timeoutMs = EXIT_PROBE_TIMEOUT_MS) {
  if (!ip) return null;
  const ipPath = encodeURIComponent(ip);
  const probes = [
    {
      url: "https://ipwho.is/" + ipPath,
      parse: (d) => (d && d.success === false ? {} : ({
        cc: d.country_code, country: d.country, city: d.city, ip: d.ip,
        isp: d.connection && d.connection.isp, lat: d.latitude, lng: d.longitude,
        tz: (d.timezone && d.timezone.id) || d.timezone
      }))
    },
    {
      url: "https://api.ip.sb/geoip/" + ipPath,
      parse: (d) => ({ cc: d.country_code, country: d.country, city: d.city, ip: d.ip, isp: d.isp || d.organization, lat: d.latitude, lng: d.longitude, tz: d.timezone })
    },
    {
      url: "https://ipapi.co/" + ipPath + "/json/",
      parse: (d) => ({ cc: d.country_code, country: d.country_name, city: d.city, ip: d.ip, isp: d.org, lat: d.latitude, lng: d.longitude, tz: d.timezone })
    }
  ];
  const results = (await Promise.all(probes.map((p) => fetchExitEndpoint(p, timeoutMs)))).filter(Boolean);
  const cc = agreedValue(results, "countryCode");
  return cc ? coherentExit(cc, results) : null;
}

// Which value do the providers actually agree on? Ties keep the order of
// EXIT_ENDPOINTS (richest first), so a single rogue answer cannot win over a
// repeated one and a slower provider cannot silently overwrite a faster one.
function agreedValue(results, key, acceptable) {
  const counts = new Map();
  for (const r of results) {
    const v = r && r[key];
    if (v === null || v === undefined || v === "") continue;
    if (acceptable && !acceptable(v)) continue;
    counts.set(v, (counts.get(v) || 0) + 1);
  }
  let best = null;
  let bestN = 0;
  for (const [v, n] of counts) {
    if (n > bestN) { best = v; bestN = n; }
  }
  return best;
}

// One answer must describe one machine. A city from provider A, a zone from B
// and coordinates from C is only coherent while all three saw the SAME
// country; the moment they disagree, the popup and the page show a place that
// no exit IP ever had. Build the snapshot from a single country and fill only
// from answers that reported that country.
function coherentExit(countryCode, answers) {
  const geo = getGeoProfile(countryCode);
  const same = answers.filter((a) => a && a.countryCode === countryCode);
  const source = same.length ? same : answers.filter(Boolean);
  const pick = (key, acceptable) => agreedValue(source, key, acceptable);
  const lat = source.map((a) => toFiniteOrNull(a.lat)).find((v) => v !== null) ?? null;
  const lng = source.map((a) => toFiniteOrNull(a.lng)).find((v) => v !== null) ?? null;
  const hasCoords = lat !== null && lng !== null && !(lat === 0 && lng === 0);
  const fb = geo.coordinates || {};
  const tz = pick("timezone", validTz);
  return {
    countryCode,
    country: pick("country") || geo.country || countryCode,
    city: pick("city") || (hasCoords ? "" : (geo.city || "")),
    ip: pick("ip") || "",
    isp: pick("isp") || "",
    lat: hasCoords ? lat : (fb.lat ? fb.lat : null),
    lng: hasCoords ? lng : (fb.lng ? fb.lng : null),
    timezone: validTz(tz) ? tz : geo.timezone,
    // The exit's address family, derived from the address itself (a ':' means
    // IPv6). WebRTC SDP spoofing builds the exit candidate from this; a
    // hard-coded "IPv4" made an IPv6 exit advertise the wrong family.
    ipFamily: ipFamilyOf(pick("ip") || ""),
    source: (source[0] && source[0].source) || null,
    measuredAt: Date.now()
  };
}

// IPv4 vs IPv6 from the literal, never assumed. Anything ambiguous (no address)
// defaults to IPv4, which is the common case and the safe WebRTC default.
function ipFamilyOf(ip) {
  const s = String(ip || "");
  if (s.indexOf(":") !== -1) return "IPv6";
  return "IPv4";
}

function toFiniteOrNull(value) {
  const n = parseFloat(value);
  return Number.isFinite(n) ? n : null;
}

// Per-probe-cycle diagnostics. Reset by probeExitEndpoints; every endpoint
// fetch increments it. Used to tell a provider outage (some endpoint
// answered - the route is alive - but none yielded a country) from a
// genuinely dead route (no endpoint answered at all). Mirror of the Chrome
// build's probeDiag (NN cycle 3).
let probeDiag = { responses: 0, httpErrors: 0, transportErrors: 0 };

// Pseudo country codes providers invent for exits they cannot place:
// "T1" is Tor, "EU"/"A1"/"A2" is anycast, "XX"/"ZZ" is unknown (ip-api style).
// Adopting one would teach the profile a country the exit never had, so only
// a genuine two-letter ISO code counts as an answer. Mirror of the Chrome
// build (NN cycle 8). Reserved "T1" is letter+digit; the regex also rejects
// anything that is not exactly two letters.
function isRealCountryCode(cc) {
  const s = String(cc || "").toUpperCase();
  return /^[A-Z]{2}$/.test(s) && s !== "EU" && s !== "A1" && s !== "A2" && s !== "XX" && s !== "ZZ";
}

async function fetchExitEndpoint(ep, timeoutMs = EXIT_PROBE_TIMEOUT_MS) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const resp = await fetch(ep.url, { signal: controller.signal, cache: "no-store", credentials: "omit" });
    // ANY HTTP response (ok or not) proves the route carried the request to a
    // foreign server: a 429/5xx from ipapi.co is evidence the tunnel is
    // ALIVE, not dead. Recorded so a provider-side outage cannot be mistaken
    // for a tunnel failure (see probeCycle).
    probeDiag.responses++;
    if (resp && !resp.ok) probeDiag.httpErrors++;
    if (!resp.ok) return null;
    const parsed = ep.parse(await resp.json());
    const cc = (parsed.cc || "").toUpperCase() || null;
    return {
      countryCode: isRealCountryCode(cc) ? cc : null,
      country: parsed.country || parsed.cc || null,
      city: parsed.city || "",
      ip: parsed.ip || "",
      isp: parsed.isp || "",
      lat: toFiniteOrNull(parsed.lat),
      lng: toFiniteOrNull(parsed.lng),
      timezone: validTz(parsed.tz) ? parsed.tz : null,
      source: ep.url
    };
  } catch (e) {
    // fetch() rejects only for a transport-level failure (DNS, TLS,
    // connection refused, or the shared deadline). The caller consults
    // probeDiag.responses before calling a blank cycle a down tunnel.
    probeDiag.transportErrors++;
    return null;
  } finally {
    clearTimeout(timer);
  }
}

// All endpoints are queried in parallel, so a dead or blocked provider costs
// nothing beyond the shared deadline. An Iranian answer wins outright: if any
// endpoint sees the real address, nothing is being tunnelled and we must not
// teach the profile a foreign country.
async function probeExitEndpoints(timeoutMs = EXIT_PROBE_TIMEOUT_MS, opts = {}) {
  probeDiag = { responses: 0, httpErrors: 0, transportErrors: 0 };
  // Data-usage optimisation (mirror of the Chrome build): the steady-state
  // cycle on an already-proven tunnel only needs to confirm "am I still
  // foreign, and which country?", so it asks the top two rich providers
  // first. Any disagreement, an Iranian answer, or a blank result falls
  // through to the FULL endpoint set, so correctness is never traded for
  // traffic - only the common, boring healthy path skips the rest.
  const endpoints = (opts.quick && EXIT_ENDPOINTS.length > 2)
    ? EXIT_ENDPOINTS.slice(0, 2)
    : EXIT_ENDPOINTS;
  const quick = !!opts.quick && endpoints.length < EXIT_ENDPOINTS.length;
  const run = async (eps) => (await Promise.all(eps.map((ep) => fetchExitEndpoint(ep, timeoutMs)))).filter(Boolean);
  let results = await run(endpoints);
  let withCountry = results.filter((r) => r.countryCode);
  let iran = withCountry.filter((r) => r.countryCode === "IR");
  if (quick) {
    // Need at least two agreeing non-IR answers to trust a quick pass (one
    // provider can be stale/wrong). Anything else => full probe.
    const nonIr = withCountry.filter((r) => r.countryCode !== "IR");
    const agree = nonIr.length >= 2 && nonIr[0].countryCode === nonIr[1].countryCode;
    if (iran.length || !agree) {
      results = await run(EXIT_ENDPOINTS);
      withCountry = results.filter((r) => r.countryCode);
      iran = withCountry.filter((r) => r.countryCode === "IR");
    }
  }
  // A single "IR" answer must not win: one provider that geolocated the exit
  // wrongly (or served a stale cache) could seal the whole browser. The leak is
  // only trusted when Iran is a STRICT MAJORITY of at least two respondents
  // (e.g. 3/3 or 2/3). A lone IR answer falls through, so a healthy tunnel is
  // never blocked by one bad geo answer, while a real leak (every respondent
  // says Iran) still seals.
  if (iran.length >= 2 && iran.length * 2 > withCountry.length) {
    return { ...iran[0], leak: true, measuredAt: Date.now() };
  }
  let best = null;
  if (withCountry.length) {
    // The country with the most reports wins; a tie keeps endpoint priority.
    // Choosing the first answer let one stale provider label a healthy tunnel
    // as another country while the other providers disagreed.
    const counts = new Map();
    for (const r of withCountry) {
      if (r.countryCode === "IR") continue;
      counts.set(r.countryCode, (counts.get(r.countryCode) || 0) + 1);
    }
    let winner = null;
    let winnerN = 0;
    for (const [cc, n] of counts) {
      if (n > winnerN) { winner = cc; winnerN = n; }
    }
    if (winner) best = coherentExit(winner, withCountry);
  } else {
    // Address-only answer: resolve the country for that address instead of
    // handing the caller an object it will read as "tunnel failed".
    const ipOnly = results.find((r) => r.ip);
    if (ipOnly) {
      const resolved = await lookupCountryForIp(ipOnly.ip, timeoutMs);
      if (resolved && resolved.countryCode === "IR") {
        return { ...resolved, ip: ipOnly.ip, leak: true, measuredAt: Date.now() };
      }
      if (resolved && resolved.countryCode) {
        best = coherentExit(resolved.countryCode, [resolved]);
        best.ip = ipOnly.ip;
        best.ipFamily = ipFamilyOf(ipOnly.ip);
      } else {
        best = { ...ipOnly, measuredAt: Date.now() };
      }
    }
  }
  if (best && best.countryCode) {
    lastKnownVPNExit = best;
    lastKnownVPNExitAt = Date.now();
    persistExitCache();
  }
  return best;
}

// The last measured exit, if it is recent enough to act on without asking
// the network again. Used to keep UI-driven re-applies instant.
function recentExit(maxAgeMs) {
  if (!lastKnownVPNExit || Date.now() - lastKnownVPNExitAt >= maxAgeMs) return null;
  return lastKnownVPNExit;
}

// Which route produced a measurement? A cached successful exit only proves
// that THIS route worked. If the proxy port, scheme, tunnel mode or master
// switch changed, the old measurement says nothing about the new route and
// must not suppress the fail-closed warm-up block.
function routeKeyFor(settings) {
  const p = (settings && settings.proxy) || {};
  return [
    settings && settings.enabled !== false ? "on" : "off",
    (settings && settings.tunnel && settings.tunnel.mode) || "system",
    settings && settings.vpnAutoAdapt !== false ? "auto" : "manual",
    String(p.scheme || ""),
    String(p.host || "").toLowerCase(),
    String(p.port || "")
  ].join("|");
}

// A persisted successful measurement is proof the route worked a moment ago.
// It may keep the tunnel "up" during a UI-only re-apply, but it must never
// override an observed failure, a stale measurement, a different route or an
// Iranian exit. This is what stops a switch flip from re-arming the DNR block
// for a whole probe interval while the tunnel is in fact healthy.
function cachedExitIsHealthy(rt, exit, settings) {
  if (!exit || !exit.countryCode || exit.countryCode === "IR") return false;
  if (!rt || rt.exitRouteKey !== routeKeyFor(settings)) return false;
  const measuredAt = (exit && exit.measuredAt) ||
    (rt && rt.measuredExit && rt.measuredExit.measuredAt) || 0;
  if (!measuredAt || Date.now() - measuredAt >= EXIT_CACHE_TTL_MS) return false;
  const state = rt && rt.tunnelState;
  if (state === "down" || state === "off" || state === "cfg") return false;
  if (rt && (rt.failCount || 0) > 0) return false;
  return true;
}

// Live first; the cache only stands in when every endpoint is unreachable, so
// a dead tunnel is never mistaken for a healthy one (the probe cycle passes
// useCache = false for exactly that reason).
async function probeVPNExitCountry(useCache = true) {
  const exit = await probeExitEndpoints();
  if (exit && exit.countryCode === "IR") {
    console.warn("[ASG] Tunnel exit resolves to Iran - traffic is not tunnelled");
    return exit;
  }
  if (exit && exit.countryCode) return exit;
  const cached = useCache ? recentExit(EXIT_CACHE_TTL_MS) : null;
  if (cached) return { ...cached, stale: true };
  console.warn("[ASG] Exit probe failed on every endpoint");
  return null;
}

// ================================================================
// PROXY & PROBE LOGIC
// ================================================================

function proxyConfigValid(p) {
  return p && PROXY_SCHEMES.includes(p.scheme) && validHost(p.host) && validPort(p.port);
}

// Should the kill-switch be allowed to seal the browser? (Mirror of the
// Chrome build's tunnelIntent() - NN cycle 2.)
//
// Sealing is only ever justified when the user MEANS to be tunnelled but
// the route is not carrying traffic:
//   - proxy mode: a usable proxy is configured (the user asked for it, so a
//     dead one must seal fail-closed);
//   - system mode: a system tunnel has been SEEN this session
//     (rt.vpnDetected / rt.vpnAdapterActive are latched in applyAllInner).
//
// The shipped default proxy (127.0.0.1:10808) is shape-valid for EVERY user
// but listens on nothing, so `proxyConfigValid()` alone must never count as
// a route: treating it as one sealed browsers that had no VPN at all - the
// "sites all error" trap. This replaces the old `hasRoute =
// rt.vpnAdapterActive || proxyConfigValid(proxy)` formula so the Firefox
// build cannot drift from the Chrome guarantee again. The live OS-proxy
// answer is deliberately NOT consulted here (same as Chrome): intent is a
// session-latched fact, and a positively-configured system proxy is
// established as tunnel evidence during applyAll, so the seal decision in
// the probe cycle stays a pure function of settings + latched runtime.
function tunnelIntent(settings, rt) {
  const mode = (settings && settings.tunnel && settings.tunnel.mode) || "system";
  // Proxy mode with a usable configured proxy: intent by configuration.
  // (Mirror of Chrome's proxyIsRoute() check.)
  if (mode === "proxy" && proxyConfigValid(settings && settings.proxy)) return true;
  // Otherwise intent comes from a system tunnel SEEN this session. The
  // fall-through matters: proxy mode with an unusable proxy but a latched
  // system tunnel still counts as intended, exactly as in Chrome.
  return !!(rt && (rt.vpnDetected === true || rt.vpnAdapterActive === true));
}

// Local proxy auto-detect. MV3 exposes no raw socket API, so the only signal a
// service worker can gather is "did an HTTP request to 127.0.0.1:PORT get a
// response". That finds HTTP/mixed inbounds (Clash mixed port, v2rayN's HTTP
// inbound, Privoxy) but not a SOCKS-only listener, and an open port is never
// proof of a proxy - the UI must present the result as a guess, not a verdict.
const LOCAL_PROXY_PORTS = [1080, 1081, 10808, 10809, 10810, 10820, 7890, 7891, 2080, 2081, 8889, 8118, 9050];
async function probeLocalProxyPorts() {
  const found = [];
  await Promise.all(LOCAL_PROXY_PORTS.map(async (port) => {
    const ctl = new AbortController();
    const t = setTimeout(() => ctl.abort(), 700);
    try {
      await fetch("http://127.0.0.1:" + port + "/",
        { method: "GET", signal: ctl.signal, redirect: "manual", cache: "no-store" });
      found.push({ port, scheme: "http" });
    } catch (e) {
      // refused / reset / not HTTP / timeout: no evidence of a usable service
    } finally {
      clearTimeout(t);
    }
  }));
  return found.sort((a, b) => a.port - b.port);
}

async function getSettings() {
  const data = await fapi.storageGet("local", SETTINGS_KEY);
  const merged = deepMerge(DEFAULT_SETTINGS, data[SETTINGS_KEY] || {});
  return validateAndSanitizeSettings(merged);
}

// A stable, per-installation random string. Created once and reused; it never
// leaves the machine (it is only folded into the page-side noise seed). Two
// installs that measure the same exit therefore perturb canvas/audio
// differently, while a single install stays byte-identical across reloads -
// the two properties the noise layer needs to be both non-identifying and
// non-suspicious.
let installIdCache = null;
async function getInstallId() {
  if (installIdCache) return installIdCache;
  try {
    const data = await fapi.storageGet("local", INSTALL_ID_KEY);
    let id = data[INSTALL_ID_KEY];
    if (typeof id !== "string" || id.length < 16) {
      const bytes = new Uint8Array(16);
      crypto.getRandomValues(bytes);
      id = [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
      await fapi.storageSet("local", { [INSTALL_ID_KEY]: id });
    }
    installIdCache = id;
    return id;
  } catch (e) {
    // If storage is unavailable, fall back to an ephemeral value: the noise is
    // still stable within this worker's lifetime, which is better than nothing
    // and never crashes the injection path.
    installIdCache = installIdCache || String(Date.now()) + "-" + Math.random().toString(36).slice(2);
    return installIdCache;
  }
}

// Does the concrete configuration still equal what this level promises? The
// dial is a preset, so a user who unticks a layer by hand has left the preset
// behind; the UI must be able to say "custom" instead of naming a level whose
// layers are not the ones in force. Tunnel cadence is deliberately not compared:
// tuning the probe interval does not change what is being hidden.
function levelMatchesSettings(settings, level) {
  const p = protectionPreset(level);
  const sp = settings.spoof || {};
  const w = settings.webrtc || {};
  const a = settings.advanced || {};
  if ((sp.canvasNoise !== false) !== p.canvasNoise) return false;
  if ((sp.audioNoise !== false) !== p.audioNoise) return false;
  if ((sp.clientRectsNoise !== false) !== p.clientRectsNoise) return false;
  if ((sp.fontFingerprintNoise !== false) !== p.fontNoise) return false;
  if ((sp.webglSpoof !== false) !== p.webglSpoof) return false;
  if ((sp.screenResolutionSpoof !== false) !== p.screenSpoof) return false;
  if ((sp.geolocation || "proxy") !== p.geolocation) return false;
  if ((w.maskCandidates !== false) !== p.webrtcMask) return false;
  if ((a.enforceProfileConsistency !== false) !== p.enforceProfile) return false;
  if ((a.zeroLeakMode === true) !== p.zeroLeakMode) return false;
  if ((a.strictMode === true) !== p.strictMode) return false;
  if (p.compatForcedOff && sp.compatMode === true) return false;
  return true;
}

function validateAndSanitizeSettings(s) {
  const out = { ...s };

  // Validate proxy port
  if (out.proxy && !validPort(out.proxy.port)) {
    out.proxy = { ...out.proxy, port: DEFAULT_SETTINGS.proxy.port };
  }

  // Validate proxy host
  if (out.proxy && !validHost(out.proxy.host)) {
    out.proxy = { ...out.proxy, host: DEFAULT_SETTINGS.proxy.host };
  }

  // Validate timezone
  if (out.spoof && out.spoof.timezone && !validTz(out.spoof.timezone)) {
    out.spoof = { ...out.spoof, timezone: "" };
  }
  // Reject Iranian timezone for security (prevent fingerprinting as Iranian)
  const iranTz = ["t", "e", "h", "r", "a", "n"].join("");
  if (out.spoof && out.spoof.timezone && out.spoof.timezone.toLowerCase().includes(iranTz)) {
    out.spoof = { ...out.spoof, timezone: "" };
  }

  // Validate language - properly handle non-string values
  if (out.spoof && out.spoof.language !== undefined && out.spoof.language !== null) {
    const lang = String(out.spoof.language).trim();
    // Reject Iranian locales for security (prevent fingerprinting as Iranian)
    const isIranianLang = lang.toLowerCase().startsWith("fa-") || lang.toLowerCase() === "fa" || lang.toLowerCase() === "persian";
    if (!lang || !validLang(lang) || isIranianLang) {
      out.spoof = { ...out.spoof, language: "" };
    }
  }

  // Validate tunnel settings
  if (out.tunnel) {
    if (!TUNNEL_MODES.includes(out.tunnel.mode)) {
      out.tunnel = { ...out.tunnel, mode: DEFAULT_SETTINGS.tunnel.mode };
    }
    if (typeof out.tunnel.probeIntervalSec !== "number" || out.tunnel.probeIntervalSec < 5) {
      out.tunnel = { ...out.tunnel, probeIntervalSec: DEFAULT_SETTINGS.tunnel.probeIntervalSec };
    }
    if (typeof out.tunnel.failTolerance !== "number" || out.tunnel.failTolerance < 1) {
      out.tunnel = { ...out.tunnel, failTolerance: DEFAULT_SETTINGS.tunnel.failTolerance };
    }
  }

  // Validate bypass list. The options page writes it as proxy.bypass (it
  // belongs to the proxy) while the engine reads the top-level bypass, so the
  // two live in different places; fold them into ONE normalised list on every
  // read. Without this the UI round-trips its own value while the PAC keeps
  // routing by the old one, i.e. the user's "tunnel this host" edit silently
  // does nothing. Normalising ("*.x" -> "x") also means the PAC text and the
  // kill-switch exemption list are built from exactly the same shapes.
  const proxyBypass = out.proxy && Array.isArray(out.proxy.bypass) ? out.proxy.bypass : null;
  const chosenBypass = proxyBypass && proxyBypass.length ? proxyBypass : out.bypass;
  const normalisedBypass = normalizeBypass(Array.isArray(chosenBypass) ? chosenBypass.join("\n") : "");
  out.bypass = normalisedBypass.length
    ? normalisedBypass
    : normalizeBypass(DEFAULT_SETTINGS.bypass.join("\n"));
  // Ensure Iranian domains are in bypass (including digikala.com)
  const hasIranBypass = out.bypass.some(b => b.includes(".ir") || b === "ir" || b === "digikala.com");
  if (!hasIranBypass) {
    const iranianDefaults = DEFAULT_SETTINGS.bypass.filter(b => b.includes(".ir") || b === "ir" || b === "digikala.com");
    out.bypass = [...out.bypass, ...normalizeBypass(iranianDefaults.join("\n"))];
  }
  // Keep the proxy copy in lockstep so the form shows what the engine uses.
  if (out.proxy) out.proxy.bypass = [...out.bypass];

  // Validate WebRTC policy
  if (out.webrtc && !WEBRTC_POLICIES.includes(out.webrtc.policy)) {
    out.webrtc = { ...out.webrtc, policy: DEFAULT_SETTINGS.webrtc.policy };
  }

  // Validate compat settings
  if (out.spoof) {
    if (typeof out.spoof.compatMode !== "boolean") {
      out.spoof = { ...out.spoof, compatMode: false };
    }
    if (!Array.isArray(out.spoof.compatSites) || out.spoof.compatSites.length === 0) {
      out.spoof = { ...out.spoof, compatSites: [...DEFAULT_COMPAT_SITES] };
    }
  }

  // Validate webrtc settings
  if (out.webrtc) {
    if (!WEBRTC_POLICIES.includes(out.webrtc.policy)) {
      out.webrtc = { ...out.webrtc, policy: DEFAULT_SETTINGS.webrtc.policy };
    }
    if (typeof out.webrtc.maskCandidates !== "boolean") {
      out.webrtc = { ...out.webrtc, maskCandidates: DEFAULT_SETTINGS.webrtc.maskCandidates };
    }
    if (typeof out.webrtc.spoofExit !== "boolean") {
      out.webrtc = { ...out.webrtc, spoofExit: DEFAULT_SETTINGS.webrtc.spoofExit };
    }
  }

  // Validate advanced switches: they gate security behaviour, so a missing or
  // non-boolean value must fall back to the documented default, never to
  // whatever truthiness the stored value happens to have.
  const adv = { ...DEFAULT_SETTINGS.advanced, ...(out.advanced || {}) };
  for (const key of Object.keys(DEFAULT_SETTINGS.advanced)) {
    if (typeof adv[key] !== "boolean") adv[key] = DEFAULT_SETTINGS.advanced[key];
  }
  out.advanced = adv;

  // Validate the protection dial. A corrupt level must fall back to the
  // documented default rather than silently meaning "undefined".
  const prot = { ...(out.protection || {}) };
  const lvl = Math.round(Number(prot.level));
  prot.level = Number.isFinite(lvl) && lvl >= 1 && lvl <= PROTECTION_PRESETS.length
    ? lvl : DEFAULT_PROTECTION_LEVEL;
  const overrides = {};
  if (prot.hostOverrides && typeof prot.hostOverrides === "object" && !Array.isArray(prot.hostOverrides)) {
    for (const [host, value] of Object.entries(prot.hostOverrides)) {
      const n = Math.round(Number(value));
      if (host && Number.isFinite(n) && n >= 1 && n <= PROTECTION_PRESETS.length) {
        overrides[String(host).toLowerCase()] = n;
      }
    }
  }
  prot.hostOverrides = overrides;
  // Whether the concrete toggles still equal the named level. Recomputed on
  // every read rather than stored, so it can never go stale: a level set by the
  // dial is aligned by construction, and any later hand-edit shows up here.
  prot.custom = !levelMatchesSettings(out, prot.level);
  out.protection = prot;

  return out;
}

// The level payload both UI pages draw from, so the table lives in exactly one
// place (PROTECTION_PRESETS) and neither popup nor options can drift from it.
function protectionPayload(settings, host) {
  return {
    level: settings.protection.level,
    defaultLevel: DEFAULT_PROTECTION_LEVEL,
    custom: settings.protection.custom === true,
    presets: PROTECTION_PRESETS.map((p) => ({ level: p.level, name: p.name, blurb: p.blurb })),
    hostOverride: host ? hostOverrideFor(host, settings) : null
  };
}

async function getRuntime() {
  const data = await fapi.storageGet("local", RUNTIME_KEY);
  return data[RUNTIME_KEY] || {
    tunnelState: "unknown",
    exitIp: null,
    exitCountry: null,
    exitCity: null,
    exitTimezone: null,
    exitLanguage: null,
    exitLat: null,
    exitLng: null,
    exitIsp: null,
    latencyMs: null,
    checks: [],
    webrtcTest: null,
    realIpLeak: false,
    realIp: null,
    vpnDetected: false,
    vpnAdapterActive: false,
    vpnInterface: null,
    vpnMethod: null,
    vpnExitCountry: null,
    profileMatched: null,
    lastProbe: 0
  };
}

async function setRuntime(rt) {
  await fapi.storageSet("local", { [RUNTIME_KEY]: rt });
}

// ================================================================
// KILL SWITCH (DNR)
// ================================================================

// Hosts the PAC sends DIRECT must never be blocked by the kill switch: a host
// that is meant to load over the real connection cannot be "protected" by
// blocking it, and blocking it would contradict FindProxyForURL on the same
// request. Derived from exactly the same inputs as the PAC itself:
//   - the native Iranian set (headerExemptDomains: IRANIAN_DOMAINS + "ir"),
//   - compat hosts (opt-in; empty by default),
//   - the user's bypass list.
// The old code rebuilt this list from the bypass list with a ".ir" substring
// test plus one hardcoded host, so varzesh3.com, torob.com, bamilo.com and
// sheypoor.com were PAC-DIRECT yet blocked whenever the tunnel was down.
function blockExemptDomains(bypass, compatList) {
  const out = new Set(headerExemptDomains());
  for (const d of (Array.isArray(compatList) ? compatList : [])) {
    if (typeof d === "string" && d) out.add(d.toLowerCase());
  }
  for (const raw of (Array.isArray(bypass) ? bypass : [])) {
    const d = String(raw == null ? "" : raw).trim().toLowerCase().replace(/^\*\./, "");
    if (!d) continue;
    // DNR rejects IP literals in excludedRequestDomains (proven with IPv6: the
    // whole rule is refused). PAC keeps IP literals and intranet names local
    // anyway, so dropping them here only avoids an invalid rule.
    // DNR rejects anything that is not a plain domain: IP literals, wildcards,
    // URLs and stray characters each invalidate the WHOLE rule (proven with
    // IPv6 - the update was refused and no block was installed at all). Dropping
    // them here can only cost an exemption, never the block itself.
    if (d.includes(":") || d.includes("*") || /^[\d.]+$/.test(d) || d.length > 253) continue;
    if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/.test(d)) continue;
    out.add(d);
  }
  return [...out];
}

async function setBlock(block, bypass, compatList) {
  // Never let a rejected rule escape: an exception here aborts applyAll before
  // the proxy and the block are applied, which is the worst possible moment to
  // stop. A failure is logged and re-thrown only to the caller's catch, which
  // retries once with the minimal exemption set.
  //
  // Idempotence: applyAll calls setBlock several times per run and the probe
  // alarm calls applyAll every ~30 s, so the SAME block state was being written
  // to DNR repeatedly - each write is a rule update that re-evaluates in-flight
  // requests, which reads as constant reconfiguration. If the desired state
  // already holds, there is nothing to change.
  const want = !!block;
  if (appliedBlock !== null && appliedBlock === want) return true;
  try {
    if (block) {
      // Compat sites are only spared by the kill-switch when the user opted in.
      // Otherwise a dead tunnel must block them like everything else: an exemption
      // here means the page loads on the real connection while the tunnel is down.
      const allExcludedDomains = blockExemptDomains(bypass, compatList);
      // Remove any existing rule with our ID first; Chrome/Firefox reject
      // duplicate IDs in the same update. We do this atomically in one call.
      await fapi.dnrUpdate({
        addRules: [{
          id: DNR_BLOCK_ID,
          priority: 100000,
          action: { type: "block" },
          condition: {
            resourceTypes: DNR_RESOURCE_TYPES,
            // Firefox rejects the whole rule on a non-canonical domain, so the
            // exempt set is filtered first. blockExemptDomains already drops
            // IP literals and wildcards; this additionally guards the shape.
            excludedRequestDomains: canonicalDomains(allExcludedDomains).length
              ? canonicalDomains(allExcludedDomains) : ["ir", "digikala.com"]
          }
        },
        // A positive allow for the probe hosts, outranking the block, so the
        // recovery probes can never be caught by the very block they exist to
        // lift. blockExemptDomains can never add these: they are foreign hosts.
        {
          id: DNR_PROBE_ALLOW_ID,
          priority: 100001,
          action: { type: "allow" },
          condition: {
            resourceTypes: DNR_RESOURCE_TYPES,
            requestDomains: PROBE_DOMAINS
          }
        },
        // The listener sends loopback/RFC1918/plain-host requests DIRECT; the
        // block must agree or a router admin page is sealed while the tunnel
        // is down. Positive allows outranking the block (mirror of Chrome).
        ...localAllowRules()],
        // Only the block rule is ours to replace here. The header rule must
        // survive: nothing re-installs it on the probe-failure paths, so
        // removing it here left a page loading with the spoofed JS identity and
        // the machine's real Accept-Language until the next applyAll.
        removeRuleIds: [DNR_BLOCK_ID, DNR_PROBE_ALLOW_ID, ...localAllowRuleIds()]
      });
    } else {
      await fapi.dnrUpdate({
        removeRuleIds: [DNR_BLOCK_ID, DNR_PROBE_ALLOW_ID, ...localAllowRuleIds()]
      });
    }
    appliedBlock = want;
    return true;
  } catch (e) {
    console.error("[ASG] Kill-switch rule rejected:", e);
    if (block) {
      // Last resort: install the block with only the built-in Iranian set. A
      // missing user exemption is a minor annoyance; a missing block is a leak.
      try {
        await fapi.dnrUpdate({
          removeRuleIds: [DNR_BLOCK_ID, DNR_PROBE_ALLOW_ID, ...localAllowRuleIds()],
          addRules: [{
            id: DNR_BLOCK_ID,
            priority: 100000,
            action: { type: "block" },
            condition: {
              resourceTypes: DNR_RESOURCE_TYPES,
              excludedRequestDomains: canonicalDomains(headerExemptDomains())
            }
          }, {
            id: DNR_PROBE_ALLOW_ID,
            priority: 100001,
            action: { type: "allow" },
            condition: {
              resourceTypes: DNR_RESOURCE_TYPES,
              requestDomains: PROBE_DOMAINS
            }
          }, ...localAllowRules()]
        });
        appliedBlock = want;
        return true;
      } catch (e2) {
        console.error("[ASG] Kill-switch fallback also rejected:", e2);
      }
    }
    return false;
  }
}

// ================================================================
// APPLY ALL SETTINGS
// ================================================================

// The header rewrite has to exist before the first network round trip.
// applyAll probes the exit before it can know the target profile, and every
// request in that window would otherwise carry the machine's real
// Accept-Language - including a page the user opens during startup. So the
// rule is installed up-front with the best language already on hand, then
// corrected the moment the profile lands.
//
// "Best language on hand" is only ever one of three things, and each one is
// returned with its reason so the header can be traced back to a decision:
//
//   explicit  the user typed a language. Their choice, never the device's.
//   profile   the language of the country this extension last measured as the
//             exit. Derived from the network, not from the host system. This
//             is the value a running seal keeps across a re-measurement: a
//             user who switches VPN country sees the previous country's
//             language for the first probe round and nothing else, which is
//             exactly what a person who moves keeps doing.
//   bootstrap the generic header, used when nothing is known yet.
//
// The one thing that must never be returned is the host system's own locale,
// so a stored profile is trusted only when it was written by a measurement
// (spoofProfile.measured). Without that flag rt.spoofProfile can hold the
// manual fallback that effectiveProfile() builds out of the device's own
// settings - sealing with it would put the device locale on the wire, which
// is the single value the early seal exists to keep off it.
function preProfileSeal(settings, rt) {
  const explicit = settings && settings.spoof && settings.spoof.language;
  if (explicit) return { value: explicit, source: "explicit", cc: null };
  const cc = rt && rt.exitCountry ? String(rt.exitCountry).toUpperCase() : null;
  const geo = cc ? GEO_PROFILES[cc] : null;
  const sp = rt && rt.spoofProfile;
  if (sp && sp.measured === true && sp.acceptLanguage) {
    return { value: sp.acceptLanguage, source: "profile", cc };
  }
  // Derive the country header the SAME way the measured profile does
  // (geoAcceptLanguage), so the early seal and the post-measurement header are
  // byte-identical. Reading the static GEO_PROFILES.acceptLanguage here was what
  // made one exit alternate between two different Accept-Language strings.
  if (geo && geo.locale) return { value: geoAcceptLanguage(cc), source: "profile", cc };
  return { value: "en-US,en;q=0.9", source: "bootstrap", cc: null };
}

function preProfileAcceptLanguage(settings, rt) {
  return preProfileSeal(settings, rt).value;
}

// Install the pre-profile rule and append the decision to the seal trail.
// The trail is what lets an outside observer separate "the seal was still on
// the previous measured profile" from "the host locale leaked": every value
// that ever reached the wire before a profile existed is listed with its
// source and the country it came from. The array is mutated on `rt` so the
// caller's later runtime write persists it without an extra storage round
// trip. Identical consecutive seals are not duplicated.
function sealAcceptLanguage(settings, rt, enabled) {
  const seal = preProfileSeal(settings, rt);
  const hist = Array.isArray(rt.alSealHistory) ? rt.alSealHistory.slice(-7) : [];
  const last = hist[hist.length - 1];
  if (!last || last.value !== seal.value || last.source !== seal.source) {
    hist.push({ value: seal.value, source: seal.source, cc: seal.cc, at: Date.now() });
  }
  rt.alSealHistory = hist;
  return applyAcceptLanguage(seal.value, enabled);
}

// applyAll is the single writer of tunnel state, but several things can ask for
// it at the same moment: a probe result, a storage change, a switch flip, the
// alarm. Two overlapping runs would read the same runtime, then each write back
// its own view of it, so the later writer silently undoes the other - a probe
// that just failed can be overwritten by a stale "up" that read the runtime
// before the failure landed. Serialise them: calls keep the order they arrived
// in and never run two at once. A rejected run must not poison the queue, so the
// stored chain swallows the error while the caller still receives it.
let applyAllChain = Promise.resolve();
function applyAll(settings, trigger = "init", probeMeasuredExit = null, rtPatch = null) {
  const run = () => applyAllInner(settings, trigger, probeMeasuredExit, rtPatch);
  const result = applyAllChain.then(run, run);
  applyAllChain = result.then(() => {}, () => {});
  return result;
}

async function applyAllInner(settings, trigger = "init", probeMeasuredExit = null, rtPatch = null) {
  // Make sure the PAC/proxy-mode shadow has been hydrated from session storage
  // before the first proxy decision of this worker wake (see appliedStateReady).
  try { await appliedStateReady; } catch (e) {}
  try { await hydrateExitCache(); } catch (e) {}
  // If settings not passed (test harness), fetch from storage
  if (!settings) {
    settings = await getSettings();
  }
  const rt = await getRuntime();
  // The popup's TUNNEL switch is a real hard pause, not decoration: with it
  // off the extension must not fake an identity over an untunnelled
  // connection, because that contradiction (real IP + foreign locale) is
  // worse than no spoof at all. Master enable still wins as the outer switch.
  const enabled = settings.enabled !== false && settings.tunnel?.enabled !== false;
  const vpnAutoAdapt = settings.vpnAutoAdapt !== false;
  const tunnel = settings.tunnel || {};
  const adv = settings.advanced || {};
  // Zero-leak mode makes the kill-switch non-optional: it exists to stop a
  // leak, so it must also apply when the seal is armed from this side.
  const killSwitch = tunnel.killSwitch !== false || adv.zeroLeakMode === true;
  const proxy = settings.proxy || {};
  const tunnelMode = tunnel.mode || "system";

  // Seal the language header before anything else can send a request; the
  // measured profile re-applies the exact value further down (see
  // preProfileSeal for why this cannot wait).
  await sealAcceptLanguage(settings, rt, enabled);

  // VPN Detection & Adaptation - PRIORITIZE SYSTEM VPN OVER USER PROXY
  let vpnDetected = false;
  let vpnAdapterActive = false;
  let vpnInterface = null;
  let vpnExitCountry = null;
  let measuredExit = null;
  // How the tunnel was recognised: "interface" (an adapter name matched) or
  // "exit-ip" (no adapter was visible, but the traffic already leaves from a
  // foreign address). Windows hides the second case completely - v2rayN and
  // Shadowsocks in system-proxy mode install no adapter at all - so the popup
  // can now say *how* a VPN was detected instead of claiming there is none.
  let vpnMethod = null;
  // True when the exit above was measured by a live probe in this call (or came
  // straight out of a probe-success cycle). Only then may it decide that the
  // tunnel is up: a cached exit describes the past, and the tunnel could have
  // died since.
  let exitFresh = false;
  // True only when this run actually measured the exit on the CURRENT route.
  // A cached value reused from an older route must never be stamped as fresh.
  let exitMeasuredNow = false;

  // The probe cycle already measured the exit; reusing it avoids a second
  // network round trip on every alarm tick. A reused measurement is live by
  // definition, whichever probe produced it.
  const reusedExit = probeMeasuredExit ? probeMeasuredExit : null;
  if (reusedExit) {
    measuredExit = reusedExit;
    exitFresh = true;
    exitMeasuredNow = true;
    // A successful probe does not undo interface evidence from the previous
    // cycle. Clearing it here made the "VPN" check warn on every tick and
    // dropped a system tunnel back to warmup (and therefore back under the
    // kill-switch block) even though the probe had just succeeded.
    vpnDetected = rt.vpnDetected === true;
    vpnAdapterActive = rt.vpnAdapterActive === true;
    vpnInterface = rt.vpnInterface || null;
    vpnMethod = rt.vpnMethod || null;
    vpnExitCountry = rt.vpnExitCountry || reusedExit.countryCode || null;
    // Linux fix: `chrome.system.network.getNetworkInterfaces` is a ChromeOS-only
    // API, so on Linux/Windows the interface scan can NEVER see the TUN adapter
    // and vpnDetected stays false forever. But a live probe that just measured a
    // FOREIGN exit while the machine's real egress is Iranian is itself proof a
    // system tunnel is carrying the traffic - the same fact the "exit-ip" method
    // exists to name. Record it here (idempotently) so the popup's banner and the
    // VPN check reflect reality. This does NOT set vpnAdapterActive: whether the
    // system tunnel or the extension's own proxy is the route stays decided by
    // the effectiveProxy branch, so no routing changes and no fail-open is risked.
    if (!vpnDetected && enabled && tunnelMode === "system" &&
        reusedExit && reusedExit.countryCode && reusedExit.countryCode !== "IR") {
      vpnDetected = true;
      vpnMethod = "exit-ip";
      vpnExitCountry = reusedExit.countryCode;
    }
  } else if (enabled && vpnAutoAdapt && tunnelMode === "system") {
    // System mode: read the browser's real proxy configuration (Firefox's
    // proxy.settings). A positively-configured proxy (manual / PAC / WPAD /
    // another extension) outranks the extension's own proxy and is what
    // "system proxy or system VPN" means here. Only fresh triggers bypass the
    // short cache so opening the popup or flipping a switch stays instant.
    const vpnInfo = await detectSystemVPN(VPN_FRESH_TRIGGERS.has(trigger));
    const sysProxyLabel = vpnInfo.systemProxy
      ? (vpnInfo.systemProxy.host ? `${vpnInfo.systemProxy.proxyType} ${vpnInfo.systemProxy.host}:${vpnInfo.systemProxy.port}` : vpnInfo.systemProxy.proxyType)
      : "system";
    if (vpnInfo.detected) {
      vpnMethod = vpnInfo.method || "system-proxy";
      const useLiveProbe = VPN_FRESH_TRIGGERS.has(trigger);
      const cached = useLiveProbe ? null : recentExit(EXIT_CACHE_TTL_MS);
      // A fresh trigger must not be satisfied from the cache; only a normal
      // re-apply may reuse a still-healthy measurement.
      const exitInfo = cached || (await probeVPNExitCountry(!useLiveProbe));
      exitFresh = cached ? cachedExitIsHealthy(rt, cached, settings) : true;
      exitMeasuredNow = !cached;
      if (exitInfo && exitInfo.countryCode === "IR") {
        // A proxy is configured, but the traffic still leaves from Iran. Do
        // not fall through to the extension's proxy either - that would just
        // relabel a leak. Stay detected-but-unverified so the kill-switch
        // keeps the seal armed.
        console.warn("[ASG] System proxy configured but exit is Iran - not tunnelled");
        vpnDetected = true;
        vpnInterface = sysProxyLabel;
        vpnMethod = "system-proxy-leak";
      } else if (exitInfo && exitInfo.countryCode && exitFresh) {
        vpnDetected = true;
        vpnAdapterActive = true;
        vpnInterface = sysProxyLabel;
        vpnExitCountry = exitInfo.countryCode;
        measuredExit = { ...exitInfo, source: "vpn-probe" };
      } else {
        // The proxy is configured but its exit could not be confirmed. Only a
        // HINT: claiming the tunnel is "up" on faith removes the kill-switch
        // and a disconnected proxy/VPN then leaks every request with the real
        // IP while the popup says "adapted". Keep it detected but unverified,
        // let the warm-up/down branch keep the block armed, and retry.
        console.warn("[ASG] System proxy found but exit is unverified - staying fail-closed");
        vpnDetected = true;
        vpnInterface = sysProxyLabel;
        vpnMethod = "system-proxy-unverified";
      }
    } else {
      // No positively-configured proxy. Ask who governs the proxy setting
      // before concluding there is no route: another extension holding it is
      // route evidence (see detectSystemProxyControl). A plain OS proxy that
      // v2rayN-style tools set is reported by proxy.settings here, and the
      // exit-IP probe remains the universal backstop.
      const sysProxy = await detectSystemProxyControl();
      if (sysProxy.controlledByOther) {
        vpnDetected = true;
        vpnMethod = "system-proxy-extension";
      }
    }
  }

  // No tunnel of its own: measure the exit through whatever is configured.
  let realIp = rt.realIp || null;
  let realIpLeak = false;
  if (!vpnAdapterActive && enabled && !measuredExit) {
    // Flipping a switch or saving options must not wait on the network; the
    // probe alarm keeps the cached exit current anyway.
    const cached = VPN_FRESH_TRIGGERS.has(trigger) ? null : recentExit(EXIT_CACHE_TTL_MS);
    const exitInfo = cached || (await probeExitEndpoints());
    exitFresh = cached ? cachedExitIsHealthy(rt, cached, settings) : true;
    exitMeasuredNow = !cached;
    if (exitInfo && exitInfo.countryCode && exitInfo.countryCode !== "IR") {
      measuredExit = { ...exitInfo, source: proxyConfigValid(proxy) ? "proxy-probe" : "direct-probe" };
      if (tunnelMode === "system") {
        // A foreign exit measured in system mode means a system tunnel is on the
        // route. Mark it detected with the honest "exit-ip" method. Only claim the
        // adapter is ACTIVE (which drops the extension's own PAC) when no proxy is
        // configured: if one is, the exit could be coming from that proxy, and
        // removing the PAC would drop the browser to DIRECT with the real IP.
        vpnDetected = true;
        vpnMethod = "exit-ip";
        vpnExitCountry = exitInfo.countryCode;
        if (!proxyConfigValid(proxy)) vpnAdapterActive = true;
      }
    } else if (exitInfo && exitInfo.countryCode === "IR") {
      realIp = exitInfo.ip || realIp;
      realIpLeak = true;
    }
  }

  // Build effective spoof profile
  const profile = effectiveProfile(settings, measuredExit, await getInstallId());

  // Determine tunnel state
  let tunnelState = "off";
  if (!enabled) {
    tunnelState = "off";
  } else if (vpnAdapterActive) {
    tunnelState = "up";
  } else if (measuredExit && exitFresh && measuredExit.countryCode && measuredExit.countryCode !== "IR") {
    // A live, non-Iranian exit is a running tunnel whatever the trigger was.
    // The old code only trusted the "probe-success" trigger, so the first apply
    // after startup stayed in "warmup" and kept the kill-switch block armed for
    // a whole probe interval even though the exit had just been measured
    // successfully - the browser was fully blocked on a healthy tunnel, which is
    // exactly what "sites suddenly error right after enabling" looked like.
    tunnelState = "up";
  } else if (vpnDetected) {
    // An adapter was seen but its exit was not confirmed (or it resolved to
    // Iran). That is a "connecting/blocked" state, never "up".
    tunnelState = "warmup";
  } else if (proxyConfigValid(proxy)) {
    tunnelState = "warmup"; // Will be updated by probe cycle
  } else {
    tunnelState = "cfg";
  }

  // FAIL-CLOSED kill-switch, decided ONCE. The old code armed the block here
  // unconditionally and then disarmed it further down whenever the tunnel was
  // "up": two declarativeNetRequest writes per applyAll run (every ~30 s). The
  // idempotence guard cannot suppress either write because each one *changes*
  // the state, and between the arm and the disarm sit several awaited
  // reconfigurations (proxy, WebRTC, geolocation, header rules). That window is
  // a real ~sub-second blanket block of every non-exempt request on a healthy
  // tunnel - exactly the "it keeps dropping and blocking for no reason"
  // signature. The final desired state depends only on tunnelState (already
  // computed above) and hasProxyOrVPN, so compute it here and write it once.
  // It is still written BEFORE the proxy/probes, preserving the fail-closed
  // ordering. A PAC failure path below re-arms explicitly if it flips us to
  // "cfg" (see the !proxyApplied guard).
  const hasProxyOrVPN = tunnelIntent(settings, rt) || vpnAdapterActive;
  const blockDesired = killSwitch && enabled && hasProxyOrVPN &&
    (tunnelState === "warmup" || tunnelState === "down" || tunnelState === "cfg");
  await setBlock(blockDesired, settings.bypass, compatSitesFor(settings.spoof));

  let proxyApplied = false;
  // Read the browser's proxy configuration once for this cycle. This is what
  // lets us DEFER to a system proxy / system VPN instead of overriding it,
  // and it is the same signal the detection layer used above.
  const systemInfo = await effectiveProxyConfig();
  {
    // The extension never installs a browser-wide proxy setting in Firefox.
    // It routes per-request via proxy.onRequest and returns `undefined`
    // (no opinion) whenever the system proxy / VPN should carry the traffic.
    // So "applying the proxy" here means atomically swapping the in-memory
    // routing snapshot the listener reads - an assignment, not a network
    // reconfiguration, so there is no half-applied window and no DIRECT
    // fallback while a set is in flight (the Chrome PAC had both).
    //
    // A live system proxy/VPN already carries every connection; layering the
    // extension's proxy on top would double-hop and defeat the exit the
    // profile is built for (buildProxyRoute encodes that precedence).
    const route = buildProxyRoute(settings, systemInfo, vpnAdapterActive, enabled, tunnelMode);
    proxyRoute = route;
    proxyApplied = true;
    // Record the routing decision so the popup can show exactly how traffic
    // is being sent, and so a restart can detect a stale applied state.
    const newMode = route.kind === "proxy" ? "extension-proxy" : "system";
    if (appliedProxyMode !== newMode) {
      appliedProxyMode = newMode;
      appliedPacData = null;
      persistAppliedProxy();
    }
  }

  // If the routing snapshot could not be established and the kill-switch is
  // active, keep the block on (fail-closed: no tunnel = block traffic).
  if (!proxyApplied && killSwitch && enabled && hasProxyOrVPN) {
    await setBlock(true, settings.bypass, compatSitesFor(settings.spoof));
  }
  // Apply WebRTC policy. Blocking non-proxied UDP is the only policy that
  // prevents the STUN path from revealing the real address, so the hardening
  // switch overrides a weaker choice instead of sitting in storage unused.
  // Firefox supports privacy.network.webRTCIPHandlingPolicy with the same
  // values as Chrome, so this ports unchanged.
  const w = settings.webrtc || {};
  const policy = adv.blockNonProxiedUDP === false
    ? (WEBRTC_POLICIES.includes(w.policy) ? w.policy : "disable_non_proxied_udp")
    : "disable_non_proxied_udp";
  try {
    if (enabled) {
      await setWebRtcPolicy(policy);
    } else {
      await clearWebRtcPolicy();
    }
  } catch (e) {
    console.error("[ASG] WebRTC policy failed:", e);
  }

  // Geolocation: Firefox exposes no privacy.network.geolocationEnabled pref,
  // so the browser-level toggle the Chrome build used does not exist here.
  // Geo modes ("proxy" / "block" / "allow") are enforced entirely in the
  // page layer (spoof.js patches Geolocation), which is where they already
  // took effect. No browser-pref write is performed.

  // Kill-switch: the single authoritative write happened above (blockDesired).
  // Here we only CORRECT it if the routing apply just flipped tunnelState to
  // "cfg" - at that moment the browser is not using the route the user
  // configured, so clearing the block would drop straight to DIRECT with the
  // real IP, the exact fail-open the fail-closed design prevents. In the
  // normal case this recomputes the same value and setBlock is a no-op.
  const isWarmupOrDown = tunnelState === "warmup" || tunnelState === "down" || tunnelState === "cfg";
  const blockFinal = killSwitch && enabled && isWarmupOrDown && hasProxyOrVPN;
  if (blockFinal !== blockDesired) {
    await setBlock(blockFinal, settings.bypass, compatSitesFor(settings.spoof));
  }

  // Apply Accept-Language header after kill-switch
  await applyAcceptLanguage(profile.acceptLanguage, enabled);
  // Align the on-the-wire User-Agent with the JS value the page sees. The page
  // world rewrites navigator.userAgent to the profile's platform family; if the
  // header keeps the host browser's family (e.g. Linux while the profile claims
  // Windows), every server sees the two views disagree.
  await applyUserAgentHeader(profile, enabled);

  // Update runtime - compute checks before creating newRt to avoid circular reference
  const rtForChecks = { ...rt, tunnelState, vpnDetected, vpnAdapterActive, vpnMethod };
  const checks = buildChecks(settings, profile, measuredExit, vpnDetected, vpnAdapterActive, rtForChecks);
  if (measuredExit && realIp && measuredExit.ip === realIp) realIpLeak = true;
  // Which identity should the popup show? With a measurement, exactly the
  // profile the pages and the header received. Without one, keep the last
  // measured values (a disabled interlude must not relabel the exit "UTC"),
  // unless the user is running an explicit manual profile.
  const autoProfile = settings.spoof?.autoProfile !== false;
  const shownTimezone = measuredExit ? profile.timezone
    : (autoProfile && rt.exitTimezone ? rt.exitTimezone : profile.timezone);
  const shownLanguage = measuredExit ? profile.language
    : (autoProfile && rt.exitLanguage ? rt.exitLanguage : profile.language);
  // Preserve last known exit data when disabled or no new measurement
  const newRt = {
    ...rt,
    // Measurements carried by the caller (latency, fail count) are applied
    // here: applyAll deliberately re-reads runtime to avoid stale writes, so
    // mutating the local `rt` in probeCycle used to be silently discarded.
    ...(rtPatch || {}),
    tunnelState,
    exitIp: measuredExit?.ip || rt.exitIp,
    exitCountry: measuredExit?.countryCode || rt.exitCountry,
    exitCity: measuredExit?.city || rt.exitCity,
    // The clock and the language shown in the popup must be the identity the
    // pages and the wire header actually receive, not a different stored
    // value that happens to describe an older measurement.
    exitTimezone: shownTimezone,
    exitLanguage: shownLanguage,
    exitLat: measuredExit?.lat || rt.exitLat,
    exitLng: measuredExit?.lng || rt.exitLng,
    exitIsp: measuredExit?.isp || rt.exitIsp,
    // The identity the page is actually being served. Stored so the popup, the
    // audit harness and the user can compare "what the extension claims" with
    // "what the page sees" without trusting either side's word for it.
    spoofProfile: {
      timezone: profile.timezone,
      language: profile.language,
      acceptLanguage: profile.acceptLanguage,
      // Provenance matters as much as the value: only a profile that came out
      // of a live exit measurement may ever be reused to seal a later probe
      // (see preProfileSeal). A fallback profile built from the device's own
      // settings must never be treated as a spoofed identity.
      measured: !!measuredExit,
      geoLat: profile.geoLat ?? null,
      geoLng: profile.geoLng ?? null,
      platform: profile.platform,
      hardwareConcurrency: profile.hardwareConcurrency,
      deviceMemory: profile.deviceMemory,
      screenWidth: profile.screenWidth,
      screenHeight: profile.screenHeight,
      colorDepth: profile.colorDepth,
      webglVendor: profile.webglVendor,
      webglRenderer: profile.webglRenderer,
      canvasNoise: profile.canvasNoise,
      webglSpoof: profile.webglSpoof,
      audioNoise: profile.audioNoise
    },
    checks,
    // The DNR block state actually installed (see setBlock). The popup's seal
    // tag reads this instead of guessing from tunnelState, so a sealed browser
    // is always labelled and a transient failure that kept the tunnel "up" does
    // not hide a block that is really armed.
    blockArmed: appliedBlock === true,
    // Persist the full measurement (with the exit's own city/timezone), not just
    // the country: the popup's status path rebuilds the site config from here,
    // and a country alone would fall back to the capital's zone and contradict
    // the exit the profile was actually built from.
    measuredExit: measuredExit || rt.measuredExit || null,
    // Route whose measurement the exit fields above describe. Guards the
    // cached-healthy fast path against a changed proxy port/mode.
    exitRouteKey: measuredExit && exitMeasuredNow ? routeKeyFor(settings) : (rt.exitRouteKey || null),
    vpnDetected,
    vpnAdapterActive,
    vpnInterface,
    vpnMethod,
    vpnExitCountry,
    // The browser's real proxy configuration, as read this cycle. The popup
    // shows it so a user on a system proxy / system VPN can SEE the host:port
    // Firefox is actually routing through - the "system proxy like an ordinary
    // port proxy" requirement. Null when the API was unavailable.
    systemProxy: systemInfo && systemInfo.available ? {
      proxyType: systemInfo.proxyType,
      levelOfControl: systemInfo.levelOfControl,
      http: systemInfo.http,
      ssl: systemInfo.ssl,
      socks: systemInfo.socks,
      socksVersion: systemInfo.socksVersion,
      autoConfigUrl: systemInfo.autoConfigUrl,
      hasAnyProxy: systemInfo.hasAnyProxy,
      isSystem: systemInfo.isSystem
    } : null,
    // How the extension is sending traffic right now, from the same snapshot
    // the onRequest listener reads.
    routeKind: proxyRoute.kind,
    alSealHistory: Array.isArray(rt.alSealHistory) ? rt.alSealHistory : [],
    profileMatched: measuredExit ? profileConsistent(settings, profile, measuredExit) : null,
    lastProbe: Date.now(),
    realIp: realIp || rt.realIp || null,
    // The popup's leak banner reads this flag; it was never written, so a
    // not-tunnelled exit stayed invisible in the UI even while the kill-switch
    // was sealing the browser.
    realIpLeak: enabled ? realIpLeak : false
  };
  await setRuntime(newRt);

  // Broadcast spoof config to all content scripts (MAIN world via executeScript)
  await broadcastSpoofConfig(profile, settings, measuredExit);

  // Notify popup if open (fire-and-forget; a closed popup rejects).
  try {
    const m1 = browser.runtime.sendMessage({ type: "RUNTIME_UPDATED", runtime: newRt });
    if (m1 && typeof m1.catch === "function") m1.catch(() => {});
    const m2 = browser.runtime.sendMessage({ type: "VPN_STATUS", ...newRt });
    if (m2 && typeof m2.catch === "function") m2.catch(() => {});
  } catch (e) {}

  return newRt;
}

// ================================================================
// BROADCAST SPOOF CONFIG TO CONTENT SCRIPTS (executeScript)
// ================================================================

// Track injected document IDs in session storage to avoid duplicate injection
// and survive page reloads. Key format: "asg-injected-docs:{tabId}"
async function getInjectedDocuments(tabId) {
  try {
    const data = await fapi.storageGet("session", `asg-injected-docs:${tabId}`);
    return data[`asg-injected-docs:${tabId}`] || [];
  } catch (e) {
    return [];
  }
}

async function markDocumentInjected(tabId, documentId) {
  try {
    const docs = await getInjectedDocuments(tabId);
    if (!docs.includes(documentId)) {
      docs.push(documentId);
      await fapi.storageSet("session", { [`asg-injected-docs:${tabId}`]: docs });
    }
  } catch (e) {
    console.debug("[ASG] Failed to mark document injected:", e);
  }
}

// The ledger is keyed by tab id, so a closed tab would otherwise leave its
// document ids in session storage for the rest of the browser session. That is
// unbounded growth with no way back except a restart, so a closed tab drops its
// key. Losing it at worst re-injects a frame that is already gone.
if (chrome.tabs && chrome.tabs.onRemoved &&
    typeof chrome.tabs.onRemoved.addListener === "function") {
  chrome.tabs.onRemoved.addListener((tabId) => {
    try {
      const p = chrome.storage.session.remove(`asg-injected-docs:${tabId}`);
      if (p && typeof p.catch === "function") p.catch(() => {});
    } catch (e) {}
  });
}

async function broadcastSpoofConfig(profile, settings, measuredExit) {
  const enabled = settings.enabled !== false;

  try {
    // Query active HTTP(S) tabs with their frames to inject per-frame
    const tabs = await fapi.tabsQuery({ url: ["http://*/*", "https://*/*"] });
    for (const tab of tabs) {
      if (!tab.id || !tab.url || !/^https?:/.test(tab.url)) continue;

      // Get frames for this tab to inject individually
      const frames = await fapi.webNavGetAllFrames({ tabId: tab.id });
      if (!frames || frames.length === 0) continue;

      const injectedDocs = await getInjectedDocuments(tab.id);

      for (const frame of frames) {
        // Skip if already injected in this document
        if (frame.documentId && injectedDocs.includes(frame.documentId)) {
          continue;
        }

        // Compute site-specific config for this frame's URL
        let frameHost = "";
        if (frame.url) {
          try { frameHost = new URL(frame.url).hostname; } catch (_) {}
        }
        const rt = await getRuntime();
        const siteCfg = enabled ? computeSiteCfg(frameHost, settings, rt) : { disabled: true, host: frameHost };

        // Build frame-specific config with site-specific adjustments
        const frameCfg = {
          enabled: enabled,
          autoProfile: settings.spoof?.autoProfile !== false,
          timezone: siteCfg.timezone,
          language: siteCfg.language,
          languages: siteCfg.languages || buildLanguages(siteCfg.language),
          acceptLanguage: siteCfg.acceptLanguage,
          geolocation: siteCfg.geolocation,
          geoLat: siteCfg.geoLat,
          geoLng: siteCfg.geoLng,
          geoMode: siteCfg.geolocation,
          webrtcMask: siteCfg.webrtcMask,
          webrtcSpoofExit: siteCfg.webrtcSpoofExit,
          canvasNoise: siteCfg.canvasNoise,
          webglSpoof: siteCfg.webglSpoof,
          webglVendor: siteCfg.webglVendor,
          webglRenderer: siteCfg.webglRenderer,
          audioNoise: siteCfg.audioNoise,
          clientRectsNoise: siteCfg.clientRectsNoise,
          fontFingerprintNoise: siteCfg.fontFingerprintNoise,
          screenResolutionSpoof: siteCfg.screenResolutionSpoof,
          screenWidth: siteCfg.screenWidth,
          screenHeight: siteCfg.screenHeight,
          devicePixelRatio: siteCfg.devicePixelRatio,
          colorDepth: siteCfg.colorDepth,
          timezoneSpoof: siteCfg.timezoneSpoof,
          languageSpoof: siteCfg.languageSpoof,
          platformSpoof: siteCfg.platformSpoof,
          platform: siteCfg.platform,
          hardwareConcurrency: siteCfg.hardwareConcurrency,
          deviceMemory: siteCfg.deviceMemory,
          // Tunnel info for WebRTC exit-node spoofing
          tunnelMode: settings.tunnel?.mode || "system",
          exitIp: measuredExit?.ip || profile.exitIp,
          exitCountry: measuredExit?.countryCode || profile.exitCountry,
          exitIpFamily: measuredExit?.ipFamily || "IPv4",
          // Per-install salt for the page-side noise seed. Additive: a config
          // without it keeps the old (profile-only) seed, so older callers and
          // the test harness are unaffected.
          installId: await getInstallId(),
          disabled: siteCfg.disabled
        };

        try {
          // spoof.js is already running in this frame from the manifest
          // content script (document_start, MAIN world). Its single-use config
          // slot is the only channel: assigning the object makes it install and
          // delete the slot. We never inject the file again - a second copy
          // would be a second closure re-patching its own patches.
          await fapi.scriptingExecute({
            target: { tabId: tab.id, frameIds: [frame.frameId] },
            func: (cfg) => {
              // Only ever write through the armed setter. A plain assignment on
              // a document without the slot would leave an own window property
              // with the whole config in it - worse than not spoofing at all.
              // The slot is Symbol-keyed (see spoof.js) so it never appears in
              // Object.getOwnPropertyNames(window).
              const slot = Symbol.for("__asgBootstrap");
              const d = Object.getOwnPropertyDescriptor(window, slot);
              if (d && typeof d.set === "function") window[slot] = cfg;
            },
            args: [frameCfg],
            world: "MAIN"
          });
          // Mark this document as configured
          if (frame.documentId) {
            await markDocumentInjected(tab.id, frame.documentId);
          }
        } catch (e) {
          // Ignore errors for restricted URLs (chrome://, extension pages, etc.)
          if (!String(e).includes("Cannot access") && !String(e).includes("Invalid tab") && !String(e).includes("frame")) {
            console.debug("[ASG] Spoof injection skipped for tab", tab.id, "frame", frame.frameId, e);
          }
        }
      }
    }
  } catch (e) {
    console.error("[ASG] Spoof broadcast failed:", e);
  }
}

// ================================================================
// PROBE CYCLE
// ================================================================

async function probeCycle() {
  const settings = await getSettings();
  if (!settings.enabled || settings.tunnel?.enabled === false) return;
  try { await hydrateExitCache(); } catch (e) {}

  const rt = await getRuntime();
  const proxy = settings.proxy || {};
  const tunnel = settings.tunnel || {};
  const adv = settings.advanced || {};
  const killSwitch = tunnel.killSwitch !== false || adv.zeroLeakMode === true;
  const tunnelMode = tunnel.mode || "system";
  // Strict mode does NOT tighten the TIMEOUT tolerance here: a bare probe
  // timeout through a chained exit is routine, and sealing the browser on one
  // miss is the flap this file now avoids (see the level 10 preset note).
  // strictMode's zero tolerance lives where the signal is unambiguous - a
  // CONFIRMED proxy failure in noteProxyFailure()/sealNow().
  const failTolerance = tunnel.failTolerance || 2;
  // POLICY (fail-closed): the block is armed from the first unconfirmed cycle -
  // every warm-up branch below calls setBlock(true). failTolerance therefore
  // does NOT delay the block; it only decides how many consecutive failures
  // before the tunnel is declared "down" and the user is notified. The options
  // page labels the field with exactly that meaning so it cannot mislead.
  // A kill-switch with no route to protect would only cut the user's internet.
  // Arm the block when the user MEANS to be tunnelled but the route is not
  // carrying traffic (tunnelIntent - see its definition). The bare,
  // shape-valid default proxy alone is NOT intent: it would seal browsers
  // that have no VPN at all.
  const hasRoute = tunnelIntent(settings, rt);
  // A provider-side outage is NOT tunnel evidence. An HTTP response (even a
  // 429/5xx) from an exit endpoint proves the route carried the request to a
  // foreign server: the tunnel is ALIVE and the providers are down. Counting
  // that as a failure sealed healthy tunnels after `failTolerance` cycles.
  // Such a cycle is a no-op: keep the last-good state (including the latched
  // tunnel evidence above), record only the outage, reschedule. Mirror of
  // the Chrome build's recordFailure providerOutage path (NN cycle 3).
  // The caller passes `hadResponse` captured immediately after its probe,
  // because the system branch probes twice per cycle (adapter, then
  // fallback) and the LAST one is the route evidence for this cycle.
  const noteProviderOutage = async () => {
    rt.lastProbeError = "provider-outage";
    rt.providerOutageAt = Date.now();
    await setRuntime(rt);
    scheduleProbe(settings);
  };
  // Was the tunnel PROVEN up before this cycle? With mandatory:true a dead
  // proxy fails closed by itself (requests error, they never fall back to
  // DIRECT), so arming the DNR block on the first transient probe miss adds no
  // protection but turns a one-off blip into "the whole browser is blocked".
  // On a proven tunnel we therefore let failTolerance decide before sealing.
  const wasUp = rt.tunnelState === "up";

  // The probes below are the first requests of the cycle, and they leave the
  // machine before any new profile exists. Without this the measurement itself
  // carried the system locale (see preProfileSeal).
  await sealAcceptLanguage(settings, rt, settings.enabled !== false);

  // In proxy mode, probe through the configured proxy
  if (tunnelMode === "proxy") {
    if (proxyConfigValid(proxy)) {
      const start = Date.now();
      // Steady state on a proven tunnel: two-provider quick pass (mirror of
      // the Chrome build); any disagreement/blank falls through to full.
      const exitInfo = await probeExitEndpoints(EXIT_PROBE_TIMEOUT_MS, { quick: wasUp });
      const latency = Date.now() - start;
      if (exitInfo && exitInfo.countryCode && exitInfo.countryCode !== "IR") {
        const wasDown = rt.tunnelState === "down";
        await applyAll(settings, "probe-success", { ...exitInfo, source: "probe-success" },
          { latencyMs: latency, failCount: 0, lastProbeError: null, realIpLeak: false });
        if (wasDown) await notifyRestore();
        scheduleProbe(settings);
        return;
      }
      if (exitInfo && exitInfo.countryCode === "IR" && exitInfo.ip) {
        // Not-tunneled: the proxy answers but traffic still leaves from Iran.
        // This is a real leak signal (see probeExitEndpoints: it now needs
        // provider consensus before it is reported), so the block is armed at
        // once regardless of tolerance. On a previously-proven tunnel the
        // status stays "up" for the grace window instead of flapping to down;
        // the block itself is what protects.
        console.warn("[ASG] Not-tunneled detected - exit is Iran");
        rt.failCount = (rt.failCount || 0) + 1;
        rt.lastProbeError = "not-tunneled";
        rt.realIpLeak = true;
        rt.realIp = exitInfo.ip || rt.realIp;
        if (rt.failCount >= failTolerance && killSwitch && hasRoute) {
          rt.tunnelState = "down";
        } else {
          rt.tunnelState = wasUp ? "up" : "warmup";
        }
        if (killSwitch && hasRoute) await setBlock(true, settings.bypass, compatSitesFor(settings.spoof));
        await setRuntime(rt);
        scheduleProbe(settings);
        return;
      }
      // Blank result through a live proxy: if any endpoint answered over
      // the wire (probeDiag.responses > 0) the tunnel carried the request
      // - a provider outage, not a dead route. No-op instead of falling
      // through to the shared failure tail (NN cycle 3).
      if (probeDiag.responses > 0) { await noteProviderOutage(); return; }
    } else {
      // Proxy mode but no valid proxy config
      rt.failCount = (rt.failCount || 0) + 1;
      rt.lastProbeError = "no-proxy";
      if (rt.failCount >= failTolerance && killSwitch && hasRoute) {
        rt.tunnelState = "down";
        await setBlock(true, settings.bypass, compatSitesFor(settings.spoof));
      } else {
        rt.tunnelState = wasUp ? "up" : "warmup";
        if (!wasUp && killSwitch && hasRoute) await setBlock(true, settings.bypass, compatSitesFor(settings.spoof));
      }
      await setRuntime(rt);
      scheduleProbe(settings);
      return;
    }
  } else {
    // System VPN mode: probe through system VPN
    // A live tunnel is the route in use, so it is the only thing worth probing.
    // The cache is ignored here: a dead tunnel must not look healthy.
    if (rt.vpnAdapterActive) {
      const exitInfo = await probeVPNExitCountry(false);
      const adapterHadResponse = probeDiag.responses > 0;
      if (exitInfo && exitInfo.countryCode && exitInfo.countryCode !== "IR") {
        await applyAll(settings, "vpn-probe", { ...exitInfo, source: "vpn-probe" },
          { failCount: 0, lastProbeError: null, realIpLeak: false });
        scheduleProbe(settings);
        return;
      }
      console.warn("[ASG] Tunnel probe failed or leaked - falling back to kill-switch logic");
      if (!exitInfo && adapterHadResponse) {
        // The adapter probe got HTTP answers but no country: a provider
        // outage, NOT tunnel death. The route demonstrably carried traffic
        // to a foreign server. Keep ALL latched tunnel evidence (incl.
        // vpnMethod) untouched and make the whole cycle a no-op - do not
        // drop the adapter claim, do not clobber vpnMethod with
        // "interface-unverified", do not advance failCount (NN cycle 3).
        await noteProviderOutage();
        return;
      }
      // The adapter is no longer proven to carry traffic. Drop the "active"
      // claim here as well, not only on the next applyAll: the runtime is
      // what the popup and the DNS/VPN checks read between cycles.
      // A hard transport miss (no country, no response) falls through to
      // the fallback probe: the cycle is a failure only if that one is
      // blank too - and vpnMethod keeps its latched value until the
      // verdict (an Iranian answer clears it, a success re-proves it, an
      // outage keeps it).
      if (exitInfo) { rt.vpnAdapterActive = false; rt.vpnExitCountry = null; }
    }

    // Probe through whatever route the browser is currently using
    if (proxyConfigValid(proxy)) {
      const start = Date.now();
      // Steady state on a proven tunnel: two-provider quick pass (mirror of
      // the Chrome build); any disagreement/blank falls through to full.
      const exitInfo = await probeExitEndpoints(EXIT_PROBE_TIMEOUT_MS, { quick: wasUp });
      const latency = Date.now() - start;
      if (exitInfo && exitInfo.countryCode && exitInfo.countryCode !== "IR") {
        const wasDown = rt.tunnelState === "down";
        await applyAll(settings, "probe-success", { ...exitInfo, source: "probe-success" },
          { latencyMs: latency, failCount: 0, lastProbeError: null, realIpLeak: false });
        if (wasDown) await notifyRestore();
        scheduleProbe(settings);
        return;
      }
      if (exitInfo && exitInfo.countryCode === "IR" && exitInfo.ip) {
        // Not-tunneled: the route answers but traffic still leaves from Iran.
        // This is a confirmed real-IP leak: clear the latched system-tunnel
        // evidence too, or the popup keeps claiming a protected system tunnel
        // (and the kill-switch keeps its intent) over a route that now
        // delivers the real address. Mirror of the Chrome build's fix.
        console.warn("[ASG] Not-tunneled detected - exit is Iran");
        rt.failCount = (rt.failCount || 0) + 1;
        rt.lastProbeError = "not-tunneled";
        rt.realIpLeak = true;
        rt.realIp = exitInfo.ip || rt.realIp;
        // Clear the latched system-tunnel evidence NOW, before anything
        // persists this runtime, so the popup stops claiming a protected
        // tunnel over a route that delivers the real address.
        rt.vpnAdapterActive = false;
        rt.vpnDetected = false;
        rt.vpnMethod = null;
        rt.vpnExitCountry = null;
        // Seal with the intent captured at CYCLE START (hasRoute below),
        // exactly like the Chrome build: the user meant to be tunnelled
        // and a tunnel was proven this session, so the first Iranian exit
        // is a confirmed leak and seals immediately. Recomputing intent
        // AFTER the clear would un-seal precisely when the leak is
        // confirmed; and in the no-tunnel case hasRoute is already false,
        // so a bare default proxy never seals (see Part E).
        const hasRouteAfterClear = hasRoute;
        if (rt.failCount >= failTolerance && killSwitch && hasRouteAfterClear) {
          rt.tunnelState = "down";
        } else {
          rt.tunnelState = wasUp ? "up" : "warmup";
        }
        if (killSwitch && hasRouteAfterClear) await setBlock(true, settings.bypass, compatSitesFor(settings.spoof));
        await setRuntime(rt);
        scheduleProbe(settings);
        return;
      }
      // Blank result with at least one HTTP answer: the fallback probe
      // reached a foreign server but got no country - a provider outage,
      // not a dead tunnel. probeExitEndpoints reset probeDiag at its
      // start, so this reflects THIS probe, not the adapter one (NN cycle 3).
      if (!exitInfo && probeDiag.responses > 0) { await noteProviderOutage(); return; }
    }
  }

  // Probe failed (connection error or other)
  rt.failCount = (rt.failCount || 0) + 1;
  if (rt.failCount >= failTolerance && killSwitch && hasRoute) {
    rt.tunnelState = "down";
    rt.lastProbeError = "down";
    await setBlock(true, settings.bypass, compatSitesFor(settings.spoof));
    await setRuntime(rt);
    if (tunnel.notify) {
      chrome.notifications.create("asg-killswitch", {
        type: "basic",
        iconUrl: "icons/icon48.png",
        title: "AntiSanction Guard — Kill Switch Activated",
        message: "Tunnel down. All traffic blocked for your safety."
      });
    }
  } else {
    rt.tunnelState = wasUp ? "up" : "warmup";
    // Same proven-tunnel grace as the other failure paths (see wasUp).
    if (!wasUp && killSwitch && hasRoute) await setBlock(true, settings.bypass, compatSitesFor(settings.spoof));
    await setRuntime(rt);
  }

  // Always reschedule next probe
  scheduleProbe(settings);
}

// Restore notification when tunnel recovers from down state
async function notifyRestore() {
  const settings = await getSettings();
  if (settings.tunnel?.notify) {
    chrome.notifications.create("asg-restore", {
      type: "basic",
      iconUrl: "icons/icon48.png",
      title: "AntiSanction Guard — Tunnel Restored",
      message: "Tunnel is up. Traffic protection restored."
    });
  }
}

function scheduleProbe(settings) {
  // Chrome fires alarms at most every 30 s (0.5 min since Chrome 120, a full
  // minute before that), so any faster request is clamped here instead of being
  // written in the settings as a value the browser would never honour.
  //
  // periodInMinutes - not a bare one-shot delay - is what makes the tick
  // unlosable. A one-shot alarm that any probe path forgets to reschedule ends
  // all probing for good, silently; a repeating one comes back by itself. It is
  // still re-armed on every settings change, which is what makes an interval
  // change take effect immediately.
  const intervalMs = Math.max(5, Number(settings.tunnel?.probeIntervalSec) || 30) * 1000;
  // Before Chrome 120 the minimum alarm period is a full minute; asking for
  // 0.5 there either throws or is silently clamped, and a rejected create()
  // would stop probing altogether. Read the major version and use the floor
  // that build actually supports.
  let chromeMajor = 120;
  try {
    const m = String(navigator.userAgent || "").match(/Chrome\/(\d+)/);
    if (m) chromeMajor = Number(m[1]) || 120;
  } catch (e) {}
  const floor = chromeMajor >= 120 ? 0.5 : 1;
  const period = Math.max(floor, intervalMs / 60000);
  chrome.alarms.create(PROBE_ALARM, { delayInMinutes: period, periodInMinutes: period });
}

// A popup click must never wait for five third-party geo APIs. The message
// handler answers from the persisted measurement at once and this coalesced
// background task re-measures afterwards; its runtime write broadcasts the
// fresher identity to the popup naturally.
let geoRefreshChain = Promise.resolve();
let lastGeoRefreshAt = 0;
function scheduleGeoRefresh() {
  const now = Date.now();
  if (now - lastGeoRefreshAt < 1500) return geoRefreshChain;
  lastGeoRefreshAt = now;
  geoRefreshChain = geoRefreshChain.then(async () => {
    try {
      const settings = await getSettings();
      const exit = await probeExitEndpoints(FAST_GEO_TIMEOUT_MS);
      if (!exit || !exit.countryCode || exit.countryCode === "IR") return;
      // A fresh measurement is passed to applyAll as the live exit: no extra
      // network round trip, no cached country, and the profile that gets
      // broadcast to pages is the one the popup will display.
      await applyAll(settings, "geo-probe", exit);
    } catch (e) {
      console.debug("[ASG] background geo refresh failed:", e);
    }
  }, () => {});
  return geoRefreshChain;
}

function scheduleVPNCheck(settings) {
  if (settings.vpnAutoAdapt) {
    // A repeating alarm, for the same reason as the probe: a one-shot that is
    // not rescheduled after one failed cycle would stop VPN detection silently
    // until the next browser restart.
    chrome.alarms.create(VPN_CHECK_ALARM, { delayInMinutes: 1, periodInMinutes: 1 });
  } else {
    chrome.alarms.clear(VPN_CHECK_ALARM);
  }
}

// ================================================================
// CHECKS BUILDER
// ================================================================

// A profile is consistent when its timezone and language are the ones the
// measured exit country implies. A manual profile is the user's explicit
// choice, so only a valid timezone is required there.
function profileConsistent(settings, profile, measuredExit) {
  if (settings.spoof?.autoProfile === false) {
    return !!profile.timezone && validTz(profile.timezone);
  }
  const cc = measuredExit?.countryCode;
  if (!cc || cc === "IR") return false;
  const expected = getGeoProfile(cc);
  // The exit's own zone, when it reported one, is the zone the profile was
  // built from - the capital fallback is only in play without it.
  const expectedTz = measuredExit.timezone && validTz(measuredExit.timezone)
    ? measuredExit.timezone : expected.timezone;
  return profile.timezone === expectedTz && profile.language === expected.locale;
}

function buildChecks(settings, profile, measuredExit, vpnDetected, vpnAdapterActive, rt) {
  const tunnelOk = vpnAdapterActive || rt.tunnelState === "up";
  const enforceProfile = settings.advanced?.enforceProfileConsistency !== false;
  const checks = [
    { id: "tunnel", ok: tunnelOk },
    { id: "ip", ok: !!measuredExit?.ip && measuredExit.countryCode !== "IR" },
    // Non-proxied UDP is the WebRTC leak path: with the switch on, only the
    // "disable_non_proxied_udp" policy counts as protected.
    { id: "webrtc", ok: settings.advanced?.blockNonProxiedUDP === false
      ? settings.webrtc?.policy !== "default"
      : settings.webrtc?.policy === "disable_non_proxied_udp" },
    { id: "timezone", ok: !!profile.timezone && validTz(profile.timezone) },
    { id: "language", ok: !!profile.language && validLang(profile.language) },
    { id: "acceptLanguage", ok: !!profile.acceptLanguage },
    // DNS is not "assumed": with a proxy route the browser hands the hostname
    // to the proxy and the proxy resolves it, so the local resolver never sees
    // the name. socks4 is the one scheme that cannot do that - it resolves
    // locally and then sends a bare IP - and no route at all means nothing is
    // protected. A system VPN resolves off-machine by construction.
    { id: "dns", structural: true, ok: vpnAdapterActive ||
      (proxyConfigValid(settings.proxy) && settings.proxy.scheme !== "socks4") },
    // "allow" is the only value that leaves the real position readable; both
    // "proxy" (spoofed to the exit) and "block" (API denied) hide it, and the
    // stricter level must not be reported as a failure.
    { id: "geolocation", ok: (profile.geolocation || "proxy") !== "allow" },
    // Zero-leak mode arms the seal regardless of the tunnel switch, so the
    // check must report it armed too.
    { id: "killSwitch", ok: settings.tunnel?.killSwitch !== false || settings.advanced?.zeroLeakMode === true },
    { id: "canvas", ok: settings.spoof?.canvasNoise !== false },
    { id: "webgl", ok: settings.spoof?.webglSpoof !== false },
    { id: "audio", ok: settings.spoof?.audioNoise !== false },
    // A detected system tunnel is a pass when an adapter is active OR when it
    // was recognised honestly from the exit IP (the only signal available on
    // Linux, where chrome.system.network does not exist). Only a detected-but-
    // unverified interface stays a warning.
    { id: "vpn", ok: !vpnDetected || vpnAdapterActive || rt.vpnMethod === "exit-ip",
      warn: vpnDetected && !vpnAdapterActive && rt.vpnMethod !== "exit-ip" },
    { id: "profile", ok: enforceProfile
      ? profileConsistent(settings, profile, measuredExit)
      : (vpnAdapterActive || measuredExit !== null) }
  ];
  return checks;
}

// ================================================================
// ACCEPT-LANGUAGE HEADER
// ================================================================

async function applyAcceptLanguage(lang, enabled = true) {
  try {
    // Exempt exactly the hosts whose page keeps the real locale (see
    // headerExemptDomains). Anything else - compat hosts included - is spoofed
    // in JS, so the header has to agree with it.
    const allExcludedDomains = headerExemptDomains();
    await fapi.dnrUpdate({
      addRules: enabled ? [{
        id: DNR_AL_ID,
        priority: 50000,
        action: {
          type: "modifyHeaders",
          requestHeaders: [{ header: "accept-language", operation: "set", value: lang }]
        },
        condition: {
          // resourceTypes is mandatory here, and it has to name main_frame.
          // Proven against a throwaway extension in Chrome 153: with the
          // resourceTypes list omitted, a modifyHeaders rule was applied to
          // favicon and XHR requests but NOT to the top-level document - which
          // is the one request every site sees. The document then carried the
          // browser's real "en-US,en;q=0.9" while navigator.language said
          // ja-JP: a complete, trivially detectable contradiction. Two rules in
          // that probe (urlFilter only, and excludedRequestDomains only) both
          // failed on the document and both worked on subresources; the two
          // that listed main_frame in resourceTypes worked on the document.
          resourceTypes: DNR_RESOURCE_TYPES,
          excludedRequestDomains: allExcludedDomains.length ? allExcludedDomains : ["ir"],
          // A page served natively by an Iranian host must not have a foreign
          // Accept-Language injected into the subresources IT initiates: the
          // page's JS reports the real locale, so the wire must agree. The old
          // rule only exempted the request domain, not the initiator.
          ...(allExcludedDomains.length ? { excludedInitiatorDomains: allExcludedDomains } : {})
        }
      }] : [],
      removeRuleIds: [DNR_AL_ID]
    });
  } catch (e) {
    console.error("[ASG] Accept-Language apply failed:", e);
  }
}

// ================================================================
// USER-AGENT HEADER (wire <-> page alignment)
// ================================================================
// spoof.js rewrites navigator.userAgent when the profile's platform family
// differs from the real one, but a DNR-free browser still sends the host's
// real User-Agent header: a Linux host then advertises "X11; Linux ..." on the
// wire while the page reports Windows. This rule puts the same string on the
// wire. When the families already agree, it deliberately does nothing: the
// native header carries the full version, and replacing it with the truncated
// "N.0.0.0" form would be a downgrade, not an alignment.
async function applyUserAgentHeader(profile, enabled = true) {
  try {
    const realUA = (typeof navigator !== "undefined" && navigator.userAgent) || "";
    const realMajor = (String(realUA).match(/Chrome\/(\d+)/) || [])[1] || "";
    const wantWindows = /Win32|Win64|Windows/i.test(String(profile && profile.platform));
    const isWindows = /Windows NT/i.test(realUA);
    const platformMatches = wantWindows === isWindows;
    // The page world only rewrites the UA family when the GPU string moves with
    // it (see spoof.js), because a Windows UA beside the host's real Linux GPU
    // is the classic bot tell. The header rule must follow exactly the same
    // gate: if navigator.userAgent stays native on the wire too, the two views
    // agree. Without this the header said "Windows" while the page still said
    // "Linux" - a fresh contradiction on the very request a site inspects.
    const gpuSpoofed = !!(profile && profile.webglSpoof && profile.webglVendor && profile.webglRenderer);
    const mayRewriteFamily = gpuSpoofed;

    if (!mayRewriteFamily || platformMatches || !realMajor || !enabled) {
      await fapi.dnrUpdate({ addRules: [], removeRuleIds: [DNR_UA_ID] });
      return;
    }
    // Rewrite only the platform tokens of the real UA; the real Chrome version
    // stays, so the header and userAgentData.uaFullVersion cannot drift apart.
    const ua = wantWindows
      ? realUA.replace(/\([^)]*\)/, "(Windows NT 10.0; Win64; x64)")
      : realUA.replace(/\([^)]*\)/, "(Macintosh; Intel Mac OS X 10_15_7)");
    const allExcludedDomains = headerExemptDomains();
    await fapi.dnrUpdate({
      addRules: [{
        id: DNR_UA_ID,
        priority: 50000,
        action: {
          type: "modifyHeaders",
          // Client Hints must move with the UA, or the fix creates a new
          // contradiction: on HTTPS Chrome always sends Sec-CH-UA-Platform
          // (low-entropy, no Accept-CH needed) with the REAL OS, so a Windows
          // UA beside a "Linux" hint is worse than no fix. sec-ch-ua itself is
          // left alone: the page's brands are genuine and already match this
          // header. Sec-CH-UA-Platform-Version is high-entropy and only sent
          // when a site asks; no profile version is known to set honestly, so
          // it is deliberately not faked here.
          requestHeaders: [
            { header: "user-agent", operation: "set", value: ua },
            { header: "sec-ch-ua-platform", operation: "set", value: "\"" + (wantWindows ? "Windows" : "macOS") + "\"" },
            { header: "sec-ch-ua-mobile", operation: "set", value: "?0" }
          ]
        },
        condition: {
          resourceTypes: DNR_RESOURCE_TYPES,
          excludedRequestDomains: allExcludedDomains.length ? allExcludedDomains : ["ir"],
          ...(allExcludedDomains.length ? { excludedInitiatorDomains: allExcludedDomains } : {})
        }
      }],
      removeRuleIds: [DNR_UA_ID]
    });
  } catch (e) {
    console.error("[ASG] User-Agent header apply failed:", e);
  }
}

// ================================================================
// SITE-SPECIFIC CONFIG (compat mode, Iranian domains, etc.)
// ================================================================

const DEFAULT_COMPAT_SITES = [
  // Google / YouTube - known to break with aggressive fingerprinting
  "google.com",
  "www.google.com",
  "accounts.google.com",
  "signin.google.com",
  "myaccount.google.com",
  "security.google.com",
  "youtube.com",
  "www.youtube.com",
  "m.youtube.com",
  "youtu.be",
  "youtube-nocookie.com",
  "youtubeeducation.com",
  "googlevideo.com",
  "ytimg.com",
  "yt3.ggpht.com",
  "i.ytimg.com",
  "youtubei.googleapis.com",
  "youtube.googleapis.com",
  "s.youtube.com",
  "studio.youtube.com",
  "tv.youtube.com",
  "music.youtube.com",
  "kids.youtube.com",
  "fonts.gstatic.com",
  "fonts.googleapis.com",
  "googleapis.com",
  "googleusercontent.com",
  "gstatic.com",
  // Microsoft
  "login.microsoftonline.com",
  "account.microsoft.com",
  "login.live.com",
  // Apple
  "appleid.apple.com",
  "idmsa.apple.com",
  // Atlassian
  "auth.atlassian.com",
  // Development platforms
  "github.com",
  "bitbucket.org",
  "gitlab.com",
  "stackoverflow.com",
  "stackauth.com",
  // Cloud providers
  "accounts.cloudflare.com",
  "dash.cloudflare.com",
  "login.aws.amazon.com",
  "console.aws.amazon.com",
  "portal.azure.com",
  // Salesforce
  "login.salesforce.com"
];

function computeSiteCfg(host, settings, runtime) {
  const s = settings || {};
  const rt = runtime || {};
  const enabled = s.enabled !== false;
  const spoof = s.spoof || {};

  // Check if Iranian domain (always DIRECT, no spoof)
  if (isIranianHost(host)) {
    return { disabled: true, reason: "direct", host };
  }

  // Master switch disabled
  if (!enabled) {
    return { disabled: true, reason: "disabled", host };
  }

  // Get effective profile (with measured exit if available)
  // Use rt.measuredExit if it has valid countryCode, otherwise fall back to rt.exitCountry
  let measuredExit = rt.measuredExit;
  if (!measuredExit || !measuredExit.countryCode) {
    measuredExit = rt.exitCountry ? {
      countryCode: rt.exitCountry,
      timezone: rt.exitTimezone,
      language: rt.exitLanguage,
      lat: rt.exitLat,
      lng: rt.exitLng,
      ip: rt.exitIp,
      city: rt.exitCity
    } : null;
  }
  const profile = effectiveProfile(s, measuredExit, (rt && rt.installId) || installIdCache);

  // Compat relaxation is opt-in and host-scoped: with compat mode off this is an
  // empty list, so every host keeps the full fingerprint. The old code matched
  // the raw DEFAULT_COMPAT_SITES list regardless of the switch, which meant a
  // visit to google.com silently got canvas/WebGL/audio noise switched off and
  // the unmasked WebGL renderer handed to the page - a direct hardware leak on
  // top of the PAC's DIRECT route for the same host.
  const compatSites = compatSitesFor(spoof);
  const compatHostMatches = compatSites.some(site => host === site || host.endsWith("." + site));
  const isCompat = compatHostMatches;

  // Build site config
  const siteCfg = {
    host,
    disabled: false,
    compat: isCompat,
    timezone: profile.timezone,
    language: profile.language,
    languages: profile.languages,
    acceptLanguage: profile.acceptLanguage,
    // A page-side consumer reads BOTH names. computeSiteCfg used to publish
    // only `geoMode`, so every `siteCfg.geolocation` lookup (the two config
    // broadcasters) came back undefined and the injected spoof.js never saw
    // "block"/"allow" - it silently kept the "proxy" default and handed a
    // real-looking position to a page the user had asked to block geolocation
    // for. Publish the canonical name too so the two views cannot diverge.
    geolocation: profile.geolocation,
    geoMode: profile.geolocation,
    geoLat: profile.geoLat,
    geoLng: profile.geoLng,
    webrtcMask: profile.webrtcMask,
    // Coherent across both delivery paths (document-start config and the later
    // broadcast): the SDP is either rewritten to the exit address (true) or
    // stripped (false). Defaults to the settings switch.
    webrtcSpoofExit: s.webrtc?.spoofExit !== false,
    canvasNoise: profile.canvasNoise,
    webglSpoof: profile.webglSpoof,
    webglVendor: profile.webglVendor,
    webglRenderer: profile.webglRenderer,
    audioNoise: profile.audioNoise,
    clientRectsNoise: profile.clientRectsNoise,
    fontFingerprintNoise: profile.fontFingerprintNoise,
    screenResolutionSpoof: profile.screenResolutionSpoof,
    screenWidth: profile.screenWidth,
    screenHeight: profile.screenHeight,
    devicePixelRatio: profile.devicePixelRatio,
    colorDepth: profile.colorDepth,
    timezoneSpoof: profile.timezoneSpoof,
    languageSpoof: profile.languageSpoof,
    platformSpoof: profile.platformSpoof,
    platform: profile.platform,
    hardwareConcurrency: profile.hardwareConcurrency,
    deviceMemory: profile.deviceMemory,
    measuredExit: profile.measuredExit || null
  };

  // If compat mode, disable aggressive spoofing layers but keep geo alignment
  if (isCompat) {
    siteCfg.canvasNoise = false;
    siteCfg.webglSpoof = false;
    siteCfg.webglVendor = null;
    siteCfg.webglRenderer = null;
    siteCfg.audioNoise = false;
    siteCfg.clientRectsNoise = false;
    siteCfg.fontFingerprintNoise = false;
    siteCfg.screenResolutionSpoof = false;
    siteCfg.webrtcMask = false;
    siteCfg.webrtcSpoofExit = false;
    // Keep timezone, language, geolocation aligned with exit
  }

  // Per-host relaxation ("this site broke"): drop the aggressive JS noise for
  // this one host, but keep the tunnel and the whole identity alignment. Unlike
  // compat mode this never changes routing, so it can never send the request
  // DIRECT and leak the real IP - it only stops the layers a broken site is
  // actually reacting to (layout geometry, GPU strings, screen size).
  const overrideLevel = hostOverrideFor(host, s);
  if (overrideLevel != null) {
    const p = protectionPreset(overrideLevel);
    siteCfg.soft = true;
    siteCfg.softLevel = p.level;
    siteCfg.canvasNoise = p.canvasNoise;
    siteCfg.webglSpoof = p.webglSpoof;
    if (!p.webglSpoof) { siteCfg.webglVendor = null; siteCfg.webglRenderer = null; }
    siteCfg.audioNoise = p.audioNoise;
    siteCfg.clientRectsNoise = p.clientRectsNoise;
    siteCfg.fontFingerprintNoise = p.fontNoise;
    siteCfg.screenResolutionSpoof = p.screenSpoof;
    if (!p.screenSpoof) {
      siteCfg.screenWidth = null;
      siteCfg.screenHeight = null;
      siteCfg.devicePixelRatio = null;
      siteCfg.colorDepth = null;
      siteCfg.screenResolution = null;
    }
  }

  return siteCfg;
}

// The per-host override for a host, if any. A stored override for "example.com"
// also covers "www.example.com", the same way every other host list in this
// file matches subdomains.
function hostOverrideFor(host, settings) {
  const ov = settings && settings.protection && settings.protection.hostOverrides;
  if (!ov || !host) return null;
  const h = String(host).toLowerCase();
  if (Number.isFinite(Number(ov[h]))) return Number(ov[h]);
  for (const key of Object.keys(ov)) {
    if (h === key || h.endsWith("." + key)) return Number(ov[key]);
  }
  return null;
}

// ================================================================
// SETTINGS PATCH HELPER (for partial updates)
// ================================================================

async function patchSettings(patch) {
  const current = await getSettings();
  // deepMerge already preserves nested objects, but we need to ensure
  // Iranian domains in bypass are not removed (including digikala.com)
  const merged = deepMerge(current, patch || {});
  // Ensure Iranian bypass domains survive partial patches
  const hasIranBypass = merged.bypass.some(b => b.includes(".ir") || b === "ir" || b === "digikala.com");
  if (!hasIranBypass) {
    merged.bypass = [...merged.bypass, ...DEFAULT_SETTINGS.bypass.filter(b => b.includes(".ir") || b === "ir" || b === "digikala.com")];
  }
  await fapi.storageSet("local", { [SETTINGS_KEY]: merged });
  await applyAll(merged, "patch");
  return merged;
}

// ================================================================
// MESSAGE HANDLER
// ================================================================

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    try {
      switch (msg.type) {
        case "GET_STATUS": {
          const settings = await getSettings();
          const rt = await getRuntime();
          const host = msg.host || "";
          const siteCfg = settings.enabled ? effectiveProfile(settings, rt.measuredExit || { countryCode: rt.exitCountry }, (rt && rt.installId) || installIdCache) : { disabled: true };
          siteCfg.host = host;
          sendResponse({
            ok: true,
            settings,
            runtime: rt,
            siteCfg,
            // Everything the UI needs to draw the dial without duplicating the
            // table in popup.js: level number, human name, and the one-line
            // summary of what that level adds.
            protection: protectionPayload(settings, host)
          });
          break;
        }
        case "SET_PROTECTION_LEVEL": {
          const current = await getSettings();
          const merged = applyProtectionPreset(current, msg.level);
          await fapi.storageSet("local", { [SETTINGS_KEY]: merged });
          await applyAll(merged, "level-change");
          scheduleProbe(merged);
          sendResponse({ ok: true, level: merged.protection.level });
          break;
        }
        case "SOFTEN_HOST": {
          // The "this site broke" button. It records a per-host override that
          // drops the aggressive JS noise for that one host and keeps every
          // other promise (tunnel, timezone, language, geolocation, WebRTC)
          // intact, so adding a site can never turn into a real-IP leak.
          const current = await getSettings();
          const host = String(msg.host || "").toLowerCase().trim();
          if (!host || !validHost(host)) {
            sendResponse({ ok: false, error: "invalid host" });
            break;
          }
          const level = Math.min(DEFAULT_PROTECTION_LEVEL, Math.max(1, Number(msg.level) || 1));
          const hostOverrides = { ...(current.protection.hostOverrides || {}), [host]: level };
          const merged = { ...current, protection: { ...current.protection, hostOverrides } };
          await fapi.storageSet("local", { [SETTINGS_KEY]: merged });
          await applyAll(merged, "soften-host");
          sendResponse({ ok: true, host, level });
          break;
        }
        case "RESTORE_HOST": {
          const current = await getSettings();
          const host = String(msg.host || "").toLowerCase().trim();
          const hostOverrides = { ...(current.protection.hostOverrides || {}) };
          delete hostOverrides[host];
          const merged = { ...current, protection: { ...current.protection, hostOverrides } };
          await fapi.storageSet("local", { [SETTINGS_KEY]: merged });
          await applyAll(merged, "restore-host");
          sendResponse({ ok: true, host });
          break;
        }
        case "PROBE_NOW": {
          await probeCycle();
          const rt = await getRuntime();
          sendResponse({ ok: true, runtime: rt });
          break;
        }
        case "EXIT_QUALITY": {
          // Runs on demand from the popup: asks RDAP + an org endpoint about the
          // current exit IP and reports what a site can learn from public
          // records alone. Never cached in runtime - it is an explicit check.
          const rtNow = await getRuntime();
          const ip = msg.ip || rtNow.exitIp || null;
          const quality = await exitNodeQuality(ip, rtNow.exitCountry || null);
          sendResponse({ ok: true, quality });
          break;
        }
        case "SCAN_LOCAL_PROXY": {          const ports = await probeLocalProxyPorts();
          sendResponse({
            ok: true,
            ports,
            guess: true,
            note: "A listening HTTP service answered on these local ports. Guess only: a SOCKS-only listener will not answer, an open port is not proof of a proxy, and in SYSTEM VPN mode the request may traverse the OS proxy - so treat it as weaker evidence still."
          });
          break;
        }
        case "REFRESH_GEO": {
          const rt = await getRuntime();
          // Answer from the persisted measurement in the same tick. The live
          // re-measurement runs after the response; when it lands it writes
          // runtime and the popup re-renders through storage.onChanged.
          sendResponse({ ok: true, runtime: rt, refreshing: true });
          scheduleGeoRefresh();
          break;
        }
        case "APPLY_NOW": {
          const settings = await getSettings();
          await applyAll(settings, "manual-apply");
          sendResponse({ ok: true });
          break;
        }
        case "RESET_SETTINGS": {
          await fapi.storageSet("local", { [SETTINGS_KEY]: DEFAULT_SETTINGS });
          await applyAll(DEFAULT_SETTINGS, "reset");
          sendResponse({ ok: true });
          break;
        }
        case "PATCH_SETTINGS": {
          const current = await getSettings();
          let merged = deepMerge(current, msg.patch || {});
          // A level change is a preset, not just a number: it has to write the
          // concrete toggles too, or the stored level and the layers actually in
          // force would disagree the moment the user moves the dial.
          if (msg.patch && msg.patch.protection && msg.patch.protection.level !== undefined) {
            merged = applyProtectionPreset(merged, msg.patch.protection.level);
          }
          await fapi.storageSet("local", { [SETTINGS_KEY]: merged });
          await applyAll(merged, "patch");
          scheduleProbe(merged);
          sendResponse({ ok: true, settings: merged });
          break;
        }
        case "GET_CONFIG": {
          const settings = await getSettings();
          const rt = await getRuntime();
          // The level table ships with the config too, so the options page draws
          // the dial from the same source as the popup.
          sendResponse({ ok: true, cfg: settings, runtime: rt, protection: protectionPayload(settings, "") });
          break;
        }
        case "SET_CONFIG": {
          const cfg = msg.cfg || {};
          // Validate required fields
          if (cfg.proxy && !validPort(cfg.proxy.port)) {
            sendResponse({ ok: false, error: "Invalid port" });
            break;
          }
          if (cfg.proxy && !validHost(cfg.proxy.host)) {
            sendResponse({ ok: false, error: "Invalid host" });
            break;
          }
          // Merge with current to preserve unspecified fields
          const current = await getSettings();
          const merged = deepMerge(current, cfg);
          merged.version = SETTINGS_VERSION;
          await fapi.storageSet("local", { [SETTINGS_KEY]: merged });
          await applyAll(merged, "set-config");
          sendResponse({ ok: true });
          break;
        }
        case "RESET_CONFIG": {
          await fapi.storageSet("local", { [SETTINGS_KEY]: DEFAULT_SETTINGS });
          await applyAll(DEFAULT_SETTINGS, "reset");
          sendResponse({ ok: true });
          break;
        }
                default:
          sendResponse({ ok: false, error: "Unknown message type" });
      }
    } catch (e) {
      console.error("[ASG] Message handler error:", e);
      sendResponse({ ok: false, error: String(e) });
    }
  })();
  return true; // async response
});

// ================================================================
// ALARMS
// ================================================================

chrome.alarms.onAlarm.addListener(async (alarm) => {
  const settings = await getSettings();
  if (alarm.name === PROBE_ALARM) {
    await probeCycle();
  } else if (alarm.name === VPN_CHECK_ALARM) {
    // VPN check alarm only relevant in system mode
    if (settings.vpnAutoAdapt && (settings.tunnel?.mode || "system") === "system") {
      const rt = await getRuntime();
      // The interface list is cheap and cached for 60 s; the exit country is
      // what actually changes when a user switches servers, so only that is
      // re-measured every tick.
      const vpnInfo = await detectSystemVPN();
      if (vpnInfo.detected !== rt.vpnDetected) {
        await applyAll(settings, "vpn-change");
      } else if (vpnInfo.detected && rt.vpnAdapterActive) {
        const exitInfo = await probeVPNExitCountry(false);
        if (exitInfo && exitInfo.countryCode && exitInfo.countryCode !== rt.vpnExitCountry) {
          console.log("[ASG] VPN exit country changed:", rt.vpnExitCountry, "->", exitInfo.countryCode);
          await applyAll(settings, "vpn-exit-change");
        }
      }
    }
    // Reschedule
    scheduleVPNCheck(settings);
  }
});

// ================================================================
// STORAGE CHANGES
// ================================================================

chrome.storage.onChanged.addListener(async (changes, area) => {
  if (area !== "local") return;
  if (changes.settings) {
    const settings = await getSettings();
    await applyAll(settings, "storage-change");
    scheduleProbe(settings);
    scheduleVPNCheck(settings);
  }
});

// ================================================================
// INSTANT FAILURE DETECTION (webRequest)
// ================================================================
// Waiting for the next probe means up to a full interval of a dead tunnel while
// the browser keeps trying. Chrome already reports the exact moment a document
// dies on the proxy, so the kill-switch can be armed from real failures instead
// of from a poll. Only proxy-specific errors count, only for top-level
// documents, and never more than once every few seconds, so a single broken
// site cannot seal the browser.
const PROXY_ERROR_CODES = [
  "net::ERR_PROXY_CONNECTION_FAILED",
  "net::ERR_TUNNEL_CONNECTION_FAILED",
  "net::ERR_MANDATORY_PROXY_CONFIGURATION_FAILED",
  "net::ERR_PROXY_AUTH_UNSUPPORTED"
];
let lastProxyFailureAt = 0;
// Tracks the block state actually installed, so applyAll and the probe alarm do
// not rewrite the same DNR rule on every run (see setBlock). Left null on worker
// restart ON PURPOSE: the block is the security-critical rule, so re-asserting
// it once after a wake is the fail-closed choice (a hydrating value that did not
// match Chrome's real rule state could otherwise skip a needed arm).
let appliedBlock = null;
// The PAC text last handed to Chrome. Re-installing an identical PAC every
// cycle reconfigures the proxy while requests are in flight, which is a real
// source of visible flapping; an unchanged PAC is a no-op. Unlike the block,
// this is a pure optimisation, so it is persisted across the frequent MV3
// service-worker evictions (below) - otherwise every wake re-installed the same
// PAC. chrome.proxy config survives an SW restart, so a restored value reflects
// what Chrome still holds.
let appliedPacData = null;
let appliedProxyMode = null;
// Hydrate the PAC/proxy-mode shadow from session storage once per worker wake.
// chrome.storage.session is in-memory and is cleared when the browser closes,
// which is exactly when a fresh apply is due.
let appliedStateReady = (async () => {
  try {
    const d = await fapi.storageGet("session", "asg-applied-proxy");
    const a = d && d["asg-applied-proxy"];
    if (a) {
      if (typeof a.pac === "string" || a.pac === null) appliedPacData = a.pac;
      if (typeof a.mode === "string" || a.mode === null) appliedProxyMode = a.mode;
    }
  } catch (e) {}
})();
function persistAppliedProxy() {
  try {
    const p = chrome.storage.session.set({
      "asg-applied-proxy": { pac: appliedPacData, mode: appliedProxyMode }
    });
    if (p && typeof p.catch === "function") p.catch(() => {});
  } catch (e) {}
}
// Debounce for proxy-config errors (see sealNow): one profile-wide event must
// not seal the browser on its own.
let lastSealAt = 0;

async function noteProxyFailure() {
  const now = Date.now();
  if (now - lastProxyFailureAt < 3000) return;
  lastProxyFailureAt = now;

  const settings = await getSettings();
  if (!settings.enabled) return;
  // Tunnel paused: a proxy error belongs to the OS/another extension, not to a
  // route this extension is enforcing. Do not count it and do not block.
  if (settings.tunnel?.enabled === false) return;
  const adv = settings.advanced || {};
  const killSwitch = settings.tunnel?.killSwitch !== false || adv.zeroLeakMode === true;
  if (!killSwitch) return;

  const proxy = settings.proxy || {};
  const rt = await getRuntime();
  if (!(rt.vpnAdapterActive || proxyConfigValid(proxy))) return;

  const failTolerance = adv.strictMode === true ? 1 : (settings.tunnel?.failTolerance || 2);
  rt.failCount = (rt.failCount || 0) + 1;
  rt.lastProbeError = "proxy-error";
  if (rt.failCount >= failTolerance) {
    rt.tunnelState = "down";
    console.warn("[ASG] Proxy failure seen on a document - sealing the tunnel");
    await setBlock(true, settings.bypass, compatSitesFor(settings.spoof));
  }
  await setRuntime(rt);
}

if (chrome.webRequest && chrome.webRequest.onErrorOccurred &&
    typeof chrome.webRequest.onErrorOccurred.addListener === "function") {
  try {
    chrome.webRequest.onErrorOccurred.addListener((details) => {
      if (!details || details.type !== "main_frame") return;
      if (!PROXY_ERROR_CODES.includes(details.error)) return;
      noteProxyFailure().catch(() => {});
    }, { urls: ["http://*/*", "https://*/*"] });
  } catch (e) {
    console.warn("[ASG] webRequest listener unavailable:", e);
  }
}

// A proxy CONFIGURATION error is different in kind from a connection error:
// Chrome answers a PAC script that fails to load with "DIRECT" for every
// request, i.e. a silent, complete real-IP leak while the UI still says
// "protected". There is nothing to wait for and no tolerance to count - the
// block goes up on the spot. The block rule is evaluated by DNR, not by the
// PAC, so it still stops the request that the PAC just sent DIRECT.
async function sealNow(reason) {
  const settings = await getSettings();
  if (!settings.enabled) return;
  if (settings.tunnel?.enabled === false) {
    // Tunnel explicitly paused: onProxyError is a profile-wide event and may be
    // the OS/another extension, not our PAC. Never arm the block here, and
    // clear any stale block so "paused" really means unblocked.
    await setBlock(false, settings.bypass, compatSitesFor(settings.spoof));
    return;
  }
  // onProxyError can fire for a profile-wide reason that has nothing to do with
  // our PAC (another extension, the OS). Count it like a probe failure instead
  // of sealing on the very first event, so a one-off does not drop the whole
  // browser. The mandatory PAC still fails closed on its own in the meantime.
  const now = Date.now();
  if (now - lastSealAt < 3000) return;
  lastSealAt = now;
  const adv = settings.advanced || {};
  const rt = await getRuntime();
  // A never-proven route (no proxy configured) has nothing to seal.
  if (!(rt.vpnAdapterActive || proxyConfigValid(settings.proxy))) return;
  const failTolerance = adv.strictMode === true ? 1 : (settings.tunnel?.failTolerance || 2);
  rt.failCount = (rt.failCount || 0) + 1;
  rt.lastProbeError = reason;
  if (rt.failCount >= failTolerance) {
    rt.tunnelState = "down";
    await setBlock(true, settings.bypass, compatSitesFor(settings.spoof));
  }
  await setRuntime(rt);
}

if (browser?.proxy?.onError &&
    typeof browser.proxy.onError.addListener === "function") {
  try {
    browser.proxy.onError.addListener((error) => {
      console.warn("[ASG] Proxy configuration error:", error && (error.message || error.error));
      sealNow("proxy-config-error").catch(() => {});
    });
  } catch (e) {
    console.warn("[ASG] proxy.onError unavailable:", e);
  }
}

// ================================================================
// PROXY AUTHENTICATION (webRequest.onAuthRequired)
// ================================================================
// An authenticated upstream proxy challenges the browser with 401/407. This
// listener answers that challenge with the saved credentials - and nothing
// else. Three guards keep it from becoming a credential leak:
//   1. details.isProxy must be true, so a website's own 401 is never answered;
//   2. the challenge host:port must equal the proxy we actually configured;
//   3. no username means no answer (nothing to give).
// The permission that makes asyncBlocking legal without webRequestBlocking is
// webRequestAuthProvider (already in manifest.json).
// In Firefox a blocking onAuthRequired listener is registered with the
// "blocking" extraInfoSpec (Chrome uses "asyncBlocking"), and the permission
// that makes it legal is webRequestBlocking (already in manifest.json). The
// credential-leak guards below are unchanged: only proxy challenges for the
// exact host:port we configured are answered.
if (browser?.webRequest?.onAuthRequired &&
    typeof browser.webRequest.onAuthRequired.addListener === "function") {
  try {
    browser.webRequest.onAuthRequired.addListener((details) => {
      return (async () => {
        try {
          if (!details || details.isProxy !== true) return {};
          const settings = await getSettings();
          const p = settings.proxy || {};
          if (!p.username || !validHost(p.host) || !validPort(p.port)) return {};
          const chal = details.challenger || {};
          const norm = (h) => String(h == null ? "" : h).replace(/^\[|\]$/g, "").toLowerCase();
          if (!chal.host || !chal.port) return {};
          if (norm(chal.host) !== norm(p.host) || Number(chal.port) !== Number(p.port)) return {};
          return { authCredentials: { username: String(p.username), password: String(p.password || "") } };
        } catch (e) {
          return {};
        }
      })();
    }, { urls: ["<all_urls>"] }, ["blocking"]);
  } catch (e) {
    console.warn("[ASG] onAuthRequired listener unavailable:", e);
  }
}

// ================================================================
// CONTENT SCRIPT INJECTION (webNavigation)
// ================================================================

async function injectContentScript(tabId, frameId = 0, frameUrl = null) {
  try {
    // Config delivery only - no file injection here. manifest.json already runs
    // inject-loader.js (ISOLATED) and spoof.js (MAIN, document_start) in every
    // frame, so the code side is guaranteed to be armed before any page script.
    const settings = await getSettings();
    const rt = await getRuntime();
    // Use the frame URL if provided, otherwise get it from the tab
    let host = "";
    if (frameUrl) {
      try { host = new URL(frameUrl).hostname; } catch (_) {}
    }
    // Compute site-specific config (handles compat sites like YouTube)
    const siteCfg = settings.enabled !== false ? computeSiteCfg(host, settings, rt) : { disabled: true, host };
    // The document-start config must carry the same exit facts as the later
    // broadcast, otherwise a page configured here filters its WebRTC SDP with
    // no exit IP and simply strips the candidate instead of replacing it with
    // the tunnel's address. That made the first load and every later reload
    // disagree on the same site.
    const measured = rt.measuredExit || (rt.exitIp ? {
      ip: rt.exitIp, countryCode: rt.exitCountry
    } : null);
    const spoofCfg = {
      enabled: settings.enabled !== false,
      autoProfile: settings.spoof?.autoProfile !== false,
      timezone: siteCfg.timezone,
      language: siteCfg.language,
      languages: siteCfg.languages || buildLanguages(siteCfg.language),
      acceptLanguage: siteCfg.acceptLanguage,
      geolocation: siteCfg.geolocation,
      geoLat: siteCfg.geoLat,
      geoLng: siteCfg.geoLng,
      geoMode: siteCfg.geolocation,
      webrtcMask: siteCfg.webrtcMask,
      canvasNoise: siteCfg.canvasNoise,
      webglSpoof: siteCfg.webglSpoof,
      webglVendor: siteCfg.webglVendor,
      webglRenderer: siteCfg.webglRenderer,
      audioNoise: siteCfg.audioNoise,
      clientRectsNoise: siteCfg.clientRectsNoise,
      fontFingerprintNoise: siteCfg.fontFingerprintNoise,
      screenResolutionSpoof: siteCfg.screenResolutionSpoof,
      screenWidth: siteCfg.screenWidth,
      screenHeight: siteCfg.screenHeight,
      devicePixelRatio: siteCfg.devicePixelRatio,
      colorDepth: siteCfg.colorDepth,
      timezoneSpoof: siteCfg.timezoneSpoof,
      languageSpoof: siteCfg.languageSpoof,
      platformSpoof: siteCfg.platformSpoof,
      platform: siteCfg.platform,
      hardwareConcurrency: siteCfg.hardwareConcurrency,
      deviceMemory: siteCfg.deviceMemory,
      // Per-install salt: the document-start config must carry the same noise
      // salt as the later broadcast, or the first load and every reload would
      // perturb the canvas/audio differently on the same site.
      installId: await getInstallId(),
      // Exit facts + WebRTC exit spoofing have to reach the document-start
      // config too, not only the later broadcast. Without them spoof.js strips
      // the SDP candidates instead of replacing them with the exit address, and
      // redactGetStats() bails - so the first load and the later reload of the
      // same site behaved differently. Adding them makes the two paths agree.
      webrtcSpoofExit: siteCfg.webrtcSpoofExit,
      tunnelMode: settings.tunnel?.mode || "system",
      exitIp: measured?.ip || null,
      exitCountry: measured?.countryCode || rt.exitCountry || null,
      exitIpFamily: measured?.ipFamily || "IPv4",
      disabled: siteCfg.disabled
    };

    // First load spoof.js (it defines installSpoofs on window)
    // Delivery only: the manifest content script has already run spoof.js in
    // this frame at document_start. Re-injecting the file here would create a
    // second closure that re-patches the first one's work.
    await fapi.scriptingExecute({
      target: { tabId, frameIds: [frameId] },
      func: (cfg) => {
        // Symbol-keyed slot (see spoof.js): never visible to
        // Object.getOwnPropertyNames(window).
        const slot = Symbol.for("__asgBootstrap");
        const d = Object.getOwnPropertyDescriptor(window, slot);
        if (d && typeof d.set === "function") window[slot] = cfg;
      },
      args: [spoofCfg],
      world: "MAIN"
    });

    console.log("[ASG] Injected content script into tab", tabId, "frame", frameId);
  } catch (e) {
    // Ignore errors for chrome:// URLs, extension pages, etc.
    if (!String(e).includes("Cannot access") && !String(e).includes("Invalid tab")) {
      console.warn("[ASG] Content script injection failed:", e);
    }
  }
}

chrome.webNavigation.onCommitted.addListener(async (details) => {
  if (!/^https?:/.test(details.url)) return;

  // Sub-frames are configured too, not just the top document. The manifest arms
  // spoof.js in every frame, but a frame without a config stays unspoofed - an
  // embedded player or a payment iframe reporting the machine's real timezone
  // and language is exactly as telling as the top page doing it.
  await injectContentScript(details.tabId, details.frameId || 0, details.url);
});

// Also inject for sub-frames
chrome.webNavigation.onCreatedNavigationTarget.addListener(async (details) => {
  // Wait a bit for the new tab to be ready, then inject
  setTimeout(() => injectContentScript(details.tabId, 0, details.url), 100);
});

// Inject into existing tabs on startup/install
async function injectIntoAllTabs() {
  try {
    const tabs = await fapi.tabsQuery({});
    for (const tab of tabs) {
      if (tab.url && /^https?:/.test(tab.url)) {
        await injectContentScript(tab.id, 0, tab.url);
      }
    }
  } catch (e) {
    console.warn("[ASG] Bulk injection failed:", e);
  }
}

// ================================================================
// STARTUP
// ================================================================

chrome.runtime.onStartup.addListener(async () => {
  try {
    const settings = await getSettings();
    await applyAll(settings, "startup");
    scheduleProbe(settings);
    scheduleVPNCheck(settings);
    await injectIntoAllTabs();
  } catch (e) {
    console.error("[ASG] Startup failed:", e);
  }
});

chrome.runtime.onInstalled.addListener(async (details) => {
  try {
    const settings = await getSettings();
    await applyAll(settings, details.reason === "install" ? "install" : "update");
    scheduleProbe(settings);
    scheduleVPNCheck(settings);
  } catch (e) {
    console.error("[ASG] Install/update failed:", e);
  }
});

// Handle service worker errors to prevent silent crashes (browser only)
if (typeof self !== "undefined" && typeof self.addEventListener === "function") {
  self.addEventListener("error", (e) => {
    console.error("[ASG] Uncaught error:", e.error || e.message);
  });

  self.addEventListener("unhandledrejection", (e) => {
    console.error("[ASG] Unhandled rejection:", e.reason);
    e.preventDefault(); // Prevent default handling that could terminate the worker
  });
}

// Export for testing (Node harness)
function __hooks() {
  return {
    SETTINGS_KEY,
    RUNTIME_KEY,
    DEFAULT_SETTINGS,
    GEO_PROFILES,
    TZ_BY_COUNTRY,
    LANG_BY_COUNTRY,
    IRANIAN_DOMAINS,
    DNR_BLOCK_ID,
    DNR_AL_ID,
    DNR_PROBE_ALLOW_ID,
    PROBE_DOMAINS,
    getInstallId,
    registeredCountryFromRdap,
    classifyExitQuality,
    challengeRisk,
    exitNodeQuality,
    probeRegistry,
    PROBE_ALARM,
    VPN_CHECK_ALARM,
    DNR_RESOURCE_TYPES,
    PROXY_SCHEMES,
    WEBRTC_POLICIES,
    GEO_MODES,
    deepMerge,
    validTz,
    validPort,
    validHost,
    validLang,
    normalizeBypass,
    hostMatches,
    isIranianHost,
    // Firefox-native routing surface (the PAC analogue).
    buildProxyRoute,
    routingDecisionForHost,
    proxyInfoForProxy,
    proxyRequestListener,
    effectiveProxyConfig,
    hasPositiveProxy,
    proxyTypeLabel,
    canonicalDomains,
    isCanonicalDomain,
    getProxyRoute: () => proxyRoute,
    setProxyRoute: (r) => { proxyRoute = r; },
    effectiveProfile,
    getGeoProfile,
    alignProfileToHost,
    FAMILY_GPU_POOL,
    saltHash32,
    hostOsFamily,
    buildAcceptLanguage,
    acceptLanguageHeader,
    buildLanguages,
    getSettings,
    getRuntime,
    applyAll,
    probeCycle,
    probeExitEndpoints,
    buildChecks,
    setBlock,
    applyAcceptLanguage,
    preProfileAcceptLanguage,
    preProfileSeal,
    sealAcceptLanguage,
    headerExemptDomains,
    blockExemptDomains,
    detectSystemVPN,
    probeVPNExitCountry,
    scheduleProbe,
    scheduleVPNCheck,
    computeSiteCfg,
    patchSettings,
    isIranianHost,
    DEFAULT_COMPAT_SITES,
    compatSitesFor,
    validateAndSanitizeSettings,
    PROTECTION_PRESETS,
    DEFAULT_PROTECTION_LEVEL,
    protectionPreset,
    applyProtectionPreset,
    hostOverrideFor,
    levelMatchesSettings,
    protectionPayload,
    localAllowRules,
    localAllowRuleIds,
    tunnelIntent,
    isRealCountryCode,
    exitIpFamilyOf: ipFamilyOf,
    recentExit,
    hydrateExitCache
  };
}

// Also export on self for browser context
self.ASG = __hooks();