// ================================================================
// firefox-routing-test.js
// ================================================================
// Firefox port of the core background tests. It loads the SAME background.js
// into a vm with a FIREFOX-SHAPED api shim (browser.* promise API +
// proxy.onRequest + proxy.settings + dNR), and verifies the parts that are
// specific to this port:
//
//   1. proxy.onRequest routing mirrors FindProxyForURL exactly:
//        - Iranian domains / .ir  -> direct
//        - bypass / compat        -> direct
//        - loopback / intranet    -> direct
//        - everything else        -> the tunnel ProxyInfo (SOCKS5 + proxyDNS)
//   2. System-proxy detection via proxy.settings:
//        - manual / autoConfig / autoDetect / controlled_by_other -> detected
//        - plain "system" (factory default, no proxy)             -> NOT detected
//        - a detected system proxy DEFERS (no opinion) instead of
//          overriding the OS route, and the extension proxy is not layered on.
//   3. Fail-closed kill-switch armed in warm-up, lifted on success.
//   4. Firefox dNR compatibility: every rule the engine emits uses only the
//      Firefox ResourceType enum and canonical domains (a rejected rule would
//      silently drop the block).
//
// Run: node test/firefox-routing-test.js
"use strict";

const fs = require("fs");
const path = require("path");
const vm = require("vm");

const SRC = path.join(__dirname, "..", "background.js");
const REAL_IP = "198.51.100.1";
const EXIT_IP = "203.0.113.9";
const EXIT_IP6 = "2001:db8:85a3::8a2e:370:7334"; // RFC 5737 doc-range IPv6

let failures = 0, checks = 0;
function ok(cond, label) {
  checks++;
  if (cond) console.log("  ok  " + label);
  else { failures++; console.log("  FAIL " + label); }
}

// The Firefox ResourceType enum (from toolkit schemas/declarative_net_request).
const FF_RESOURCE_TYPES = new Set([
  "main_frame", "sub_frame", "stylesheet", "script", "image", "object",
  "object_subrequest", "xmlhttprequest", "xslt", "ping", "beacon", "xml_dtd",
  "font", "media", "websocket", "csp_report", "imageset", "web_manifest",
  "speculative", "json", "other"
]);
const CANONICAL = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/;

function makeFirefox(opts = {}) {
  const store = {};
  const sessionStore = {};
  const dynamicRules = [];
  const notifications = [];
  const alarmCalls = [];
  const storageListeners = [];
  let proxyValue = opts.proxyValue || {
    value: { proxyType: "none" },
    levelOfControl: "controllable_by_this_extension"
  };
  let webrtcPolicy = null;
  const routeListeners = [];
  const proxyErrors = [];

  const browser = {
    runtime: {
      id: "test-extension-id",
      lastError: null,
      onInstalled: { addListener() {} },
      onStartup: { addListener() {} },
      onMessage: { addListener() {} },
      sendMessage: () => Promise.resolve({ ok: true })
    },
    storage: {
      session: {
        async get(k) {
          const out = {};
          if (typeof k === "string") { if (k in sessionStore) out[k] = clone(sessionStore[k]); }
          else if (Array.isArray(k)) { for (const x of k) if (x in sessionStore) out[x] = clone(sessionStore[x]); }
          else if (k == null) for (const x of Object.keys(sessionStore)) out[x] = clone(sessionStore[x]);
          return out;
        },
        async set(obj) { for (const [k, v] of Object.entries(obj)) sessionStore[k] = clone(v); },
        async remove(keys) { for (const k of (Array.isArray(keys) ? keys : [keys])) delete sessionStore[k]; }
      },
      local: {
        async get(k) {
          const out = {};
          if (typeof k === "string") { if (k in store) out[k] = clone(store[k]); }
          else if (Array.isArray(k)) { for (const x of k) if (x in store) out[x] = clone(store[x]); }
          else if (k == null) for (const x of Object.keys(store)) out[x] = clone(store[x]);
          return out;
        },
        async set(obj) {
          const changes = {};
          for (const [k, v] of Object.entries(obj)) {
            changes[k] = { oldValue: store[k], newValue: clone(v) };
            store[k] = clone(v);
          }
          for (const fn of storageListeners) fn(changes, "local");
        }
      },
      onChanged: { addListener(fn) { storageListeners.push(fn); } }
    },
    proxy: {
      settings: {
        async get() { return clone(proxyValue); },
        async set({ value }) { proxyValue = { value: clone(value), levelOfControl: "controlled_by_this_extension" }; },
        async clear() { proxyValue = { value: { proxyType: "none" }, levelOfControl: "controllable_by_this_extension" }; }
      },
      onRequest: { addListener(fn) { routeListeners.push(fn); } },
      onError: { addListener(fn) { proxyErrors.push(fn); } }
    },
    declarativeNetRequest: {
      async updateDynamicRules({ removeRuleIds = [], addRules = [] }) {
        for (const id of removeRuleIds) {
          const i = dynamicRules.findIndex((r) => r.id === id);
          if (i >= 0) dynamicRules.splice(i, 1);
        }
        for (const rule of addRules) {
          // Emulate Firefox's strict validation: a resource type outside the
          // enum, or a non-canonical domain, rejects the WHOLE update.
          for (const t of (rule.condition?.resourceTypes || [])) {
            if (!FF_RESOURCE_TYPES.has(t)) throw new Error("invalid resourceType " + t);
          }
          for (const d of (rule.condition?.excludedRequestDomains || [])) {
            if (!CANONICAL.test(d)) throw new Error("invalid canonical domain " + d);
          }
          for (const d of (rule.condition?.excludedInitiatorDomains || [])) {
            if (!CANONICAL.test(d)) throw new Error("invalid initiator domain " + d);
          }
          const i = dynamicRules.findIndex((x) => x.id === rule.id);
          if (i >= 0) dynamicRules.splice(i, 1);
          dynamicRules.push(clone(rule));
        }
      },
      async getDynamicRules() { return dynamicRules.map(clone); }
    },
    privacy: {
      network: {
        webRTCIPHandlingPolicy: {
          async set({ value }) { webrtcPolicy = value; },
          async clear() { webrtcPolicy = null; },
          async get() { return { value: webrtcPolicy || "default", levelOfControl: "controlled_by_this_extension" }; }
        }
      }
    },
    alarms: {
      create(name, info) { alarmCalls.push({ name, info: clone(info || {}) }); },
      async clear() { return true; },
      onAlarm: { addListener() {} }
    },
    notifications: { async create(id, o) { notifications.push(o); return id; } },
    webRequest: { onErrorOccurred: { addListener() {} }, onAuthRequired: { addListener() {} } },
    webNavigation: {
      onCommitted: { addListener() {} },
      onCreatedNavigationTarget: { addListener() {} },
      async getAllFrames({ tabId }) { return [{ tabId, frameId: 0, documentId: "doc-" + tabId, url: "https://example.com/" }]; }
    },
    tabs: {
      async query() { return [{ id: 1, url: "https://example.com/", title: "Test" }]; },
      onRemoved: { addListener() {} }
    },
    scripting: { async executeScript() { return [{ frameId: 0, result: null }]; } }
  };

  return {
    browser, store, sessionStore, dynamicRules, notifications, alarmCalls,
    routeListeners, proxyErrors,
    getProxyValue: () => clone(proxyValue),
    setProxyValue: (v) => { proxyValue = clone(v); },
    getWebrtc: () => webrtcPolicy,
    // Ask the registered onRequest listener what it would do for a URL.
    route(url) {
      const details = { url };
      for (const fn of routeListeners) {
        const r = fn(details);
        if (r !== undefined) return r;
      }
      return undefined;
    }
  };
}

function clone(o) { return o === undefined ? o : JSON.parse(JSON.stringify(o)); }
function jsonResp(obj) { const t = JSON.stringify(obj); return { ok: true, status: 200, text: async () => t, json: async () => obj }; }
function textResp(t) { return { ok: true, status: 200, text: async () => t, json: async () => JSON.parse(t) }; }

function buildContext(env, opts = {}) {
  const fetchStub = async (url) => {
    const u = String(url);
    // Direct mode (nothing tunnelled): the real egress is Iran.
    if (u.indexOf("ipapi.co") !== -1) {
      if (opts.leak) return jsonResp({ ip: REAL_IP, country_code: "IR", country: "Iran" });
      return jsonResp({ ip: EXIT_IP, country_code: "RU", country: "Russia", country_name: "Russia", city: "Moscow", latitude: 55.7558, longitude: 37.6173, timezone: "Europe/Moscow", org: "TestNet", isp: "TestNet" });
    }
    if (u.indexOf("ipwho.is") !== -1) {
      if (opts.leak) return jsonResp({ success: true, ip: REAL_IP });
      return jsonResp({ success: true, ip: EXIT_IP, country_code: "RU", country: "Russia", city: "Moscow", latitude: 55.7558, longitude: 37.6173, timezone: { id: "Europe/Moscow" }, connection: { isp: "TestNet", asn: 64500 } });
    }
    if (u.indexOf("ipinfo.io") !== -1) {
      if (opts.leak) return jsonResp({ ip: REAL_IP, country: "IR" });
      return jsonResp({ ip: EXIT_IP, country: "RU", city: "Moscow", loc: "55.7558,37.6173", org: "TestNet AS64500", timezone: "Europe/Moscow" });
    }
    if (u.indexOf("ipify.org") !== -1) return jsonResp({ ip: opts.leak ? REAL_IP : EXIT_IP });
    if (u.indexOf("ifconfig.me") !== -1) {
      if (opts.leak) return jsonResp({ ip_addr: REAL_IP, country_code: "IR", city: "Tehran" });
      return jsonResp({ ip_addr: EXIT_IP, country_code: "RU", city: "Moscow", isp: "TestNet", latitude: 55.7558, longitude: 37.6173 });
    }
    return textResp("ip=" + (opts.leak ? REAL_IP : EXIT_IP) + "\nloc=" + (opts.leak ? "IR" : "RU") + "\n");
  };

  class AbortControllerShim { constructor() { this.signal = { aborted: false }; } abort() { this.signal.aborted = true; } }
  const ctx = {
    console, fetch: fetchStub, browser: env.browser, chrome: env.browser,
    setTimeout, clearTimeout, setInterval, clearInterval,
    AbortController: AbortControllerShim,
    URL, crypto: globalThis.crypto, TextDecoder, TextEncoder
  };
  ctx.globalThis = ctx;
  ctx.self = ctx;
  vm.createContext(ctx);
  vm.runInContext(fs.readFileSync(SRC, "utf8"), ctx, { filename: "background.js" });
  return ctx;
}

async function main() {
  // ---------------------------------------------------------------
  // PART A: pure routing (no network) - the PAC analogue.
  // ---------------------------------------------------------------
  {
    const env = makeFirefox();
    const ctx = buildContext(env);
    const hooks = ctx.__hooks();

    console.log("A. routing decision (FindProxyForURL parity)");
    const settings = JSON.parse(JSON.stringify(hooks.DEFAULT_SETTINGS));
    settings.proxy = { scheme: "socks5", host: "127.0.0.1", port: 10808 };
    const route = hooks.buildProxyRoute(settings, { available: true, hasAnyProxy: false }, false, true, "proxy");
    ok(route.kind === "proxy", "proxy mode => route kind proxy");

    const direct = (h) => hooks.routingDecisionForHost(h, route).direct;
    ok(direct("digikala.com"), "digikala.com -> direct (Iranian .com)");
    ok(direct("www.varzesh3.com"), "varzesh3.com subdomain -> direct");
    ok(direct("example.ir"), "*.ir -> direct");
    ok(direct("localhost"), "localhost -> direct (intranet)");
    ok(direct("::1"), "IPv6 loopback -> direct");
    ok(direct("192.168.1.10"), "RFC1918 IPv4 -> direct");
    ok(!direct("google.com"), "google.com -> tunnel");
    ok(!direct("example.com"), "example.com -> tunnel");
    ok(!direct("2606:4700::1111"), "public IPv6 literal -> tunnel");
    const d = hooks.routingDecisionForHost("example.com", route);
    ok(d.direct === false && d.reason === "tunnel", "generic host routes to tunnel");

    // The ProxyInfo shape Firefox requires.
    const pi = hooks.proxyInfoForProxy(settings.proxy);
    ok(pi.type === "socks" && pi.host === "127.0.0.1" && pi.port === 10808,
      "socks5 -> ProxyInfo type 'socks' host/port");
    ok(pi.proxyDNS === true, "SOCKS sets proxyDNS (no DNS leak)");

    // The live listener returns a real ProxyInfo for a tunnel host, and a
    // direct marker for an Iranian host.
    hooks.setProxyRoute(route);
    const r1 = env.route("https://example.com/");
    const r2 = env.route("https://digikala.com/");
    ok(r1 && r1.type === "socks", "onRequest returns SOCKS ProxyInfo for tunnel host");
    ok(r2 && r2.type === "direct", "onRequest returns direct for Iranian host");

    // system-proxy DEFER: a detected OS proxy drops the extension proxy so a
    // tunnelled connection is never double-hopped.
    const sysRoute = hooks.buildProxyRoute(settings, { available: true, hasAnyProxy: true, isSystem: true }, false, true, "system");
    ok(sysRoute.kind === "defer" && !sysRoute.proxy,
      "system proxy active => defer to OS (no extension proxy layered on)");
  }

  // ---------------------------------------------------------------
  // PART B: system-proxy detection via proxy.settings.
  // ---------------------------------------------------------------
  {
    console.log("B. system-proxy / VPN detection (proxy.settings)");
    const cases = [
      [{ proxyType: "manual", http: "127.0.0.1:8080" }, true, "manual proxy detected"],
      [{ proxyType: "autoConfig", autoConfigUrl: "http://x/p.pac" }, true, "PAC proxy detected"],
      [{ proxyType: "autoDetect" }, true, "WPAD auto-detect detected"],
      [{ proxyType: "none" }, false, "no proxy => not detected"],
      [{ proxyType: "system" }, false, "plain 'system' (factory default) => not assumed a route"]
    ];
    for (const [value, expectDetected, label] of cases) {
      const env = makeFirefox({ proxyValue: { value, levelOfControl: "controllable_by_this_extension" } });
      const ctx = buildContext(env);
      const hooks = ctx.__hooks();
      const info = await hooks.detectSystemVPN(true);
      ok(info.detected === expectDetected, label);
    }
    // controlled_by_other_extensions is route evidence too.
    {
      const env = makeFirefox({ proxyValue: { value: { proxyType: "system" }, levelOfControl: "controlled_by_other_extensions" } });
      const ctx = buildContext(env);
      const hooks = ctx.__hooks();
      const info = await hooks.detectSystemVPN(true);
      ok(info.detected === true, "controlled_by_other_extensions => detected (a proxy manager owns the route)");
      ok(info.systemProxy && info.systemProxy.levelOfControl === "controlled_by_other_extensions",
        "systemProxy carries levelOfControl for the UI");
    }
    // A manual system proxy exposes its host:port to the UI ("like a normal port").
    {
      const env = makeFirefox({ proxyValue: { value: { proxyType: "manual", socks: "127.0.0.1:1080", socksVersion: 5 }, levelOfControl: "controllable_by_this_extension" } });
      const ctx = buildContext(env);
      const hooks = ctx.__hooks();
      const info = await hooks.detectSystemVPN(true);
      ok(info.systemProxy && info.systemProxy.host === "127.0.0.1" && info.systemProxy.port === 1080,
        "manual SOCKS system proxy exposes host:1080 to the UI");
    }
  }

  // ---------------------------------------------------------------
  // PART C: fail-closed kill-switch + Firefox dNR validity.
  // ---------------------------------------------------------------
  {
    console.log("C. kill-switch + Firefox dNR compatibility");
    const env = makeFirefox({ proxyValue: { value: { proxyType: "none" }, levelOfControl: "controllable_by_this_extension" } });
    // The exit probe starts FAILING (proxy down), so no foreign exit can be
    // measured and the tunnel must stay fail-closed in warmup.
    let probeUp = false;
    const ctx = (() => {
      const fs2 = fs;
      const fetchStub = async (url) => {
        if (!probeUp) throw new Error("net::ERR_PROXY_CONNECTION_FAILED");
        const u = String(url);
        if (u.indexOf("ipapi.co") !== -1) return jsonResp({ ip: EXIT_IP, country_code: "RU", country: "Russia", country_name: "Russia", city: "Moscow", latitude: 55.7558, longitude: 37.6173, timezone: "Europe/Moscow", org: "TestNet", isp: "TestNet" });
        if (u.indexOf("ipwho.is") !== -1) return jsonResp({ success: true, ip: EXIT_IP, country_code: "RU", country: "Russia", city: "Moscow", latitude: 55.7558, longitude: 37.6173, timezone: { id: "Europe/Moscow" }, connection: { isp: "TestNet", asn: 64500 } });
        if (u.indexOf("ipinfo.io") !== -1) return jsonResp({ ip: EXIT_IP, country: "RU", city: "Moscow", loc: "55.7558,37.6173", org: "TestNet AS64500", timezone: "Europe/Moscow" });
        if (u.indexOf("ipify.org") !== -1) return jsonResp({ ip: EXIT_IP });
        if (u.indexOf("ifconfig.me") !== -1) return jsonResp({ ip_addr: EXIT_IP, country_code: "RU", city: "Moscow", isp: "TestNet", latitude: 55.7558, longitude: 37.6173 });
        return textResp("ip=" + EXIT_IP + "\nloc=RU\n");
      };
      class AbortControllerShim { constructor() { this.signal = { aborted: false }; } abort() { this.signal.aborted = true; } }
      const c = {
        console, fetch: fetchStub, browser: env.browser, chrome: env.browser,
        setTimeout, clearTimeout, setInterval, clearInterval,
        AbortController: AbortControllerShim,
        URL, crypto: globalThis.crypto, TextDecoder, TextEncoder
      };
      c.globalThis = c; c.self = c;
      vm.createContext(c);
      vm.runInContext(fs2.readFileSync(SRC, "utf8"), c, { filename: "background.js" });
      return c;
    })();
    const hooks = ctx.__hooks();
    const settings = JSON.parse(JSON.stringify(hooks.DEFAULT_SETTINGS));
    settings.proxy = { scheme: "socks5", host: "127.0.0.1", port: 10808 };
    settings.tunnel.mode = "proxy";
    settings.tunnel.failTolerance = 2;

    await hooks.applyAll(settings, "manual-apply");
    const rt0 = await hooks.getRuntime();
    ok(rt0.tunnelState === "warmup" || rt0.tunnelState === "cfg",
      "proxy down => tunnel in warmup (not falsely up)");
    ok(env.dynamicRules.some((r) => r.id === hooks.DNR_BLOCK_ID),
      "fail-closed block armed while the proxy is down");
    ok(env.getWebrtc() === "disable_non_proxied_udp", "WebRTC policy applied (Firefox privacy.network)");

    // Every emitted rule must be Firefox-valid (the shim throws otherwise and
    // the engine would have caught it, dropping the block).
    const rules = await env.browser.declarativeNetRequest.getDynamicRules();
    const allValid = rules.every((r) =>
      (r.condition?.resourceTypes || []).every((t) => FF_RESOURCE_TYPES.has(t)));
    ok(allValid, "all dynamic rules use only Firefox ResourceType values");
    ok(rules.some((r) => r.condition?.excludedRequestDomains?.includes("ir")),
      "block rule exempts Iranian request domains");

    // The proxy recovers; a successful probe lifts the block automatically.
    probeUp = true;
    await hooks.probeCycle();
    await new Promise((r) => setTimeout(r, 20));
    ok(!env.dynamicRules.some((r) => r.id === hooks.DNR_BLOCK_ID),
      "block removed automatically after recovery");
    const rt = await hooks.getRuntime();
    ok(rt.tunnelState === "up", "tunnel state = up after recovery");
    ok(rt.exitCountry === "RU", "exit country derived = RU");
    ok(rt.systemProxy && typeof rt.systemProxy === "object", "runtime carries the systemProxy snapshot");

    // Disabled hands routing back to the system (kind 'off'), never a hard direct.
    const offRoute = hooks.buildProxyRoute(settings, { available: true, hasAnyProxy: false }, false, false, "proxy");
    ok(offRoute.kind === "off", "disabled => route kind 'off' (defer to OS, never force direct)");
  }

  // ---------------------------------------------------------------
  // PART D: a dead system tunnel must un-latch (mirror of the Chrome fix).
  // ---------------------------------------------------------------
  // A system tunnel that dies (WireGuard disconnect, system-proxy off) makes
  // the exit answer Iranian again. That is a confirmed real-IP leak and must
  // clear the latched tunnel evidence on the first cycle, so the popup stops
  // claiming "ADAPTED" and the kill-switch seals again. Before the fix the
  // latched vpnDetected/vpnAdapterActive survived forever.
  {
    console.log("D. system-tunnel death un-latches (NN cycle 1 mirror)");
    const env = makeFirefox({ proxyValue: { value: { proxyType: "none" }, levelOfControl: "controllable_by_this_extension" } });
    // `tunneled` models the OS route: foreign exit while on, Iranian while off.
    let tunneled = true;
    const ctx = (() => {
      const fetchStub = async (url) => {
        const u = String(url);
        if (u.indexOf("ipapi.co") !== -1) return tunneled
          ? jsonResp({ ip: EXIT_IP, country_code: "RU", country: "Russia", country_name: "Russia", city: "Moscow", latitude: 55.7558, longitude: 37.6173, timezone: "Europe/Moscow", org: "TestNet", isp: "TestNet" })
          : jsonResp({ ip: REAL_IP, country_code: "IR", country: "Iran", country_name: "Iran", city: "Tehran", latitude: 35.6892, longitude: 51.3890, timezone: "Asia/Tehran", org: "Iran ISP", isp: "Iran ISP" });
        if (u.indexOf("ipwho.is") !== -1) return tunneled
          ? jsonResp({ success: true, ip: EXIT_IP, country_code: "RU", country: "Russia", city: "Moscow", latitude: 55.7558, longitude: 37.6173, timezone: { id: "Europe/Moscow" }, connection: { isp: "TestNet", asn: 64500 } })
          : jsonResp({ success: true, ip: REAL_IP, country_code: "IR", country: "Iran", city: "Tehran", latitude: 35.6892, longitude: 51.3890, timezone: { id: "Asia/Tehran" }, connection: { isp: "Iran ISP", asn: 12345 } });
        if (u.indexOf("ipinfo.io") !== -1) return tunneled
          ? jsonResp({ ip: EXIT_IP, country: "RU", city: "Moscow", loc: "55.7558,37.6173", org: "TestNet AS64500", timezone: "Europe/Moscow" })
          : jsonResp({ ip: REAL_IP, country: "IR", city: "Tehran", loc: "35.6892,51.3890", org: "Iran ISP AS12345", timezone: "Asia/Tehran" });
        if (u.indexOf("ipify.org") !== -1) return jsonResp({ ip: tunneled ? EXIT_IP : REAL_IP });
        if (u.indexOf("ifconfig.me") !== -1) return tunneled
          ? jsonResp({ ip_addr: EXIT_IP, country_code: "RU", city: "Moscow", isp: "TestNet", latitude: 55.7558, longitude: 37.6173 })
          : jsonResp({ ip_addr: REAL_IP, country_code: "IR", city: "Tehran", isp: "Iran ISP", latitude: 35.6892, longitude: 51.3890 });
        return textResp("ip=" + (tunneled ? EXIT_IP : REAL_IP) + "\nloc=" + (tunneled ? "RU" : "IR") + "\n");
      };
      class AbortControllerShim { constructor() { this.signal = { aborted: false }; } abort() { this.signal.aborted = true; } }
      const c = {
        console, fetch: fetchStub, browser: env.browser, chrome: env.browser,
        setTimeout, clearTimeout, setInterval, clearInterval,
        AbortController: AbortControllerShim,
        URL, crypto: globalThis.crypto, TextDecoder, TextEncoder
      };
      c.globalThis = c; c.self = c;
      vm.createContext(c);
      vm.runInContext(fs.readFileSync(SRC, "utf8"), c, { filename: "background.js" });
      return c;
    })();
    const hooks = ctx.__hooks();
    const settings = JSON.parse(JSON.stringify(hooks.DEFAULT_SETTINGS));
    settings.proxy = { scheme: "socks5", host: "127.0.0.1", port: 10808 };
    settings.tunnel.mode = "system";
    settings.tunnel.failTolerance = 2;

    await hooks.applyAll(settings, "manual-apply");
    await new Promise((r) => setTimeout(r, 20));
    const rt1 = await hooks.getRuntime();
    ok(rt1.vpnDetected === true, "a live system tunnel is detected (exit-ip)");
    ok(rt1.tunnelState === "up", "the detected system tunnel is up");

    // The OS tunnel dies: the exit answers Iranian again.
    tunneled = false;
    await hooks.probeCycle();
    await new Promise((r) => setTimeout(r, 20));
    const rt2 = await hooks.getRuntime();
    ok(rt2.vpnDetected === false && rt2.vpnAdapterActive === false && !rt2.vpnMethod,
      "a dead system tunnel un-latches the tunnel evidence on the first Iranian exit");
    ok(rt2.lastProbeError === "not-tunneled", "the leak is recorded as not-tunneled");
    ok(env.dynamicRules.some((r) => r.id === hooks.DNR_BLOCK_ID),
      "the kill-switch seals again when the OS route leaks the real address");
  }

  // ---------------------------------------------------------------
  // PART E: bare-default-proxy system mode must NOT seal (NN cycle 2).
  // ---------------------------------------------------------------
  // A system-mode user with NO VPN and NO deliberately configured proxy must
  // never be trap-sealed: the shipped default proxy (127.0.0.1:10808) is
  // shape-valid for everyone but listens on nothing, so counting it as a
  // route sealed browsers that had no tunnel at all ("sites all error" trap,
  // fixed in Chrome by tunnelIntent()). The Firefox mirror now applies the
  // same intent rule, and must keep the deliberate-proxy path sealing.
  {
    console.log("E. bare default proxy does not seal; deliberate proxy does (NN cycle 2)");
    const mkCtx = (fetchStub) => {
      const env = makeFirefox({ proxyValue: { value: { proxyType: "none" }, levelOfControl: "controllable_by_this_extension" } });
      class AbortControllerShim { constructor() { this.signal = { aborted: false }; } abort() { this.signal.aborted = true; } }
      const c = {
        console, fetch: fetchStub, browser: env.browser, chrome: env.browser,
        setTimeout, clearTimeout, setInterval, clearInterval,
        AbortController: AbortControllerShim,
        URL, crypto: globalThis.crypto, TextDecoder, TextEncoder
      };
      c.globalThis = c; c.self = c;
      vm.createContext(c);
      vm.runInContext(fs.readFileSync(SRC, "utf8"), c, { filename: "background.js" });
      return { env, hooks: c.__hooks() };
    };
    const respFor = (ip, cc) => async (url) => {
      const u = String(url);
      if (u.indexOf("ipapi.co") !== -1) return jsonResp({ ip, country_code: cc, country: cc === "IR" ? "Iran" : "Russia" });
      if (u.indexOf("ipwho.is") !== -1) return jsonResp({ success: true, ip, country_code: cc });
      if (u.indexOf("ipinfo.io") !== -1) return jsonResp({ ip, country: cc });
      if (u.indexOf("ipify.org") !== -1) return jsonResp({ ip });
      if (u.indexOf("ifconfig.me") !== -1) return jsonResp({ ip_addr: ip, country_code: cc });
      return textResp("ip=" + ip + "\nloc=" + cc + "\n");
    };
    // (i) No VPN, no deliberate proxy: the shape-valid DEFAULT must not seal.
    //     fetch always answers Iranian (nothing tunnelled, nothing listening).
    {
      const { env, hooks } = mkCtx(respFor(REAL_IP, "IR"));
      const settings = JSON.parse(JSON.stringify(hooks.DEFAULT_SETTINGS)); // bare default proxy, system mode
      await hooks.applyAll(settings, "manual-apply");
      await new Promise((r) => setTimeout(r, 20));
      ok(!env.dynamicRules.some((r) => r.id === hooks.DNR_BLOCK_ID),
        "system mode + bare default proxy + no tunnel => NOT sealed (no sites-all-error trap)");
      await hooks.probeCycle();
      await new Promise((r) => setTimeout(r, 20));
      const rtP = await hooks.getRuntime();
      ok(!env.dynamicRules.some((r) => r.id === hooks.DNR_BLOCK_ID),
        "probeCycle does not seal either when there is no tunnel intent");
      ok(rtP.tunnelState !== "down" && rtP.tunnelState !== "up",
        "state stays warmup/cfg while unproven (no fake up)");
    }
    // (ii) Deliberate proxy mode with the same default proxy: intent EXISTS,
    //      so a failing probe must still seal fail-closed.
    {
      const { env, hooks } = mkCtx(respFor(REAL_IP, "IR"));
      const settings = JSON.parse(JSON.stringify(hooks.DEFAULT_SETTINGS));
      settings.tunnel.mode = "proxy";
      await hooks.applyAll(settings, "manual-apply");
      await new Promise((r) => setTimeout(r, 20));
      ok(env.dynamicRules.some((r) => r.id === hooks.DNR_BLOCK_ID),
        "proxy mode + configured proxy => sealed while unproven (intent seals)");
    }
    // (iii) A live system tunnel that then DIES with NO deliberate proxy:
    //       intent existed this cycle (latched evidence at cycle start),
    //       so the death cycle seals even though the proxy is bare.
    {
      let tunneled = true;
      const stub = async (url) => respFor(tunneled ? EXIT_IP : REAL_IP, tunneled ? "RU" : "IR")(url);
      const { env, hooks } = mkCtx(stub);
      const settings = JSON.parse(JSON.stringify(hooks.DEFAULT_SETTINGS)); // bare default proxy, system mode
      await hooks.applyAll(settings, "manual-apply");
      await new Promise((r) => setTimeout(r, 20));
      const rt1 = await hooks.getRuntime();
      ok(rt1.vpnDetected === true && rt1.tunnelState === "up",
        "live system tunnel detected even with a bare default proxy");
      tunneled = false;
      await hooks.probeCycle();
      await new Promise((r) => setTimeout(r, 20));
      ok(env.dynamicRules.some((r) => r.id === hooks.DNR_BLOCK_ID),
        "dead system tunnel seals on the first Iranian exit (intent at cycle start)");
    }
  }

  // ---------------------------------------------------------------
  // PART F: a provider outage must NOT seal a healthy tunnel (NN cycle 3).
  // ---------------------------------------------------------------
  // When every exit endpoint ANSWERS (HTTP 429/5xx) but none returns a
  // usable country, the route demonstrably carried the request to a foreign
  // server: the tunnel is alive and the providers are down. Chrome already
  // treats this as a no-op (probeDiag/providerOutage in probeCycle); Firefox
  // did not, so two 429 cycles drove failCount to tolerance and sealed a
  // healthy tunnel, and the adapter branch also clobbered a proven
  // vpnMethod ("exit-ip") with "interface-unverified" on a mere outage.
  // A true transport failure (no endpoint answers at all) must still seal.
  {
    console.log("F. provider outage does not seal; transport failure does (NN cycle 3)");
    const mkCtxF = (getMode) => {
      const env = makeFirefox({ proxyValue: { value: { proxyType: "none" }, levelOfControl: "controllable_by_this_extension" } });
      const fetchStub = async (url) => {
        const mode = getMode();
        if (mode === "throw") throw new Error("net::ERR_CONNECTION_CLOSED");
        if (mode === "http429") return { ok: false, status: 429, json: async () => ({}), text: async () => "Too Many Requests" };
        const u = String(url);
        if (u.indexOf("ipapi.co") !== -1) return jsonResp({ ip: EXIT_IP, country_code: "RU", country: "Russia", country_name: "Russia", city: "Moscow", latitude: 55.7558, longitude: 37.6173, timezone: "Europe/Moscow", org: "TestNet", isp: "TestNet" });
        if (u.indexOf("ipwho.is") !== -1) return jsonResp({ success: true, ip: EXIT_IP, country_code: "RU", country: "Russia", city: "Moscow", latitude: 55.7558, longitude: 37.6173, timezone: { id: "Europe/Moscow" }, connection: { isp: "TestNet", asn: 64500 } });
        if (u.indexOf("ipinfo.io") !== -1) return jsonResp({ ip: EXIT_IP, country: "RU", city: "Moscow", loc: "55.7558,37.6173", org: "TestNet AS64500", timezone: "Europe/Moscow" });
        if (u.indexOf("ipify.org") !== -1) return jsonResp({ ip: EXIT_IP });
        if (u.indexOf("ifconfig.me") !== -1) return jsonResp({ ip_addr: EXIT_IP, country_code: "RU", city: "Moscow", isp: "TestNet", latitude: 55.7558, longitude: 37.6173 });
        return textResp("ip=" + EXIT_IP + "\nloc=RU\n");
      };
      class AbortControllerShim { constructor() { this.signal = { aborted: false }; } abort() { this.signal.aborted = true; } }
      const c = {
        console, fetch: fetchStub, browser: env.browser, chrome: env.browser,
        setTimeout, clearTimeout, setInterval, clearInterval,
        AbortController: AbortControllerShim,
        URL, crypto: globalThis.crypto, TextDecoder, TextEncoder
      };
      c.globalThis = c; c.self = c;
      vm.createContext(c);
      vm.runInContext(fs.readFileSync(SRC, "utf8"), c, { filename: "background.js" });
      return { env, hooks: c.__hooks() };
    };
    const proveSystemTunnel = async (hooks, settings) => {
      await hooks.applyAll(settings, "manual-apply");
      await new Promise((r) => setTimeout(r, 20));
      return hooks.getRuntime();
    };
    // (i) Proven SYSTEM tunnel + provider outage: no seal, no failCount
    //     advance, latched tunnel evidence preserved.
    {
      let mode = "ok";
      const { env, hooks } = mkCtxF(() => mode);
      const settings = JSON.parse(JSON.stringify(hooks.DEFAULT_SETTINGS));
      settings.tunnel.mode = "system";
      settings.tunnel.failTolerance = 2;
      const rt1 = await proveSystemTunnel(hooks, settings);
      ok(rt1.tunnelState === "up" && rt1.vpnDetected === true, "setup: system tunnel proven up");
      const method1 = rt1.vpnMethod;
      const exitCountry1 = rt1.vpnExitCountry;
      ok(!!method1, "setup: tunnel method latched (" + method1 + ")");
      mode = "http429";
      await hooks.probeCycle();
      await hooks.probeCycle();
      await new Promise((r) => setTimeout(r, 20));
      const rt2 = await hooks.getRuntime();
      ok(!env.dynamicRules.some((r) => r.id === hooks.DNR_BLOCK_ID),
        "provider outage (HTTP 429 everywhere) does NOT seal a proven tunnel");
      ok(rt2.tunnelState === "up", "state stays up through a provider outage");
      ok((rt2.failCount || 0) === 0, "provider outage does not advance failCount");
      ok(rt2.lastProbeError === "provider-outage", "outage recorded as provider-outage, not down");
      ok(rt2.vpnMethod === method1, "outage preserves the latched vpnMethod (no interface-unverified clobber)");
      ok(rt2.vpnDetected === true && rt2.vpnExitCountry === exitCountry1,
        "outage preserves the tunnel evidence");
    }
    // (ii) Same proven tunnel, true transport failure: MUST still seal.
    {
      let mode = "ok";
      const { env, hooks } = mkCtxF(() => mode);
      const settings = JSON.parse(JSON.stringify(hooks.DEFAULT_SETTINGS));
      settings.tunnel.mode = "system";
      settings.tunnel.failTolerance = 2;
      await proveSystemTunnel(hooks, settings);
      mode = "throw";
      await hooks.probeCycle();
      await hooks.probeCycle();
      await new Promise((r) => setTimeout(r, 20));
      const rt2 = await hooks.getRuntime();
      ok(env.dynamicRules.some((r) => r.id === hooks.DNR_BLOCK_ID),
        "transport failure (no endpoint answers) still seals fail-closed");
      ok(rt2.tunnelState === "down", "tunnel declared down after repeated transport failure");
    }
    // (iii) Proven PROXY-mode tunnel + provider outage: no seal either.
    {
      let mode = "ok";
      const { env, hooks } = mkCtxF(() => mode);
      const settings = JSON.parse(JSON.stringify(hooks.DEFAULT_SETTINGS));
      settings.proxy = { scheme: "socks5", host: "127.0.0.1", port: 10808 };
      settings.tunnel.mode = "proxy";
      settings.tunnel.failTolerance = 2;
      const rt1 = await proveSystemTunnel(hooks, settings);
      ok(rt1.tunnelState === "up", "setup: proxy tunnel proven up");
      mode = "http429";
      await hooks.probeCycle();
      await hooks.probeCycle();
      await new Promise((r) => setTimeout(r, 20));
      const rt2 = await hooks.getRuntime();
      ok(!env.dynamicRules.some((r) => r.id === hooks.DNR_BLOCK_ID),
        "provider outage does NOT seal a proven proxy tunnel");
      ok(rt2.tunnelState === "up" && (rt2.failCount || 0) === 0,
        "proxy tunnel stays up with failCount untouched during outage");
    }
    // (iv) One transport miss (failCount 1, adapter claim dropped), THEN a
    //      provider outage: the outage must not be the second strike that
    //      seals. Exercises the system-fallback probe + tail guard.
    {
      let mode = "ok";
      const { env, hooks } = mkCtxF(() => mode);
      const settings = JSON.parse(JSON.stringify(hooks.DEFAULT_SETTINGS));
      settings.tunnel.mode = "system";
      settings.tunnel.failTolerance = 2;
      await proveSystemTunnel(hooks, settings);
      mode = "throw";
      await hooks.probeCycle();
      await new Promise((r) => setTimeout(r, 20));
      const rtMid = await hooks.getRuntime();
      ok((rtMid.failCount || 0) === 1 && rtMid.tunnelState !== "down",
        "setup: one transport miss counted, tunnel not yet down");
      mode = "http429";
      await hooks.probeCycle();
      await new Promise((r) => setTimeout(r, 20));
      const rt2 = await hooks.getRuntime();
      ok(!env.dynamicRules.some((r) => r.id === hooks.DNR_BLOCK_ID),
        "a provider outage is not the second strike: still not sealed");
      ok((rt2.failCount || 0) === 1, "outage leaves the earlier failCount untouched");
      ok(rt2.lastProbeError === "provider-outage", "fallback outage recorded as provider-outage");
    }
  }

  // ---------------------------------------------------------------
  // PART G: the last exit must survive a background restart (NN cycle 4).
  // ---------------------------------------------------------------
  // Chrome persists its last measured exit in session storage and
  // re-hydrates it on wake (persistExitCache/hydrateExitCache), so the MV3
  // eviction every ~30s never wipes the cached-healthy fast path. Firefox
  // kept lastKnownVPNExit only in memory: after a restart the first
  // non-fresh applyAll saw an empty cache, re-probed, and - during a blip -
  // could drop a healthy tunnel back to warm-up under the kill-switch.
  // Persist on every successful measurement and hydrate before any
  // cache read, exactly like Chrome.
  {
    console.log("G. last exit persists across a background restart (NN cycle 4)");
    let phase = "measure";
    const mkCtxG = (envRef) => {
      const fetchStub = async (url) => {
        const u = String(url);
        if (u.indexOf("ipapi.co") !== -1) return jsonResp({ ip: EXIT_IP, country_code: "RU", country: "Russia", country_name: "Russia", city: "Moscow", latitude: 55.7558, longitude: 37.6173, timezone: "Europe/Moscow", org: "TestNet", isp: "TestNet" });
        if (u.indexOf("ipwho.is") !== -1) return jsonResp({ success: true, ip: EXIT_IP, country_code: "RU", country: "Russia", city: "Moscow", latitude: 55.7558, longitude: 37.6173, timezone: { id: "Europe/Moscow" }, connection: { isp: "TestNet", asn: 64500 } });
        if (u.indexOf("ipinfo.io") !== -1) return jsonResp({ ip: EXIT_IP, country: "RU", city: "Moscow", loc: "55.7558,37.6173", org: "TestNet AS64500", timezone: "Europe/Moscow" });
        if (u.indexOf("ipify.org") !== -1) return jsonResp({ ip: EXIT_IP });
        if (u.indexOf("ifconfig.me") !== -1) return jsonResp({ ip_addr: EXIT_IP, country_code: "RU", city: "Moscow", isp: "TestNet", latitude: 55.7558, longitude: 37.6173 });
        return textResp("ip=" + EXIT_IP + "\nloc=RU\n");
      };
      class AbortControllerShim { constructor() { this.signal = { aborted: false }; } abort() { this.signal.aborted = true; } }
      const c = {
        console, fetch: fetchStub, browser: envRef.browser, chrome: envRef.browser,
        setTimeout, clearTimeout, setInterval, clearInterval,
        AbortController: AbortControllerShim,
        URL, crypto: globalThis.crypto, TextDecoder, TextEncoder
      };
      c.globalThis = c; c.self = c;
      vm.createContext(c);
      vm.runInContext(fs.readFileSync(SRC, "utf8"), c, { filename: "background.js" });
      return c.__hooks();
    };
    // (i) A successful measurement persists the exit to session storage,
    //     so a fresh background persona can re-hydrate it.
    const env1 = makeFirefox({ proxyValue: { value: { proxyType: "none" }, levelOfControl: "controllable_by_this_extension" } });
    const hooks1 = mkCtxG(env1);
    const settingsG = JSON.parse(JSON.stringify(hooks1.DEFAULT_SETTINGS));
    settingsG.tunnel.mode = "system";
    const exit1 = await hooks1.probeExitEndpoints();
    ok(exit1 && exit1.countryCode === "RU", "setup: exit measured (RU)");
    const persisted = env1.sessionStore["asg-last-exit"];
    ok(persisted && persisted.exit && persisted.exit.countryCode === "RU" && typeof persisted.at === "number",
      "the measured exit is persisted to session storage");
    // (ii) A FRESH worker persona (new vm context, same storage) re-hydrates
    //      the persisted exit instead of starting with an empty cache.
    //      Hydration happens at the top of applyAllInner/probeCycle (the
    //      cache consumers), exactly like Chrome - calling
    //      hooks.hydrateExitCache() here IS the worker wake.
    const hooks2 = mkCtxG(env1);
    await hooks2.hydrateExitCache();
    const recent = hooks2.recentExit(10 * 60 * 1000);
    ok(recent && recent.countryCode === "RU",
      "after a restart the exit cache re-hydrates from session storage");
    // (iii) The restart must not flap the tunnel to warm-up: the exit was
    //       measured on this same route moments ago (the persisted runtime
    //       carries exitRouteKey/failCount), so the cached-healthy fast path
    //       keeps it up without a network round trip.
    await hooks1.probeCycle();
    await new Promise((r) => setTimeout(r, 20));
    const rt1 = await hooks1.getRuntime();
    ok(rt1.tunnelState === "up", "setup: tunnel proven up on this route via probeCycle");
    const hooks2b = mkCtxG(env1);
    await hooks2b.applyAll(settingsG, "init");
    await new Promise((r) => setTimeout(r, 20));
    const rtG = await hooks2b.getRuntime();
    ok(rtG.tunnelState === "up",
      "after a restart the tunnel stays up off the re-hydrated cache (no warm-up flap)");
    // (iv) A stale persisted exit (older than the TTL) must NOT be
    //      re-hydrated as if fresh: recentExit still enforces freshness.
    env1.sessionStore["asg-last-exit"] = { exit: { ip: EXIT_IP, countryCode: "RU" }, at: Date.now() - 60 * 60 * 1000 };
    const hooks3 = mkCtxG(env1);
    await hooks3.hydrateExitCache();
    ok(hooks3.recentExit(5 * 60 * 1000) === null,
      "a stale persisted exit is not served as fresh after a restart");
  }

  // ---------------------------------------------------------------
  // PART H: steady-state probes ask two providers, not five (NN cycle 5).
  // ---------------------------------------------------------------
  // Chrome's steady-state probe cycle asks only the top two rich providers
  // (quick mode): two agreeing foreign answers confirm a healthy tunnel,
  // and anything else - disagreement, an Iranian answer, a blank - falls
  // through to the FULL endpoint set, so correctness is never traded for
  // traffic. Firefox always asked all five endpoints every cycle, paying
  // the full data cost (and tripping provider rate limits sooner) on the
  // boring healthy path. Also pin Chrome's ipapi error guard: a 200 with an
  // error body ({error:true}) must not be read as a (bogus) geo answer.
  {
    console.log("H. steady-state quick probe asks two providers (NN cycle 5)");
    const mkCtxH = (responder) => {
      const env = makeFirefox({ proxyValue: { value: { proxyType: "none" }, levelOfControl: "controllable_by_this_extension" } });
      const fetchStub = async (url) => responder(String(url));
      class AbortControllerShim { constructor() { this.signal = { aborted: false }; } abort() { this.signal.aborted = true; } }
      const c = {
        console, fetch: fetchStub, browser: env.browser, chrome: env.browser,
        setTimeout, clearTimeout, setInterval, clearInterval,
        AbortController: AbortControllerShim,
        URL, crypto: globalThis.crypto, TextDecoder, TextEncoder
      };
      c.globalThis = c; c.self = c;
      vm.createContext(c);
      vm.runInContext(fs.readFileSync(SRC, "utf8"), c, { filename: "background.js" });
      return { env, hooks: c.__hooks() };
    };
    const richFor = (ip, cc) => async (u) => {
      if (u.indexOf("ipapi.co") !== -1) return jsonResp({ ip, country_code: cc, country: cc === "IR" ? "Iran" : "Russia", country_name: cc === "IR" ? "Iran" : "Russia", city: "Moscow", latitude: 55.7558, longitude: 37.6173, timezone: "Europe/Moscow", org: "TestNet", isp: "TestNet" });
      if (u.indexOf("ipwho.is") !== -1) return jsonResp({ success: true, ip, country_code: cc, country: cc === "IR" ? "Iran" : "Russia", city: "Moscow", latitude: 55.7558, longitude: 37.6173, timezone: { id: "Europe/Moscow" }, connection: { isp: "TestNet", asn: 64500 } });
      if (u.indexOf("ipinfo.io") !== -1) return jsonResp({ ip, country: cc, city: "Moscow", loc: "55.7558,37.6173", org: "TestNet AS64500", timezone: "Europe/Moscow" });
      if (u.indexOf("ifconfig.me") !== -1) return jsonResp({ ip_addr: ip, country_code: cc, city: "Moscow", isp: "TestNet", latitude: 55.7558, longitude: 37.6173 });
      if (u.indexOf("api.ip.sb") !== -1) return jsonResp({ ip, country_code: cc, country: cc === "IR" ? "Iran" : "Russia", city: "Moscow", latitude: 55.7558, longitude: 37.6173, timezone: "Europe/Moscow", isp: "TestNet" });
      if (u.indexOf("api.country.is") !== -1) return jsonResp({ ip, country: cc });
      if (u.indexOf("ipify.org") !== -1) return jsonResp({ ip });
      return textResp("ip=" + ip + "\nloc=" + cc + "\n");
    };
    // (i) Proven tunnel: the steady-state cycle asks only the top two
    //     providers when they agree. Count endpoint hosts hit.
    {
      const hosts = [];
      const base = richFor(EXIT_IP, "RU");
      const { hooks } = mkCtxH(async (u) => { hosts.push(u); return base(u); });
      const settings = JSON.parse(JSON.stringify(hooks.DEFAULT_SETTINGS));
      settings.tunnel.mode = "system";
      settings.tunnel.failTolerance = 2;
      await hooks.applyAll(settings, "manual-apply");
      await new Promise((r) => setTimeout(r, 20));
      const rt1 = await hooks.getRuntime();
      ok(rt1.tunnelState === "up" && rt1.vpnDetected === true, "setup: system tunnel proven up");
      hosts.length = 0;
      await hooks.probeCycle();
      await new Promise((r) => setTimeout(r, 20));
      const topTwo = hosts.filter((u) => u.indexOf("ipapi.co") !== -1 || u.indexOf("ipwho.is") !== -1).length;
      const others = hosts.filter((u) => u.indexOf("ipinfo.io") !== -1 || u.indexOf("ifconfig.me") !== -1 || u.indexOf("ipify.org") !== -1).length;
      ok(topTwo === 2, "steady-state cycle asks the top two providers exactly once (got " + topTwo + ")");
      ok(others === 0, "steady-state cycle skips the remaining endpoints on agreement (got " + others + ")");
      const rt2 = await hooks.getRuntime();
      ok(rt2.tunnelState === "up", "tunnel stays up on the quick pass");
    }
    // (ii) Disagreement falls through to the FULL probe: when the top two
    //      disagree, the rest are asked too and the majority still wins.
    {
      const hosts = [];
      const responder = async (u) => {
        hosts.push(u);
        if (u.indexOf("ipapi.co") !== -1) return jsonResp({ ip: EXIT_IP, country_code: "RU", country: "Russia", country_name: "Russia", city: "Moscow", latitude: 55.7558, longitude: 37.6173, timezone: "Europe/Moscow", org: "TestNet", isp: "TestNet" });
        if (u.indexOf("ipwho.is") !== -1) return jsonResp({ success: true, ip: REAL_IP, country_code: "IR", country: "Iran", city: "Tehran", latitude: 35.6892, longitude: 51.3890, timezone: { id: "Asia/Tehran" }, connection: { isp: "Iran ISP", asn: 12345 } });
        if (u.indexOf("ipinfo.io") !== -1) return jsonResp({ ip: EXIT_IP, country: "RU", city: "Moscow", loc: "55.7558,37.6173", org: "TestNet AS64500", timezone: "Europe/Moscow" });
        if (u.indexOf("ifconfig.me") !== -1) return jsonResp({ ip_addr: EXIT_IP, country_code: "RU", city: "Moscow", isp: "TestNet", latitude: 55.7558, longitude: 37.6173 });
        if (u.indexOf("ipify.org") !== -1) return jsonResp({ ip: EXIT_IP });
        return textResp("ip=" + EXIT_IP + "\nloc=RU\n");
      };
      const { hooks } = mkCtxH(responder);
      const settings = JSON.parse(JSON.stringify(hooks.DEFAULT_SETTINGS));
      settings.tunnel.mode = "system";
      // Prove the tunnel first with agreeing answers.
      const good = richFor(EXIT_IP, "RU");
      await hooks.probeExitEndpoints();
      ok(hosts.length > 0, "setup: full probe ran");
      hosts.length = 0;
      const exit = await hooks.probeExitEndpoints(undefined, { quick: true });
      ok(exit && exit.countryCode === "RU", "a disagreement falls through and the majority country wins");
      ok(hosts.some((u) => u.indexOf("ipinfo.io") !== -1),
        "disagreement asks the remaining endpoints (full fallback)");
      void good;
    }
    // (iii) ipapi error body ({error:true} with HTTP 200) must not produce
    //       a bogus geo answer.
    {
      const { hooks } = mkCtxH(async (u) => {
        if (u.indexOf("ipapi.co") !== -1) return jsonResp({ error: true, reason: "RateLimited" });
        if (u.indexOf("ipwho.is") !== -1) return jsonResp({ success: true, ip: EXIT_IP, country_code: "RU", country: "Russia", city: "Moscow", latitude: 55.7558, longitude: 37.6173, timezone: { id: "Europe/Moscow" }, connection: { isp: "TestNet", asn: 64500 } });
        if (u.indexOf("ipinfo.io") !== -1) return jsonResp({ ip: EXIT_IP, country: "RU", city: "Moscow", loc: "55.7558,37.6173", org: "TestNet AS64500", timezone: "Europe/Moscow" });
        if (u.indexOf("ifconfig.me") !== -1) return jsonResp({ ip_addr: EXIT_IP, country_code: "RU", city: "Moscow", isp: "TestNet", latitude: 55.7558, longitude: 37.6173 });
        if (u.indexOf("ipify.org") !== -1) return jsonResp({ ip: EXIT_IP });
        return textResp("ip=" + EXIT_IP + "\nloc=RU\n");
      });
      const exit = await hooks.probeExitEndpoints();
      ok(exit && exit.countryCode === "RU",
        "an ipapi error body is ignored, the real providers still answer");
    }
  }

  // ---------------------------------------------------------------
  // PART I: the full provider set must be present (NN cycle 6).
  // ---------------------------------------------------------------
  // Chrome probes seven endpoints; Firefox only five. Missing are
  // api.ip.sb/geoip (the most reliable of the set - it does not rate-limit
  // or 403 the way ipinfo/ipapi do from datacenter/Tor exits, so Chrome
  // ranks it third) and api.country.is (address+country last resort).
  // When the classic providers are all throttled, Firefox had nobody left
  // to ask and reported a healthy tunnel as down/outage. Mirror Chrome's
  // endpoint list and order exactly.
  {
    console.log("I. full provider set present (api.ip.sb + api.country.is) (NN cycle 6)");
    const mkCtxI = (responder) => {
      const env = makeFirefox({ proxyValue: { value: { proxyType: "none" }, levelOfControl: "controllable_by_this_extension" } });
      const fetchStub = async (url) => responder(String(url));
      class AbortControllerShim { constructor() { this.signal = { aborted: false }; } abort() { this.signal.aborted = true; } }
      const c = {
        console, fetch: fetchStub, browser: env.browser, chrome: env.browser,
        setTimeout, clearTimeout, setInterval, clearInterval,
        AbortController: AbortControllerShim,
        URL, crypto: globalThis.crypto, TextDecoder, TextEncoder
      };
      c.globalThis = c; c.self = c;
      vm.createContext(c);
      vm.runInContext(fs.readFileSync(SRC, "utf8"), c, { filename: "background.js" });
      return c.__hooks();
    };
    const httpErr = () => ({ ok: false, status: 429, json: async () => ({}), text: async () => "Too Many Requests" });
    // (i) The classic four are throttled; api.ip.sb alone carries the
    //     verdict.
    {
      const hooks = mkCtxI(async (u) => {
        if (u.indexOf("api.ip.sb") !== -1) return jsonResp({ ip: EXIT_IP, country_code: "RU", country: "Russia", city: "Moscow", latitude: 55.7558, longitude: 37.6173, timezone: "Europe/Moscow", isp: "TestNet" });
        if (u.indexOf("ipify.org") !== -1) return jsonResp({ ip: EXIT_IP });
        return httpErr();
      });
      const exit = await hooks.probeExitEndpoints();
      ok(exit && exit.countryCode === "RU",
        "api.ip.sb carries the verdict when the classic providers are throttled");
    }
    // (ii) Only the address-only endpoint and api.country.is answer: the
    //      country must still resolve (last-resort path).
    {
      const hooks = mkCtxI(async (u) => {
        if (u.indexOf("api.country.is") !== -1) return jsonResp({ ip: EXIT_IP, country: "RU" });
        if (u.indexOf("ipify.org") !== -1) return jsonResp({ ip: EXIT_IP });
        return httpErr();
      });
      const exit = await hooks.probeExitEndpoints();
      ok(exit && exit.countryCode === "RU",
        "api.country.is resolves the country as a last resort");
    }
    // (iii) api.country.is answering IRANIAN must count toward the leak
    //       consensus (it is a respondent like any other).
    {
      const hooks = mkCtxI(async (u) => {
        if (u.indexOf("api.country.is") !== -1) return jsonResp({ ip: REAL_IP, country: "IR" });
        if (u.indexOf("ifconfig.me") !== -1) return jsonResp({ ip_addr: REAL_IP, country_code: "IR", city: "Tehran", isp: "Iran ISP", latitude: 35.6892, longitude: 51.3890 });
        if (u.indexOf("ipify.org") !== -1) return jsonResp({ ip: REAL_IP });
        return httpErr();
      });
      const exit = await hooks.probeExitEndpoints();
      ok(exit && exit.leak === true && exit.countryCode === "IR",
        "an Iranian answer from the last-resort provider counts toward the leak");
    }
  }

  // ---- Part J - exit IP family (NN cycle 7) -------------------------
  // An IPv6 exit must report ipFamily "IPv6" so the WebRTC SDP spoof builds
  // the right candidate family; the Chrome build derives it from the address
  // itself in coherentExit (ipFamilyOf). Firefox read the same field but
  // never set it, so every exit defaulted to "IPv4".
  {
    const mkCtxJ = (responder) => {
      const env = makeFirefox({ proxyValue: { value: { proxyType: "none" }, levelOfControl: "controllable_by_this_extension" } });
      const fetchStub = async (url) => responder(String(url));
      class AbortControllerShim { constructor() { this.signal = { aborted: false }; } abort() { this.signal.aborted = true; } }
      const c = {
        console, fetch: fetchStub, browser: env.browser, chrome: env.browser,
        setTimeout, clearTimeout, setInterval, clearInterval,
        AbortController: AbortControllerShim,
        URL, crypto: globalThis.crypto, TextDecoder, TextEncoder
      };
      c.globalThis = c; c.self = c;
      vm.createContext(c);
      vm.runInContext(fs.readFileSync(SRC, "utf8"), c, { filename: "background.js" });
      return c.__hooks();
    };
    const ipJ = (u) => {
      if (u.indexOf("ipapi.co") !== -1) return jsonResp({ ip: EXIT_IP6, country_code: "RU", country: "Russia", city: "Moscow", latitude: 55.7558, longitude: 37.6173, timezone: "Europe/Moscow", isp: "TestNet" });
      if (u.indexOf("ipwho.is") !== -1) return jsonResp({ ip: EXIT_IP6, country_code: "RU", country: "Russia", city: "Moscow", latitude: 55.7558, longitude: 37.6173, timezone: "Europe/Moscow", isp: "TestNet" });
      if (u.indexOf("api.ip.sb") !== -1) return jsonResp({ ip: EXIT_IP6, country_code: "RU", country: "Russia", city: "Moscow", latitude: 55.7558, longitude: 37.6173, timezone: "Europe/Moscow", isp: "TestNet", organization: "Test org" });
      return httpErr();
    };
    // (i) IPv6 exit through the normal coherent-exit path.
    {
      const hooks = mkCtxJ(ipJ);
      const exit = await hooks.probeExitEndpoints();
      ok(exit && exit.countryCode === "RU" && exit.ipFamily === "IPv6",
        "an IPv6 exit reports ipFamily IPv6");
    }
    // (ii) IPv4 exit keeps reporting IPv4 (the WebRTC default).
    {
      const hooks = mkCtxJ(async (u) => {
        if (u.indexOf("ipapi.co") !== -1) return jsonResp({ ip: EXIT_IP, country_code: "RU", country: "Russia", city: "Moscow", latitude: 55.7558, longitude: 37.6173, timezone: "Europe/Moscow", isp: "TestNet" });
        return httpErr();
      });
      const exit = await hooks.probeExitEndpoints();
      ok(exit && exit.countryCode === "RU" && exit.ipFamily === "IPv4",
        "an IPv4 exit reports ipFamily IPv4");
    }
    // (iii) IPv6 address surviving the address-only path (ipOnly): the family
    //        must follow the final address, not the pre-overwrite one.
    {
      const hooks = mkCtxJ(async (u) => {
        if (u.indexOf("ipify.org") !== -1) return jsonResp({ ip: EXIT_IP6 });
        if (u.indexOf("api.country.is") !== -1) return jsonResp({ ip: EXIT_IP6, country: "RU" });
        return httpErr();
      });
      const exit = await hooks.probeExitEndpoints();
      ok(exit && exit.countryCode === "RU" && exit.ipFamily === "IPv6",
        "an IPv6 address-only exit reports ipFamily IPv6");
    }
  }

  // ---- Part K - bogus country codes rejected (NN cycle 8) ----------
  // Providers behind Tor exits and anycast report pseudo-codes: "T1" for
  // Tor, "EU"/"A1"/"A2" for anycast, "XX"/"ZZ" for unknown. Chrome nulls
  // those in fetchExitEndpoint via isRealCountryCode, so a Tor exit can
  // never be "proven" as, say, country EU and taught to the profile.
  // Firefox accepted any two letters verbatim.
  {
    const mkCtxK = (responder) => {
      const env = makeFirefox({ proxyValue: { value: { proxyType: "none" }, levelOfControl: "controllable_by_this_extension" } });
      const fetchStub = async (url) => responder(String(url));
      class AbortControllerShim { constructor() { this.signal = { aborted: false }; } abort() { this.signal.aborted = true; } }
      const c = {
        console, fetch: fetchStub, browser: env.browser, chrome: env.browser,
        setTimeout, clearTimeout, setInterval, clearInterval,
        AbortController: AbortControllerShim,
        URL, crypto: globalThis.crypto, TextDecoder, TextEncoder
      };
      c.globalThis = c; c.self = c;
      vm.createContext(c);
      vm.runInContext(fs.readFileSync(SRC, "utf8"), c, { filename: "background.js" });
      return c.__hooks();
    };
    const httpErrK = () => ({ ok: false, status: 429, json: async () => ({}), text: async () => "Too Many Requests" });
    const allCc = (cc) => async (u) => {
      if (u.indexOf("ipapi.co") !== -1) return jsonResp({ ip: EXIT_IP, country_code: cc, country: "Nowhere", city: "Somewhere", latitude: 1.5, longitude: 2.5, timezone: "Europe/Moscow", org: "TestNet", isp: "TestNet" });
      if (u.indexOf("ipwho.is") !== -1) return jsonResp({ success: true, ip: EXIT_IP, country_code: cc, country: "Nowhere", city: "Somewhere", latitude: 1.5, longitude: 2.5, timezone: { id: "Europe/Moscow" }, connection: { isp: "TestNet", asn: 64500 } });
      if (u.indexOf("api.ip.sb") !== -1) return jsonResp({ ip: EXIT_IP, country_code: cc, country: "Nowhere", city: "Somewhere", latitude: 1.5, longitude: 2.5, timezone: "Europe/Moscow", isp: "TestNet", organization: "Test org" });
      if (u.indexOf("ipinfo.io") !== -1) return jsonResp({ ip: EXIT_IP, country: cc, city: "Somewhere", loc: "1.5,2.5", org: "TestNet AS64500", timezone: "Europe/Moscow" });
      if (u.indexOf("ifconfig.me") !== -1) return jsonResp({ ip_addr: EXIT_IP, country_code: cc, city: "Somewhere", isp: "TestNet", latitude: 1.5, longitude: 2.5 });
      if (u.indexOf("ipify.org") !== -1) return jsonResp({ ip: EXIT_IP });
      if (u.indexOf("api.country.is") !== -1) return jsonResp({ ip: EXIT_IP, country: cc });
      return httpErrK();
    };
    // (i) Every provider answers the Tor pseudo-code T1: no country may be
    //     adopted - the probe must come back country-less, exactly like an
    //     all-429 outage (the provider-outage guard then keeps a proven
    //     tunnel alive instead of sealing it).
    {
      const hooks = mkCtxK(allCc("T1"));
      const exit = await hooks.probeExitEndpoints();
      ok(exit === null || !exit.countryCode,
        "a Tor T1 answer from every provider adopts no country (got " + (exit && exit.countryCode) + ")");
    }
    // (ii) The anycast/unknown pseudo-codes are rejected too.
    for (const cc of ["EU", "A1", "A2", "XX", "ZZ"]) {
      const hooks = mkCtxK(allCc(cc));
      const exit = await hooks.probeExitEndpoints();
      ok(!exit || !exit.countryCode,
        "pseudo-code " + cc + " is never adopted as a country");
    }
    // (iii) Control: a REAL code beside the junk still wins - an anonymised
    //       respondent must not outvote or poison a genuine answer.
    {
      const base = allCc("T1");
      const hooks = mkCtxK(async (u) => {
        if (u.indexOf("api.ip.sb") !== -1) return jsonResp({ ip: EXIT_IP, country_code: "RU", country: "Russia", city: "Moscow", latitude: 55.7558, longitude: 37.6173, timezone: "Europe/Moscow", isp: "TestNet", organization: "Test org" });
        return base(u);
      });
      const exit = await hooks.probeExitEndpoints();
      ok(exit && exit.countryCode === "RU",
        "a real RU answer wins beside Tor junk");
    }
    // (iv) The address-only fallback re-lookup (lookupCountryForIp) rejects
    //      pseudo-codes as well: only ipify answers the initial probe, and
    //      every re-lookup provider reports EU.
    {
      const hooks = mkCtxK(async (u) => {
        if (u.indexOf("ipify.org") !== -1) return jsonResp({ ip: EXIT_IP });
        if (u.indexOf("ipwho.is/") !== -1 || u.indexOf("api.ip.sb/geoip/") !== -1 || u.indexOf("ipapi.co/") !== -1) {
          return jsonResp({ ip: EXIT_IP, country_code: "EU", country: "Europe", city: "Somewhere", latitude: 50.0, longitude: 10.0, timezone: "Europe/Berlin", org: "TestNet", isp: "TestNet", connection: { isp: "TestNet", asn: 64500 }, organization: "Test org" });
        }
        return httpErrK();
      });
      const exit = await hooks.probeExitEndpoints();
      ok(exit === null || !exit.countryCode,
        "the address re-lookup rejects pseudo-code EU too");
    }
  }

  // ---- Part L - local hosts exempt from the kill-switch block (NN cycle 9)
  // While the block is armed, loopback/RFC1918/link-local literals and plain
  // single-label hostnames must stay reachable: the PAC sends them DIRECT,
  // so the block disagreed with the route and a router admin page or LAN
  // service was sealed while the tunnel was down. Chrome covers this with
  // localAllowRules (priority above the block); Firefox had no such rules.
  {
    const env = makeFirefox({ proxyValue: { value: { proxyType: "none" }, levelOfControl: "controllable_by_this_extension" } });
    const fetchStub = async () => { throw new Error("down"); };
    class AbortControllerShim { constructor() { this.signal = { aborted: false }; } abort() { this.signal.aborted = true; } }
    const c = {
      console, fetch: fetchStub, browser: env.browser, chrome: env.browser,
      setTimeout, clearTimeout, setInterval, clearInterval,
      AbortController: AbortControllerShim,
      URL, crypto: globalThis.crypto, TextDecoder, TextEncoder
    };
    c.globalThis = c; c.self = c;
    vm.createContext(c);
    vm.runInContext(fs.readFileSync(SRC, "utf8"), c, { filename: "background.js" });
    const hooks = c.__hooks();
    const settings = JSON.parse(JSON.stringify(hooks.DEFAULT_SETTINGS));
    settings.proxy = { scheme: "socks5", host: "127.0.0.1", port: 10808 };
    settings.tunnel.mode = "proxy";
    settings.tunnel.failTolerance = 2;
    await hooks.applyAll(settings, "manual-apply");
    const rules = await env.browser.declarativeNetRequest.getDynamicRules();
    ok(rules.some((r) => r.id === hooks.DNR_BLOCK_ID),
      "setup: kill-switch block is armed (proxy down)");
    const block = rules.find((r) => r.id === hooks.DNR_BLOCK_ID);
    const blockPrio = block ? block.priority : 0;
    const allows = rules.filter((r) => r.action && r.action.type === "allow" && r.condition && r.condition.regexFilter && r.priority > blockPrio);
    ok(allows.length >= 3, "local allow rules outrank the block (got " + allows.length + ")");
    const regexes = allows.map((r) => r.condition.regexFilter);
    const hit = (u) => regexes.some((re) => { try { return new RegExp(re).test(u); } catch (e) { return false; } });
    ok(hit("http://192.168.1.1/admin"), "RFC1918 literal is allowed through the armed block");
    ok(hit("http://127.0.0.1:8080/"), "loopback literal is allowed through the armed block");
    ok(hit("http://[::1]:3000/"), "IPv6 loopback is allowed through the armed block");
    ok(hit("http://router/"), "single-label LAN hostname is allowed through the armed block");
    ok(!hit("http://example.com/"), "public hosts stay blocked (no allow matches)");
  }

  // ---- Part M - per-install GPU pick, not one herd string (NN cycle 10)
  // alignProfileToHost must salt the family GPU choice by the per-install id
  // (Chrome's FAMILY_GPU_POOL + saltHash32): every install reporting the SAME
  // GPU string for a family is a low-entropy cluster a correlator can group.
  // The pick must differ across installs and stay stable within one install
  // (canvas/audio noise and the GPU string must agree forever).
  {
    const mkCtxM = () => {
      const env = makeFirefox({ proxyValue: { value: { proxyType: "none" }, levelOfControl: "controllable_by_this_extension" } });
      const fetchStub = async () => { throw new Error("down"); };
      class AbortControllerShim { constructor() { this.signal = { aborted: false }; } abort() { this.signal.aborted = true; } }
      const c = {
        console, fetch: fetchStub, browser: env.browser, chrome: env.browser,
        setTimeout, clearTimeout, setInterval, clearInterval,
        AbortController: AbortControllerShim,
        URL, crypto: globalThis.crypto, TextDecoder, TextEncoder
      };
      c.globalThis = c; c.self = c;
      vm.createContext(c);
      vm.runInContext(fs.readFileSync(SRC, "utf8"), c, { filename: "background.js" });
      return c.__hooks();
    };
    const hooks = mkCtxM();
    const mkProfile = () => ({
      platformSpoof: true,
      webglSpoof: true,
      platform: "X",
      webglVendor: "V",
      webglRenderer: "R"
    });
    const sp = {};
    // Two different install ids from a pool with several members must be able
    // to land on different members (with the old single-string code they
    // always agree).
    let sawDiffer = false;
    let firstRenderer = null;
    for (let i = 0; i < 16 && !sawDiffer; i++) {
      const p = hooks.alignProfileToHost(mkProfile(), sp, "install-" + i);
      if (firstRenderer === null) firstRenderer = p.webglRenderer;
      else if (p.webglRenderer !== firstRenderer) sawDiffer = true;
    }
    ok(sawDiffer, "different install ids can pick different family GPUs");
    // Same install id -> same pick, every time (stable within an install).
    const a = hooks.alignProfileToHost(mkProfile(), sp, "install-fixed");
    const b = hooks.alignProfileToHost(mkProfile(), sp, "install-fixed");
    ok(a.webglRenderer === b.webglRenderer && a.platform === b.platform,
      "the same install id always picks the same GPU");
    // The picked GPU must belong to the host's family pool (a real machine
    // that actually reports it), never an invented string.
    const pool = hooks.FAMILY_GPU_POOL;
    let inPool = false;
    if (pool) {
      for (const famKey of Object.keys(pool)) {
        if (pool[famKey].some((g) => g.webglRenderer === a.webglRenderer)) inPool = true;
      }
    }
    ok(inPool, "the picked GPU is a real family-pool member");
  }

  console.log("\n" + (failures === 0 ? "ALL PASS" : failures + " FAILURE(S)") +
    " (" + checks + " checks)");
  process.exit(failures === 0 ? 0 : 1);
}

main().catch((e) => { console.error("harness error:", e); process.exit(2); });