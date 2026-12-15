// spoof-harness-test.js - loads spoof.js into a vm sandbox with DOM
// shims and asserts the anti-leak invariants against ground truth:
// timezone/locale/geolocation/WebRTC/canvas patches + stand-down
// latch semantics.
"use strict";

const fs = require("fs");
const path = require("path");
const vm = require("vm");

const SRC = path.join(__dirname, "..", "spoof.js");

let failures = 0;
let checks = 0;
function ok(cond, label) {
  checks++;
  if (cond) console.log("  ok  " + label);
  else { failures++; console.log("  FAIL " + label); }
}

const SDP_WITH_LEAKS = [
  "v=0",
  "a=candidate:1 1 UDP 2130706431 192.168.1.5 5000 typ host generation 0",
  "a=candidate:2 1 UDP 1677729535 198.51.100.7 5001 typ srflx raddr 0.0.0.0 rport 0",
  "a=candidate:3 1 TCP 1686052863 198.51.100.7 5002 typ relay",
  "a=candidate:4 1 UDP 2130706431 9c63a1f3-aaaa.local 5003 typ host",
  "m=audio 9 UDP/TLS/RTP/SAVPP 111"
].join("\r\n");

function makeWorld(opts) {
  opts = opts || {};
  const listeners = {};
  const windowListeners = {};
  const document = {
    addEventListener(type, fn) {
      if (!listeners[type]) listeners[type] = [];
      listeners[type].push(fn);
    },
    dispatchEvent: function() { return true; }
  };
  const window = {
    addEventListener(type, fn) {
      if (!windowListeners[type]) windowListeners[type] = [];
      windowListeners[type].push(fn);
    },
    removeEventListener(type, fn) {
      const a = windowListeners[type] || [];
      const i = a.indexOf(fn);
      if (i >= 0) a.splice(i, 1);
    },
    dispatchEvent: function() { return true; },
    fetch: async () => ({ ok: true, json: async () => ({}), headers: new Map() })
  };

  // In Chrome the navigator attributes live on Navigator.prototype, not as own
  // properties of the navigator object. spoof.js refuses to patch a property
  // that does not already exist (def()), so an instance-owned shim silently
  // disabled every navigator patch. Model the real layout.
  function Navigator() {}
  const NAV_FACTS = {
    userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    appVersion: "5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    platform: "Win32",
    hardwareConcurrency: 8,
    deviceMemory: 8,
    maxTouchPoints: 0,
    language: "en-US",
    languages: ["en-US", "en"]
  };
  for (const k of Object.keys(NAV_FACTS)) {
    Object.defineProperty(Navigator.prototype, k, {
      configurable: true,
      enumerable: true,
      get() { return NAV_FACTS[k]; }
    });
  }
  const navigator = Object.create(Navigator.prototype);

  // Geolocation is a native interface with its own prototype; spoof.js patches
  // Geolocation.prototype, so an inline object literal was never patched.
  function Geolocation() {}
  Geolocation.prototype.getCurrentPosition = function () {};
  Geolocation.prototype.watchPosition = function () { return 0; };
  Geolocation.prototype.clearWatch = function () {};
  navigator.geolocation = Object.create(Geolocation.prototype);

  // Screen / ScreenOrientation (spoof.js patches Screen.prototype, never the
  // `screen` instance).
  function Screen() {}
  for (const [k, v] of Object.entries({ width: 1920, height: 1080, availWidth: 1920, availHeight: 1040, availTop: 25, availLeft: 0, colorDepth: 24, pixelDepth: 24 })) {
    Object.defineProperty(Screen.prototype, k, { configurable: true, enumerable: true, get() { return v; } });
  }
  function ScreenOrientation() {}
  Object.defineProperty(ScreenOrientation.prototype, "type", { configurable: true, enumerable: true, get() { return "landscape-primary"; } });
  Object.defineProperty(ScreenOrientation.prototype, "angle", { configurable: true, enumerable: true, get() { return 0; } });

  navigator.vendor = "Google Inc.";
  navigator.productSub = "20030107";
  navigator.appName = "Netscape";
  navigator.appCodeName = "Mozilla";
  navigator.oscpu = "Windows NT 10.0; Win64; x64";
  navigator.plugins = { length: 0, item: () => null, namedItem: () => null, refresh: () => {}, [Symbol.iterator]: function* () {} };
  navigator.mimeTypes = { length: 0, item: () => null, namedItem: () => null };
  navigator.getBattery = async () => ({ charging: true, chargingTime: 0, dischargingTime: Infinity, level: 1 });
  navigator.connection = { effectiveType: "4g", rtt: 50, downlink: 10, saveData: false };
  navigator.permissions = { query: async (d) => ({ state: "granted" }) };
  navigator.mediaDevices = { enumerateDevices: async () => [] };
  navigator.storage = { estimate: async () => ({ quota: 1000000000, usage: 50000000 }) };
  navigator.share = async () => {};
  navigator.userAgentData = {
    brands: [{ brand: "Chromium", version: "120" }],
    mobile: false,
    platform: "Windows",
    getHighEntropyValues: async (hints) => ({ platform: "Windows", platformVersion: "10.0", architecture: "x86", bitness: "64", mobile: false, model: "", brands: [{ brand: "Chromium", version: "120" }] })
  };
  navigator.getLanguages = () => Promise.resolve(["en-US", "en"]);

  // DOM shims required by spoof.js
  const ctxBridge = {
    console, document, navigator, Navigator,
    Geolocation, Screen, ScreenOrientation,
    setTimeout, clearTimeout, setInterval, clearInterval,
    window, CustomEvent: function(type, opts) { this.type = type; this.detail = opts?.detail; },
    Headers: function(init) {
      const h = new Map();
      if (init) {
        for (const [k, v] of Object.entries(init)) h.set(k.toLowerCase(), v);
      }
      this.has = (k) => h.has(k.toLowerCase());
      this.set = (k, v) => h.set(k.toLowerCase(), v);
      this.get = (k) => h.get(k.toLowerCase());
      this.forEach = (fn) => h.forEach((v, k) => fn(v, k, this));
      this.append = (k, v) => { const existing = h.get(k.toLowerCase()); h.set(k.toLowerCase(), existing ? existing + ", " + v : v); };
      this.delete = (k) => h.delete(k.toLowerCase());
      this.keys = () => h.keys();
      this.values = () => h.values();
      this.entries = () => h.entries();
    }
  };

  // XMLHttpRequest shim
  function XMLHttpRequest() {
    this._headers = new Map();
    this._method = "";
    this._url = "";
    this._async = true;
    this._asgLangSet = false;
    this.readyState = 0;
    this.response = null;
    this.responseText = "";
    this.status = 0;
    this.statusText = "";
    this.onreadystatechange = null;
    this.onload = null;
    this.onerror = null;
    this.ontimeout = null;
  }
  XMLHttpRequest.prototype.open = function(method, url, async) {
    this._method = method;
    this._url = url;
    this._async = async !== false;
    this._asgLangSet = false;
    this.readyState = 1;
    if (this.onreadystatechange) this.onreadystatechange();
  };
  XMLHttpRequest.prototype.setRequestHeader = function(name, value) {
    this._headers.set(name.toLowerCase(), value);
    if (name.toLowerCase() === "accept-language") this._asgLangSet = true;
  };
  XMLHttpRequest.prototype.send = function(body) {
    this.readyState = 4;
    this.status = 200;
    this.responseText = "";
    this.response = "";
    if (this.onreadystatechange) this.onreadystatechange();
    if (this.onload) this.onload({ target: this });
  };
  XMLHttpRequest.prototype.getResponseHeader = function(name) {
    return this._headers.get(name.toLowerCase()) || null;
  };
  XMLHttpRequest.prototype.getAllResponseHeaders = function() {
    const out = [];
    this._headers.forEach((v, k) => out.push(k + ": " + v));
    return out.join("\r\n");
  };
  ctxBridge.XMLHttpRequest = XMLHttpRequest;

  function dispatch(type, detail) {
    // Dispatch to document listeners
    (listeners[type] || []).forEach((fn) => fn({ type: type, detail: detail }));
    // Deliver the config through the real one-shot slot, exactly as
    // background.js does (background.js:1588-1589). The old harness called
    // window.installSpoofs, a function spoof.js no longer exposes.
    if (type === "asg-cfg") {
      const slot = Symbol.for("__asgBootstrap");
      const d = Object.getOwnPropertyDescriptor(window, slot);
      if (d && typeof d.set === "function") window[slot] = detail;
    }
  }

  // screen object (instance of Screen.prototype, as in Chrome)
  const screenObj = Object.create(Screen.prototype);
  ctxBridge.screen = screenObj;

  // WebGL shims
  function GL() {}
  GL.prototype.getParameter = function (p) { return "native-" + p; };
  GL.prototype.getExtension = function (name) {
    // desktop Chrome exposes WEBGL_debug_renderer_info; spoof.js only answers
    // UNMASKED_* when that extension exists.
    return name === "WEBGL_debug_renderer_info" ? { UNMASKED_VENDOR_WEBGL: 0x9245, UNMASKED_RENDERER_WEBGL: 0x9246 } : null;
  };
  GL.prototype.getSupportedExtensions = function () { return ["WEBGL_debug_renderer_info"]; };
  ctxBridge.WebGLRenderingContext = GL;
  ctxBridge.WebGL2RenderingContext = GL;

  // AudioContext shims
  function AudioContext() { this.state = "running"; this.sampleRate = 44100; this.destination = {}; this.createOscillator = () => ({ connect: () => {}, start: () => {}, stop: () => {} }); this.createGain = () => ({ connect: () => {} }); this.createAnalyser = () => ({ connect: () => {}, getFloatFrequencyData: () => {} }); this.close = () => Promise.resolve(); }
  AudioContext.prototype.resume = async () => {};
  AudioContext.prototype.suspend = async () => {};
  AudioContext.prototype.close = async () => {};
  ctxBridge.AudioContext = AudioContext;
  ctxBridge.webkitAudioContext = AudioContext;

  function OfflineAudioContext() { this.length = 44100; this.sampleRate = 44100; this.startRendering = async () => ({ length: 44100, sampleRate: 44100, getChannelData: () => new Float32Array(44100) }); }
  ctxBridge.OfflineAudioContext = OfflineAudioContext;
  ctxBridge.webkitOfflineAudioContext = OfflineAudioContext;

  // document.fonts
  document.fonts = {
    check: () => true,
    load: () => Promise.resolve([]),
    ready: Promise.resolve(),
    add: () => {}
  };

  // performance
  const perfNow = () => Date.now();
  perfNow.now = perfNow;
  ctxBridge.performance = { now: perfNow, timing: {}, navigation: {} };

  // featurePolicy
  document.featurePolicy = { allowsFeature: () => true };

  // Always provide HTMLCanvasElement shim (spoof.js references it unconditionally when canvasNoise is true)
  const source = new Uint8ClampedArray(4000);
  for (let i = 0; i < source.length; i++) source[i] = i % 251;
  function Ctx2D() {}
  Ctx2D.prototype.getImageData = function () { return { data: source.slice() }; };
  Ctx2D.prototype.putImageData = function () {};
  const ctx2dInstance = new Ctx2D();
  ctxBridge.CanvasRenderingContext2D = Ctx2D;
  ctxBridge.HTMLCanvasElement = function () {};
  ctxBridge.HTMLCanvasElement.prototype.getContext = function () { return ctx2dInstance; };
  ctxBridge.HTMLCanvasElement.prototype.toDataURL = function () { return "data:"; };
  ctxBridge.HTMLCanvasElement.prototype.toBlob = function (cb) { cb(null); };
  ctxBridge.__sourcePixels = source;

  // Element prototype shims (for clientRectsNoise)
  function Element() {}
  const rectProto = {
    x: 10, y: 20, width: 100, height: 50,
    top: 20, left: 10, bottom: 70, right: 110,
    toJSON: function() { return { x: this.x, y: this.y, width: this.width, height: this.height }; }
  };
  Element.prototype.getBoundingClientRect = function () { return { ...rectProto }; };
  Element.prototype.getClientRects = function () { return [{ ...rectProto }]; };
  ctxBridge.Element = Element;

  // RTCPeerConnection shim
  function FakePC() { this._oic = null; this._listeners = {}; this._d = null; this._pendingDesc = null; this._currentLocalDesc = null; }
  Object.defineProperty(FakePC.prototype, "onicecandidate", {
    configurable: true,
    get() { return this._oic; },
    set(fn) { this._oic = fn; }
  });
  FakePC.prototype.addEventListener = function (type, fn) {
    if (!this._listeners[type]) this._listeners[type] = [];
    this._listeners[type].push(fn);
  };
  FakePC.prototype.removeEventListener = function (type, fn) {
    const a = this._listeners[type] || [];
    const i = a.indexOf(fn);
    if (i >= 0) a.splice(i, 1);
  };
  FakePC.prototype._fire = function (type, ev) {
    (this._listeners[type] || []).slice().forEach((fn) => fn(ev));
    if (type === "icecandidate" && typeof this._oic === "function") this._oic(ev);
  };
  FakePC.prototype.createOffer = function () {
    return Promise.resolve({ type: "offer", sdp: SDP_WITH_LEAKS });
  };
  FakePC.prototype.createAnswer = function () {
    return Promise.resolve({ type: "answer", sdp: SDP_WITH_LEAKS });
  };
  FakePC.prototype.setLocalDescription = function (d) {
    this._pendingDesc = d;
    // Simulate real WebRTC: after setLocalDescription succeeds, pending becomes current
    this._currentLocalDesc = d;
    return Promise.resolve();
  };
  Object.defineProperty(FakePC.prototype, "localDescription", {
    configurable: true,
    get() { return this._currentLocalDesc || this._d || null; }
  });
  Object.defineProperty(FakePC.prototype, "pendingLocalDescription", {
    configurable: true,
    get() { return this._pendingDesc || null; }
  });
  Object.defineProperty(FakePC.prototype, "currentLocalDescription", {
    configurable: true,
    get() { return this._currentLocalDesc || null; }
  });
  FakePC.prototype.getStats = function () {
    // Shaped like a real RTCStatsReport: a getStats local-candidate carries a
    // bare address, not an SDP line.
    return Promise.resolve(new Map([
      ["c1", { type: "local-candidate", candidateType: "host", address: "192.168.1.5", ip: "192.168.1.5", port: 5000, protocol: "udp" }],
      ["c2", { type: "local-candidate", candidateType: "srflx", address: "203.0.113.7", ip: "203.0.113.7", port: 5001, protocol: "udp" }],
      ["c3", { type: "local-candidate", candidateType: "host", address: "9c63a1f3-aaaa.local", port: 5002, protocol: "udp" }],
      ["r1", { type: "local-candidate", candidateType: "relay", address: "203.0.113.9", ip: "203.0.113.9", port: 5003, protocol: "udp" }]
    ]));
  };
  ctxBridge.FakePC = FakePC;
  if (opts.webrtc) {
    ctxBridge.window.RTCPeerConnection = FakePC;
    ctxBridge.RTCPeerConnection = FakePC;
  }

  ctxBridge.CustomEvent = function(type, opts) { this.type = type; this.detail = opts?.detail; };
  ctxBridge.__dispatch = dispatch;
  ctxBridge.Navigator = Navigator;
  vm.createContext(ctxBridge);
  vm.runInContext(fs.readFileSync(SRC, "utf8"), ctxBridge, { filename: "spoof.js" });
  // context builtins are not own props of the sandbox object - expose them
  vm.runInContext("globalThis.__api = { Date: Date, Intl: Intl, Number: Number, BigInt: (typeof BigInt !== 'undefined' ? BigInt : null) };", ctxBridge);
  ctxBridge.__api = vm.runInContext("globalThis.__api", ctxBridge);
  return ctxBridge;
}

async function main() {
  const EXIT_CFG = {
    disabled: false,
    timezone: "Europe/Moscow",
    language: "ru-RU",
    languages: ["ru-RU", "ru", "en"],
    geoMode: "proxy",
    geoLat: 55.7558,
    geoLng: 37.6173,
    canvasNoise: false,
    webglSpoof: false,
    audioNoise: false,
    webrtcMask: false
  };

  // ---- 1. stand-down first, then a real config must still apply ----
  console.log("latch semantics");
  {
    const w = makeWorld();
    w.__dispatch("asg-cfg", { disabled: true });
    const nativeOffset = new w.__api.Date(Date.UTC(2026, 0, 15, 12)).getTimezoneOffset();
    w.__dispatch("asg-cfg", Object.assign({}, EXIT_CFG));
    const spoofedOffset = new w.__api.Date(Date.UTC(2026, 0, 15, 12)).getTimezoneOffset();
    ok(spoofedOffset === -180, "a stand-down does not latch: valid cfg applies (offset " + spoofedOffset + ")");
    ok(nativeOffset !== undefined, "native baseline readable");
    const w2 = makeWorld();
    w2.__dispatch("asg-cfg", { disabled: true });
    const off = new w2.__api.Date(Date.UTC(2026, 0, 15, 12)).getTimezoneOffset();
    const real = new Date(Date.UTC(2026, 0, 15, 12)).getTimezoneOffset();
    ok(off === real, "disabled cfg stays native (no patch)");
  }

  // ---- 2. full locale/timezone/geolocation stack ----
  console.log("timezone + locale + geo");
  const w = makeWorld();
  w.__dispatch("asg-cfg", Object.assign({}, EXIT_CFG));
  const winter = new w.__api.Date(Date.UTC(2026, 0, 15, 12));
  ok(winter.getTimezoneOffset() === -180, "getTimezoneOffset = Moscow (UTC+3 -> -180)");
  const summer = new w.__api.Date(Date.UTC(2026, 6, 15, 12));
  ok(summer.getTimezoneOffset() === -180, "Moscow has no DST (summer also -180)");
  ok(w.__api.Intl.DateTimeFormat().resolvedOptions().timeZone === "Europe/Moscow",
    "default DateTimeFormat zone = Europe/Moscow");
  ok(w.__api.Intl.NumberFormat().resolvedOptions().locale === "ru-RU",
    "default NumberFormat locale = ru-RU");
  ok(w.__api.Intl.DateTimeFormat().resolvedOptions().locale.indexOf("ru") === 0,
    "default DateTimeFormat locale starts with ru");
  ok(w.navigator.language === "ru-RU", "navigator.language = ru-RU");
  ok(w.navigator.languages[0] === "ru-RU", "navigator.languages[0] = ru-RU");
  // getCanonicalLocales is deliberately left native (spoof.js:542-544): with
  // no argument it returns [], and it never reveals a default locale, so a
  // wrapper only added a difference with no upside. The old assertion demanded
  // that removed wrapper.
  const canon = w.__api.Intl.getCanonicalLocales();
  ok(Array.isArray(canon) && canon.length === 0,
    "getCanonicalLocales() no-args stays native ([] - no default-locale leak)");
  const cal = w.__api.Intl.NumberFormat().resolvedOptions().calendar;
  ok(!cal || !/persian|islamic/i.test(cal), "calendar is not persian/islamic (" + cal + ")");

  const dstr = winter.toString();
  ok(/GMT\+0300/.test(dstr), "Date.toString shows GMT+0300 (got: " + dstr + ")");
  ok(!/Iran/i.test(dstr), "Date.toString has no Iran marker");
  ok(!/\+0330/.test(dstr), "Date.toString has no +0330 offset");
  ok(/Moscow/i.test(dstr), "Date.toString shows the spoofed zone name");

  // Date() called as a function does not go through Date.prototype.toString in
  // V8, so it used to leak the real OS zone. Read the global live: the proxy is
  // installed when the config is applied, after makeWorld returned.
  const liveDate = vm.runInContext("Date", w);
  const callStr = liveDate();
  ok(/GMT\+0300/.test(callStr) && !/\+0330/.test(callStr) && /Moscow/.test(callStr),
    "Date() as a function reports the spoofed zone (" + callStr + ")");
  ok(liveDate.prototype.constructor === liveDate,
    "Date.prototype.constructor still points at the visible Date");

  const loc = w.__api.Date.prototype.toLocaleString.call(winter, "en-US", { timeZone: "Europe/Moscow" });
  ok(loc.indexOf("3:00:00 PM") !== -1, "toLocaleString renders spoofed wall time (" + loc + ")");

  // explicit site-specified timeZone must still be honored
  const explicit = new w.__api.Intl.DateTimeFormat("en-US", { timeZone: "Asia/Tokyo" });
  ok(explicit.resolvedOptions().timeZone === "Asia/Tokyo",
    "site-specified timeZone is NOT clobbered");

  // geolocation -> exit coordinates
  await new Promise((r) => setTimeout(r, 80));
  let got = null;
  w.navigator.geolocation.getCurrentPosition(
    (p) => { got = p; },
    (e) => { got = { err: e }; }
  );
  await new Promise((r) => setTimeout(r, 400));
  ok(got && got.coords && Math.abs(got.coords.latitude - 55.7558) < 0.01,
    "geolocation reports exit latitude");
  ok(got && got.coords && Math.abs(got.coords.longitude - 37.6173) < 0.01,
    "geolocation reports exit longitude");
  ok(got && got.coords && typeof got.coords.accuracy === "number",
    "geolocation includes accuracy");

  // ---- 3. invalid timezone must not crash; language still applies ----
  console.log("invalid tz robustness");
  {
    const w3 = makeWorld();
    w3.__dispatch("asg-cfg", Object.assign({}, EXIT_CFG, { timezone: "Fake/Zone" }));
    ok(w3.navigator.language === "ru-RU", "invalid tz: no crash, language applied");
    const off = new w3.__api.Date(Date.UTC(2026, 0, 15, 12)).getTimezoneOffset();
    const real = new Date(Date.UTC(2026, 0, 15, 12)).getTimezoneOffset();
    ok(off === real, "invalid tz: offset left native (not corrupted)");
  }

  // ---- 4. block-mode geolocation ----
  console.log("geolocation block mode");
  {
    const w4 = makeWorld();
    w4.__dispatch("asg-cfg", Object.assign({}, EXIT_CFG, { geoMode: "block" }));
    let denied = null;
    w4.navigator.geolocation.getCurrentPosition(null, (e) => { denied = e; });
    await new Promise((r) => setTimeout(r, 400));
    ok(denied && denied.code === 1, "block mode denies with PERMISSION_DENIED");
  }

  // ---- 5. WebRTC candidate masking ----
  console.log("webrtc mask");
  {
    const w5 = makeWorld({ webrtc: true });
    w5.__dispatch("asg-cfg", Object.assign({}, EXIT_CFG, { webrtcMask: true }));
    const pc = new w5.FakePC();
    const offer = await pc.createOffer();
    ok(offer.sdp.indexOf("typ srflx") === -1, "createOffer strips srflx (real public IP)");
    ok(offer.sdp.indexOf("192.168.1.5") === -1, "createOffer strips raw-IP host candidate");
    ok(offer.sdp.indexOf("typ relay") !== -1, "createOffer keeps relay candidates");
    ok(offer.sdp.indexOf("9c63a1f3-aaaa.local") !== -1, "createOffer keeps mDNS host candidate");
    await pc.setLocalDescription(offer);
    ok(pc.localDescription && pc.localDescription.sdp.indexOf("typ srflx") === -1,
      "localDescription getter returns filtered SDP");

    const seen = [];
    pc.onicecandidate = (ev) => seen.push(ev.candidate);
    pc._fire("icecandidate", { candidate: { candidate: "candidate:2 1 UDP 1 198.51.100.7 1 typ srflx" } });
    ok(seen.length === 0, "onicecandidate: srflx swallowed");
    pc._fire("icecandidate", { candidate: { candidate: "candidate:4 1 UDP 1 9c63a1f3-aaaa.local 2 typ host" } });
    ok(seen.length === 1, "onicecandidate: mDNS host passes");
    pc._fire("icecandidate", { candidate: { candidate: "candidate:3 1 TCP 1 198.51.100.7 3 typ relay" } });
    ok(seen.length === 2, "onicecandidate: relay passes");
    pc._fire("icecandidate", { candidate: null });
    ok(seen.length === 3, "onicecandidate: end-of-gathering (null) passes");

    const seen2 = [];
    const fn = (ev) => seen2.push(ev.candidate);
    pc.addEventListener("icecandidate", fn);
    pc._fire("icecandidate", { candidate: { candidate: "candidate:2 1 UDP 1 198.51.100.7 1 typ srflx" } });
    ok(seen2.length === 0, "addEventListener: srflx swallowed");
    pc._fire("icecandidate", { candidate: { candidate: "candidate:1 1 UDP 1 192.168.1.5 1 typ host" } });
    ok(seen2.length === 0, "addEventListener: raw-IP host swallowed");
    pc.removeEventListener("icecandidate", fn);
    pc._fire("icecandidate", { candidate: { candidate: "candidate:3 1 TCP 1 198.51.100.7 3 typ relay" } });
    ok(seen2.length === 0, "removeEventListener unregisters the wrapped listener");
  }

  // ---- 5b. WebRTC exit-node spoofing (v2) ----
  console.log("webrtc exit-node spoof");
  {
    const w5b = makeWorld({ webrtc: true });
    w5b.__dispatch("asg-cfg", Object.assign({}, EXIT_CFG, {
      webrtcMask: true,
      webrtcSpoofExit: true,
      exitIp: "185.220.101.42",
      exitCountry: "DE",
      exitIpFamily: "IPv4"
    }));
    const pc2 = new w5b.FakePC();
    const offer2 = await pc2.createOffer();
    // Should replace leaking candidates with fabricated exit-node candidates
    // The fabricated candidates keep "typ srflx" / "typ host" types but with exit IP
    ok(offer2.sdp.indexOf("185.220.101.42") !== -1, "createOffer contains fabricated exit-node IP");
    ok(offer2.sdp.indexOf("typ relay") !== -1, "createOffer keeps relay candidates");
    ok(offer2.sdp.indexOf("9c63a1f3-aaaa.local") !== -1, "createOffer keeps mDNS host candidate");
    // Should NOT contain the ORIGINAL leaking candidates (but relay candidates keep their IPs)
    ok(offer2.sdp.indexOf("192.168.1.5") === -1, "createOffer strips original raw-IP host candidate");
    // Check that the original srflx line is replaced (not present with srflx type and original IP)
    const origSrflxLine = offer2.sdp.split('\r\n').find(l => l.includes('198.51.100.7') && l.includes('typ srflx'));
    ok(!origSrflxLine, "createOffer strips original srflx candidate line");
    // Should contain fabricated candidates with typ srflx/host and exit IP
    ok(offer2.sdp.match(/a=candidate:.* 185\.220\.101\.42 /) !== null, "fabricated candidate with exit IP present");
    await pc2.setLocalDescription(offer2);
    ok(pc2.localDescription && pc2.localDescription.sdp.indexOf("185.220.101.42") !== -1,
      "localDescription getter returns SDP with exit-node IP");

    // getStats should redact local candidate entries
    const stats = await pc2.getStats();
    ok(stats instanceof Map, "getStats returns Map");
    ok(stats.get("c1").address === "185.220.101.42", "getStats host candidate redacted to exit IP");
    ok(stats.get("c2").address === "185.220.101.42", "getStats srflx candidate redacted to exit IP");
    ok(stats.get("c3").address === "9c63a1f3-aaaa.local", "getStats mDNS candidate kept");
    ok(stats.get("r1").address === "203.0.113.9", "getStats relay candidate kept");
  }

  // ---- 6. canvas noise ----
  console.log("canvas noise");
  {
    const w6 = makeWorld({ canvas: true });
    w6.__dispatch("asg-cfg", Object.assign({}, EXIT_CFG, { canvasNoise: true }));
    const canvas = new w6.HTMLCanvasElement();
    canvas.width = 4; canvas.height = 2;
    const out = w6.CanvasRenderingContext2D.prototype.getImageData.call(
      { getImageData: null }, 0, 0, 4, 2);
    let diff = 0;
    for (let i = 0; i < out.data.length; i++) {
      if (out.data[i] !== w6.__sourcePixels[i]) diff++;
    }
    ok(diff > 0, "getImageData returns noise-perturbed pixels (diff=" + diff + ")");
    ok(diff < out.data.length / 2, "noise stays subtle (diff=" + diff + "/" + out.data.length + ")");

    // Stability: the fingerprint must be IDENTICAL across page loads for
    // the same profile (seeding from Math.random() made it change every
    // load - a textbook bot signal). A fresh world with the same cfg must
    // produce the same perturbed bytes.
    const w6b = makeWorld({ canvas: true });
    w6b.__dispatch("asg-cfg", Object.assign({}, EXIT_CFG, { canvasNoise: true }));
    const out2 = w6b.CanvasRenderingContext2D.prototype.getImageData.call(
      { getImageData: null }, 0, 0, 4, 2);
    let same = out2.data.length === out.data.length;
    for (let i = 0; same && i < out.data.length; i++) {
      if (out2.data[i] !== out.data[i]) same = false;
    }
    ok(same, "canvas noise is STABLE across loads for the same profile");

    // ...but it must FOLLOW the profile: a different exit geo has to produce a
    // different perturbation, otherwise every user shares one canvas hash.
    const w6c = makeWorld({ canvas: true });
    w6c.__dispatch("asg-cfg", Object.assign({}, EXIT_CFG, {
      canvasNoise: true, geoLat: 51.5074, geoLng: -0.1278
    }));
    const out3 = w6c.CanvasRenderingContext2D.prototype.getImageData.call(
      { getImageData: null }, 0, 0, 4, 2);
    let profileDiffers = false;
    for (let i = 0; i < out.data.length; i++) {
      if (out3.data[i] !== out.data[i]) { profileDiffers = true; break; }
    }
    ok(profileDiffers, "canvas noise follows the profile (differs for a different geo)");
  }

  // ---- 7. WebGL prototype patch ----
  console.log("webgl");
  {
    const w7 = makeWorld({ webgl: true });
    w7.__dispatch("asg-cfg", Object.assign({}, EXIT_CFG, {
      webglSpoof: true,
      webglVendor: "Google Inc. (Intel)",
      webglRenderer: "ANGLE (Test Renderer)"
    }));
    const gl = new w7.WebGLRenderingContext();
    ok(gl.getParameter(0x9245) === "Google Inc. (Intel)", "UNMASKED_VENDOR spoofed on prototype");
    ok(gl.getParameter(0x9246) === "ANGLE (Test Renderer)", "UNMASKED_RENDERER spoofed on prototype");
    ok(gl.getParameter(12345) === "native-12345", "other WebGL params pass through");
  }

  // ---- 7a. a configured screenOrientation must not abort later blocks ----
  console.log("screenOrientation + later blocks");
  {
    const w9 = makeWorld();
    w9.__dispatch("asg-cfg", Object.assign({}, EXIT_CFG, {
      screenOrientation: "portrait-primary",
      screenResolutionSpoof: true, screenWidth: 1600, screenHeight: 900,
      hardwareConcurrencySpoof: true, hardwareConcurrency: 12,
      deviceMemorySpoof: true, deviceMemory: 4
    }));
    ok(w9.screen.width === 1600, "screen.width spoofed with screenOrientation set");
    ok(w9.navigator.hardwareConcurrency === 12,
      "later blocks still run when screenOrientation is set (hardwareConcurrency)");
    ok(w9.navigator.deviceMemory === 4, "deviceMemory block also still runs");
  }

  // ---- 7b. WebRTC patch points must answer [native code] ----
  console.log("webrtc anti-detectability");
  {
    const wr = makeWorld({ webrtc: true });
    wr.__dispatch("asg-cfg", Object.assign({}, EXIT_CFG, { webrtcMask: true }));
    const ts = vm.runInContext("Function.prototype.toString", wr);
    ok(ts.call(wr.RTCPeerConnection.prototype.addEventListener).includes("[native code]"),
      "patched RTCPeerConnection.prototype.addEventListener looks native");
    ok(ts.call(wr.RTCPeerConnection.prototype.removeEventListener).includes("[native code]"),
      "patched RTCPeerConnection.prototype.removeEventListener looks native");
    const oicDesc = Object.getOwnPropertyDescriptor(wr.RTCPeerConnection.prototype, "onicecandidate");
    ok(ts.call(oicDesc.get).includes("[native code]") && ts.call(oicDesc.set).includes("[native code]"),
      "patched onicecandidate accessor looks native");
  }

  // ---- 7c. platform family change keeps UA, navigator.platform AND the GPU in step ----
  console.log("platform consistency");
  {
    // The family is only rewritten when the GPU string moves with it - otherwise
    // a Windows UA would sit beside the host's real (Linux) renderer, the exact
    // OS/GPU contradiction a Cloudflare bot check reads.
    const wp = makeWorld();
    wp.__dispatch("asg-cfg", Object.assign({}, EXIT_CFG, {
      platformSpoof: true, platform: "MacIntel",
      webglSpoof: true, webglVendor: "Google Inc. (NVIDIA)",
      webglRenderer: "ANGLE (NVIDIA, NVIDIA GeForce GTX 1060 Direct3D11 vs_5_0 ps_5_0, D3D11)"
    }));
    ok(/Macintosh/.test(wp.navigator.userAgent), "UA rewritten toward the profile family (GPU spoofed)");
    ok(wp.navigator.platform === "MacIntel", "navigator.platform matches the rewritten UA");
  }

  // ---- 7d. WITHOUT GPU spoofing the OS family must stay native (no contradiction) ----
  {
    const wn = makeWorld();
    wn.__dispatch("asg-cfg", Object.assign({}, EXIT_CFG, {
      platformSpoof: true, platform: "MacIntel", webglSpoof: false
    }));
    ok(!/Macintosh/.test(wn.navigator.userAgent) && wn.navigator.platform !== "MacIntel",
      "platform family is NOT rewritten while the real GPU string is exposed (no OS/GPU mismatch)");
  }

  // ---- 6b. Intl constructors must stay REAL (the X/Twitter crash) ----
  // Two bugs lived here: (1) every wrapper closed over the loop's last
  // `Orig` (a bare `var`), so Intl.NumberFormat/DisplayNames/... all
  // produced a DateTimeFormat; (2) building via new.target made V8 skip
  // the internal slots, so .of()/.segment()/.format() threw "called on an
  // incompatible receiver" in Chrome 154 and crashed X's renderer. This
  // guards both: each constructor must yield its OWN type and its methods
  // must work.
  console.log("intl constructor integrity");
  {
    const wi = makeWorld();
    wi.__dispatch("asg-cfg", Object.assign({}, EXIT_CFG));
    const I = wi.__api.Intl;
    const probe = (ctorName, build, use) => {
      try {
        const C = I[ctorName];
        const inst = build(C);
        return use(inst);
      } catch (e) { return "ERR:" + e.message; }
    };
    const dn = probe("DisplayNames", (C) => new C(["en"], { type: "language" }), (d) => d.of("de"));
    ok(dn === "German", "Intl.DisplayNames.of works (got " + dn + ")");
    const seg = probe("Segmenter", (C) => new C("en", { granularity: "word" }), (s) => [...s.segment("a b")].length);
    ok(seg === 3, "Intl.Segmenter.segment works (got " + seg + ")");
    const nf = probe("NumberFormat", (C) => new C("en"), (n) => n.format(1234.5));
    ok(nf === "1,234.5", "Intl.NumberFormat.format works (got " + nf + ")");
    const lf = probe("ListFormat", (C) => new C("en", { type: "conjunction" }), (l) => l.format(["a", "b"]));
    ok(lf === "a and b", "Intl.ListFormat.format works (got " + lf + ")");
    const co = probe("Collator", (C) => new C("en"), (c) => typeof c.compare);
    ok(co === "function", "Intl.Collator.compare works (got " + co + ")");
    // Each wrapper must construct its OWN type, not the last one in the loop.
    const isOwn = (C, inst) => Object.getPrototypeOf(inst) === C.prototype;
    ok(isOwn(I.NumberFormat, new I.NumberFormat("en")), "NumberFormat instance has the NumberFormat prototype");
    ok(isOwn(I.DisplayNames, new I.DisplayNames(["en"], { type: "language" })),
      "DisplayNames instance has the DisplayNames prototype (not DateTimeFormat)");
    ok(isOwn(I.Segmenter, new I.Segmenter("en")), "Segmenter instance has the Segmenter prototype");
    // A wrapper that hard-codes Orig as new.target breaks subclassing, and the
    // visible constructor must still be what .prototype.constructor names.
    class SubNumberFormat extends I.NumberFormat {}
    const sub = new SubNumberFormat("en");
    ok(sub instanceof SubNumberFormat, "subclass of Intl.NumberFormat is instanceof the subclass");
    ok(sub.format(1234.5) === "1,234.5", "subclass Intl.NumberFormat still formats");
    ok(I.NumberFormat.prototype.constructor === I.NumberFormat,
      "Intl.NumberFormat.prototype.constructor points at the visible constructor");
  }

  // ---- 7b. patches must be indistinguishable from native ----
  console.log("anti-detectability");
  {
    const w8 = makeWorld({ canvas: true, webgl: true });
    w8.__dispatch("asg-cfg", Object.assign({}, EXIT_CFG, {
      canvasNoise: true, webglSpoof: true
    }));
    // toString must be read NOW, from the CONTEXT: spoof.js installs its shim on
    // that realm's Function.prototype when the config is applied (i.e. after
    // makeWorld returned), and Node's own toString would report a false leak.
    const ctxToString = vm.runInContext("Function.prototype.toString", w8);
    const tzDesc = Object.getOwnPropertyDescriptor(w8.__api.Date.prototype, "getTimezoneOffset");
    const tzSrc = ctxToString.call(tzDesc.value);
    ok(tzSrc.includes("[native code]"),
      "patched getTimezoneOffset reports [native code] to Function.prototype.toString");
    ok(!Object.prototype.hasOwnProperty.call(tzDesc.value, "toString"),
      "patched method has no own toString (detection vector closed)");
    ok(ctxToString.call(w8.__api.Date.prototype.toLocaleString).includes("[native code]"),
      "patched toLocaleString reports [native code]");
    ok(tzDesc.value.name === "getTimezoneOffset",
      "patched method keeps the native name (" + tzDesc.value.name + ")");
    const ciSrc = ctxToString.call(w8.__api.Intl.DateTimeFormat);
    ok(ciSrc.includes("[native code]"), "patched Intl.DateTimeFormat reports [native code]");
    ok(w8.__api.Intl.DateTimeFormat.name === "DateTimeFormat",
      "patched Intl.DateTimeFormat keeps the native name");
    const glSrc = ctxToString.call(
      w8.WebGLRenderingContext.prototype.getParameter);
    ok(glSrc.includes("[native code]"), "patched WebGL getParameter reports [native code]");
  }

  // ---- 8. no Persian/region markers in page-facing source ----
  console.log("source audit");
  const spoofSrc = fs.readFileSync(SRC, "utf8");
  ok(!/[\u0600-\u06FF]/.test(spoofSrc), "spoof.js contains no Persian strings");
  ok(!/Tehran|fa-IR|Asia\/Tehran/i.test(spoofSrc), "spoof.js contains no Iran markers");

  // ---- 9. per-install salt changes the noise, but two installs with the SAME
  // profile must perturb differently (a cross-user identifier otherwise), while
  // one install stays stable (already locked in section 6). ----
  console.log("install salt");
  {
    const wA = makeWorld({ canvas: true });
    wA.__dispatch("asg-cfg", Object.assign({}, EXIT_CFG, { canvasNoise: true, installId: "aaaaaaaaaaaaaaaa" }));
    const outA = wA.CanvasRenderingContext2D.prototype.getImageData.call(
      { getImageData: null }, 0, 0, 4, 2);
    const wB = makeWorld({ canvas: true });
    wB.__dispatch("asg-cfg", Object.assign({}, EXIT_CFG, { canvasNoise: true, installId: "bbbbbbbbbbbbbbbb" }));
    const outB = wB.CanvasRenderingContext2D.prototype.getImageData.call(
      { getImageData: null }, 0, 0, 4, 2);
    let differs = false;
    for (let i = 0; i < outA.data.length; i++) {
      if (outA.data[i] !== outB.data[i]) { differs = true; break; }
    }
    ok(differs, "two installs with the same profile perturb the canvas differently");
  }

  // ---- 10. the reported screen must never be smaller than the live viewport
  // (window.innerWidth/H are left native, so a smaller screen is a one-line
  // contradiction: window wider than the screen). ----
  console.log("screen coherence");
  {
    const ws = makeWorld();
    ws.window.innerWidth = 1440;
    ws.window.innerHeight = 900;
    ws.__dispatch("asg-cfg", Object.assign({}, EXIT_CFG, {
      screenResolutionSpoof: true, screenWidth: 1280, screenHeight: 720
    }));
    ok(ws.screen.width >= 1440 && ws.screen.height >= 900,
      "screen never reported smaller than the live viewport (" + ws.screen.width + "x" + ws.screen.height + ")");
    const ws2 = makeWorld();
    ws2.window.innerWidth = 1440;
    ws2.window.innerHeight = 900;
    ws2.__dispatch("asg-cfg", Object.assign({}, EXIT_CFG, {
      screenResolutionSpoof: true, screenWidth: 2560, screenHeight: 1440
    }));
    ok(ws2.screen.width === 2560 && ws2.screen.height === 1440,
      "a larger profile screen is honoured verbatim");
  }

  // ---- 11. locale coherence: the numeric/date default locale must follow
  // navigator.language, not the browser UI locale. On a de-DE exit an unpatched
  // Number#toLocaleString rendered "1,234,567.89" (en-US) while
  // new Intl.NumberFormat().format() rendered "1.234.567,89" - the exact
  // three-way locale mismatch a spoof check diffs.
  console.log("locale coherence");
  {
    const wl = makeWorld();
    wl.__dispatch("asg-cfg", Object.assign({}, EXIT_CFG, {
      language: "de-DE", languages: ["de-DE", "de", "en"], languageSpoof: true
    }));
    const num = wl.__api.Number.prototype.toLocaleString;
    ok(num.call(1234567.89) === (1234567.89).toLocaleString("de-DE"),
      "Number#toLocaleString defaults to the profile locale, not the UI locale");
    const numDesc = Object.getOwnPropertyDescriptor(wl.__api.Number.prototype, "toLocaleString");
    ok(numDesc.value.name === "toLocaleString",
      "patched Number#toLocaleString keeps the native name");
  }

  // ---- 12. screen availTop/availLeft must agree with availHeight. Leaving
  // them native produced "a reserved bar at the top (availTop>0) but the FULL
  // height available (availHeight===height)", which is impossible.
  console.log("screen offsets coherence");
  {
    const ws = makeWorld();
    ws.window.innerWidth = 1440;
    ws.window.innerHeight = 900;
    ws.__dispatch("asg-cfg", Object.assign({}, EXIT_CFG, {
      screenResolutionSpoof: true, screenWidth: 1920, screenHeight: 1080
    }));
    ok(ws.screen.availTop === 0 && ws.screen.availLeft === 0,
      "availTop/availLeft are pinned to 0 consistent with availHeight===height ("
      + ws.screen.availTop + "," + ws.screen.availLeft + ")");
  }

  // ---- 13. a patched getter must keep the native descriptor `.name`
  // ("get width"), a cheap detection check that the toString mask does not cover.
  console.log("getter name coherence");
  {
    const wn = makeWorld();
    wn.__dispatch("asg-cfg", Object.assign({}, EXIT_CFG, {
      screenResolutionSpoof: true, screenWidth: 1920, screenHeight: 1080
    }));
    const wd = Object.getOwnPropertyDescriptor(wn.Screen.prototype, "width");
    ok(wd.get.name === "get width",
      "patched screen.width getter keeps the native name (got \"" + wd.get.name + "\")");
  }

  // ---- 14. RTCPeerConnection.prototype.constructor must point back at the
  // visible constructor (native Chrome: pc.constructor === RTCPeerConnection).
  console.log("RTC constructor coherence");
  {
    const wr = makeWorld({ webrtc: true });
    wr.__dispatch("asg-cfg", Object.assign({}, EXIT_CFG, { webrtcMask: true }));
    ok(wr.window.RTCPeerConnection.prototype.constructor === wr.window.RTCPeerConnection,
      "RTCPeerConnection.prototype.constructor points at the visible constructor");
  }

  // ---- 15. getHighEntropyValues must NOT fabricate a platformVersion the wire
  // does not carry (the extension rewrites sec-ch-ua-platform but not
  // sec-ch-ua-platform-version, so a fake "10.0.0" here contradicts the wire).
  console.log("client-hint coherence");
  {
    const wc = makeWorld({ webrtc: false });
    // Force the UA-family rewrite path: Windows profile against a non-Windows UA.
    // userAgent lives on Navigator.prototype as a getter, so redefine it there.
    Object.defineProperty(wc.Navigator.prototype, "userAgent", {
      configurable: true, enumerable: true,
      get() { return "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"; }
    });
    // The patch lives on NavigatorUAData.prototype, so userAgentData must be a
    // prototype-based instance (as in real Chrome), not a plain object literal.
    function NavigatorUAData() {}
    Object.defineProperty(NavigatorUAData.prototype, "platform", { configurable: true, enumerable: true, get() { return "Linux"; } });
    NavigatorUAData.prototype.getHighEntropyValues = async () => ({
      platform: "Linux", platformVersion: "6.8.0", architecture: "x86", bitness: "64",
      mobile: false, model: "", brands: [{ brand: "Chromium", version: "131" }]
    });
    wc.NavigatorUAData = NavigatorUAData;
    wc.navigator.userAgentData = Object.create(NavigatorUAData.prototype);
    wc.__dispatch("asg-cfg", Object.assign({}, EXIT_CFG, {
      platformSpoof: true, platform: "Win32",
      webglSpoof: true, webglVendor: "Google Inc. (NVIDIA)",
      webglRenderer: "ANGLE (NVIDIA, NVIDIA GeForce GTX 1060 Direct3D11 vs_5_0 ps_5_0, D3D11)"
    }));
    const hev = await wc.navigator.userAgentData.getHighEntropyValues(["platformVersion"]);
    ok(hev.platform === "Windows" && hev.platformVersion === "6.8.0",
      "getHighEntropyValues moves the platform FAMILY but leaves platformVersion as the REAL wire value (got platform=\"" + hev.platform + "\", platformVersion=\"" + hev.platformVersion + "\")");
  }

  // ---- 16. LATE DELIVERY: the background's first probe/geo round trip takes
  // several seconds, so the config arrives well AFTER document_start. The slot
  // must still be armed at that point or the page stays unspoofed (the real
  // Firefox bug: a 3 s sweep deleted the slot before the config landed).
  console.log("late config delivery");
  {
    const wlate = makeWorld();
    await new Promise((r) => setTimeout(r, 3500));
    const dslot = Object.getOwnPropertyDescriptor(wlate.window, Symbol.for("__asgBootstrap"));
    ok(!!(dslot && typeof dslot.set === "function"),
      "the config slot is still armed >3s after load (late delivery can land)");
    wlate.__dispatch("asg-cfg", Object.assign({}, EXIT_CFG));
    const offlate = new wlate.__api.Date(Date.UTC(2026, 0, 15, 12)).getTimezoneOffset();
    ok(offlate === -180, "a config delivered after 3s still spoofs the timezone (offset " + offlate + ")");
  }

  console.log("\n" + (checks - failures) + "/" + checks + " checks passed");
  // spoof.js arms a 120 s last-resort bootstrap-slot sweep by design; that
  // timer is correct in a real document but would keep this Node process
  // alive long after every check has run. Exit explicitly (same reason
  // spoof-load-test.js exits after its load check).
  process.exit(failures ? 1 : 0);
}
main().catch((e) => { console.error("HARNESS ERROR:", e); process.exit(1); });

