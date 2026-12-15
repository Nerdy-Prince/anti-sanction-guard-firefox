// spoof-load-test.js - test loading spoof.js in vm
const fs = require('fs');
const vm = require('vm');
const path = require('path');
const SRC = path.join(__dirname, '..', 'spoof.js');

const listeners = {};
const document = {
  addEventListener(type, fn) {
    if (!listeners[type]) listeners[type] = [];
    listeners[type].push(fn);
  },
  dispatchEvent: function() { return true; }
};

const windowListeners = {};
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

function Navigator() {}
const navigator = Object.create(Navigator.prototype);
navigator.geolocation = {
  getCurrentPosition() {},
  watchPosition() { return 0; },
  clearWatch() {}
};
navigator.userAgent = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36';
navigator.platform = 'Win32';
navigator.hardwareConcurrency = 8;
navigator.deviceMemory = 8;
navigator.vendor = 'Google Inc.';
navigator.productSub = '20030107';
navigator.appVersion = '5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36';
navigator.appName = 'Netscape';
navigator.appCodeName = 'Mozilla';
navigator.oscpu = 'Windows NT 10.0; Win64; x64';
navigator.plugins = { length: 0, item: () => null, namedItem: () => null, refresh: () => {}, [Symbol.iterator]: function* () {} };
navigator.mimeTypes = { length: 0, item: () => null, namedItem: () => null };
navigator.getBattery = async () => ({ charging: true, chargingTime: 0, dischargingTime: Infinity, level: 1 });
navigator.connection = { effectiveType: '4g', rtt: 50, downlink: 10, saveData: false };
navigator.permissions = { query: async (d) => ({ state: 'granted' }) };
navigator.mediaDevices = { enumerateDevices: async () => [] };
navigator.storage = { estimate: async () => ({ quota: 1000000000, usage: 50000000 }) };
navigator.share = async () => {};
navigator.userAgentData = {
  brands: [{ brand: 'Chromium', version: '120' }],
  mobile: false,
  platform: 'Windows',
  getHighEntropyValues: async (hints) => ({ platform: 'Windows', platformVersion: '10.0', architecture: 'x86', bitness: '64', mobile: false, model: '', brands: [{ brand: 'Chromium', version: '120' }] })
};
navigator.getLanguages = () => Promise.resolve(['en-US', 'en']);

const screen = { width: 1920, height: 1080, availWidth: 1920, availHeight: 1040, colorDepth: 24, pixelDepth: 24, orientation: { type: 'landscape-primary', angle: 0 } };

function GL() {}
GL.prototype.getParameter = function (p) { return 'native-' + p; };

function AudioContext() { this.state = 'running'; this.sampleRate = 44100; this.destination = {}; this.createOscillator = () => ({ connect: () => {}, start: () => {}, stop: () => {} }); this.createGain = () => ({ connect: () => {} }); this.createAnalyser = () => ({ connect: () => {}, getFloatFrequencyData: () => {} }); this.close = () => Promise.resolve(); }
AudioContext.prototype.resume = async () => {};
AudioContext.prototype.suspend = async () => {};
AudioContext.prototype.close = async () => {};

function OfflineAudioContext() { this.length = 44100; this.sampleRate = 44100; this.startRendering = async () => ({ length: 44100, sampleRate: 44100, getChannelData: () => new Float32Array(44100) }); }

document.fonts = {
  check: () => true,
  load: () => Promise.resolve([]),
  ready: Promise.resolve(),
  add: () => {}
};

const perfNow = () => Date.now();
perfNow.now = perfNow;
const performance = { now: perfNow, timing: {}, navigation: {} };

document.featurePolicy = { allowsFeature: () => true };

const sourcePixels = new Uint8ClampedArray(4000);
for (let i = 0; i < sourcePixels.length; i++) sourcePixels[i] = i % 251;
function Ctx2D() {}
Ctx2D.prototype.getImageData = function () { return { data: sourcePixels.slice() }; };
Ctx2D.prototype.putImageData = function () {};

function HTMLCanvasElement() {}
HTMLCanvasElement.prototype.getContext = function () { return new Ctx2D(); };
HTMLCanvasElement.prototype.toDataURL = function () { return 'data:'; };
HTMLCanvasElement.prototype.toBlob = function (cb) { cb(null); };

function Element() {}
const rectProto = {
  x: 10, y: 20, width: 100, height: 50,
  top: 20, left: 10, bottom: 70, right: 110,
  toJSON: function() { return { x: this.x, y: this.y, width: this.width, height: this.height }; }
};
Element.prototype.getBoundingClientRect = function () { return { ...rectProto }; };
Element.prototype.getClientRects = function () { return [{ ...rectProto }]; };

const ctxBridge = {
  console, document, navigator, Navigator,
  setTimeout, clearTimeout, setInterval, clearInterval,
  window, CustomEvent: function(type, opts) { this.type = type; this.detail = opts?.detail; },
  performance,
  Headers: function(init) {
    const h = new Map();
    if (init) {
      for (const [k, v] of Object.entries(init)) h.set(k.toLowerCase(), v);
    }
    this.has = (k) => h.has(k.toLowerCase());
    this.set = (k, v) => h.set(k.toLowerCase(), v);
    this.get = (k) => h.get(k.toLowerCase());
    this.forEach = (fn) => h.forEach((v, k) => fn(v, k, this));
    this.append = (k, v) => { const existing = h.get(k.toLowerCase()); h.set(k.toLowerCase(), existing ? existing + ', ' + v : v); };
    this.delete = (k) => h.delete(k.toLowerCase());
    this.keys = () => h.keys();
    this.values = () => h.values();
    this.entries = () => h.entries();
  },
  XMLHttpRequest: function() {
    this._headers = new Map();
    this._method = '';
    this._url = '';
    this._async = true;
    this._asgLangSet = false;
    this.readyState = 0;
    this.response = null;
    this.responseText = '';
    this.status = 0;
    this.statusText = '';
    this.onreadystatechange = null;
    this.onload = null;
    this.onerror = null;
    this.ontimeout = null;
  },
  screen,
  WebGLRenderingContext: GL,
  WebGL2RenderingContext: GL,
  AudioContext,
  webkitAudioContext: AudioContext,
  OfflineAudioContext,
  webkitOfflineAudioContext: OfflineAudioContext,
  Element,
  CanvasRenderingContext2D: Ctx2D,
  HTMLCanvasElement,
  __sourcePixels: sourcePixels
};

ctxBridge.XMLHttpRequest.prototype.open = function(method, url, async) {
  this._method = method;
  this._url = url;
  this._async = async !== false;
  this._asgLangSet = false;
  this.readyState = 1;
  if (this.onreadystatechange) this.onreadystatechange();
};
ctxBridge.XMLHttpRequest.prototype.setRequestHeader = function(name, value) {
  this._headers.set(name.toLowerCase(), value);
  if (name.toLowerCase() === 'accept-language') this._asgLangSet = true;
};
ctxBridge.XMLHttpRequest.prototype.send = function(body) {
  this.readyState = 4;
  this.status = 200;
  this.responseText = '';
  this.response = '';
  if (this.onreadystatechange) this.onreadystatechange();
  if (this.onload) this.onload({ target: this });
};
ctxBridge.XMLHttpRequest.prototype.getResponseHeader = function(name) {
  return this._headers.get(name.toLowerCase()) || null;
};
ctxBridge.XMLHttpRequest.prototype.getAllResponseHeaders = function() {
  const out = [];
  this._headers.forEach((v, k) => out.push(k + ': ' + v));
  return out.join('\r\n');
};

vm.createContext(ctxBridge);
try {
  vm.runInContext(fs.readFileSync(SRC, 'utf8'), ctxBridge, { filename: 'spoof.js' });
  console.log('SUCCESS: spoof.js loaded without error');
} catch(e) {
  console.error('ERROR:', e.message);
  console.error(e.stack);
  process.exit(1);
}
// spoof.js arms a 120 s last-resort bootstrap-slot sweep by design; that
// timer is correct in a real document but would keep this Node process
// alive long after the load check has passed. Exit explicitly.
process.exit(0);