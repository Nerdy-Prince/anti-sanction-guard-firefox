// ================================================================
// AntiSanction Guard v2 - spoof.js (MAIN world)
// Comprehensive fingerprint spoofing with zero IP/fingerprint inconsistency
// Injected via inject-loader.js into MAIN world for maximum effectiveness
// Nerdy Prince Security Architecture - watermark: NP2024
// ================================================================

(function () {
  "use strict";

  // --- Configuration (populated by background via storage) ---
  let CFG = {
    enabled: true,
    autoProfile: true,
    timezone: "UTC",
    language: "en-US",
    languages: ["en-US"],
    acceptLanguage: "en-US,en;q=0.9",
    geolocation: "proxy",
    geoLat: null,
    geoLng: null,
    geoMode: "proxy",
    webrtcMask: true,
    webrtcSpoofExit: true,      // When true, fabricate candidates with exit IP instead of stripping
    canvasNoise: true,
    webglSpoof: true,
    webglVendor: "Google Inc. (NVIDIA)",
    webglRenderer: "ANGLE (NVIDIA, NVIDIA GeForce GTX 1060 Direct3D11 vs_5_0 ps_5_0, D3D11)",
    audioNoise: true,
    clientRectsNoise: true,
    fontFingerprintNoise: true,
    screenResolutionSpoof: true,
    screenWidth: 1920,
    screenHeight: 1080,
    devicePixelRatio: 1,
    colorDepth: 24,
    timezoneSpoof: true,
    languageSpoof: true,
    platformSpoof: true,
    platform: "Win32",
    hardwareConcurrencySpoof: true,
    hardwareConcurrency: 8,
    deviceMemorySpoof: true,
    deviceMemory: 8,
    // Measured exit info for verification
    measuredExit: null,
    // Exit node identity for WebRTC candidate fabrication
    exitIp: null,
    exitCountry: null,
    exitIpFamily: "IPv4"  // "IPv4" or "IPv6" - matches exit IP family
  };

  // --- Noise Generators (deterministic per profile) ---
  function mulberry32(a) {
    return function () {
      const t = (a += 0x6D2B79F5);
      return ((Math.imul(t ^ (t >>> 15), 1 | t) ^ (Math.imul(t ^ (t >>> 15), 1 | t) >>> 15)) >>> 0) / 4294967296;
    };
  }
  // Deterministic seed based on profile ONLY (not canvas fingerprint) for stable fingerprints across loads.
  // Both the key and the seed are re-derived in installSpoofs() from the
  // EFFECTIVE config: at this point only the defaults exist, so freezing them
  // here gave every profile (and every user) the same constant seed.
  function profileKeyOf(cfg) {
    // The install salt is additive: without it (older callers, the vm test
    // harness) the key is byte-identical to the previous profile-only form, so
    // existing stability assertions keep passing. With it, two different
    // installs measuring the same exit perturb the canvas/audio differently.
    return cfg.timezone + "|" + cfg.language + "|" + (cfg.geoLat || 0) + "|" + (cfg.geoLng || 0) +
      (cfg.installId ? "|" + cfg.installId : "");
  }
  function seedOf(key) {
    return [...key].reduce((acc, ch) => acc + ch.charCodeAt(0), 0) | 0;
  }
  let PROFILE_KEY = profileKeyOf(CFG);
  let rng = mulberry32(seedOf(PROFILE_KEY));

  function noise(n = 1) { return Array.from({ length: n }, () => rng() * 2 - 1); }
  function pick(arr) { return arr[Math.floor(rng() * arr.length)]; }

  // --- Deterministic, key-addressed noise ---------------------------------
  // Fingerprint noise must be STABLE for a given profile: two identical reads
  // of the same pixels (or the same audio buffer) have to return the same
  // numbers, within one page load and across reloads. A sequential PRNG cannot
  // do that - every extra call shifts the sequence, so the second read of an
  // untouched canvas differed from the first (a classic "canvas is noisy"
  // signal). dnoise() derives its value from the seed AND from the address of
  // the sample, so read order never matters.
  let SEED = seedOf(PROFILE_KEY);
  function mix32(a, b) {
    let h = (a ^ (b + 0x9E3779B9 + (a << 6) + (a >>> 2))) >>> 0;
    h = Math.imul(h ^ (h >>> 16), 2246822507) >>> 0;
    h = Math.imul(h ^ (h >>> 13), 3266489909) >>> 0;
    return (h ^ (h >>> 16)) >>> 0;
  }
  function dnoise(key) { return (mix32(SEED, key >>> 0) / 4294967296) * 2 - 1; }

  // --- Native source masking ---------------------------------------------
  // Every function this file installs must answer Function.prototype.toString
  // with a native source string, must keep the native `name`, and must not
  // grow an own `toString`. markNative() records the disguised source for a
  // patched function; the single toString shim below serves it. Without this,
  // a one-line `fn.toString()` check revealed the whole spoof (and, twice, the
  // internal variable names).
  const NATIVE_SRC = new WeakMap();
  // Per-instance icecandidate listener bookkeeping lives here, not as an own
  // property on the RTCPeerConnection: a `_asgWrappedListeners` field on the
  // instance was a one-line "this object is hooked" fingerprint, and the
  // underscore-prefixed name alone gave the extension away.
  const RTC_LISTENER_MAP = new WeakMap();
  function markNative(fn, original) {
    try {
      let src = "";
      try { src = Function.prototype.toString.call(original || fn); } catch (e) { src = ""; }
      if (!/\[native code\]/.test(src)) {
        const nm = (original && original.name) || fn.name || "";
        src = "function " + nm + "() { [native code] }";
      }
      NATIVE_SRC.set(fn, src);
    } catch (e) {}
    return fn;
  }
  // A Proxy is the only wrapper that keeps every own property of the native it
  // replaces (name, length, prototype, and its identity as a constructor), so
  // the Intl constructors and getTimezoneOffset are replaced that way. But V8
  // has no source text for a Proxy: an unmarked proxy answers toString() with
  // "function () { [native code] }", i.e. it silently loses the name that real
  // Chrome prints ("function getTimezoneOffset() { [native code] }"). Marking
  // the proxy with the native it wraps restores the exact native string.
  function nativeProxy(original, handler) {
    const p = new Proxy(original, handler);
    markNative(p, original);
    return p;
  }
  let toStringShimInstalled = false;
  function installToStringShim() {
    if (toStringShimInstalled) return;
    const origToString = Function.prototype.toString;
    const shim = new Proxy(origToString, {
      apply(target, thisArg, args) {
        // Only disguise the functions we installed, and only when asked about
        // the function itself (toString.call(fn) / fn.toString()).
        if (!args.length) {
          const src = NATIVE_SRC.get(thisArg);
          if (typeof src === "string") return src;
        }
        return Reflect.apply(target, thisArg, args);
      }
    });
    markNative(shim, origToString);
    Function.prototype.toString = shim;
    toStringShimInstalled = true;
  }
  // Replace obj[name] with `impl`, remembering the native it shadows so that
  // the replacement reports the native source and keeps the native name.
  function patchNative(obj, name, impl, original) {
    const orig = original || (obj && obj[name]);
    try {
      if (typeof orig === "function" && impl && !impl.name) {
        Object.defineProperty(impl, "name", { value: orig.name, configurable: true });
      }
    } catch (e) {}
    markNative(impl, orig);
    obj[name] = impl;
    return impl;
  }

  // --- Utility: Safe Property Definition ---
  // Every replacement mirrors the descriptor it shadows: same enumerable /
  // configurable flags, same native setter when there was one. A patched
  // property that suddenly flips `configurable` from false to true, or loses
  // its setter, is visible from one getOwnPropertyDescriptor() call.
  // Properties the object never had are refused unless allowNew is explicit -
  // inventing navigator.cpuClass is exactly how a spoof gets caught.
  function def(obj, prop, descriptor, allowNew) {
    try {
      const existing = Object.getOwnPropertyDescriptor(obj, prop);
      if (!existing && !allowNew) return false;
      const d = { ...descriptor };
      if (existing) {
        d.enumerable = existing.enumerable;
        d.configurable = existing.configurable;
        if ("value" in descriptor && "value" in existing) d.writable = existing.writable;
        if (descriptor.get) {
          if (typeof descriptor.get === "function") {
            markNative(descriptor.get, existing.get);
            // A patched getter must also keep the native `.name` ("get width").
            // markNative() only masks Function.prototype.toString; the name is a
            // separate, cheap "was this descriptor replaced?" check
            // (getOwnPropertyDescriptor(...).get.name) that the toString mask
            // does not cover, so a bare arrow getter gave the game away.
            try {
              if (!descriptor.get.name) {
                const nativeName = existing.get && existing.get.name;
                Object.defineProperty(descriptor.get, "name", {
                  value: nativeName && /^get\s/.test(nativeName) ? nativeName : ("get " + prop),
                  configurable: true
                });
              }
            } catch (e) {}
          }
          if (existing.set) d.set = existing.set;
        }
      } else {
        d.configurable = descriptor.configurable !== false;
        d.enumerable = descriptor.enumerable !== false;
      }
      Object.defineProperty(obj, prop, d);
      return true;
    } catch (e) {
      return false;
    }
  }

  function defRO(obj, prop, value) {
    return def(obj, prop, { value, writable: false, enumerable: true });
  }

  function defGetter(obj, prop, getter) {
    return def(obj, prop, { get: getter, enumerable: true });
  }

  // Store original methods for re-application
  const ORIGINALS = {
    Date: {
      toString: Date.prototype.toString,
      toLocaleString: Date.prototype.toLocaleString,
      toLocaleDateString: Date.prototype.toLocaleDateString,
      toLocaleTimeString: Date.prototype.toLocaleTimeString,
      getTimezoneOffset: Date.prototype.getTimezoneOffset
    },
    Intl: {
      DateTimeFormat: Intl.DateTimeFormat,
      DateTimeFormatPrototypeResolvedOptions: Intl.DateTimeFormat.prototype.resolvedOptions
    },
    navigator: {
      language: Object.getOwnPropertyDescriptor(navigator, "language")?.get,
      languages: Object.getOwnPropertyDescriptor(navigator, "languages")?.get,
      getLanguages: navigator.getLanguages,
      platform: Object.getOwnPropertyDescriptor(navigator, "platform")?.get,
      hardwareConcurrency: Object.getOwnPropertyDescriptor(navigator, "hardwareConcurrency")?.get,
      deviceMemory: Object.getOwnPropertyDescriptor(navigator, "deviceMemory")?.get
    },
    screen: {
      width: Object.getOwnPropertyDescriptor(screen, "width")?.get,
      height: Object.getOwnPropertyDescriptor(screen, "height")?.get,
      availWidth: Object.getOwnPropertyDescriptor(screen, "availWidth")?.get,
      availHeight: Object.getOwnPropertyDescriptor(screen, "availHeight")?.get,
      colorDepth: Object.getOwnPropertyDescriptor(screen, "colorDepth")?.get,
      pixelDepth: Object.getOwnPropertyDescriptor(screen, "pixelDepth")?.get
    },
    window: {
      devicePixelRatio: Object.getOwnPropertyDescriptor(window, "devicePixelRatio")?.get,
      fetch: window.fetch,
      AudioContext: window.AudioContext,
      webkitAudioContext: window.webkitAudioContext,
      OfflineAudioContext: window.OfflineAudioContext,
      webkitOfflineAudioContext: window.webkitOfflineAudioContext,
      RTCPeerConnection: window.RTCPeerConnection
    },
    HTMLCanvasElement: {
      getContext: HTMLCanvasElement.prototype.getContext,
      toDataURL: HTMLCanvasElement.prototype.toDataURL,
      toBlob: HTMLCanvasElement.prototype.toBlob
    },
    CanvasRenderingContext2D: {
      fillRect: CanvasRenderingContext2D.prototype.fillRect,
      fillText: CanvasRenderingContext2D.prototype.fillText,
      strokeText: CanvasRenderingContext2D.prototype.strokeText,
      drawImage: CanvasRenderingContext2D.prototype.drawImage,
      getImageData: CanvasRenderingContext2D.prototype.getImageData,
      measureText: CanvasRenderingContext2D.prototype.measureText
    },
    // Store original Intl constructors for restoration
    IntlOriginals: {
      NumberFormat: Intl.NumberFormat,
      DateTimeFormat: Intl.DateTimeFormat,
      Collator: Intl.Collator,
      PluralRules: Intl.PluralRules,
      RelativeTimeFormat: Intl.RelativeTimeFormat,
      ListFormat: Intl.ListFormat,
      Segmenter: Intl.Segmenter,
      DisplayNames: Intl.DisplayNames
    },
    Element: {
      getBoundingClientRect: Element.prototype.getBoundingClientRect,
      getClientRects: Element.prototype.getClientRects
    },
    WebGLRenderingContext: {
      getParameter: WebGLRenderingContext.prototype.getParameter,
      getExtension: WebGLRenderingContext.prototype.getExtension,
      getSupportedExtensions: WebGLRenderingContext.prototype.getSupportedExtensions
    },
    WebGL2RenderingContext: ((typeof WebGL2RenderingContext !== "undefined") ? {
      getParameter: WebGL2RenderingContext.prototype.getParameter,
      getExtension: WebGL2RenderingContext.prototype.getExtension,
      getSupportedExtensions: WebGL2RenderingContext.prototype.getSupportedExtensions
    } : null)
  };

  // --- Apply all spoofs based on current CFG ---
  function applyAllSpoofs() {
    // The toString shim has to be in place before anything else is replaced, so
    // that no page script can observe a patched function answering with its real
    // source (and no patch can be fingerprinted by its own body text).
    installToStringShim();

    // One document gets exactly one installation: the config slot is consumed
    // synchronously at document_start and there is no re-apply path. An earlier
    // "clear then re-apply" helper used to run here, and its restore step put
    // bound natives straight onto instances (`document.fonts.check`,
    // `navigator.permissions.query`, `performance.now`, ...), i.e. own
    // properties real Chrome never has. It is gone: nothing is patched yet at
    // this point, so clearing could only ever add evidence.

    // Support both enabled: false and disabled: true for compatibility
    if (!CFG.enabled || CFG.disabled) return;

    // --- 1. TIMEZONE SPOOFING ---
    // A zone the engine does not know ("Fake/Zone", a typo, an empty string)
    // must not be spoofed with: zoneEast() would then answer 0 for every
    // instant while resolvedOptions().timeZone still reported the bogus name,
    // so the whole local-time layer would say UTC under a non-UTC label and
    // disagree with the OS zone. Normalise through Intl first, and leave the
    // local-time layer native when that fails.
    let tzValid = false;
    if (CFG.timezoneSpoof && CFG.timezone) {
      try {
        CFG.timezone = new Intl.DateTimeFormat("en-US", { timeZone: CFG.timezone })
          .resolvedOptions().timeZone;
        tzValid = true;
      } catch (e) { tzValid = false; }
    }
    if (CFG.timezoneSpoof && tzValid) {
      const getTz = () => CFG.timezone;

      // Native local-time methods, captured before any of them is replaced: the
      // wrappers below have to keep a real implementation to call and to fall
      // back on.
      const dateNative = {};
      for (const name of ["getFullYear", "getMonth", "getDate", "getDay", "getHours",
        "getMinutes", "getSeconds", "getMilliseconds", "getYear", "getTimezoneOffset",
        "setHours", "setMinutes", "setSeconds", "setMilliseconds", "setDate", "setMonth",
        "setFullYear", "toString", "toDateString", "toTimeString"]) {
        dateNative[name] = Date.prototype[name];
      }

      // Override Intl.DateTimeFormat with timezone AND locale spoofing, preserving explicit timeZone
      const originalDateTimeFormat = Intl.DateTimeFormat;
      const explicitTimeZoneInstances = new WeakSet();

      // Wrap Intl.DateTimeFormat with Proxy to appear native
      const dtfOrig = Intl.DateTimeFormat;
      const dtfHandler = {
        construct(target, args, newTarget) {
          const [locales, options] = args;
          const opts = options ? { ...options } : {};
          const hasExplicitTz = opts.timeZone !== undefined && opts.timeZone !== null;
          // If no explicit timeZone, use spoofed one
          if (!opts.timeZone) opts.timeZone = getTz();
          // If no explicit locale and language spoofing is enabled, inject default locale
          if (CFG.languageSpoof && !opts.locale && !locales) {
            // locales will be handled by the constructor
          }
          // Honour new.target so `class X extends Intl.DateTimeFormat` keeps
          // X's prototype; the native constructor still creates the object, so
          // its internal slots are built exactly as before.
          const instance = Reflect.construct(target, [locales, opts], newTarget || target);
          if (hasExplicitTz) {
            explicitTimeZoneInstances.add(instance);
          }
          return instance;
        },
        apply(target, thisArg, args) {
          const [locales, options] = args;
          const opts = options ? { ...options } : {};
          if (!opts.timeZone) opts.timeZone = getTz();
          if (CFG.languageSpoof && !opts.locale && !locales) {
            // locales will be handled by the constructor
          }
          return target.apply(thisArg, [locales, opts]);
        }
      };
      Intl.DateTimeFormat = nativeProxy(dtfOrig, dtfHandler);

      const origResolvedOptions = ORIGINALS.Intl.DateTimeFormatPrototypeResolvedOptions;
      patchNative(Intl.DateTimeFormat.prototype, "resolvedOptions", function resolvedOptions() {
        const opts = (origResolvedOptions ? origResolvedOptions.call(this) : {});
        // Only override timeZone if the instance was NOT created with an
        // explicit timeZone. An explicit "UTC" is left alone: a page that asks
        // for UTC and gets Tokyo back has caught the spoof outright.
        if (explicitTimeZoneInstances.has(this)) return opts;
        return { ...opts, timeZone: getTz() };
      }, origResolvedOptions);

      // --- local-time surface ---
      // getTimezoneOffset() and toString() alone are not enough: the OS zone
      // still drives every local getter, toTimeString() and toDateString(). On a
      // Berlin machine claiming Tokyo the same Date printed "GMT+0900 (Japan
      // Standard Time)" from toString() and "13:00:00 GMT+0100 (Central European
      // Standard Time)" from toTimeString(), and getHours() returned Berlin's
      // hour - a contradiction any page can read, and a leak of the real zone.
      // Everything that touches local time is derived from one offset source.
      const zoneFormatters = new Map();
      const zoneParts = (t, name) => {
        try {
          const key = getTz() + "|" + name;
          let f = zoneFormatters.get(key);
          if (!f) {
            f = new Intl.DateTimeFormat("en-US", { timeZone: getTz(), timeZoneName: name });
            zoneFormatters.set(key, f);
          }
          return f.formatToParts(new Date(t)).find(p => p.type === "timeZoneName") || null;
        } catch (e) { return null; }
      };
      // Minutes east of UTC in the configured zone at instant t (Tokyo = 540).
      const zoneEast = (t) => {
        const part = zoneParts(t, "longOffset");
        const m = part && part.value.match(/GMT([+-])(\d{1,2})(?::(\d{2}))?/);
        return m ? (m[1] === "+" ? 1 : -1) * (Number(m[2]) * 60 + Number(m[3] || "0")) : 0;
      };
      // The same instant carrying the configured zone's wall clock in its UTC
      // fields, so getUTCHours() answers what a page in that zone expects from
      // getHours(): the OS zone never takes part.
      const wallOf = (t) => new Date(t + zoneEast(t) * 60000);
      const pad2 = (n) => String(n).padStart(2, "0");
      const WEEKDAY = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
      const MONTH = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
      // V8 pads the year to four digits and keeps the sign in front ("-0005").
      const yearText = (y) => (y < 0 ? "-" + String(-y).padStart(4, "0") : String(y).padStart(4, "0"));
      // "GMT+0900": the four-digit form Chrome prints.
      const offsetText = (t) => {
        const east = zoneEast(t);
        const abs = Math.abs(east);
        return "GMT" + (east < 0 ? "-" : "+") + pad2(Math.floor(abs / 60)) + pad2(abs % 60);
      };
      // "Japan Standard Time", or null when the zone has no such name (UTC).
      const zoneNameText = (t) => {
        const part = zoneParts(t, "long");
        return part && !/^GMT/.test(part.value) ? part.value : null;
      };
      const dateText = (w) => WEEKDAY[w.getUTCDay()] + " " + MONTH[w.getUTCMonth()] + " " +
        pad2(w.getUTCDate()) + " " + yearText(w.getUTCFullYear());
      const timeText = (w, t) => pad2(w.getUTCHours()) + ":" + pad2(w.getUTCMinutes()) + ":" +
        pad2(w.getUTCSeconds()) + " " + offsetText(t);

      const stamp = (self, kind) => {
        const t = self.getTime();
        if (!isFinite(t)) return "Invalid Date";
        const w = wallOf(t);
        if (kind === "date") return dateText(w);
        if (kind === "time") return timeText(w, t);
        const name = zoneNameText(t);
        const body = dateText(w) + " " + timeText(w, t);
        return name ? body + " (" + name + ")" : body;
      };
      for (const kind of ["full", "date", "time"]) {
        const name = kind === "full" ? "toString" : kind === "date" ? "toDateString" : "toTimeString";
        Date.prototype[name] = nativeProxy(dateNative[name], {
          apply(target, self, args) { return stamp(self, kind); }
        });
      }

      // Same treatment as toString/toDateString/toTimeString above: a plain
      // assignment left these three answering Function.prototype.toString
      // with their real body (and the internal names ORIGINALS / getTz), which
      // was the one local-time method a detector could unmask. nativeProxy
      // keeps the native text and the native name while injecting the zone.
      //
      // The default LOCALE is aligned too. Previously an implicit locale was
      // passed straight through, so on a de-DE exit `new Date().toLocaleDateString()`
      // rendered in the browser's UI locale (en-US order) while
      // navigator.language said de-DE and Intl.DateTimeFormat() was rewritten to
      // de-DE - a three-way locale contradiction a spoof check diffs directly.
      for (const name of ["toLocaleString", "toLocaleDateString", "toLocaleTimeString"]) {
        const native = ORIGINALS.Date[name];
        Date.prototype[name] = nativeProxy(native, {
          apply(target, self, args) {
            const locales = args[0] === undefined ? (CFG.languageSpoof ? CFG.language : undefined) : args[0];
            const opts = args[1] ? { ...args[1] } : {};
            if (!opts.timeZone) opts.timeZone = getTz();
            return Reflect.apply(target, self, [locales, opts]);
          }
        });
      }

      // Every local getter reads the wall clock of the configured zone instead
      // of the OS zone. getTimezoneOffset() is minutes *behind* UTC (Tokyo -540).
      const localGetters = {
        getFullYear: "getUTCFullYear", getMonth: "getUTCMonth", getDate: "getUTCDate",
        getDay: "getUTCDay", getHours: "getUTCHours", getMinutes: "getUTCMinutes",
        getSeconds: "getUTCSeconds", getMilliseconds: "getUTCMilliseconds"
      };
      for (const name of Object.keys(localGetters)) {
        const utcName = localGetters[name];
        Date.prototype[name] = nativeProxy(dateNative[name], {
          apply(target, self, args) { return wallOf(self.getTime())[utcName](); }
        });
      }
      Date.prototype.getYear = nativeProxy(dateNative.getYear, {
        apply(target, self, args) {
          const t = self.getTime();
          return isFinite(t) ? wallOf(t).getUTCFullYear() - 1900 : NaN;
        }
      });
      Date.prototype.getTimezoneOffset = nativeProxy(dateNative.getTimezoneOffset, {
        apply(target, self, args) {
          const t = self.getTime();
          return isFinite(t) ? -zoneEast(t) : NaN;
        }
      });

      // Setters take a wall clock, so they have to convert the other way: build
      // the requested wall clock as a UTC timestamp, then read it back as an
      // instant in the configured zone. Without this, setHours(0,0,0,0) (the
      // usual "start of today") lands on the OS zone's midnight and getHours()
      // afterwards answers with the wrong hour.
      const setLocal = (self, wallMs) => {
        if (!isFinite(wallMs)) { self.setTime(NaN); return NaN; }
        const next = wallMs - zoneEast(wallMs) * 60000;
        self.setTime(next);
        return next;
      };
      const field = (w, g, args, i) => (args.length > i ? Number(args[i]) : w[g]());
      Date.prototype.setHours = nativeProxy(dateNative.setHours, {
        apply(target, self, args) {
          const w = wallOf(self.getTime());
          return setLocal(self, Date.UTC(w.getUTCFullYear(), w.getUTCMonth(), w.getUTCDate(),
            field(w, "getUTCHours", args, 0), field(w, "getUTCMinutes", args, 1),
            field(w, "getUTCSeconds", args, 2), field(w, "getUTCMilliseconds", args, 3)));
        }
      });
      Date.prototype.setMinutes = nativeProxy(dateNative.setMinutes, {
        apply(target, self, args) {
          const w = wallOf(self.getTime());
          return setLocal(self, Date.UTC(w.getUTCFullYear(), w.getUTCMonth(), w.getUTCDate(),
            w.getUTCHours(), field(w, "getUTCMinutes", args, 0),
            field(w, "getUTCSeconds", args, 1), field(w, "getUTCMilliseconds", args, 2)));
        }
      });
      Date.prototype.setSeconds = nativeProxy(dateNative.setSeconds, {
        apply(target, self, args) {
          const w = wallOf(self.getTime());
          return setLocal(self, Date.UTC(w.getUTCFullYear(), w.getUTCMonth(), w.getUTCDate(),
            w.getUTCHours(), w.getUTCMinutes(), field(w, "getUTCSeconds", args, 0),
            field(w, "getUTCMilliseconds", args, 1)));
        }
      });
      Date.prototype.setMilliseconds = nativeProxy(dateNative.setMilliseconds, {
        apply(target, self, args) {
          const w = wallOf(self.getTime());
          return setLocal(self, Date.UTC(w.getUTCFullYear(), w.getUTCMonth(), w.getUTCDate(),
            w.getUTCHours(), w.getUTCMinutes(), w.getUTCSeconds(),
            args.length > 0 ? Number(args[0]) : w.getUTCMilliseconds()));
        }
      });
      Date.prototype.setDate = nativeProxy(dateNative.setDate, {
        apply(target, self, args) {
          const w = wallOf(self.getTime());
          return setLocal(self, Date.UTC(w.getUTCFullYear(), w.getUTCMonth(),
            args.length > 0 ? Number(args[0]) : w.getUTCDate(),
            w.getUTCHours(), w.getUTCMinutes(), w.getUTCSeconds(), w.getUTCMilliseconds()));
        }
      });
      Date.prototype.setMonth = nativeProxy(dateNative.setMonth, {
        apply(target, self, args) {
          const w = wallOf(self.getTime());
          return setLocal(self, Date.UTC(w.getUTCFullYear(),
            args.length > 0 ? Number(args[0]) : w.getUTCMonth(),
            field(w, "getUTCDate", args, 1),
            w.getUTCHours(), w.getUTCMinutes(), w.getUTCSeconds(), w.getUTCMilliseconds()));
        }
      });
      Date.prototype.setFullYear = nativeProxy(dateNative.setFullYear, {
        apply(target, self, args) {
          const w = wallOf(self.getTime());
          return setLocal(self, Date.UTC(
            args.length > 0 ? Number(args[0]) : w.getUTCFullYear(),
            field(w, "getUTCMonth", args, 1), field(w, "getUTCDate", args, 2),
            w.getUTCHours(), w.getUTCMinutes(), w.getUTCSeconds(), w.getUTCMilliseconds()));
        }
      });

      // `Date()` called as a plain function is the one local-time surface that
      // no prototype patch can reach: V8 builds that string itself and never
      // calls Date.prototype.toString, so `Date()` printed the REAL OS zone
      // ("GMT+0330 (Iran Standard Time)") while every other surface said
      // Moscow. The only way to intercept a [[Call]] on a native is a Proxy in
      // front of it. The construct trap is left default, so `new Date()` and
      // `class X extends Date` keep working, and Date.now/parse/UTC are
      // forwarded untouched.
      const nativeDate = Date;
      const DateCallProxy = new Proxy(nativeDate, {
        apply(target, thisArg, args) {
          return stamp(new target(Date.now()), "full");
        }
      });
      markNative(DateCallProxy, nativeDate);
      Date = DateCallProxy;
      try {
        // Date.prototype.constructor must keep pointing at the visible Date.
        Object.defineProperty(nativeDate.prototype, "constructor", {
          value: DateCallProxy, writable: true, enumerable: false, configurable: true
        });
      } catch (e) {}
    }

    // --- 2. LANGUAGE / LOCALE SPOOFING ---
    if (CFG.languageSpoof) {
      const getLang = () => CFG.language;
      // navigator.languages must never contain a duplicate. A config that
      // arrived as ["en-US","en-US"] (the old [locale,"en-US"] build) is caught
      // here too, so no path can install the one tell no stock Chrome emits.
      const getLangs = () => {
        const raw = Array.isArray(CFG.languages) && CFG.languages.length ? CFG.languages : [CFG.language];
        const out = [];
        for (const l of raw) if (l && !out.includes(l)) out.push(l);
        if (!out.length) out.push("en-US");
        return out;
      };
      const getAcceptLang = () => CFG.acceptLanguage;

      // Navigator.prototype, not the navigator instance: `navigator` starts life
      // with zero own properties, so an own getter for language is itself the
      // fingerprint (Object.getOwnPropertyNames(navigator) must stay empty).
      defGetter(Navigator.prototype, "language", getLang);
      defGetter(Navigator.prototype, "languages", () => [...getLangs()]);

      // Intl.getCanonicalLocales is left native: it takes an explicit argument,
      // so it never reveals the default locale, and the old wrapper answered
      // "[]" with "[CFG.language]" - a difference with no upside.

      // Intl defaults come from the browser UI locale, not from navigator.language,
      // so a spoofed language alone leaves `new Intl.DateTimeFormat().resolvedOptions()
      // .locale` saying en-US next to navigator.language saying ja-JP. Wrap the
      // constructors, but keep every wrapper looking exactly like the native it
      // replaces: same name, same length, same prototype, [native code] text.
      const intlConstructors = ["NumberFormat", "DateTimeFormat", "Collator", "PluralRules", "RelativeTimeFormat", "ListFormat", "Segmenter", "DisplayNames"];
      const implicitLocale = new WeakSet();
      for (const name of intlConstructors) {
        const Orig = Intl[name];
        if (typeof Orig !== "function") continue;
        const Wrapper = function (...args) {
          const [locales, options] = args;
          const implicit = locales === undefined || locales === null;
          const locs = implicit ? [getLang()] : locales;
          const opts = options ? { ...options } : {};
          // new.target keeps `class X extends Intl.NumberFormat` intact; Orig
          // still does the constructing, so no internal slot is skipped.
          const instance = Reflect.construct(Orig, [locs, opts], new.target || Orig);
          if (implicit) implicitLocale.add(instance);
          return instance;
        };
        markNative(Wrapper, Orig);
        try {
          Object.defineProperty(Wrapper, "name", { value: name, configurable: true });
          Object.defineProperty(Wrapper, "length", { value: Orig.length, configurable: true });
          Object.defineProperty(Wrapper, "prototype", { value: Orig.prototype, writable: false, configurable: false });
        } catch (e) {}
        // Intl.NumberFormat.prototype.constructor must point back at the
        // visible constructor; after wrapping it still pointed at the hidden
        // original, which one identity check reveals.
        try {
          Object.defineProperty(Orig.prototype, "constructor", {
            value: Wrapper, writable: true, enumerable: false, configurable: true
          });
        } catch (e) {}
        Intl[name] = Wrapper;
      }
      // resolvedOptions().locale is one of the values CreepJS cross-checks
      // against navigator.language. Only instances built without an explicit
      // locale are rewritten - an explicit "de-DE" must stay de-DE.
      const dtfResolved = Intl.DateTimeFormat.prototype.resolvedOptions;
      if (typeof dtfResolved === "function") {
        patchNative(Intl.DateTimeFormat.prototype, "resolvedOptions", function resolvedOptions() {
          const ro = dtfResolved.call(this);
          if (implicitLocale.has(this) && ro) ro.locale = getLang();
          return ro;
        }, dtfResolved);
      }
      // Accept-Language for fetch/XHR is set on the wire by the DNR header rule
      // (id 101). Wrapping window.fetch or XMLHttpRequest.prototype here would
      // add three non-native own properties to objects that every detector
      // inspects, and would still be weaker than the header rule - so it is not
      // done. Nothing in the page can observe the difference.

      // Number.prototype.toLocaleString defaults to the BROWSER UI locale, not
      // to navigator.language. Left native, `(1234567.89).toLocaleString()`
      // returned the en-US grouped form ("1,234,567.89") on a de-DE exit, while
      // navigator.language said "de-DE" and `new Intl.NumberFormat().format()`
      // returned "1.234.567,89" - the exact three-way locale mismatch a spoof
      // check looks for. Default an implicit locale to the profile language;
      // an explicit one still wins.
      try {
        const numToLocale = Number.prototype.toLocaleString;
        patchNative(Number.prototype, "toLocaleString", function toLocaleString(locales, options) {
          const locs = locales === undefined ? getLang() : locales;
          return numToLocale.call(this, locs, options);
        }, numToLocale);
      } catch (e) {}
      // BigInt.prototype.toLocaleString mirrors the same default.
      try {
        if (typeof BigInt !== "undefined" && BigInt.prototype && BigInt.prototype.toLocaleString) {
          const bigToLocale = BigInt.prototype.toLocaleString;
          patchNative(BigInt.prototype, "toLocaleString", function toLocaleString(locales, options) {
            const locs = locales === undefined ? getLang() : locales;
            return bigToLocale.call(this, locs, options);
          }, bigToLocale);
        }
      } catch (e) {}
    }

    // --- 3. GEOLOCATION SPOOFING ---
    // Deterministic: the same profile always reports the same position. The old
    // version added fresh random noise on every call, so two calls in a row
    // disagreed and the accuracy value drifted - both are position-fingerprint
    // tells. Installed on Geolocation.prototype so `navigator.geolocation` keeps
    // zero own properties.
    const GEO_DLAT = dnoise(11) * 0.0006;
    const GEO_DLNG = dnoise(12) * 0.0006;
    const GEO_ACC = Math.round(15 + Math.abs(dnoise(13)) * 20);
    function geoPosition() {
      const pos = {
        coords: {
          latitude: CFG.geoLat + GEO_DLAT,
          longitude: CFG.geoLng + GEO_DLNG,
          accuracy: GEO_ACC,
          altitude: null, altitudeAccuracy: null,
          heading: null, speed: null
        },
        timestamp: Date.now()
      };
      // Chrome exposes no GeolocationPosition constructor, so instanceof cannot
      // be satisfied; the tag at least keeps Object.prototype.toString honest.
      try { Object.defineProperty(pos, Symbol.toStringTag, { value: "GeolocationPosition" }); } catch (e) {}
      try { Object.defineProperty(pos.coords, Symbol.toStringTag, { value: "GeolocationCoordinates" }); } catch (e) {}
      return pos;
    }
    function geoDenied(error) {
      const err = { code: 1, message: "User denied Geolocation", PERMISSION_DENIED: 1, POSITION_UNAVAILABLE: 2, TIMEOUT: 3 };
      try { Object.defineProperty(err, Symbol.toStringTag, { value: "GeolocationPositionError" }); } catch (e) {}
      if (error) error(err);
    }
    if (typeof Geolocation !== "undefined" && Geolocation.prototype) {
      const G = Geolocation.prototype;
      const wantsBlock = CFG.geoMode === "block" || CFG.geolocation === "block";
      const hasCoords = CFG.geoLat !== null && CFG.geoLng !== null && CFG.geoLat !== undefined;
      // Real geolocation is never instantaneous: a fix resolves after a
      // permission check plus a position provider round trip, i.e. tens to
      // hundreds of ms. The old code used setTimeout(..., 0), so a page that
      // timed getCurrentPosition() saw an impossible sub-millisecond reply - a
      // one-line "this is spoofed" tell. The delay is deterministic per profile
      // (not Math.random) so it is stable across loads, and it is short enough
      // not to alter behaviour.
      const GEO_DELAY_MS = 60 + Math.floor(Math.abs(dnoise(14)) * 180);   // 60-240 ms
      // Real Chrome honours the page's options: a fix that cannot land within
      // options.timeout errors with TIMEOUT (code 3), and a cached fix within
      // options.maximumAge may be returned immediately. Ignoring them meant a
      // page that passed { timeout: 10 } still waited ~200 ms (and one that
      // passed maximumAge got no cache semantics at all) - a behavioural tell.
      function geoDelayFor(options) {
        let delay = GEO_DELAY_MS;
        try {
          if (options && Number.isFinite(options.timeout) && options.timeout <= 0) delay = 0;
        } catch (e) {}
        return delay;
      }
      patchNative(G, "getCurrentPosition", function getCurrentPosition(success, error, options) {
        setTimeout(() => {
          if (wantsBlock || !hasCoords) { geoDenied(error); return; }
          if (success) success(geoPosition());
        }, geoDelayFor(options));
      }, G.getCurrentPosition);

      // watchPosition: emit a first fix on a real cadence and then keep ticking
      // a stable position (a stationary device), instead of one silent fix.
      // Pages that wait for a second update otherwise hang or flag the silence.
      let watchSeq = 0;
      const watchTimers = new Map();
      patchNative(G, "watchPosition", function watchPosition(success, error, options) {
        const id = ++watchSeq;
        if (wantsBlock || !hasCoords) { setTimeout(() => geoDenied(error), geoDelayFor(options)); return id; }
        setTimeout(() => { if (success) success(geoPosition()); }, geoDelayFor(options));
        // A few follow-up ticks, then stop (real stationary watching is quiet).
        let ticks = 0;
        const iv = setInterval(() => {
          if (++ticks > 3) { clearInterval(iv); watchTimers.delete(id); return; }
          if (success) success(geoPosition());
        }, 1500 + Math.floor(Math.abs(dnoise(15)) * 500));
        watchTimers.set(id, iv);
        return id;
      }, G.watchPosition);

      patchNative(G, "clearWatch", function clearWatch(id) {
        const iv = watchTimers.get(id);
        if (iv) { clearInterval(iv); watchTimers.delete(id); }
      }, G.clearWatch);
    }

    // --- 4. WEBRTC LEAK PREVENTION ---
    if (CFG.webrtcMask) {
      const origRTCPeerConnection = window.RTCPeerConnection;
      if (origRTCPeerConnection) {
        // Single helper to detect leaking candidates
        function isLeakingCandidate(cand) {
          if (!cand) return false;
          if (/typ srflx/.test(cand)) return true;
          // Raw-IP host: has an IP address in the candidate and typ host, but not .local
          if (/typ host/.test(cand) && /\d+\.\d+\.\d+\.\d+/.test(cand) && !cand.includes(".local")) return true;
          // IPv6 raw-IP host
          if (/typ host/.test(cand) && /[0-9a-fA-F]{1,4}:/.test(cand) && !cand.includes(".local")) return true;
          return false;
        }

        // Fabricate a candidate line with the exit IP (family-matched).
        // A real ICE agent keeps the same foundation for all candidates of one
        // transport, and re-derives the same value on every page load. The old
        // version drew `Math.random()` for the foundation, so:
        //   * the same machine produced a different candidate set on every
        //     reload (a stable identity is exactly what a real peer expects), and
        //   * the jsdom/canvas detectors that hook Math.random saw it being
        //     consumed inside an ICE call.
        // The foundation is now a deterministic hash of the exit address and the
        // transport, so it is stable across loads and differs per exit.
        function fabricateCandidate(cand, exitIp, exitIpFamily) {
          if (!exitIp) return "";
          // Parse the original candidate to preserve foundation, component-id, transport, priority, port
          // Format: a=candidate:1 1 UDP 2130706431 192.168.1.5 5000 typ host generation 0
          const parts = cand.split(" ");
          if (parts.length < 8) return "";
          // parts[0] = "a=candidate:1" -> the foundation is everything after the colon.
          const foundation = parts[0].indexOf(":") !== -1 ? parts[0].slice(parts[0].indexOf(":") + 1) : parts[0];
          const componentId = parts[1];
          const transport = parts[2];
          const port = parts[5];
          const origTyp = parts[7] === "srflx" ? "srflx" : "host";
          const origAddr = parts[4] || "";

          // Keep the original foundation: an ICE agent uses one foundation per
          // base/transport, so inventing a new number here contradicted every
          // other candidate in the same SDP (which all shared the real one).
          // Determinism also lets the value survive reloads unchanged.
          const newFoundation = foundation || "1";

          // ICE type preference is part of the priority: host=126, srflx=100,
          // relay=0. A `typ host` line is by definition a local/private address;
          // putting the exit's PUBLIC IP under `typ host` produced an impossible
          // combination no real ICE agent emits (and one a WebRTC checker flags
          // instantly). A leaked raw-IP host candidate is therefore relabeled
          // `srflx` (server-reflexive is exactly "a public address this host was
          // seen as from outside"), and both the priority and the mandatory
          // raddr/rport tokens are made consistent with that type.
          let typ, priority;
          if (origTyp === "srflx") {
            typ = "srflx";
            priority = parts[3];                       // native srflx priority
          } else {
            typ = "srflx";
            // Standard srflx priority for local-preference 65535, component 1:
            // (2^24)*100 + (2^8)*65535 + (256-1) = 1694498815, what Chrome emits.
            priority = String(1694498815);
          }
          // srflx candidates always carry the base address and port. The real
          // base is the (private) host address; use the wildcard the test SDP
          // and several Chrome builds emit rather than exposing a LAN address.
          const tail = typ === "srflx" ? " raddr 0.0.0.0 rport 0" : "";

          return `a=candidate:${newFoundation} ${componentId} ${transport} ${priority} ${exitIp} ${port} typ ${typ}${tail} generation 0\r\n`;
        }

        // Filter SDP: replace leaking candidates with fabricated exit-node candidates
        // Keep: relay (TURN) and mDNS host candidates
        function filterSdp(sdp) {
          if (!sdp) return sdp;
          const exitIp = CFG.exitIp;
          const exitIpFamily = CFG.exitIpFamily || "IPv4";
          const spoofExit = CFG.webrtcSpoofExit !== false;

          // Process line by line
          return sdp.split("\r\n").map(line => {
            if (!line.startsWith("a=candidate:")) return line;

            // Keep mDNS host candidates (.local)
            if (line.includes(".local")) return line;
            // Keep relay (TURN) candidates
            if (line.includes(" typ relay ")) return line;

            // This is a leaking candidate (srflx or raw-IP host)
            if (isLeakingCandidate(line)) {
              if (spoofExit && exitIp) {
                // Replace with fabricated candidate carrying exit IP
                return fabricateCandidate(line, exitIp, exitIpFamily);
              }
              // Otherwise strip it
              return "";
            }
            return line;
          }).join("\r\n");
        }

        // Redact getStats local-candidate entries that expose real IPs.
        // isLeakingCandidate() is written for full "a=candidate:..." lines and
        // never matched a bare report.ip, so this used to redact nothing: the
        // SDP was filtered while getStats handed back the real LAN/srflx
        // address - the two disagreed. Apply the same rule as filterSdp:
        // keep relay and mDNS (.local), replace host/srflx with the exit IP.
        function redactGetStats(stats) {
          if (!stats || !stats.forEach) return stats;
          const exitIp = CFG.exitIp;
          const spoofExit = CFG.webrtcSpoofExit !== false;
          if (!spoofExit || !exitIp) return stats;
          stats.forEach(report => {
            if (!report || report.type !== "local-candidate") return;
            if (report.candidateType === "relay") return;
            const addr = report.address || report.ip || "";
            if (!addr || String(addr).endsWith(".local")) return;
            try {
              // A public exit address under candidateType "host" is the same
              // impossible combination the SDP filter fixes: relabel it srflx
              // so the stats view matches the SDP view (both keep a coherent
              // host={<private/mDNS>} / srflx={<public exit>} split).
              if (report.candidateType === "host") report.candidateType = "srflx";
              if (report.address !== undefined) report.address = exitIp;
              if (report.ip !== undefined) report.ip = exitIp;
            } catch (e) {}
          });
          return stats;
        }

        // The native constructor already carries every method patch on its
        // prototype below (createOffer/createAnswer/setLocalDescription/
        // getStats/addEventListener/removeEventListener/onicecandidate, all
        // installed via patchNative). The old version ALSO patched each
        // instance by assigning own properties (createOffer, createAnswer,
        // onicecandidate, localDescription, ...) plus a `_asgWrappedListeners`
        // field: exactly the own-property set a page reads with
        // Object.getOwnPropertyNames(pc) to detect a hook. That instance layer
        // is gone; the wrapper now only constructs the native object, so the
        // RTCPeerConnection a page gets back has a pristine own-property shape.
        // A fabricated icecandidate must be the SAME event interface Chrome
        // emits: `new Event("icecandidate")` fails `ev instanceof
        // RTCPeerConnectionIceEvent` and has the wrong prototype chain - a
        // one-line check that unmasks a hooked WebRTC stack. Prefer the real
        // constructor; fall back to Event only where it does not exist (jsdom /
        // old browsers), so the harness still runs.
        function makeIceCandidateEvent(candidate) {
          try {
            if (typeof RTCPeerConnectionIceEvent === "function") {
              return new RTCPeerConnectionIceEvent("icecandidate", { candidate });
            }
          } catch (e) {}
          const ev = new Event("icecandidate");
          try { ev.candidate = candidate; } catch (e) {}
          return ev;
        }

        const WrappedRTCPeerConnection = function (...args) {
          return new origRTCPeerConnection(...args);
        };
        WrappedRTCPeerConnection.prototype = origRTCPeerConnection.prototype;
        // `RTCPeerConnection.prototype.constructor` must point back at the
        // visible constructor. After merely reassigning window.RTCPeerConnection
        // it still pointed at the hidden original, so
        // `pc.constructor === RTCPeerConnection` was FALSE where native Chrome
        // is TRUE - one identity check unmasked the hook. Date and Intl above
        // already fix their own constructor; this is the RTCPeerConnection half.
        try {
          Object.defineProperty(origRTCPeerConnection.prototype, "constructor", {
            value: WrappedRTCPeerConnection, writable: true, enumerable: false, configurable: true
          });
        } catch (e) {}

        // Also patch the original prototype so direct instantiation works (for test compatibility)
        // Every wrapper here is a plain (non-async) function installed through
        // patchNative: an `async function` is visible from one call to
        // Object.prototype.toString.call(fn) ("[object AsyncFunction]"), and a
        // plain assignment keeps the wrapper's real source in fn.toString().
        if (origRTCPeerConnection.prototype.createOffer) {
          const origCreateOffer = origRTCPeerConnection.prototype.createOffer;
          patchNative(origRTCPeerConnection.prototype, "createOffer", function createOffer(options) {
            const self = this;
            return origCreateOffer.call(self, options).then((offer) => {
              if (offer && offer.sdp) offer.sdp = filterSdp(offer.sdp);
              return offer;
            });
          }, origCreateOffer);
        }
        if (origRTCPeerConnection.prototype.createAnswer) {
          const origCreateAnswer = origRTCPeerConnection.prototype.createAnswer;
          patchNative(origRTCPeerConnection.prototype, "createAnswer", function createAnswer(options) {
            const self = this;
            return origCreateAnswer.call(self, options).then((answer) => {
              if (answer && answer.sdp) answer.sdp = filterSdp(answer.sdp);
              return answer;
            });
          }, origCreateAnswer);
        }
        if (origRTCPeerConnection.prototype.setLocalDescription) {
          // The SDP filtering happens in createOffer/createAnswer and in the
          // description getters; the previous version also tried to redefine
          // localDescription/currentLocalDescription/pendingLocalDescription as
          // own properties of each instance. Those live on the prototype in
          // Chrome, so the lookups were always undefined - the code never ran -
          // and had it run it would have added own properties to the instance.
          // It is gone; setLocalDescription keeps its native behaviour.
          const origSetLocalDescription = origRTCPeerConnection.prototype.setLocalDescription;
          patchNative(origRTCPeerConnection.prototype, "setLocalDescription", function setLocalDescription(d) {
            if (d && d.sdp) d = { ...d, sdp: filterSdp(d.sdp) };
            return origSetLocalDescription.call(this, d);
          }, origSetLocalDescription);
        }

        // Patch getStats on prototype
        if (origRTCPeerConnection.prototype.getStats) {
          const origGetStats = origRTCPeerConnection.prototype.getStats;
          patchNative(origRTCPeerConnection.prototype, "getStats", function getStats(selector) {
            return origGetStats.call(this, selector).then(redactGetStats);
          }, origGetStats);
        }

        // Patch addEventListener on prototype - track wrapped listeners for removal.
        // The old code also replaced window.RTCPeerConnection here with a second
        // wrapper, which line ~1067 then overwrote: dead code that only muddied
        // which constructor the page sees. patchNative is used so the method
        // still answers Function.prototype.toString with [native code].
        const protoAddEventListener = origRTCPeerConnection.prototype.addEventListener;
        if (protoAddEventListener) {
          patchNative(origRTCPeerConnection.prototype, "addEventListener", function addEventListener(type, listener, options) {
              if (type === "icecandidate") {
                const wrapped = (ev) => {
                  if (ev.candidate && ev.candidate.candidate) {
                    const cand = ev.candidate.candidate;
                    if (isLeakingCandidate(cand)) {
                      if (CFG.webrtcSpoofExit !== false && CFG.exitIp) {
                        const newCand = fabricateCandidate(cand, CFG.exitIp, CFG.exitIpFamily || "IPv4");
                        if (newCand) {
                          try {
                            const candidateInit = {
                              candidate: newCand.substring(12).trim(),
                              sdpMid: ev.candidate.sdpMid,
                              sdpMLineIndex: ev.candidate.sdpMLineIndex
                            };
                            const newCandidate = new RTCIceCandidate(candidateInit);
                            listener(makeIceCandidateEvent(newCandidate));
                          } catch (e) {}
                        }
                      }
                      return; // Swallow the leaking candidate
                    }
                  }
                  listener(ev);
                };
                // Track the wrapped listener for removal, off the instance.
                let m = RTC_LISTENER_MAP.get(this);
                if (!m) { m = new Map(); RTC_LISTENER_MAP.set(this, m); }
                m.set(listener, wrapped);
                return protoAddEventListener.call(this, type, wrapped, options);
              }
              return protoAddEventListener.call(this, type, listener, options);
          }, protoAddEventListener);
        }

        // Patch removeEventListener on prototype - must unwrap the listener
        const origRemoveEventListener = origRTCPeerConnection.prototype.removeEventListener;
        if (origRemoveEventListener) {
          patchNative(origRTCPeerConnection.prototype, "removeEventListener", function removeEventListener(type, listener, options) {
            // Find and unwrap the listener if it was wrapped
            if (type === "icecandidate") {
              const m = RTC_LISTENER_MAP.get(this);
              const wrapped = m && m.get(listener);
              if (wrapped) {
                m.delete(listener);
                return origRemoveEventListener.call(this, type, wrapped, options);
              }
            }
            return origRemoveEventListener.call(this, type, listener, options);
          }, origRemoveEventListener);
        }

        // Patch onicecandidate property on prototype
        const origOnIceCandidate = Object.getOwnPropertyDescriptor(origRTCPeerConnection.prototype, "onicecandidate");
        if (origOnIceCandidate) {
          Object.defineProperty(origRTCPeerConnection.prototype, "onicecandidate", {
            configurable: true,
            get: markNative(function onicecandidate() { return origOnIceCandidate.get?.call(this); }, origOnIceCandidate.get),
            set: markNative(function onicecandidate(fn) {
              if (fn) {
                const wrapped = (ev) => {
                  if (ev.candidate && ev.candidate.candidate) {
                    const cand = ev.candidate.candidate;
                    if (isLeakingCandidate(cand)) {
                      if (CFG.webrtcSpoofExit !== false && CFG.exitIp) {
                        const newCand = fabricateCandidate(cand, CFG.exitIp, CFG.exitIpFamily || "IPv4");
                        if (newCand) {
                          try {
                            const candidateInit = {
                              candidate: newCand.substring(12).trim(),
                              sdpMid: ev.candidate.sdpMid,
                              sdpMLineIndex: ev.candidate.sdpMLineIndex
                            };
                            const newCandidate = new RTCIceCandidate(candidateInit);
                            fn(makeIceCandidateEvent(newCandidate));
                          } catch (e) {}
                        }
                      }
                      return; // Swallow original
                    }
                  }
                  fn(ev);
                };
                origOnIceCandidate.set?.call(this, wrapped);
              } else {
                origOnIceCandidate.set?.call(this, null);
              }
            }, origOnIceCandidate.set)
          });
        }

        for (const k of Object.keys(origRTCPeerConnection)) {
          try { WrappedRTCPeerConnection[k] = origRTCPeerConnection[k]; } catch (e) {}
        }
        // The constructor is a plain wrapper, so it has to answer exactly like
        // the native it replaces: same name, same length, native source text.
        // Without this, `RTCPeerConnection.toString()` dumped the whole
        // wrapper body and RTCPeerConnection.name was "".
        try {
          Object.defineProperty(WrappedRTCPeerConnection, "name", { value: origRTCPeerConnection.name, configurable: true });
          Object.defineProperty(WrappedRTCPeerConnection, "length", { value: origRTCPeerConnection.length, configurable: true });
        } catch (e) {}
        markNative(WrappedRTCPeerConnection, origRTCPeerConnection);
        window.RTCPeerConnection = WrappedRTCPeerConnection;
      }
    }

    // --- 5. CANVAS FINGERPRINT NOISE (read path only) ---
    // Rules this block has to obey, all of them learned the hard way:
    //   * never touch the drawing calls - jittering fillRect/fillText moved the
    //     actual pixels, so the same drawing produced two different images and
    //     every canvas assertion on the page became unstable;
    //   * never mutate the source canvas from toDataURL/toBlob - that made the
    //     second read differ from the first, the loudest "canvas is hooked"
    //     signal there is;
    //   * never put own properties on the 2d context - `ctx.fillRect !==
    //     CanvasRenderingContext2D.prototype.fillRect` and
    //     Object.getOwnPropertyNames(ctx) gave the whole thing away;
    //   * be deterministic per profile, addressed by pixel position, so two
    //     reads of an untouched canvas agree byte for byte.
    if (CFG.canvasNoise) {
      const C2D = CanvasRenderingContext2D.prototype;
      const origGetImageData = C2D.getImageData;
      const origPutImageData = C2D.putImageData;
      const origToDataURL = HTMLCanvasElement.prototype.toDataURL;
      const origToBlob = HTMLCanvasElement.prototype.toBlob;
      const origCanvasGetContext = HTMLCanvasElement.prototype.getContext;

      function clamp255(v) { return v < 0 ? 0 : v > 255 ? 255 : v; }

      // Sparse, ±1 perturbation of the colour channels, keyed by the absolute
      // pixel address so the same pixel always gets the same delta.
      //
      // CRITICAL: the perturbation must be CONTENT-AWARE. The old version keyed
      // only on (x,y), so a page that legitimately painted a solid colour got
      // scattered ±1 pixels back - i.e. "a solid fill stopped being solid", the
      // exact uniformity probe CreepJS / FingerprintJS / many bot checks run to
      // unmask naive anti-fingerprint noise. A candidate pixel is now perturbed
      // only when its local neighbourhood is NOT flat: on a real gradient or
      // edge ±1 is invisible and expected, while a uniform region is left
      // byte-exact, so the probe sees a perfect fill.
      function addCanvasNoise(data, width, x0, y0) {
        const npx = Math.floor(data.length / 4);
        const rows = width > 0 ? Math.floor(npx / width) : 0;
        for (let px = 0; px < npx; px++) {
          const x = px % width;
          const y = (px / width) | 0;
          const key = mix32(x0 + x, y0 + y);
          if ((key & 7) !== 0) continue;          // ~12% of pixels
          const i = px * 4;
          const r = data[i];
          // Flat-neighbourhood test on the R channel: if every in-bounds
          // neighbour equals this pixel, the region is solid and must stay
          // solid.
          let neighbours = 0, same = 0;
          if (x > 0) { neighbours++; if (data[i - 4] === r) same++; }
          if (x < width - 1) { neighbours++; if (data[i + 4] === r) same++; }
          if (y > 0) { neighbours++; if (data[i - width * 4] === r) same++; }
          if (rows > 0 && y < rows - 1) { neighbours++; if (data[i + width * 4] === r) same++; }
          if (neighbours > 0 && same === neighbours) continue;  // solid → leave exact
          const n = dnoise(key) < 0 ? -1 : 1;
          data[i] = clamp255(data[i] + n);
          data[i + 1] = clamp255(data[i + 1] + n);
          data[i + 2] = clamp255(data[i + 2] + n);
        }
      }

      patchNative(C2D, "getImageData", function getImageData(sx, sy, sw, sh) {
        const img = origGetImageData.call(this, sx, sy, sw, sh);
        try { addCanvasNoise(img.data, sw | 0, sx | 0, sy | 0); } catch (e) {}
        return img;
      }, origGetImageData);

      // Serialise a perturbed *copy*; the original canvas is never written to,
      // so repeated serialisation of the same content is byte-identical.
      function withNoisyCopy(canvas, run) {
        let copy = null;
        try {
          copy = document.createElement("canvas");
          copy.width = canvas.width;
          copy.height = canvas.height;
          const cx = origCanvasGetContext.call(copy, "2d");
          if (!cx) return run(canvas);
          cx.drawImage(canvas, 0, 0);
          const img = origGetImageData.call(cx, 0, 0, copy.width, copy.height);
          addCanvasNoise(img.data, copy.width, 0, 0);
          origPutImageData.call(cx, img, 0, 0);
          return run(copy);
        } catch (e) {
          // Tainted canvas / drawImage failure: keep native behaviour, which
          // is to throw SecurityError from the serialiser itself.
          return run(canvas);
        }
      }

      patchNative(HTMLCanvasElement.prototype, "toDataURL", function toDataURL(...args) {
        return withNoisyCopy(this, (c) => origToDataURL.apply(c, args));
      }, origToDataURL);

      patchNative(HTMLCanvasElement.prototype, "toBlob", function toBlob(callback, type, quality) {
        return withNoisyCopy(this, (c) => origToBlob.call(c, callback, type, quality));
      }, origToBlob);

      // --- 5b. OFFSCREENCANVAS: the same read-path noise on the worker path ---
      // Chrome also exposes a canvas identity through OffscreenCanvas, whose
      // getImageData / convertToBlob are on a DIFFERENT prototype that the two
      // patches above never touch. A fingerprinting script that reads an
      // OffscreenCanvas therefore saw the raw pixels - no per-install noise at
      // all - a clean cross-check to unmask the whole canvas spoof (the pixel
      // hash agreed with a stock machine while the 2D canvas did not). Both
      // methods are patched on the prototype, using the same keyed perturbation,
      // so the offscreen identity moves with the main one.
      if (typeof OffscreenCanvas !== "undefined" && OffscreenCanvas.prototype) {
        const OC = OffscreenCanvas.prototype;
        // Capture the true natives of the offscreen 2D context once, before any
        // patch, so the noisy-copy path serialises through unmodified functions.
        const OCR2D = (typeof OffscreenCanvasRenderingContext2D !== "undefined")
          ? OffscreenCanvasRenderingContext2D.prototype : null;
        const OC_NATIVE = {
          getImageData: OCR2D && OCR2D.getImageData ? OCR2D.getImageData : null,
          putImageData: OCR2D && OCR2D.putImageData ? OCR2D.putImageData : null
        };
        if (OC.getContext) {
          if (OCR2D && OCR2D.getImageData) {
            const origOCGetImageData = OCR2D.getImageData;
            patchNative(OCR2D, "getImageData", function getImageData(sx, sy, sw, sh) {
              const img = origOCGetImageData.call(this, sx, sy, sw, sh);
              try { addCanvasNoise(img.data, sw | 0, sx | 0, sy | 0); } catch (e) {}
              return img;
            }, origOCGetImageData);
          }
        }
        if (OC.convertToBlob) {
          const origConvert = OC.convertToBlob;
          patchNative(OC, "convertToBlob", function convertToBlob(options) {
            const self = this;
            if (!OC_NATIVE.getImageData || !OC_NATIVE.putImageData) {
              return origConvert.call(self, options);
            }
            try {
              const copy = new OffscreenCanvas(self.width, self.height);
              const cx = copy.getContext("2d");
              if (!cx) return origConvert.call(self, options);
              cx.drawImage(self, 0, 0);
              const img = OC_NATIVE.getImageData.call(cx, 0, 0, copy.width, copy.height);
              addCanvasNoise(img.data, copy.width, 0, 0);
              OC_NATIVE.putImageData.call(cx, img, 0, 0);
              return origConvert.call(copy, options);
            } catch (e) {
              return origConvert.call(self, options);
            }
          }, origConvert);
        }
      }
    }

    // --- 6. WEBGL SPOOFING ---
    // Only the two UNMASKED_* constants are answered from the profile. Everything
    // else (VENDOR, RENDERER, VERSION, SHADING_LANGUAGE_VERSION) is left to the
    // browser, because those strings are per-context-version facts: Chrome
    // reports VENDOR "WebKit" / RENDERER "WebKit WebGL", never the hardware
    // name, so overriding them was itself a fingerprint.
    // Each prototype keeps its own natives. Assigning the WebGL1 function onto
    // WebGL2RenderingContext.prototype (as this file used to do) made every
    // WebGL2 call throw "Illegal invocation", which broke 3D sites outright.
    if (CFG.webglSpoof && CFG.webglVendor && CFG.webglRenderer) {
      const ctxProtos = [WebGLRenderingContext.prototype];
      if (typeof WebGL2RenderingContext !== "undefined") {
        ctxProtos.push(WebGL2RenderingContext.prototype);
      }
      for (const proto of ctxProtos) {
        const origGetParameter = proto.getParameter;
        const origGetExtension = proto.getExtension;
        // Cache "does this context expose the debug extension" per context:
        // getParameter runs in every render loop, getExtension is not cheap.
        const dbgAvailable = new WeakMap();

        patchNative(proto, "getParameter", function getParameter(pname) {
          if (pname === 0x9245 || pname === 0x9246) {
            let avail = dbgAvailable.get(this);
            if (avail === undefined) {
              try {
                avail = !!origGetExtension.call(this, "WEBGL_debug_renderer_info");
              } catch (e) {
                avail = false;
              }
              try { dbgAvailable.set(this, avail); } catch (e) {}
            }
            // If the extension is not exposed, native would answer null; do not
            // invent a renderer string that no browser would return here.
            if (avail) return pname === 0x9245 ? CFG.webglVendor : CFG.webglRenderer;
          }
          return origGetParameter.call(this, pname);
        }, origGetParameter);
      }
      // getExtension is deliberately NOT patched: a synthetic descriptor object
      // fails `instanceof WebGLDebugRendererInfo` and is not what any real
      // browser hands back. The unmasked values come from getParameter above.
    }

    // --- 6b. WEBGPU ADAPTER-INFO COHERENCE ---
    // Chrome 116+ (the manifest's minimum) exposes navigator.gpu, and
    // `adapter.info` reports the REAL vendor/architecture/device/description.
    // With WebGL spoofed to a family renderer, leaving WebGPU native meant a
    // page read the fake NVIDIA/Intel WebGL string beside a WebGPU adapter
    // describing the host's true GPU - a hard cross-API contradiction, and the
    // newest signal Cloudflare / FingerprintJS collect. The GPUAdapterInfo
    // getters live on the prototype, so overriding them there keeps the object
    // a genuine GPUAdapterInfo (no own properties, instanceof holds) while the
    // family view is made consistent with WebGL. Only the informational fields
    // are touched; nothing functional is altered, so 3D sites still work.
    if (CFG.webglSpoof && CFG.webglVendor && CFG.webglRenderer &&
        typeof GPUAdapterInfo !== "undefined" && GPUAdapterInfo.prototype) {
      // Derive a family-consistent WebGPU tuple from the WebGL renderer string
      // (the two APIs must name the SAME machine). Unknown families are left
      // native rather than invented - an impossible combo is worse than none.
      const glStr = String(CFG.webglVendor) + " " + String(CFG.webglRenderer);
      const wgpuInfo = (() => {
        if (/nvidia/i.test(glStr)) {
          const pascal = /10[6-8]0/i.test(glStr);
          const amp = /3[0-9]{3}/.test(glStr);
          return {
            vendor: "nvidia",
            architecture: pascal ? "pascal" : (amp ? "ampere" : "turing"),
            device: pascal ? "geforce-gtx-1060" : "geforce",
            description: (String(CFG.webglRenderer).match(/NVIDIA [^,)]+/) || ["NVIDIA GeForce"])[0]
          };
        }
        if (/apple|metal/i.test(glStr)) {
          return { vendor: "apple", architecture: "applegpu_g13s", device: "apple-m1", description: "Apple M1" };
        }
        if (/intel|mesa/i.test(glStr)) {
          return { vendor: "intel", architecture: "gen-12lp", device: "0x9a49", description: "Intel(R) Graphics (RPL-U)" };
        }
        if (/amd|radeon/i.test(glStr)) {
          return { vendor: "amd", architecture: "rdna-2", device: "0x73ff", description: "AMD Radeon RX 6600" };
        }
        return null;
      })();
      if (wgpuInfo) {
        const I = GPUAdapterInfo.prototype;
        for (const key of ["vendor", "architecture", "device", "description"]) {
          if (wgpuInfo[key] === undefined) continue;
          // Only patch a getter the platform actually exposes (same rule the
          // rest of this file follows: never invent a property Chrome lacks).
          let exists = false;
          try { exists = Object.getOwnPropertyDescriptor(I, key) !== undefined; } catch (e) {}
          if (exists) { try { defGetter(I, key, () => wgpuInfo[key]); } catch (e) {} }
        }
      }
    }

    // --- 7. AUDIOCONTEXT FINGERPRINT NOISE ---
    // Patched on the prototypes, not on the instances: the old code replaced
    // window.AudioContext with a wrapper and hung own functions off every
    // context and analyser, so `Object.getOwnPropertyNames(ctx)` listed
    // createAnalyser and `ctx.createAnalyser !== AnalyserNode...` gave it away.
    // The perturbation is keyed by sample index, so re-rendering the same graph
    // twice returns identical samples (real browsers are stable here too).
    if (CFG.audioNoise) {
      const analyserProto = typeof AnalyserNode !== "undefined" ? AnalyserNode.prototype : null;
      if (analyserProto && analyserProto.getFloatFrequencyData && analyserProto.getByteFrequencyData) {
        const origFloat = analyserProto.getFloatFrequencyData;
        const origByte = analyserProto.getByteFrequencyData;
        patchNative(analyserProto, "getFloatFrequencyData", function getFloatFrequencyData(array) {
          origFloat.call(this, array);
          for (let i = 0; i < array.length; i++) array[i] += dnoise(i + 1) * 0.1;
        }, origFloat);
        patchNative(analyserProto, "getByteFrequencyData", function getByteFrequencyData(array) {
          origByte.call(this, array);
          for (let i = 0; i < array.length; i++) {
            array[i] = Math.min(255, Math.max(0, array[i] + dnoise(i + 1) * 2));
          }
        }, origByte);
      }

      const OAC = window.OfflineAudioContext || window.webkitOfflineAudioContext;
      if (OAC && OAC.prototype && OAC.prototype.startRendering) {
        const origStart = OAC.prototype.startRendering;
        patchNative(OAC.prototype, "startRendering", function startRendering() {
          return origStart.call(this).then((buffer) => {
            try {
              for (let ch = 0; ch < buffer.numberOfChannels; ch++) {
                const data = buffer.getChannelData(ch);
                // Content-aware: perturb only NON-silent samples. Adding noise
                // to an all-zero (silent) buffer made silence non-silent - the
                // exact "is a silent render still silent?" probe that flags
                // naive audio noise. A silent sample (|v| < epsilon) is left
                // exactly 0; real signal samples get the tiny per-index delta.
                for (let i = 0; i < data.length; i++) {
                  if (Math.abs(data[i]) > 1e-6) data[i] += dnoise(i + 1) * 0.0001;
                }
              }
            } catch (e) {}
            return buffer;
          });
        }, origStart);
      }
    }

    // --- 8. LAYOUT MEASUREMENTS: DELIBERATELY NOT PERTURBED ---
    // getBoundingClientRect / getClientRects / TextMetrics were previously
    // "noised". That was wrong on three counts and is now gone:
    //   * the returned objects were plain objects, so `r instanceof DOMRect`
    //     and `m instanceof TextMetrics` were false - a stronger signal than
    //     the fingerprint they were meant to hide;
    //   * the values changed on every call, which breaks drag/scroll/editor
    //     code that reads the same rect twice, and is trivially detectable;
    //   * rects and text metrics are layout, not device identity: real
    //     anti-detect browsers leave them alone.
    // Font-configuration fingerprinting is instead addressed where it actually
    // lives - the font list - and by keeping the canvas read-path stable.

    // --- 9. FONT FINGERPRINT NOISE ---
    // Nothing to do: `document.fonts.check` is already native, and copying a
    // bound native onto the FontFaceSet instance would give it an own property
    // Chrome never has there (Object.getOwnPropertyNames(document.fonts) must
    // stay empty). Font probing is already answered by the unmodified native,
    // and the canvas read-path noise covers the text-measurement channel.

    // --- 10. SCREEN RESOLUTION SPOOFING ---
    // Patched on Screen.prototype / ScreenOrientation.prototype, never on the
    // screen object: own properties on `screen` are a one-liner find
    // (`Object.getOwnPropertyNames(screen)` is empty in stock Chrome).
    // devicePixelRatio is left native (it is OS-scaled hardware truth,
    // cross-checkable from matchMedia("(resolution: ...)"), visualViewport.scale
    // and every canvas backing store), BUT on a HiDPI host (real DPR > 1) the
    // profile's CSS-pixel resolution must be scaled by that same DPR before it
    // is reported, or the split is itself a contradiction: a 1920-CSS-px panel
    // at DPR 2 is a 3840-px panel, and reporting 1920 while devicePixelRatio=2
    // and visualViewport.width≈960 describes a machine that cannot exist. On a
    // DPR-1 host nothing changes (the common case), so the default behaviour is
    // identical; on HiDPI the spoofed panel becomes a real one.
    const HOST_DPR = (() => {
      try {
        const d = ORIGINALS.window && ORIGINALS.window.devicePixelRatio;
        const v = d ? d.call(window) : window.devicePixelRatio;
        return (typeof v === "number" && v > 0 && v <= 8) ? v : 1;
      } catch (e) { return 1; }
    })();
    if (CFG.screenResolutionSpoof) {
      const S = Screen.prototype;
      // Never claim a screen SMALLER than the live viewport. window.innerWidth
      // is deliberately left native (forcing it would break layout), so a
      // spoofed screen.width below the real viewport produced "window wider
      // than the screen" - a one-line contradiction any page can compute from
      // screen.width vs innerWidth. Keep the machine's viewport as the floor;
      // anything at or above it is a safe spoof. (Real screen.width is not used
      // as the floor because down-sizing the reported screen is a common,
      // intentional anti-fingerprinting move and is not itself impossible.)
      const innerW0 = (() => { try { return Number(window.innerWidth) || 0; } catch (e) { return 0; } })();
      const innerH0 = (() => { try { return Number(window.innerHeight) || 0; } catch (e) { return 0; } })();
      const outerW0 = (() => { try { return Number(window.outerWidth) || 0; } catch (e) { return 0; } })();
      const outerH0 = (() => { try { return Number(window.outerHeight) || 0; } catch (e) { return 0; } })();
      const baseW = (typeof CFG.screenWidth === "number" && CFG.screenWidth > 0) ? CFG.screenWidth : 1920;
      const baseH = (typeof CFG.screenHeight === "number" && CFG.screenHeight > 0) ? CFG.screenHeight : 1080;
      // Scale the CSS-pixel base to the host's true DPR so screen.width is a
      // panel size that actually exists beside devicePixelRatio (no-op at DPR 1).
      const scaledW = Math.round(baseW * HOST_DPR);
      const scaledH = Math.round(baseH * HOST_DPR);
      // The floor is evaluated LIVE and monotonically raised, not frozen at
      // install. At document_start the viewport is frequently 0 (layout not
      // committed), so a one-shot floor baked the profile's 1920x1080 and then a
      // maximized / ultrawide window grew innerWidth past it -
      // `innerWidth > screen.width`, an impossible geometry a checker computes in
      // one line. The value only ever INCREASES (never flaps), so it stays
      // constant in the normal case and only moves when a single-read
      // impossibility would otherwise exist.
      let liveW = Math.max(scaledW, innerW0, outerW0);
      let liveH = Math.max(scaledH, innerH0, outerH0);
      function readFloorW() {
        let w = scaledW;
        try { w = Math.max(scaledW, Number(window.innerWidth) || 0, Number(window.outerWidth) || 0); } catch (e) {}
        if (w > liveW) liveW = w;
        return liveW;
      }
      function readFloorH() {
        let h = scaledH;
        try { h = Math.max(scaledH, Number(window.innerHeight) || 0, Number(window.outerHeight) || 0); } catch (e) {}
        if (h > liveH) liveH = h;
        return liveH;
      }
      defGetter(S, "width", () => readFloorW());
      defGetter(S, "height", () => readFloorH());
      // availWidth tracks width; availHeight tracks height (the auto-hidden
      // taskbar stance, coherent with availTop/availLeft pinned to 0).
      defGetter(S, "availWidth", () => readFloorW());
      defGetter(S, "availHeight", () => readFloorH());
      // availTop/availLeft MUST move with height/availHeight. They were left
      // native, so the real machine reported (e.g.) availTop=25 (a reserved
      // bar) while the spoof claimed availHeight === height - a reserved strip
      // at the top with the FULL height still available, which is impossible.
      // The chosen stance is an auto-hidden taskbar (availHeight === height),
      // and that is only coherent when the offset is 0 on both axes, so the
      // offsets are pinned to 0 to match.
      defGetter(S, "availTop", () => 0);
      defGetter(S, "availLeft", () => 0);
      defGetter(S, "colorDepth", () => CFG.colorDepth);
      defGetter(S, "pixelDepth", () => CFG.colorDepth);
      // `this` is undefined here (strict-mode plain call): `this.ScreenOrientation`
      // threw a TypeError whenever screenOrientation was configured, aborting
      // every later block (platform/hardware/connection) behind the silent
      // try/catch in installSpoofs.
      if (CFG.screenOrientation && typeof ScreenOrientation !== "undefined" && ScreenOrientation.prototype) {
        const O = ScreenOrientation.prototype;
        defGetter(O, "type", () => CFG.screenOrientation);
        defGetter(O, "angle", () => 0);
      }
    }

    // --- 11. PLATFORM / HARDWARE SPOOFING ---
    // Two rules here:
    //  1. patch Navigator.prototype, not the navigator object;
    //  2. never invent a property Chrome does not have (cpuClass, oscpu,
    //     buildID, pointerEnabled were all fake - absence of a property is not
    //     a fingerprint, a property that should not exist is);
    // and one more for the User-Agent: if the real browser already reports the
    // profile's platform family, leave the UA untouched. Rewriting it forces
    // every version field to be faked too, and any drift between the UA string,
    // navigator.userAgentData.brands and uaFullVersion is an instant mismatch.
    if (CFG.platformSpoof) {
      const N = Navigator.prototype;
      // ORIGINALS never captured userAgent (see the ORIGINALS block), so this was
      // undefined: realMajor came out empty, the UA rewrite could never run,
      // and platformMatches compared the profile against "undefined".
      const realUA = navigator.userAgent;
      const realMajor = (String(realUA).match(/Chrome\/(\d+)/) || [])[1] || "";
      const wantWindows = /Win32|Win64|Windows/i.test(String(CFG.platform));
      const isWindows = /Windows NT/i.test(String(realUA));
      const platformMatches = wantWindows === isWindows;
      // The single most damaging tell this file could emit: claiming a Windows
      // UA + navigator.platform while the page still reads the HOST's real GPU
      // string. On a Linux host with WebGL spoofing off (the default at level
      // 5), the old code rewrote the UA to "Windows NT 10.0" AND left the real
      // "Mesa/Intel/llvmpipe" renderer exposed - exactly the OS/GPU contradiction
      // a Cloudflare bot check looks for. The OS family and the GPU string must
      // always name the SAME machine: only rewrite the platform family when the
      // GPU is spoofed to the profile too. When WebGL spoofing is off we leave
      // UA/platform native, so they match the native renderer and there is no
      // contradiction (a Linux OS family is not itself a sanction signal).
      const gpuSpoofed = !!(CFG.webglSpoof && CFG.webglVendor && CFG.webglRenderer);
      const mayRewriteFamily = gpuSpoofed;
      const uaRewritten = mayRewriteFamily && !platformMatches && !!realMajor;

      if (uaRewritten) {
        // Rewrite ONLY the platform tokens of the real UA string, keeping the
        // genuine Chrome version. Synthesising "Chrome/<major>.0.0.0" made the
        // UA disagree with userAgentData.getHighEntropyValues().uaFullVersion
        // (e.g. UA said 128.0.0.0 while the Client Hint said 128.0.6533.72) -
        // a drift no real Chrome produces.
        const ua = wantWindows
          ? realUA.replace(/\([^)]*\)/, "(Windows NT 10.0; Win64; x64)")
          : realUA.replace(/\([^)]*\)/, "(Macintosh; Intel Mac OS X 10_15_7)");
        const appVer = ua.replace(/^Mozilla\//, "");
        defGetter(N, "userAgent", () => ua);
        defGetter(N, "appVersion", () => appVer);
        if (typeof NavigatorUAData !== "undefined" && NavigatorUAData.prototype) {
          const UAD = NavigatorUAData.prototype;
          const origHighEntropy = UAD.getHighEntropyValues;
          if (origHighEntropy) {
            const patched = function getHighEntropyValues(hints) {
              return origHighEntropy.call(this, hints).then((data) => {
                try {
                  // Only the platform FAMILY moves, and it moves on the wire too
                  // (the DNR rule sets sec-ch-ua-platform), so the two views
                  // still agree on it. The other high-entropy fields
                  // (platformVersion, model, wow64, ...) are left as the REAL
                  // values: the wire genuinely carries the real ones (the
                  // extension does not rewrite them), so fabricating a Windows
                  // "10.0.0" here while the wire says what a Linux build really
                  // reports was a hard cross-source contradiction - the exact
                  // thing a strict check diffs. platform/architecture/bitness
                  // happen to be identical between the two anyway; only
                  // platformVersion differed.
                  data.platform = wantWindows ? "Windows" : "macOS";
                } catch (e) {}
                return data;
              });
            };
            patchNative(UAD, "getHighEntropyValues", patched, origHighEntropy);
          }
          // The top-level property must move with the high-entropy view: a page
          // that reads navigator.userAgentData.platform without awaiting the
          // high-entropy hint otherwise sees the host family (Linux) while
          // navigator.platform already says Win32 - a trivially detectable
          // contradiction. brands/mobile are left genuine: Chrome's brands
          // carry the real version, and faking them would desync uaFullVersion.
          try { defGetter(UAD, "platform", () => (wantWindows ? "Windows" : "macOS")); } catch (e) {}
        }
      }

      // Machine facts that a site can plausibly read on any platform. These do
      // not reveal the OS family, so they may be set regardless of the GPU gate.
      defGetter(N, "hardwareConcurrency", () => CFG.hardwareConcurrency);
      defGetter(N, "deviceMemory", () => CFG.deviceMemory);
      // Set platform only when the UA family was actually rewritten (or already
      // matched) AND the GPU agrees. Setting it while the real UA/GPU stay
      // native would be the very contradiction this block now refuses.
      if (uaRewritten || (mayRewriteFamily && platformMatches)) defGetter(N, "platform", () => CFG.platform);
    }

    // --- 12. BATTERY API ---
    // Nothing to do: Chrome on desktop does not expose navigator.getBattery, so
    // the only way to "look like a laptop" here was to fake an API that is not
    // supposed to exist. Left native on purpose.

    // --- 13. CONNECTION API SPOOFING ---
    if (CFG.connectionSpoof !== false && navigator.connection &&
        typeof NetworkInformation !== "undefined" && NetworkInformation.prototype) {
      const C = NetworkInformation.prototype;
      // nano-02: only override a property the platform ALREADY exposes, and
      // only with a self-consistent set. Forcing rtt/downlink on a browser that
      // reports them as undefined (Chrome on desktop exposes neither) invented
      // a "4g / 50ms / 10Mbps" combo that no real connection reports, and the
      // old values were byte-identical for every user. effectiveType and saveData
      // are the two fields Chrome actually emits; type is left native.
      for (const prop of ["effectiveType", "rtt", "downlink", "saveData"]) {
        let exists = false;
        try { exists = Object.getOwnPropertyDescriptor(C, prop) !== undefined; } catch (e) {}
        if (!exists) continue;
        if (prop === "effectiveType") defGetter(C, "effectiveType", () => "4g");
        else if (prop === "saveData") defGetter(C, "saveData", () => false);
      }
    }

    // --- 14. PERMISSIONS / MEDIA DEVICES / STORAGE / SHARE ---
    // Intentionally native. Each of these used to be wrapped, and each wrapper
    // was a contradiction:
    //   * permissions.query resolved a plain object - not a PermissionStatus,
    //     `instanceof` and `onchange` both wrong;
    //   * mediaDevices.enumerateDevices called the captured method unbound
    //     (Illegal invocation) and leaked the real device IDs it filtered;
    //   * storage.estimate replaced the estimator with a random number, so the
    //     same site saw a different quota/usage on every reload;
    //   * navigator.share was shadowed by an own property.
    // Coordinates are spoofed at the geolocation layer instead, which is where
    // a site actually looks.

    // --- 15. TOUCH POINTS ---
    // Real desktop Chrome reports 0, a touchscreen laptop reports up to 10.
    // Pinning it to 0 on the prototype is consistent with every other desktop
    // signal we emit (no pointer events for touch, no orientation API use).
    if (navigator.maxTouchPoints !== 0) defGetter(Navigator.prototype, "maxTouchPoints", () => 0);

    // --- 16. PLUGINS / MIME TYPES ---
    // Left native on purpose. Stock Chrome/Windows reports the same PDF viewer
    // entries everywhere; the old patch overrode item/namedItem/refresh on the
    // array instances and made Symbol.iterator disagree with .length.

    // --- 17. PERFORMANCE TIMING ---
    // No jitter. Perturbing performance.now() is trivially detected by timing a
    // known workload, and it broke requestAnimationFrame deltas.

    // --- 18. WEBGL CONTEXT ATTRIBUTES ---
    // Not overridden. Forcing alpha/antialias/powerPreference on every
    // getContext() call made getContextAttributes() disagree with what the page
    // asked for - and the page is the one asking. The context is left exactly as
    // requested; only the vendor/renderer strings are answered (see block 6).
  }

  // --- One-shot installer ---------------------------------------------------
  // Config arrives through a single-use window slot: the background injects
  // this file first, which arms a self-deleting setter, then assigns the config
  // to it. The setter removes the property and installs the spoofs, so by the
  // time any page script runs there is nothing left to find on `window`.
  //
  // This replaced three leaks that used to be permanent for the whole document
  // lifetime:
  //   * window.installSpoofs  - a native-looking function no browser has;
  //   * window.__ASG_CFG__    - the full config, including the exit IP;
  //   * an "asg:spoof-ready" CustomEvent - an explicit "extension here" beacon.
  // Live reconfiguration of an already-spoofed document is gone with them:
  // settings changes take effect on the next navigation, which is also the only
  // way to change identity without mid-session contradictions.
  let applied = false;
  function installSpoofs(cfg) {
    if (!cfg || typeof cfg !== "object") return;
    if (cfg.enabled === false || cfg.disabled === true) return;  // nothing was ever patched
    if (applied) {
      // Already installed in this document: keep the original identity so the
      // page cannot observe it changing under it.
      return;
    }
    CFG = { ...CFG, ...cfg, enabled: true, disabled: false };
    if (CFG.timezone === undefined || CFG.language === undefined) return;
    // The seed must follow the profile, not the file's default CFG: otherwise
    // the canvas/audio/geo perturbation is byte-identical for every profile
    // and every user, i.e. itself a stable cross-profile identifier.
    PROFILE_KEY = profileKeyOf(CFG);
    SEED = seedOf(PROFILE_KEY);
    rng = mulberry32(SEED >>> 0);
    applied = true;
    applyAllSpoofs();
  }

  // The one-shot config slot. It uses a SYMBOL key, not the string
  // "__asgBootstrap": a string-named own property of `window` shows up verbatim
  // in Object.getOwnPropertyNames(window), so any inline script at
  // document_start could read the extension's fixed channel name and unmask the
  // whole hook. `Symbol.for` keeps the key off getOwnPropertyNames (it is only
  // reachable through getOwnPropertySymbols) while still letting the MAIN-world
  // background injector address the same slot through the shared symbol
  // registry. The getter returns undefined, so even a page that enumerates
  // symbols reads nothing - and the slot is deleted synchronously the moment the
  // real config arrives.
  const BOOT_SLOT = Symbol.for("__asgBootstrap");
  let bootPending = true;
  try {
    const pre = Object.getOwnPropertyDescriptor(window, BOOT_SLOT);
    if (pre && "value" in pre && pre.value && typeof pre.value === "object") {
      // Slot was assigned before this file loaded.
      try { delete window[BOOT_SLOT]; } catch (e) {}
      bootPending = false;
      installSpoofs(pre.value);
    } else {
      Object.defineProperty(window, BOOT_SLOT, {
        configurable: true,
        enumerable: false,
        get() { return undefined; },
        set(value) {
          // A stand-down must not consume the one-shot slot: the background can
          // deliver {"disabled":true} before the real profile is ready, and a
          // consumed slot can never be re-assigned, so the document would stay
          // naked for its whole life. Only a real install closes the slot.
          if (value && typeof value === "object" &&
              (value.enabled === false || value.disabled === true)) {
            try { installSpoofs(value); } catch (e) {}
            return;
          }
          bootPending = false;
          try { delete window[BOOT_SLOT]; } catch (e) {}
          try { installSpoofs(value); } catch (e) {}
        }
      });
      // Cleanup guard. The slot must survive long enough for the background to
      // deliver the config. The Firefox background CANNOT deliver at
      // document_start: it has to start up and finish its first probe/geo round
      // trip first, which on a cold start takes several seconds (a chained exit,
      // a cold profile). A short 3 s timer deleted the slot before that delivery,
      // so spoof.js armed it and then the config had nowhere to go - every page
      // kept the host's real timezone/language, a hard leak on exactly the
      // fingerprint this extension exists to align (observed in a real Firefox:
      // slot=false, ready=complete, tz=host zone).
      //
      // The slot is now removed on real document unload, so it never outlives
      // the page and never disappears while the page is still live. The long
      // timer is only a last-resort sweep for a document whose lifecycle events
      // never fire. (The slot is Symbol-keyed, so it is never visible to
      // Object.getOwnPropertyNames(window) while it waits.)
      const removeSlot = () => {
        if (!bootPending) return;
        bootPending = false;
        try { delete window[BOOT_SLOT]; } catch (e) {}
      };
      try { window.addEventListener("pagehide", removeSlot, { once: true }); } catch (e) {}
      try { window.addEventListener("beforeunload", removeSlot, { once: true }); } catch (e) {}
      setTimeout(removeSlot, 120000);
    }
  } catch (e) {
    // Slot unusable: install with defaults rather than leaving the page naked.
    installSpoofs(CFG);
  }
})();

// Nerdy Prince watermark - NP2024-SECURITY-ARCHITECTURE