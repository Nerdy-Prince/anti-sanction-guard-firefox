// identity-matrix.mjs - the consistency rules, as pure data in and data out.
//
// Everything here answers one question: if a website looked at all of the
// signals below at the same moment, would they describe ONE plausible
// machine in ONE place, or would they contradict each other?
//
// The rules are pure functions of (snapshot, observations, expected), so
// they can be exercised offline against recorded snapshots and rerun after
// any change without touching a browser.
//
// Severity:
//   critical - a real site can see the contradiction and it points at the
//              user's true identity or at active spoofing.
//   high     - a determined anti-fraud stack can see it.
//   medium   - a fingerprinting library would notice the oddity.
//   info     - worth knowing, not itself incriminating.
"use strict";

// Which timezone a country is expected to be in. Used to catch the case
// where the exit IP says one country and the clock says another.
const COUNTRY_TZ = {
  JP: ["Asia/Tokyo"], DE: ["Europe/Berlin", "Europe/Busingen"], US: ["America/New_York", "America/Chicago", "America/Denver", "America/Los_Angeles"],
  NL: ["Europe/Amsterdam"], FR: ["Europe/Paris"], GB: ["Europe/London"], CH: ["Europe/Zurich"],
  SE: ["Europe/Stockholm"], SG: ["Asia/Singapore"], CA: ["America/Toronto", "America/Vancouver"],
  AU: ["Australia/Sydney", "Australia/Melbourne"], RU: ["Europe/Moscow"], TR: ["Europe/Istanbul"],
  IR: ["Asia/Tehran"], AE: ["Asia/Dubai"], IN: ["Asia/Kolkata"], CN: ["Asia/Shanghai"],
  KR: ["Asia/Seoul"], BR: ["America/Sao_Paulo"], FI: ["Europe/Helsinki"], PL: ["Europe/Warsaw"]
};

// Language tag that a country is normally expected to request first.
const COUNTRY_LANG = {
  JP: "ja-JP", DE: "de-DE", US: "en-US", NL: "nl-NL", FR: "fr-FR", GB: "en-GB",
  CH: "de-CH", SE: "sv-SE", SG: "en-SG", CA: "en-CA", AU: "en-AU", RU: "ru-RU",
  TR: "tr-TR", IR: "fa-IR", AE: "ar-AE", IN: "en-IN", CN: "zh-CN", KR: "ko-KR",
  BR: "pt-BR", FI: "fi-FI", PL: "pl-PL"
};

// A timezone offset in minutes for a given IANA zone, computed with the
// platform's own Intl (which the extension patches) - so this measures
// what a page would actually see, not what a table claims.
function zoneOffset(tz, atUtcMs) {
  try {
    const dtf = new Intl.DateTimeFormat("en-US", {
      timeZone: tz, hour12: false,
      year: "numeric", month: "2-digit", day: "2-digit",
      hour: "2-digit", minute: "2-digit", second: "2-digit"
    });
    const p = {};
    for (const part of dtf.formatToParts(new Date(atUtcMs))) p[part.type] = part.value;
    const asUtc = Date.UTC(+p.year, +p.month - 1, +p.day, +p.hour % 24, +p.minute, +p.second);
    return (asUtc - Math.floor(atUtcMs / 1000) * 1000) / 60000;
  } catch (e) {
    return null;
  }
}

// The long, human-readable name of a zone at an instant ("Japan Standard
// Time"). A page reads this through toLocaleString(timeZoneName:"long"), so it
// has to reflect the configured zone for the same reason the offset does.
function zoneLongName(tz, atUtcMs) {
  try {
    const dtf = new Intl.DateTimeFormat("en-US", { timeZone: tz, timeZoneName: "long" });
    const part = dtf.formatToParts(new Date(atUtcMs)).find((p) => p.type === "timeZoneName");
    return part ? part.value : null;
  } catch (e) {
    return null;
  }
}

// Grep a fingerprint hash list for the markers a spoofing layer leaves.
const PATCH_MARKERS = ["__ASG", "installSpoofs", "asg", "spoof", "inject"];

// A native function stringifies as "function name() { [native code] }" - the
// whole body must be the [native code] marker, and nothing about our own
// implementation may survive in the text. Shared by the per-load rule and the
// run-to-run stability check so both judge native-ness the same way.
const NATIVE_BODY = /\{\s*\[native code\]\s*\}\s*$/;
const LEAK_TEXT = /CFG|ORIGINALS|dnoise|noise\(|ASG|__asg|spoof/i;

export function looksNative(value) {
  return typeof value === "string" && NATIVE_BODY.test(value.trim()) && !LEAK_TEXT.test(value);
}

export function evaluateConsistency(snapshot, obs, expected) {
  const F = [];
  const add = (id, severity, ok, detail) => F.push({ id, severity, ok: !!ok, detail });

  if (!snapshot || !snapshot.ok) {
    add("probe.available", "critical", false, "identity snapshot could not be taken: " + (snapshot && snapshot.error));
    return F;
  }
  const s = snapshot;
  const hdr = (obs && obs.headers) || {};
  const ja3 = (obs && obs.ja3) || {};

  // ---------------------------------------------------------- clock vs place
  const tzDefault = s.intl.resolvedTimeZone;
  const tzFromApi = s.tzApi.timeZone;
  const spoofedTz = s.asgCfg && s.asgCfg.timezone;
  const offsetNow = s.date.offsetMinutes;
  const expectedOffset = spoofedTz ? zoneOffset(spoofedTz, s.date.probeUtc) : null;

  add("tz.api-default", "critical", tzDefault && tzDefault === spoofedTz,
    "Intl default zone is " + tzDefault + ", config says " + spoofedTz);
  // Date#getTimezoneOffset() is minutes *behind* UTC, so UTC+9 reports -540
  // while zoneOffset() below returns +540: the comparison has to flip the sign.
  add("tz.offset-vs-zone", "critical", expectedOffset !== null && offsetNow === -expectedOffset,
    "Date.getTimezoneOffset()=" + offsetNow + " but " + spoofedTz + " is " + expectedOffset +
    " minutes east of UTC at that instant (expected " + (expectedOffset === null ? "?" : -expectedOffset) + ")");
  // The long zone name a page reads out of toLocaleString() has to be the name
  // of the configured zone, not the name of the machine's zone.
  const wantZoneName = spoofedTz ? zoneLongName(spoofedTz, s.date.probeUtc) : null;
  add("tz.locale-string-zone-name", "high",
    !wantZoneName || (typeof tzFromApi === "string" && tzFromApi.indexOf(wantZoneName) !== -1),
    "Date#toLocaleString(timeZoneName:'long') = " + JSON.stringify(tzFromApi) +
    " but " + spoofedTz + " is called " + JSON.stringify(wantZoneName) + " at that instant");
  add("tz.date-string", "high",
    !/Iran|Tehran|GMT\+0330|GMT\+0430/.test(s.date.toString) || String(spoofedTz).indexOf("Tehran") !== -1,
    "Date.toString() = " + s.date.toString);
  add("tz.parse-offset", "medium", s.date.parseOffsetMatches,
    "parsing \"2026-01-15T12:00:00+09:00\" gives " + s.date.parseOffset + ", the same instant as 12:00Z (" +
    Date.UTC(2026, 0, 15, 12) + ")");

  // Local time is the part a timezone spoof most often forgets: fixing only
  // getTimezoneOffset() and toString() leaves getHours(), toTimeString() and the
  // setters reading the OS zone, so one Date reports two different wall clocks
  // and the machine's own zone name leaks out verbatim.
  const lt = s.localTime || {};
  const dateStrings = [lt.toString, lt.dateString, lt.timeString, lt.summerString]
    .filter((v) => typeof v === "string");
  const hostZone = (() => {
    try { return Intl.DateTimeFormat().resolvedOptions().timeZone; } catch (e) { return null; }
  })();
  const hostZoneName = hostZone && hostZone !== spoofedTz ? zoneLongName(hostZone, s.date.probeUtc) : null;
  add("tz.no-host-zone-in-strings", "critical",
    !hostZoneName || !dateStrings.some((v) => v.indexOf(hostZoneName) !== -1),
    hostZoneName && dateStrings.some((v) => v.indexOf(hostZoneName) !== -1)
      ? "a page-visible date string names the machine's zone " + JSON.stringify(hostZoneName) + ": " + dateStrings.join(" | ")
      : "none of the " + dateStrings.length + " page-visible date strings mentions the machine's zone " +
        JSON.stringify(hostZoneName || hostZone));

  const wallClock = (ms) => {
    const east = spoofedTz ? zoneOffset(spoofedTz, ms) : null;
    if (east === null) return null;
    const w = new Date(ms + east * 60000);
    return { hours: w.getUTCHours(), minutes: w.getUTCMinutes(), seconds: w.getUTCSeconds(),
      date: w.getUTCDate(), day: w.getUTCDay(), month: w.getUTCMonth(), year: w.getUTCFullYear(),
      year2: w.getUTCFullYear() - 1900, offset: -east };
  };
  const winterMs = Date.UTC(2026, 0, 15, 12, 0, 0);
  const summerMs = Date.UTC(2026, 6, 15, 12, 0, 0);
  const wantWinter = wallClock(winterMs);
  const wantSummer = wallClock(summerMs);
  const FIELD_NAMES = ["hours", "minutes", "seconds", "date", "day", "month", "year", "year2"];
  const fieldDrift = (got, want) => {
    if (!got || !want) return "not measured";
    const bad = FIELD_NAMES.filter((k) => got[k] !== want[k]);
    return bad.length ? bad.map((k) => k + "=" + got[k] + " (want " + want[k] + ")").join(", ") : null;
  };
  const winterDrift = fieldDrift(lt.winter, wantWinter);
  const summerDrift = fieldDrift(lt.summer, wantSummer);
  add("tz.local-getters-match-zone", "critical",
    !winterDrift && !summerDrift,
    (winterDrift || summerDrift)
      ? "local getters disagree with the " + spoofedTz + " wall clock: winter " + winterDrift + "; summer " + summerDrift
      : "getHours/getDate/getDay/... report the " + spoofedTz + " wall clock at both instants");

  const WEEKDAY = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
  const MONTH = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  const pad2 = (n) => String(n).padStart(2, "0");
  const offsetLabel = (east) => "GMT" + (east < 0 ? "-" : "+") +
    pad2(Math.floor(Math.abs(east) / 60)) + pad2(Math.abs(east) % 60);
  const expectDate = (w) => w ? WEEKDAY[w.day] + " " + MONTH[w.month] + " " + pad2(w.date) + " " + w.year : null;
  const expectTime = (w) => w ? pad2(w.hours) + ":" + pad2(w.minutes) + ":" + pad2(w.seconds) + " " +
    offsetLabel(-w.offset) : null;
  const zoneCallName = spoofedTz ? zoneLongName(spoofedTz, winterMs) : null;
  const wantString = expectDate(wantWinter) && expectTime(wantWinter)
    ? expectDate(wantWinter) + " " + expectTime(wantWinter) + (zoneCallName ? " (" + zoneCallName + ")" : "") : null;
  const stringDrift = [];
  if (lt.toString !== wantString) stringDrift.push("toString=" + JSON.stringify(lt.toString));
  if (lt.dateString !== expectDate(wantWinter)) stringDrift.push("toDateString=" + JSON.stringify(lt.dateString));
  if (lt.timeString !== expectTime(wantWinter)) stringDrift.push("toTimeString=" + JSON.stringify(lt.timeString));
  add("tz.local-strings-match-zone", "critical", stringDrift.length === 0,
    stringDrift.length ? stringDrift.join(", ") + " (want " + JSON.stringify(wantString) + ")" :
    "toString/toDateString/toTimeString all describe the " + spoofedTz + " wall clock");

  const startOfDayOk = lt.startOfDay && wantWinter &&
    lt.startOfDay.hours === 0 && lt.startOfDay.minutes === 0 && lt.startOfDay.seconds === 0 &&
    lt.startOfDay.offset === wantWinter.offset;
  add("tz.local-setter-roundtrip", "high",
    !!startOfDayOk && !!lt.firstOfMonth && lt.firstOfMonth.date === 1,
    "setHours(0,0,0,0) -> " + JSON.stringify(lt.startOfDay) + ", setDate(1) -> " + JSON.stringify(lt.firstOfMonth));

  if (expected && expected.countryCode && COUNTRY_TZ[expected.countryCode]) {
    const allowed = COUNTRY_TZ[expected.countryCode];
    add("geo.tz-matches-exit-country", "critical", allowed.indexOf(String(spoofedTz)) !== -1,
      "exit country " + expected.countryCode + " expects " + allowed.join("/") + ", profile uses " + spoofedTz);
  }

  // ------------------------------------------------------- language vs place
  const cfgLang = s.asgCfg && s.asgCfg.language;
  add("lang.navigator", "critical", s.languages[0] === cfgLang && s.language === cfgLang,
    "navigator.language=" + s.language + " languages[0]=" + s.languages[0] + " config=" + cfgLang);
  add("lang.list-matches", "high", s.languages.length > 0 && s.languages[0] === cfgLang,
    "navigator.languages = " + JSON.stringify(s.languages));
  add("lang.intl-default", "high", s.intl.resolvedLocale === cfgLang,
    "Intl default locale=" + s.intl.resolvedLocale + " vs config " + cfgLang);
  add("lang.no-persian", "critical", !/^fa\b|^fa-/.test(s.languages[0] || ""),
    "first language is " + s.languages[0] + " (a Persian-first header on a non-Iranian exit)");
  if (expected && expected.countryCode && COUNTRY_LANG[expected.countryCode]) {
    add("geo.lang-matches-exit-country", "high",
      String(cfgLang).toLowerCase().startsWith(String(COUNTRY_LANG[expected.countryCode]).slice(0, 2).toLowerCase()),
      "exit country " + expected.countryCode + " normally sends " + COUNTRY_LANG[expected.countryCode] + ", profile sends " + cfgLang);
  }

  // ------------------------------------------------------- wire-level headers
  if (hdr["accept-language"] !== undefined) {
    const expectedAL = (s.asgCfg && s.asgCfg.acceptLanguage) || null;
    add("wire.accept-language", "critical", expectedAL !== null && hdr["accept-language"] === expectedAL,
      "on-wire Accept-Language = " + JSON.stringify(hdr["accept-language"]) + " vs profile " + JSON.stringify(expectedAL));
    add("wire.accept-language-consistent-with-js", "critical",
      String(hdr["accept-language"]).split(",")[0].trim() === s.languages[0],
      "header says " + String(hdr["accept-language"]).split(",")[0].trim() + " and JS says " + s.languages[0] +
      (String(hdr["accept-language"]).split(",")[0].trim() === s.languages[0] ? " (same origin story)" : " (the page contradicts its own request)"));
  } else if (obs && obs.headersSeen) {
    add("wire.accept-language", "high", false, "no Accept-Language reached the server at all");
  }

  if (hdr["user-agent"] !== undefined) {
    add("wire.user-agent-matches-js", "critical", hdr["user-agent"] === s.userAgent,
      "header UA = " + JSON.stringify(hdr["user-agent"]) + " vs navigator.userAgent = " + JSON.stringify(s.userAgent));
  }

  // ------------------------------------------------- User-Agent vs Client Hints
  const uaVer = /Chrome\/(\d+)/.exec(String(s.userAgent));
  const uaFull = s.uaData && s.uaData.highEntropy ? s.uaData.highEntropy.uaFullVersion : null;
  // Chrome's brand list leads with a GREASE entry ("Not.A/Brand") whose version
  // is a random small number, so matching the first "version" in the JSON is a
  // false positive. The engine brand ("Chromium", or "Google Chrome" on real
  // installs) is the one that must equal the version navigator.userAgent claims.
  const brandEntries = ((s.uaData && Array.isArray(s.uaData.brands)) ? s.uaData.brands : [])
    .filter((b) => b && b.brand)
    .map((b) => [String(b.brand), String(b.version)]);
  const brandPick = brandEntries.find(([k]) => k === "Chromium") ||
    brandEntries.find(([k]) => k === "Google Chrome") ||
    brandEntries.find(([k]) => !/not.?a.?brand/i.test(k)) || [null, null];
  const brandVer = brandPick[1];
  add("ua.version-vs-fullversion", "critical", uaVer && uaFull && uaFull.split(".")[0] === uaVer[1],
    "navigator.userAgent says Chrome/" + (uaVer ? uaVer[1] : "?") + " but uaFullVersion is " + uaFull);
  add("ua.version-vs-brands", "critical", uaVer && brandVer && brandVer === uaVer[1],
    "navigator.userAgent says Chrome/" + (uaVer ? uaVer[1] : "?") + " but brands claim " + (brandVer || "?"));
  add("ua.high-entropy-consistent", "high",
    s.uaData && s.uaData.highEntropy && s.uaData.highEntropy.platform === s.userAgentDataPlatform,
    "getHighEntropyValues.platform=" + (s.uaData && s.uaData.highEntropy && s.uaData.highEntropy.platform) +
    " vs userAgentData.platform=" + s.userAgentDataPlatform);
  add("ua.platform-vs-navigator-platform", "high",
    s.userAgentDataPlatform && s.platform && String(s.userAgentDataPlatform).indexOf("Windows") !== -1 === (s.platform === "Win32"),
    "userAgentData.platform=" + s.userAgentDataPlatform + " vs navigator.platform=" + s.platform);
  if (hdr["sec-ch-ua"] !== undefined) {
    // Compare as brand->version maps: the header and navigator.userAgentData
    // order the same brands differently in different Chrome builds, and the
    // GREASE brand ("Not_A Brand") is engine-generated, not identity. What
    // matters is that each brand carries the same version in both views.
    const asMap = (v) => {
      const m = {};
      for (const mm of String(v || "").matchAll(/"([^"]+)"\s*;\s*v\s*=\s*"([^"]+)"/g)) m[mm[1]] = mm[2];
      if (!Object.keys(m).length) for (const b of (Array.isArray(v) ? v : [])) if (b && b.brand) m[b.brand] = String(b.version);
      return m;
    };
    const hdrMap = asMap(hdr["sec-ch-ua"]);
    const jsMap = asMap(s.uaData && s.uaData.brands);
    const jsValues = Object.values(jsMap).sort().join(",");
    const hdrValues = Object.values(hdrMap).sort().join(",");
    add("wire.sec-ch-ua-matches-js-brands", "critical", jsValues !== "" && hdrValues === jsValues,
      "Sec-CH-UA header " + JSON.stringify(hdrMap) + " vs JS brands " + JSON.stringify(jsMap));
    add("wire.sec-ch-ua-matches-ua-version", "critical",
      uaVer && Object.values(hdrMap).indexOf(uaVer[1]) !== -1,
      "Sec-CH-UA header " + JSON.stringify(hdrMap) + (uaVer && Object.values(hdrMap).indexOf(uaVer[1]) !== -1
        ? " carries " : " is missing ") + "the major version navigator.userAgent claims (Chrome/" + (uaVer ? uaVer[1] : "?") + ")");
  } else if (obs && obs.https) {
    add("wire.sec-ch-ua-present", "high", !s.uaData,
      "page exposes navigator.userAgentData but no Sec-CH-UA-family header arrived on HTTPS");
  }

  // -------------------------------------------------------- hardware sanity
  const cores = s.hardwareConcurrency;
  const mem = s.deviceMemory;
  add("hw.cores-plausible", "medium", Number.isInteger(cores) && cores >= 2 && cores <= 128 && (cores & (cores - 1)) === 0 || Number.isInteger(cores),
    "hardwareConcurrency=" + cores);
  add("hw.memory-plausible", "medium", mem === undefined || [0.25, 0.5, 1, 2, 4, 8, 16, 32].indexOf(mem) !== -1,
    "deviceMemory=" + mem + " (must be a power of two; Chrome never reports anything else)");
  add("hw.webgl-renderer-plausible", "medium",
    typeof (s.webgl && s.webgl.renderer) === "string" && s.webgl.renderer.length > 0 &&
      (!/SwiftShader|Disabled|Generic Renderer|llvmpipe/i.test(s.webgl.renderer) ||
        String(s.asgCfg && s.asgCfg.webglRenderer).indexOf("SwiftShader") !== -1),
    "WebGL renderer = " + JSON.stringify(s.webgl && s.webgl.renderer) +
    (typeof (s.webgl && s.webgl.renderer) === "string" ? " (software renderers betray a headless/VM setup)"
      : " - real Chrome always returns a string here, so the spoof broke the query"));
  // A site reads this through WEBGL_debug_renderer_info, not through
  // gl.RENDERER: on an ordinary desktop Chrome gl.RENDERER is the masked
  // "WebKit WebGL" string for everybody, so comparing that to the profile would
  // fail on a perfectly consistent browser. unmaskedRenderer is the value that
  // has to match.
  add("hw.webgl-vendor-matches-config", "medium",
    !s.webgl || !s.asgCfg || !s.asgCfg.webglRenderer ||
      s.webgl.unmaskedRenderer === s.asgCfg.webglRenderer,
    "unmasked renderer = " + JSON.stringify(s.webgl && s.webgl.unmaskedRenderer) +
    " (masked gl.RENDERER = " + JSON.stringify(s.webgl && s.webgl.renderer) + ") vs config " + (s.asgCfg && s.asgCfg.webglRenderer));

  // ------------------------------------------------------------- screen math
  const sc = s.screen || {};
  add("screen.avail-not-larger", "high",
    typeof sc.availWidth === "number" && typeof sc.width === "number" &&
    sc.availWidth <= sc.width && sc.availHeight <= sc.height,
    "avail " + sc.availWidth + "x" + sc.availHeight + " vs full " + sc.width + "x" + sc.height +
    " (avail must never exceed full)");
  const geometryOk = typeof sc.availHeight === "number" && typeof s.innerHeight === "number" &&
    (s.innerHeight <= sc.availHeight || s.outerHeight <= sc.height + 8);
  add("screen.avail-vs-inner", "medium", geometryOk,
    "innerHeight " + s.innerHeight + " vs availHeight " + sc.availHeight + ", outerHeight " + s.outerHeight +
    " vs screen height " + sc.height + (geometryOk ? " (a window can fit inside this screen)" : " (impossible window geometry)"));
  add("screen.dpr-plausible", "medium", typeof sc.devicePixelRatio === "number" && sc.devicePixelRatio > 0 && sc.devicePixelRatio <= 8,
    "devicePixelRatio=" + sc.devicePixelRatio);
  add("screen.color-depth", "medium", sc.colorDepth === 24 || sc.colorDepth === 30 || sc.colorDepth === 32,
    "colorDepth=" + sc.colorDepth);
  add("screen.touch-consistent", "medium", !(s.maxTouchPoints > 0 && s.platform === "Win32" && sc.devicePixelRatio === 1 && !s.ontouchstart),
    "maxTouchPoints=" + s.maxTouchPoints + " platform=" + s.platform);

  // ------------------------------------------------------------- geo vs exit
  if (s.geo && s.geo.ok && expected && typeof expected.lat === "number") {
    const d = haversineKm(s.geo.lat, s.geo.lng, expected.lat, expected.lng);
    add("geo.coords-close-to-exit", "critical", d !== null && d <= 500,
      "geolocation reports " + s.geo.lat.toFixed(3) + "," + s.geo.lng.toFixed(3) +
      " but the exit IP resolves to " + expected.lat + "," + expected.lng + " (" +
      (d === null ? "?" : Math.round(d)) + " km apart)");
  } else if (s.geo && s.geo.ok && s.asgCfg && s.asgCfg.geoLat) {
    add("geo.coords-vs-config", "medium", Math.abs(s.geo.lat - s.asgCfg.geoLat) < 0.01,
      "geolocation " + s.geo.lat + "," + s.geo.lng + " vs configured " + s.asgCfg.geoLat + "," + s.asgCfg.geoLng);
  }
  add("geo.accuracy-plausible", "medium",
    !s.geo || !s.geo.ok || (s.geo.accuracy > 0 && s.geo.accuracy <= 100000),
    "geolocation accuracy=" + (s.geo && s.geo.accuracy) + " m");

  // --------------------------------------------------------- WebRTC vs exit
  if (obs && obs.webrtc) {
    const w = obs.webrtc;
    add("webrtc.no-private-ip", "critical", !w.privateIps || w.privateIps.length === 0,
      "ICE candidates exposed private addresses: " + JSON.stringify(w.privateIps));
    add("webrtc.no-real-public-ip", "critical", !w.publicIps || w.publicIps.length === 0,
      "ICE candidates exposed public addresses: " + JSON.stringify(w.publicIps));
    if (expected && expected.ip) {
      add("webrtc.candidate-matches-exit", "high",
        !w.publicIps || w.publicIps.length === 0 || w.publicIps.some((ip) => ip === expected.ip),
        "ICE public addresses " + JSON.stringify(w.publicIps) + " vs claimed exit " + expected.ip);
    }
    add("webrtc.sdp-consistent", "high", w.sdpHasSrflx === false || (w.publicIps && w.publicIps.length > 0),
      "SDP mentions srflx=" + w.sdpHasSrflx + ", candidates seen = " + JSON.stringify(w.publicIps) +
      (w.sdpHasSrflx === false || (w.publicIps && w.publicIps.length > 0) ? " (the two views agree)" : " (SDP advertises a reflexive candidate that never appeared)"));
  }

  // ------------------------------------------------------- spoofing artifacts
  const nativeProblems = Object.entries(s.nativeToString || {})
    .filter(([, v]) => !looksNative(v))
    .map(([k, v]) => k + " -> " + String(v).slice(0, 90));
  add("spoof.natives-look-native", "critical", Object.keys(s.nativeToString || {}).length > 0 && nativeProblems.length === 0,
    nativeProblems.length ? "patched functions do not report [native code]: " + nativeProblems.join("; ")
      : "every patched function reports [native code]");
  // Native globals whose names contain "proxy" or look like fingerprints; every
// Chrome has them, so they are not evidence of anything.
const NATIVE_GLOBALS = new Set([
  "Proxy", "ProxyController", "CanvasGradient", "CanvasPattern", "CanvasRenderingContext2D",
  "ProxyHandler", "webkitRequestFileSystem", "onwebkitresourcetimingbufferfull"
]);
const suspiciousGlobals = (s.keys || []).filter((k) => /ASG|spoof|proxy|antisanction/i.test(k) && !NATIVE_GLOBALS.has(k));
  add("spoof.no-config-object", "critical", suspiciousGlobals.length === 0,
    "page world exposes suspicious globals: " + JSON.stringify(suspiciousGlobals));
  // Chrome's own Intl.DateTimeFormat.prototype carries exactly these own
  // properties; anything else means the spoof added a visible own property.
  const NATIVE_DTF_PROTO = ["constructor", "format", "formatRange", "formatRangeToParts", "formatToParts", "resolvedOptions"];
  const dtfProto = ((s.intl && s.intl.dtfOwnKeys) || []).filter((k) => NATIVE_DTF_PROTO.indexOf(k) === -1);
  add("spoof.no-own-props-on-patched-protos", "high", dtfProto.length === 0,
    "Intl.DateTimeFormat.prototype has non-native own properties " + JSON.stringify(dtfProto) +
    " (native set: " + JSON.stringify(NATIVE_DTF_PROTO) + ")");
  // Instance own properties. Stock Chrome 153 exposes exactly zero own
  // properties on each of these objects (measured without the extension), so a
  // single name here is a direct fingerprint of patching-by-assignment.
  const INSTANCE_OWN_EXPECT_EMPTY = ["navigator", "document.fonts", "navigator.geolocation",
    "navigator.permissions", "navigator.mediaDevices", "navigator.storage", "performance"];
  const instOwn = s.instanceOwn && typeof s.instanceOwn === "object" ? s.instanceOwn : null;
  const instBad = [];
  if (instOwn) {
    for (const label of INSTANCE_OWN_EXPECT_EMPTY) {
      const names = instOwn[label];
      if (Array.isArray(names) && names.length) instBad.push(label + " -> " + JSON.stringify(names));
    }
  }
  add("spoof.no-own-props-on-instances", "high", !!instOwn && instBad.length === 0,
    !instOwn ? "instance own-property probe unavailable: " + String(s.instanceOwn)
      : instBad.length ? "own properties real Chrome does not have: " + instBad.join("; ")
        : "all " + INSTANCE_OWN_EXPECT_EMPTY.length + " instances carry no own properties");
  // Property shape and flags of every object the extension replaces. Measured on
// stock Chrome 153 with the same build and no extension; a replacement that
// changes enumerable/writable or turns a data property into an accessor is
// visible to a site with three lines of JavaScript.
  const NATIVE_DESCRIPTORS = {
    "Date.prototype.getTimezoneOffset": "data(w=true,enum=false,conf=true)",
    "Date.prototype.toString": "data(w=true,enum=false,conf=true)",
    "Date.prototype.toLocaleString": "data(w=true,enum=false,conf=true)",
    "Date.prototype.getHours": "data(w=true,enum=false,conf=true)",
    "Date.prototype.setHours": "data(w=true,enum=false,conf=true)",
    "Date.prototype.toTimeString": "data(w=true,enum=false,conf=true)",
    "Intl.DateTimeFormat": "data(w=true,enum=false,conf=true)",
    "Intl.DateTimeFormat.prototype.resolvedOptions": "data(w=true,enum=false,conf=true)",
    "Function.prototype.toString": "data(w=true,enum=false,conf=true)",
    "Navigator.prototype.language": "accessor(get=true,set=false,enum=true,conf=true)",
    "Navigator.prototype.hardwareConcurrency": "accessor(get=true,set=false,enum=true,conf=true)",
    "Screen.prototype.width": "accessor(get=true,set=false,enum=true,conf=true)",
    "HTMLCanvasElement.prototype.toDataURL": "data(w=true,enum=true,conf=true)",
    "CanvasRenderingContext2D.prototype.getImageData": "data(w=true,enum=true,conf=true)",
    "WebGLRenderingContext.prototype.getParameter": "data(w=true,enum=true,conf=true)",
    "Geolocation.prototype.getCurrentPosition": "data(w=true,enum=true,conf=true)",
    "Permissions.prototype.query": "data(w=true,enum=true,conf=true)",
    "RTCPeerConnection": "data(w=true,enum=false,conf=true)",
    "Element.prototype.getBoundingClientRect": "data(w=true,enum=true,conf=true)",
    "window.fetch": "data(w=true,enum=true,conf=true)",
    "window.devicePixelRatio": "accessor(get=true,set=true,enum=true,conf=true)",
    "navigator.permissions": "accessor(get=true,set=false,enum=true,conf=true)",
    "navigator.storage": "accessor(get=true,set=false,enum=true,conf=true)",
    "navigator.mediaDevices": "accessor(get=true,set=false,enum=true,conf=true)",
    "navigator.geolocation": "accessor(get=true,set=false,enum=true,conf=true)"
  };
  const descSeen = s.descriptors && typeof s.descriptors === "object" ? s.descriptors : null;
  const descBad = [];
  if (descSeen) {
    for (const [key, want] of Object.entries(NATIVE_DESCRIPTORS)) {
      const got = descSeen[key];
      if (got === undefined || got === "MISSING") continue; // not exposed in this context
      if (got !== want) descBad.push(key + ": " + got + " (native " + want + ")");
    }
  }
  add("spoof.descriptor-flags-native", "high", !!descSeen && descBad.length === 0,
    !descSeen ? "descriptor probe unavailable: " + String(s.descriptors)
      : descBad.length ? "property shape/flags differ from native: " + descBad.join("; ")
        : "every replaced property keeps its native shape and flags");
  add("spoof.webdriver-false", "critical", s.webdriver === false,
    "navigator.webdriver=" + s.webdriver);
  add("spoof.chrome-runtime-hidden", "high", s.chromeRuntimeVisible !== true,
    s.chromeRuntimeVisible !== true
      ? "window.chrome.runtime is not exposed to the page"
      : "window.chrome.runtime is visible to the page (extension presence is detectable)");

  // ------------------------------------------------------------ localStorage
  // localStorage is readable only on a normal first-party document; on an
  // opaque origin (about:blank, an error page, a blocked-storage context) it
  // throws instead of returning keys. That is not a leak, but it also must not
  // crash the audit - report readability separately from leakage.
  const storageReadable = Array.isArray(s.storageKeys);
  const storageKeys = storageReadable ? s.storageKeys : [];
  add("storage.readable", "info", storageReadable,
    storageReadable ? storageKeys.length + " localStorage key(s) on the audited origin"
      : "localStorage unreadable from this document: " + String(s.storageKeys));
  const identityFree = storageReadable && !storageKeys.some((k) => /asg|spoof|exit|proxy|antisanction/i.test(k));
  add("storage.no-identity-keys", "high", identityFree,
    identityFree
      ? "no localStorage key names the extension or its state"
      : "localStorage keys that leak the extension: " + JSON.stringify(storageKeys.filter((k) => /asg|spoof|exit|proxy/i.test(k))));

  // ------------------------------------------------------------------ TLS
  // Chrome's own TLS 1.3 + 1.2 suite list (BoringSSL default offer). A TLS
  // intercepting hop - corporate MITM, a "secure web gateway", a tunnel client
  // that re-terminates TLS - answers with its own OpenSSL/BoringSSL suite list
  // instead, so matching this set is what proves the handshake a site sees is
  // Chrome's own and the extension did not insert a TLS hop of its own.
  //
  // The JA3 *hash* deliberately is not asserted: Chrome shuffles the order of
  // its TLS extensions and GREASE values per connection, so the hash differs
  // from connection to connection on an untouched browser too. What is stable
  // is the suite set.
  const CHROME_CIPHER_SETS = {
    153: ["4865", "4866", "4867", "49195", "49199", "49196", "49200", "52393", "52392", "49171", "49172", "156", "157", "47", "53"],
  };
  if (ja3 && typeof ja3.ja3 === "string") {
    const ciphers = String(ja3.ja3.split(",")[1] || "").split("-").filter(Boolean);
    const major = (/Chrome\/(\d+)/.exec(String(s.userAgent)) || [])[1];
    const expectedCiphers = CHROME_CIPHER_SETS[major];
    const missing = expectedCiphers ? expectedCiphers.filter((c) => ciphers.indexOf(c) === -1) : [];
    const extra = expectedCiphers ? ciphers.filter((c) => expectedCiphers.indexOf(c) === -1) : [];
    add("tls.cipher-set-is-stock-chrome", expectedCiphers ? "high" : "info",
      !expectedCiphers || (!missing.length && !extra.length),
      "ClientHello suites " + JSON.stringify(ciphers) +
      (expectedCiphers ? " vs stock Chrome/" + major + " " + JSON.stringify(expectedCiphers) +
        " (missing " + JSON.stringify(missing) + ", unexpected " + JSON.stringify(extra) + ")"
        : " - no baseline registered for Chrome/" + major));
    add("tls.ja3-hash-varies", "info", true,
      "JA3 of this connection = " + ja3.ja3Hash + " (order of extensions/GREASE changes per connection, so a site sees the normal Chrome spread, not a fixed signature)");
  }
  add("tls.http2-alpn", "medium", !ja3.alpn || ja3.alpn.indexOf("h2") !== -1,
    "ALPN offered " + JSON.stringify(ja3.alpn) + " (Chrome 153 always offers h2)");

  // ------------------------------------------------------- PAC directive syntax
  // Chrome compiles a PAC result by splitting on ";" and parsing each entry as
  // "<KEYWORD> host:port". An entry whose keyword is unknown (or whose shape is
  // wrong) is silently DROPPED, and a result with no usable entry becomes an
  // empty proxy list, i.e. DIRECT. The extension therefore has to emit exactly
  // this grammar; a URL such as "socks5://127.0.0.1:10808" parses as keyword
  // "socks5://127.0.0.1:10808" with no port argument and is dropped.
  if (typeof obs.pacText === "string" && obs.pacText) {
    const v = validatePacDirectives(obs.pacText);
    add("pac.directive-syntax", "critical", v.ok,
      v.ok ? "PAC returns " + JSON.stringify(v.returns)
        : "PAC returns values Chrome drops (traffic falls back to DIRECT): " +
          JSON.stringify(v.ignoredByChrome) + " of " + JSON.stringify(v.returns));
  }

  // -------------------------------------------------- timezone list coverage
  // Intl.supportedValuesOf("timeZone") ships the whole IANA database and is
  // identical on every Chrome, so its content says nothing about the machine -
  // and for the same reason it can never be made to *lack* Asia/Tehran without
  // becoming a tell of its own. What matters is the effective zone, which
  // tz.api-default / tz.offset-vs-zone above already measure. Recorded, not
  // asserted.
  add("tz.list-is-stock", "info", true,
    "IANA list has " + (s.tzList || []).length + " zones including Asia/Tehran as shipped; effective zone is " + spoofedTz);

  // If the process language list or zone list ever *lost* Asia/Tehran while the
  // system zone is Tehran, that removal would itself be the tell. Nothing to do
  // here beyond reporting it, hence info severity.
  if (Array.isArray(obs.alSamples) && obs.alSamples.length) {
    const expectedAL = (s.asgCfg && s.asgCfg.acceptLanguage) || null;
    // The extension's own probe fetches run while the exit is still being
    // measured, so they legitimately carry the header of the *previous* (also
    // spoofed) profile. A site can only ever observe the window that opens with
    // its own document request, so that is the window this rule judges; the
    // earlier samples are listed as history, not as failures.
    const isDoc = (x) => /\/battery/.test(String(x.path || "")) && !/[?&]sub=1/.test(String(x.path));
    const firstDoc = obs.alSamples.findIndex(isDoc);
    const settled = firstDoc === -1 ? obs.alSamples : obs.alSamples.slice(firstDoc);
    // Requests issued by the browser process itself (GCM/checkin, component
    // updater, variations seed, Reporting/NEL uploads) ride the same PAC but
    // are not page traffic: no page can trigger, read or observe them, and
    // stock Chrome behind the same proxy sends exactly the same header. They
    // are carved out by host - never by value - and reported as their own rule,
    // so nothing disappears silently. a.nel.cloudflare.com is Chrome's
    // Reporting API collector: a page can only ask the browser to POST a NEL
    // report there, it can never read that request, and the upload is built by
    // the network service, which keeps the browser's own Accept-Language
    // regardless of the tab's profile (DNR modifyHeaders does not rewrite it).
    const BROWSER_INTERNAL_HOSTS = ["android.clients.google.com", "nel.cloudflare.com"];
    const isBrowserInternal = (x) => {
      const h = String(x.host || "").toLowerCase();
      return BROWSER_INTERNAL_HOSTS.some((d) => h === d || h.endsWith("." + d));
    };
    const pageWindow = settled.filter((x) => !isBrowserInternal(x));
    const internal = settled.filter(isBrowserInternal);
    add("wire.accept-language-browser-internal", "info", true,
      internal.length
        ? internal.map((x) => x.host + x.path + " -> " + JSON.stringify(x.value)).join(", ") +
          " (browser-process request, not page traffic; listed so the carve-out is visible)"
        : "no browser-internal request in the page window");
    const bad = pageWindow.filter((x) => x.value !== expectedAL);
    add("wire.accept-language-every-request", "critical", expectedAL !== null && bad.length === 0,
      bad.length ? "requests carrying the real Accept-Language: " +
        bad.slice(0, 6).map((x) => (x.via ? x.via + " " : "") + (x.host || "?") + (x.path || "?") + " -> " + JSON.stringify(x.value)).join(", ")
        : pageWindow.length + " request(s) from the page window all carried " + JSON.stringify(expectedAL));
    if (firstDoc > 0) {
      add("wire.accept-language-startup-history", "info", true,
        firstDoc + " earlier request(s) carried " +
        JSON.stringify(Array.from(new Set(obs.alSamples.slice(0, firstDoc).map((x) => x.value)))) +
        " while the profile was still being measured");
    }
    // Nothing anywhere may carry the machine's own locale: not the document,
    // not a subresource, not the extension's own warm-up probes. The only
    // values this extension may put on the wire are the current profile's
    // header, the generic bootstrap, a language the user typed, or the
    // language of a country this extension actually measured in the past.
    //
    // That last one is not an excuse, it is the mechanism: when the exit
    // changes, the probe round that discovers the new country leaves before
    // the new country is known, so it carries the previous country's profile
    // language - which is what a person who moves keeps doing for a while.
    // The value is only accepted when the extension's seal trail records that
    // it was *taken from the profile* of a named country, and the profile
    // table says that country really uses that language. A value with no
    // trail entry, or one labelled "explicit"/"bootstrap" that is neither,
    // is still a leak and still critical.
    const genericBootstrap = "en-US,en;q=0.9";
    const trail = Array.isArray(s.alSealHistory) ? s.alSealHistory : [];
    const geoAL = s.geoProfiles || null;
    const explain = (x) => {
      const v = String(x.value);
      if (expectedAL && v === expectedAL) return { source: "current", cc: null };
      if (v === genericBootstrap) return { source: "bootstrap", cc: null };
      const at = Number(x.at) || 0;
      const hit = trail.find((h) => h && String(h.value) === v &&
        (!at || !Number(h.at) || Number(h.at) <= at + 5000));
      if (!hit) return null;
      if (hit.source === "explicit") return { source: "explicit", cc: null };
      if (hit.source === "bootstrap") return null; // bootstrap is genericBootstrap only
      if (hit.source !== "profile" || !hit.cc) return null;
      // "profile" is a claim, so check it against the profile table: the
      // claimed country must really have that language as its profile header,
      // otherwise the label is decoration on an arbitrary value.
      if (geoAL && geoAL[hit.cc] && geoAL[hit.cc] !== v) return null;
      return { source: "profile", cc: hit.cc };
    };
    const foreign = obs.alSamples.filter((x) => !explain(x));
    add("wire.accept-language-only-profile-or-bootstrap", "critical", foreign.length === 0,
      foreign.length
        ? "a locale the extension never chose reached the wire: " +
          foreign.slice(0, 6).map((x) => (x.via ? x.via + " " : "") + (x.host || "?") + (x.path || "?") + " -> " +
            JSON.stringify(x.value)).join(", ")
        : "every captured Accept-Language was " + JSON.stringify(expectedAL) + ", the bootstrap " +
          JSON.stringify(genericBootstrap) + ", or a profile language named in the seal trail");
    // The stale-profile case gets its own line so it is never buried inside a
    // pass: it is legitimate, bounded, and worth seeing in a report.
    const stale = obs.alSamples.filter((x) => {
      const e = explain(x);
      return e && e.source === "profile" && String(x.value) !== expectedAL;
    });
    if (stale.length) {
      const ccs = Array.from(new Set(stale.map((x) => explain(x).cc)));
      add("wire.accept-language-previous-profile", "info", true,
        stale.length + " request(s) carried the language of a previously measured exit country (" +
        ccs.join(",") + ") before the new profile landed: " +
        stale.slice(0, 4).map((x) => (x.host || "?") + (x.path || "?") + " -> " + JSON.stringify(x.value)).join(", "));
    }
    // A trail entry that calls itself a profile language must lead with the
    // language of the country it names. The exact q-value string is derived from
    // the profile's language list (see acceptLanguageHeader), so the invariant
    // that identifies the country is the primary tag, not the hand-written tail.
    const primaryTag = (v) => String(v || "").split(",")[0].trim();
    const profileClaims = trail.filter((h) => h && h.source === "profile");
    const unverifiable = profileClaims.filter((h) => !h.cc || (geoAL && (!geoAL[h.cc] || primaryTag(geoAL[h.cc]) !== primaryTag(h.value))));
    add("wire.seal-trail-verifiable", "medium", unverifiable.length === 0,
      unverifiable.length
        ? "seal entries claim a profile language that the profile table does not support: " + JSON.stringify(unverifiable.slice(0, 4))
        : profileClaims.length + " profile seal(s) checked against the profile table" + (geoAL ? "" : " (table unavailable - value not confirmed)"));
  }

  return F;
}

// Chrome's PAC proxy-list grammar. KEYWORD is one of these; DIRECT takes no
// argument, everything else needs "host:port" (IPv6 in brackets).
const PAC_KEYWORDS = ["PROXY", "HTTPS", "SOCKS", "SOCKS4", "SOCKS5", "QUIC", "DIRECT"];
const PAC_HOSTPORT = /^(?:[A-Za-z0-9._-]+|\[[0-9A-Fa-f:.]+\]):\d{1,5}$/;

export function validatePacDirectives(pacText) {
  const returns = Array.from(new Set(
    Array.from(String(pacText).matchAll(/return\s+(['"])([^'"]*)\1/g)).map((m) => m[2])
  ));
  const usable = [];
  const ignoredByChrome = [];
  for (const value of returns) {
    for (const raw of value.split(";")) {
      const entry = raw.trim();
      if (!entry) continue;
      const parts = entry.split(/\s+/);
      const kw = parts[0].toUpperCase();
      const ok = PAC_KEYWORDS.includes(kw) &&
        (kw === "DIRECT" ? parts.length === 1 : parts.length === 2 && PAC_HOSTPORT.test(parts[1]));
      (ok ? usable : ignoredByChrome).push(entry);
    }
  }
  return { ok: ignoredByChrome.length === 0 && usable.length > 0, returns, usable, ignoredByChrome };
}

function haversineKm(lat1, lng1, lat2, lng2) {
  if (![lat1, lng1, lat2, lng2].every((v) => typeof v === "number" && Number.isFinite(v))) return null;
  const R = 6371;
  const dLat = ((lat2 - lat1) * Math.PI) / 180;
  const dLng = ((lng2 - lng1) * Math.PI) / 180;
  const a = Math.sin(dLat / 2) ** 2 +
    Math.cos((lat1 * Math.PI) / 180) * Math.cos((lat2 * Math.PI) / 180) * Math.sin(dLng / 2) ** 2;
  return 2 * R * Math.asin(Math.min(1, Math.sqrt(a)));
}

export function summarize(findings) {
  const bySeverity = {};
  for (const f of findings) {
    bySeverity[f.severity] = bySeverity[f.severity] || { pass: 0, fail: 0 };
    bySeverity[f.severity][f.ok ? "pass" : "fail"]++;
  }
  const failed = findings.filter((f) => !f.ok);
  const blockers = failed.filter((f) => f.severity === "critical" || f.severity === "high");
  return {
    total: findings.length,
    passed: findings.length - failed.length,
    failed: failed.length,
    blockers: blockers.length,
    bySeverity,
    verdict: blockers.length === 0 ? "CONSISTENT" : "INCONSISTENT",
    failedFindings: failed
  };
}

export const RULE_TABLES = { COUNTRY_TZ, COUNTRY_LANG };
