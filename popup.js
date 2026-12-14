// popup.js - Advanced status panel with VPN detection & auto-profile adaptation.
// Reads state via GET_STATUS (falls back to storage if the message is
// dropped while the worker wakes). Toggle writes storage DIRECTLY -
// chrome.storage.onChanged is the reliable apply path in MV3.
//
// Visual layer: theme.js drives the WebGL background, the CSS-3D
// protection ring and the odometer numbers. Rendering here only maps
// tunnel state -> visual state; no layout math lives in this file.

"use strict";

const COUNTRY_FA = {
  RU: "روسیه", DE: "آلمان", TR: "ترکیه", NL: "هلند", FR: "فرانسه", GB: "بریتانیا",
  US: "آمریکا", UA: "اوکراین", BY: "بلاروس", AM: "ارمنستان", GE: "گرجستان",
  KZ: "قزاقستان", AZ: "آذربایجان", FI: "فنلاند", SE: "سوئد", NO: "نروژ",
  DK: "دانمارک", PL: "لهستان", CZ: "جمهوری چک", AT: "اتریش", CH: "سوئیس",
  ES: "اسپانیا", IT: "ایتالیا", PT: "پرتغال", RO: "رومانی", GR: "یونان",
  IE: "ایرلند", CA: "کانادا", BR: "برزیل", AR: "آرژانتین", MX: "مکزیک",
  CL: "شیلی", CO: "کلمبیا", IN: "هند", PK: "پاکستان", AE: "امارات",
  SA: "عربستان", EG: "مصر", IL: "اسرائیل", ZA: "آفریقای جنوبی", SG: "سنگاپور",
  HK: "هنگ‌کنگ", TW: "تایوان", JP: "ژاپن", KR: "کرهٔ جنوبی", CN: "چین",
  AU: "استرالیا", NZ: "نیوزیلند"
};

const COUNTRY_EN = {
  RU: "Russia", DE: "Germany", TR: "Turkey", NL: "Netherlands", FR: "France", GB: "United Kingdom",
  US: "United States", UA: "Ukraine", BY: "Belarus", AM: "Armenia", GE: "Georgia",
  KZ: "Kazakhstan", AZ: "Azerbaijan", FI: "Finland", SE: "Sweden", NO: "Norway",
  DK: "Denmark", PL: "Poland", CZ: "Czechia", AT: "Austria", CH: "Switzerland",
  ES: "Spain", IT: "Italy", PT: "Portugal", RO: "Romania", GR: "Greece",
  IE: "Ireland", CA: "Canada", BR: "Brazil", AR: "Argentina", MX: "Mexico",
  CL: "Chile", CO: "Colombia", IN: "India", PK: "Pakistan", AE: "UAE",
  SA: "Saudi Arabia", EG: "Egypt", IL: "Israel", ZA: "South Africa", SG: "Singapore",
  HK: "Hong Kong", TW: "Taiwan", JP: "Japan", KR: "South Korea", CN: "China",
  AU: "Australia", NZ: "New Zealand"
};

// Windows reports adapter names wrapped in braces ("{EB3144BD-...}"); strip
// that decoration so the banner never renders "((...))".
function interfaceLabel(raw) {
  const name = String(raw || "").trim().replace(/^[({[]+|[)}\]]+$/g, "");
  return name || "unknown adapter";
}

const STATE_TEXT = {
  up: ["PROTECTION ACTIVE — TUNNEL CONNECTED", "up"],
  down: ["BLOCKED — TUNNEL DOWN; INTERNET SEALED", "down"],
  warmup: ["NEGOTIATING TUNNEL…", "warmup"],
  cfg: ["PROXY CONFIGURATION INCOMPLETE", "cfg"],
  off: ["STANDBY — NO PROTECTION ACTIVE", "off"],
  unknown: ["INITIALIZING…", "unknown"]
};

const CHECK_META = {
  tunnel: "Proxy Tunnel",
  ip: "Exit IP ≠ Real IP",
  webrtc: "WebRTC — IP Leak Prevention",
  timezone: "Timezone Aligned with Exit",
  language: "Language Aligned with Exit",
  acceptLanguage: "Accept-Language Header",
  dns: "DNS via Tunnel (enforced)",
  geolocation: "Geolocation Spoofed",
  killSwitch: "Kill-Switch Armed",
  canvas: "Canvas Fingerprint Noise",
  webgl: "WebGL Vendor/Renderer Spoof",
  audio: "AudioContext Fingerprint Noise",
  vpn: "System VPN Detection",
  profile: "Geo-Profile Consistency"
};

// How the tunnel was recognised, in plain words, appended to the VPN banner.
// Firefox reports the browser's real proxy configuration, so the "system
// proxy" family names exactly what was seen rather than guessing.
const VPN_METHOD_NOTE = {
  "interface": "adapter",
  "exit-ip": "foreign exit IP",
  "system-proxy-extension": "another extension holds the proxy",
  "interface-unverified": "adapter seen, exit unverified",
  "interface-leak": "adapter up but exit is local",
  "manual-proxy": "manual proxy",
  "pac": "PAC proxy",
  "wpad": "auto-detect (WPAD)",
  "system": "system proxy",
  "none": "system",
  "system-proxy": "system proxy",
  "system-proxy-unverified": "system proxy configured, exit unverified",
  "system-proxy-leak": "system proxy up but exit is local"
};

let lastStatus = null;
let clockTimer = null;
let field = null;
let currentState = "unknown";
let vpnCheckTimer = null;
let activeHostName = "";
let currentLevel = null;
let levelPresets = [];
let levelCustom = false;
let hostOverride = null;
let lastClockTz = null;
let reloadTimer = null;

function $(id) { return document.getElementById(id); }

const SEND_TIMEOUT_MS = 6000;

function send(msg) {
  return new Promise((resolve) => {
    let done = false;
    const finish = (v) => { if (!done) { done = true; resolve(v); } };
    try {
      chrome.runtime.sendMessage(msg, (resp) => {
        if (chrome.runtime.lastError) finish(null);
        else finish(resp);
      });
    } catch (e) { finish(null); }
    setTimeout(() => finish(null), SEND_TIMEOUT_MS);
  });
}

function scheduleReload(delay = 50) {
  // A runtime write and a settings write often land in the same tick. One
  // reload is enough; it also re-syncs the dial and the switches, which a
  // bare render() cannot do.
  if (reloadTimer) clearTimeout(reloadTimer);
  reloadTimer = setTimeout(() => { reloadTimer = null; loadStatus(0); }, delay);
}

// One tick of the exit clock. The zone comes from the same runtime object the
// pages are spoofed with, so the popup clock can never disagree with them.
function tickClock(tz) {
  try {
    $("exitClock").textContent = new Date().toLocaleTimeString("en-US", {
      timeZone: tz, hour12: false, hour: "2-digit", minute: "2-digit", second: "2-digit"
    });
  } catch (e) {
    $("exitClock").textContent = "--:--:--";
  }
}

// Push the tunnel state into every animated surface at once so the
// ring, the field and the chip can never disagree.
function applyVisualState(state) {
  if (state === currentState) return;
  const prev = currentState;
  currentState = state;

  window.ASGRing.setState($("protectRing"), state);
  if (field) {
    // a genuine recovery deserves a visible burst of energy
    if (state === "up" && (prev === "down" || prev === "warmup")) field.pulse("up", 900);
    else field.setState(state);
  }
}

async function activeHost() {
  try {
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    const url = tabs && tabs[0] && tabs[0].url ? tabs[0].url : "";
    if (!url) return "";
    return String(new URL(url).hostname || "").toLowerCase();
  } catch (e) { return ""; }
}

async function loadStatus(attempt) {
  const host = await activeHost();
  let resp = await send({ type: "GET_STATUS", host: host });
  if (!resp || !resp.ok) {
    if (attempt < 2) {
      await new Promise((r) => setTimeout(r, 300 * (attempt + 1)));
      return loadStatus(attempt + 1);
    }
    // final fallback: read from storage
    try {
      const data = await chrome.storage.local.get(["runtime", "settings"]);
      if (data.runtime) resp = { ok: true, runtime: data.runtime, settings: data.settings };
    } catch (e) {}
  }
  if (!resp || !resp.ok || !resp.runtime) return;
  render(resp.runtime);
  // Settings only arrive from the worker; the storage fallback carries them
  // too, so the switches keep their true state either way.
  syncSwitches(resp.settings);
  renderLevel(resp.protection, host, resp.settings);
}

// ================================================================
// PROTECTION LEVEL DIAL
// ================================================================
// The level table is not duplicated here: GET_STATUS ships the presets, so a
// level added or renamed in background.js shows up in this popup untouched.

function renderLevel(protection, host, settings) {
  const panel = $("levelPanel");
  if (!panel) return;
  activeHostName = host || "";
  const storedLevel = settings && settings.protection ? settings.protection.level : null;
  const level = (protection && protection.level) || storedLevel;
  if (!level) { panel.hidden = true; return; }
  panel.hidden = false;
  if (protection && Array.isArray(protection.presets) && protection.presets.length) {
    levelPresets = protection.presets;
  }
  hostOverride = protection && protection.hostOverride != null ? protection.hostOverride : null;
  // The storage fallback carries no protection payload, but the settings it
  // carries do, so "custom" survives either path.
  levelCustom = protection && typeof protection.custom === "boolean"
    ? protection.custom
    : !!(settings && settings.protection && settings.protection.custom);
  buildLevelTrack();
  paintLevel(level);
}

function buildLevelTrack() {
  const track = $("levelTrack");
  if (!track || !levelPresets.length) return;
  // Rebuild only when the table itself changed, so a repaint never destroys the
  // buttons under the user's cursor.
  const stamp = String(levelPresets.length) + ":" + levelPresets.map((p) => p.level).join(",");
  if (track.dataset.built === stamp) return;
  track.dataset.built = stamp;
  track.innerHTML = "";
  for (const p of levelPresets) {
    const b = document.createElement("button");
    b.type = "button";
    b.className = "level-step";
    b.dataset.level = String(p.level);
    b.setAttribute("role", "radio");
    b.title = `${p.level} · ${p.name} — ${p.blurb}`;
    b.setAttribute("aria-label", `${p.level} ${p.name}`);
    const num = document.createElement("span");
    num.className = "level-step-num";
    num.textContent = String(p.level);
    b.appendChild(num);
    b.addEventListener("click", () => setLevel(p.level));
    track.appendChild(b);
  }
}

function paintLevel(level) {
  currentLevel = level;
  const preset = levelPresets.find((p) => p.level === level) || null;
  $("levelNow").textContent = preset
    ? (levelCustom ? `${preset.name} · ${level} · سفارشی` : `${preset.name} · ${level}`)
    : String(level);
  $("levelBlurb").textContent = levelCustom
    ? "تنظیمات دستی با این سطح هم‌خوان نیست؛ برای بازگشت، یکی از پله‌ها را بزن."
    : (preset ? preset.blurb : "");
  const track = $("levelTrack");
  if (track) {
    for (const b of track.querySelectorAll(".level-step")) {
      const lv = Number(b.dataset.level);
      b.classList.toggle("is-on", lv === level);
      b.classList.toggle("is-below", lv < level);
      b.setAttribute("aria-checked", lv === level ? "true" : "false");
      b.tabIndex = lv === level ? 0 : -1;
    }
  }
  const site = $("levelSite");
  const soften = $("btnSoften");
  const restore = $("btnRestore");
  if (hostOverride != null) {
    site.hidden = false;
    site.textContent = `سطح این سایت: ${hostOverride}`;
    soften.hidden = true;
    restore.hidden = false;
  } else {
    site.hidden = true;
    restore.hidden = true;
    // Only offer the per-site relaxation where it can actually help: a real
    // site, at a level that still has noise to give up.
    soften.hidden = !(activeHostName && level > 1);
  }
}

async function setLevel(level) {
  if (!level || level === currentLevel) return;
  const track = $("levelTrack");
  if (track) track.classList.add("is-busy");
  const r = await send({ type: "SET_PROTECTION_LEVEL", level });
  if (track) track.classList.remove("is-busy");
  if (r && r.ok) {
    if (field) field.pulse("up", 700);
    await loadStatus(0);
  }
}

function render(r) {
  const state = r.tunnelState || "unknown";
  applyVisualState(state);

  // Status chip
  const [txt, cls] = STATE_TEXT[state] || STATE_TEXT.unknown;
  const pill = $("statusPill");
  pill.className = `chip ${cls}`;
  $("statusText").textContent = txt;

  // Toggle label
  const toggleLabel = $("toggleLabel");
  toggleLabel.textContent = state === "up" ? "ACTIVE" : state === "warmup" ? "CONNECTING" : state === "down" ? "SEALED" : "STANDBY";
  toggleLabel.style.color = state === "up" ? "var(--cyan)" : state === "down" ? "var(--red)" : state === "warmup" ? "var(--amber)" : "var(--faint)";

  // Hero meta
  const cc = (r.exitCountry || "").toUpperCase();
  $("geoCountry").textContent = cc ? `${COUNTRY_FA[cc] || cc} (${cc})` : "—";
  $("geoCity").textContent = r.exitCity || "—";

  // Exit clock: the ticker is rebuilt only when the zone actually changes,
  // so a storage broadcast or a switch flip cannot reset it between ticks.
  if (r.exitTimezone && r.exitTimezone !== lastClockTz) {
    lastClockTz = r.exitTimezone;
    if (clockTimer) clearInterval(clockTimer);
    clockTimer = setInterval(() => tickClock(r.exitTimezone), 1000);
    tickClock(r.exitTimezone);
  } else if (!r.exitTimezone) {
    if (clockTimer) { clearInterval(clockTimer); clockTimer = null; }
    lastClockTz = null;
    $("exitClock").textContent = "--:--:--";
  }

  // Profile match indicator
  const profileMatch = $("profileMatch");
  if (r.profileMatched === true) {
    profileMatch.textContent = "MATCHED ✓";
    profileMatch.style.color = "var(--cyan)";
  } else if (r.profileMatched === false) {
    profileMatch.textContent = "MISMATCH ⚠";
    profileMatch.style.color = "var(--red)";
  } else if (r.vpnDetected) {
    profileMatch.textContent = "ADAPTING…";
    profileMatch.style.color = "var(--amber)";
  } else {
    profileMatch.textContent = "—";
    profileMatch.style.color = "var(--faint)";
  }

  // KPIs
  $("exitIp").textContent = r.exitIp || "—";
  $("latency").textContent = typeof r.latencyMs === "number" ? `${r.latencyMs} ms` : "—";
  $("tz").textContent = r.exitTimezone || "—";
  $("lang").textContent = r.exitLanguage || "—";
  $("coords").textContent = (r.exitLat && r.exitLng) ? `${r.exitLat.toFixed(4)}, ${r.exitLng.toFixed(4)}` : "—";
  $("isp").textContent = r.exitIsp || "—";

  // Real IP leak warning
  if (r.realIpLeak) {
    $("realIpLine").hidden = false;
    $("realIpVal").textContent = r.realIp || "DETECTED";
  } else {
    $("realIpLine").hidden = true;
  }

  // Integrity scan
  const checks = r.checks || [];
  const pass = checks.filter(c => c.ok).length;
  const total = checks.length;
  $("scanCount").textContent = `${pass}/${total}`;
  const pct = total ? Math.round((pass / total) * 100) : 0;
  const fill = $("scanFill");
  fill.style.width = `${pct}%`;
  fill.parentElement.classList.remove("bad", "warn");
  if (pct < 60) fill.parentElement.classList.add("bad");
  else if (pct < 90) fill.parentElement.classList.add("warn");

  const list = $("checkList");
  list.innerHTML = "";
  for (const c of checks) {
    const li = document.createElement("li");
    li.className = `check-item ${c.ok ? "pass" : c.warn ? "warn" : "fail"}`;
    const label = CHECK_META[c.id] || c.id;
    const statusTxt = c.ok ? (c.structural ? "ENFORCED" : "PASS") : c.warn ? "WARN" : "FAIL";
    const statusCls = c.ok ? "pass" : c.warn ? "warn" : "fail";
    const iconSvg = c.ok
      ? '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"></polyline></svg>'
      : c.warn
      ? '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"></circle><line x1="12" y1="8" x2="12" y2="12"></line><line x1="12" y1="16" x2="12.01" y2="16"></line></svg>'
      : '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"></line><line x1="6" y1="6" x2="18" y2="18"></line></svg>';
    li.innerHTML = `
      <span class="check-label">
        <span class="check-icon ${statusCls}">${iconSvg}</span>
        <span class="check-text">${label}</span>
      </span>
      <span class="check-status ${statusCls}">${statusTxt}</span>
    `;
    list.appendChild(li);
  }

  // WebRTC result
  const w = r.webrtcTest;
  const wr = $("webrtcResult");
  if (w) {
    if (w.leak) {
      wr.textContent = `LEAK: ${w.publicIp || "IP EXPOSED"}`;
      wr.style.color = "var(--red)";
    } else {
      wr.textContent = "SECURE — NO LEAK";
      wr.style.color = "var(--cyan)";
    }
  } else if (r.tunnelState === "up" || r.tunnelState === "warmup") {
    wr.textContent = "TESTING...";
    wr.style.color = "var(--amber)";
  } else {
    wr.textContent = "PENDING";
    wr.style.color = "var(--faint)";
  }

  // VPN Banner. The detection METHOD is surfaced too: a user who sees
  // "SYSTEM VPN DETECTED" deserves to know whether it was a real adapter, a
  // foreign exit IP, or another extension holding the proxy - the three have
  // different failure modes when something goes wrong.
  const vpnBanner = $("vpnBanner");
  if (r.vpnDetected) {
    vpnBanner.hidden = false;
    const vpnDetail = $("vpnDetail");
    const vpnChip = $("vpnChip");
    const method = VPN_METHOD_NOTE[r.vpnMethod] || "";
    // On Linux/Windows no adapter is visible to the extension (the interface
    // scan is ChromeOS-only), so a system tunnel is recognised from the exit IP
    // instead. Name the interface only when one was actually seen; otherwise say
    // "detected via <method>" so the banner never claims an "unknown adapter".
    const iface = r.vpnInterface ? interfaceLabel(r.vpnInterface) : "";
    // Firefox: show the actual system proxy host:port the browser is routing
    // through, so a "system proxy" is as concrete as a manually typed port.
    const sp = r.systemProxy;
    const sysEndpoint = sp && sp.host && sp.port ? `${sp.host}:${sp.port}` : "";
    if (r.vpnAdapterActive) {
      const via = sysEndpoint ? `via ${sysEndpoint}`
        : iface ? `via ${iface}`
        : method ? `via ${method}` : "";
      vpnDetail.textContent = `Full-tunnel active${via ? " " + via : ""} — profile adapted to ${COUNTRY_EN[r.vpnExitCountry] || r.vpnExitCountry || "exit node"}${method && (iface || sysEndpoint) ? " · " + method : ""}`;
      vpnChip.className = "chip up";
      vpnChip.querySelector(".dot").style.background = "var(--cyan)";
      vpnChip.querySelector("span:last-child").textContent = "ADAPTED";
    } else {
      const via = sysEndpoint ? `via ${sysEndpoint}`
        : iface ? `via ${iface}`
        : method ? `via ${method}` : "";
      vpnDetail.textContent = `Tunnel detected${via ? " " + via : ""} — adapting profile…${method && (iface || sysEndpoint) ? " · " + method : ""}`;
      vpnChip.className = "chip warmup";
      vpnChip.querySelector(".dot").style.background = "var(--amber)";
      vpnChip.querySelector("span:last-child").textContent = "ADAPTING";
    }
  } else {
    vpnBanner.hidden = true;
  }

  // Kill-switch indicator: when the block rule is actually armed, say so next
  // to the status chip. Without it a user whose sites are erroring has no way
  // to tell "the guard sealed the browser on purpose" from "the internet is
  // broken". Reads the same runtime flag the engine writes, not a guess.
  const sealTag = $("killSwitchTag");
  if (sealTag) {
    // Prefer the real block flag the engine writes; fall back to the state name
    // for older runtimes. A sealed browser must always be labelled.
    const sealed = r.blockArmed === true || (r.blockArmed === undefined && state === "down");
    sealTag.hidden = !sealed;
  }

  lastStatus = r;}

// ---- Exit-node quality panel -------------------------------------------
// Renders the public-record facts a site can read about the exit IP. Colour
// rules: a mismatch between the registered and the geographical country, a
// registry/hostname that names a VPN, or a datacenter owner are all warnings.
function renderQuality(q) {
  const list = $("qualityList");
  if (!list) return;
  list.innerHTML = "";
  const row = (label, value, cls) => {
    const li = document.createElement("li");
    li.className = `check-item ${cls || ""}`;
    li.innerHTML = `<span class="check-label"><span class="check-text">${label}</span></span>` +
      `<span class="check-status ${cls || ""}">${value}</span>`;
    list.appendChild(li);
  };
  if (!q || !q.ok) {
    row("Could not read the exit's public record", "UNKNOWN", "warn");
    return;
  }
  const exitCountry = (lastStatus && lastStatus.exitCountry) || "";
  // 1. registered vs geographical country
  if (q.registeredCountry) {
    if (exitCountry && q.registeredCountry !== exitCountry) {
      row(`Registered to ${q.registeredCountry} but the exit geolocates to ${exitCountry}`,
        "MISMATCH", "fail");
    } else {
      row(`Registered country ${q.registeredCountry}`, "MATCH", "pass");
    }
  } else {
    row("Registered country", "UNKNOWN", "warn");
  }
  // 2. registry name
  if (q.registryName) {
    row(`Registry block name: ${q.registryName}`, q.flags && q.flags.registryNamesVpn ? "GIVEAWAY" : "OK",
      q.flags && q.flags.registryNamesVpn ? "fail" : "pass");
  }
  // 3. owner / org
  if (q.company) {
    row(`Owner (org): ${q.company}`, q.flags && q.flags.datacenterOrg ? "DATACENTER" : "OK",
      q.flags && q.flags.datacenterOrg ? "warn" : "pass");
  }
  // 4. verdict
  const bad = q.flags && (q.flags.registryNamesVpn || q.flags.hostnameNamesVpn);
  const susp = bad || (q.flags && q.flags.datacenterOrg) ||
    (q.registeredCountry && exitCountry && q.registeredCountry !== exitCountry);
  row(susp ? "This exit looks like a commercial VPN to a site" : "This exit looks clean on public records",
    susp ? "SUSPICIOUS" : "CLEAN", susp ? "warn" : "pass");

  // 5. bot-challenge prediction: which known-strict sites are likely to ask for
  // a CAPTCHA / "just a moment", and why. Only shown when the odds are raised.
  const risk = q.risk;
  if (risk && risk.level && risk.level !== "low") {
    const watchers = (risk.watch || []).join(", ");
    row(`May trigger a bot check on: ${watchers}`,
      risk.level.toUpperCase(), "warn");
  } else if (risk) {
    row("No known-strict site is expected to challenge this exit", "OK", "pass");
  }

  // ACTIONABLE advice. Once the fingerprint is coherent the exit IP is the ONE
  // remaining variable a site can judge you on, so the panel must say what to
  // change, not just what it found.
  let advice, adviceCls;
  if (bad || (q.flags && q.flags.hostnameNamesVpn)) {
    advice = "Switch to an exit whose registry/PTR does not name a VPN or proxy.";
    adviceCls = "fail";
  } else if (q.flags && q.flags.datacenterOrg) {
    advice = "Datacenter exit: use a residential/ISP exit if strict sites keep challenging.";
    adviceCls = "warn";
  } else if (q.registeredCountry && exitCountry && q.registeredCountry !== exitCountry) {
    advice = "Registered and geolocated countries differ: pick an exit in the country it belongs to.";
    adviceCls = "warn";
  } else {
    advice = "Exit matches its own record and location: nothing left to change.";
    adviceCls = "pass";
  }
  row(advice, "NEXT STEP", adviceCls);
}

function runQualityCheck() {
  const btn = $("btnQuality");
  if (!btn) return;
  const idle = btn.textContent;
  btn.textContent = "…";
  send({ type: "EXIT_QUALITY", ip: (lastStatus && lastStatus.exitIp) || null }).then((resp) => {
    btn.textContent = idle;
    renderQuality(resp && resp.quality);
  });
}

// Send one command and flash the button text. The button is never disabled
// for the duration of the round trip - a slow worker used to leave it stuck.
function bindAction(btn, type, busyText) {
  if (!btn) return;
  const idleText = btn.textContent;
  btn.addEventListener("click", () => {
    btn.textContent = busyText;
    send({ type }).then((resp) => {
      btn.textContent = idleText;
      // PROBE_NOW and REFRESH_GEO carry the runtime in their response: draw
      // it immediately instead of waiting for the next storage broadcast.
      if (resp && resp.runtime) render(resp.runtime);
      loadStatus(0);
      if (field) field.pulse(currentState === "down" ? "down" : "up", 800);
    });
  });
}

// The switches mirror the stored settings, not the derived tunnel state: an
// enabled extension whose proxy is not configured is still "on".
function syncSwitches(settings) {
  if (!settings) return;
  const enabled = settings.enabled !== false;
  const master = $("masterToggle");
  if (master.checked !== enabled) master.checked = enabled;
  const auto = $("vpnAutoAdapt");
  if (auto && auto.checked !== (settings.vpnAutoAdapt !== false)) {
    auto.checked = settings.vpnAutoAdapt !== false;
  }
  // Tunnel mode
  const tunnelEnabled = $("tunnelEnabled");
  const tunnelStateEl = $("tunnelModeState");
  const tunnelSelector = $("tunnelModeSelector");
  if (tunnelEnabled) {
    const tunnelOn = settings.tunnel?.enabled !== false;
    if (tunnelEnabled.checked !== tunnelOn) tunnelEnabled.checked = tunnelOn;
    if (tunnelStateEl) {
      tunnelStateEl.textContent = tunnelOn ? "ACTIVE" : "STANDBY";
      tunnelStateEl.style.color = tunnelOn ? "var(--cyan)" : "var(--faint)";
    }
    if (tunnelSelector) {
      tunnelSelector.style.opacity = tunnelOn ? "1" : "0.5";
      tunnelSelector.style.pointerEvents = tunnelOn ? "auto" : "none";
    }
  }
  // Mode buttons - set the actual radio input checked state (CSS uses :checked selector)
  const mode = settings.tunnel?.mode || "system";
  const btnSystem = $("btnModeSystem");
  const btnProxy = $("btnModeProxy");
  if (btnSystem) btnSystem.checked = mode === "system";
  if (btnProxy) btnProxy.checked = mode === "proxy";
}

document.addEventListener("DOMContentLoaded", async () => {
  // Visual engine
  field = window.ASGField.boot($("asgField"), { state: "unknown" });
  window.ASGRing.build($("protectRing"));
  window.ASGRing.setState($("protectRing"), "unknown");

  // Master toggle
  $("masterToggle").addEventListener("change", async (e) => {
    const enabled = e.target.checked;
    try {
      // Use PATCH_SETTINGS to merge with existing settings
      await send({ type: "PATCH_SETTINGS", patch: { enabled } });
      if (field) field.pulse(enabled ? "up" : "off", 800);
    } catch (err) {
      console.error("Toggle failed:", err);
      // Revert toggle on error
      e.target.checked = !enabled;
    }
  });

  // VPN auto-adapt toggle
  $("vpnAutoAdapt").addEventListener("change", async (e) => {
    const enabled = e.target.checked;
    try {
      await send({ type: "PATCH_SETTINGS", patch: { vpnAutoAdapt: enabled } });
    } catch (err) {
      console.error("VPN toggle failed:", err);
      e.target.checked = !enabled;
    }
  });

  // Tunnel enable/disable toggle
  $("tunnelEnabled").addEventListener("change", async (e) => {
    const enabled = e.target.checked;
    try {
      await send({ type: "PATCH_SETTINGS", patch: { tunnel: { enabled } } });
      if (field) field.pulse(enabled ? "up" : "off", 800);
    } catch (err) {
      console.error("Tunnel toggle failed:", err);
      e.target.checked = !enabled;
    }
  });

  // Tunnel mode selector buttons
  const modeButtons = document.querySelectorAll(".tunnel-mode-btn");
  modeButtons.forEach(btn => {
    btn.addEventListener("click", async () => {
      const mode = btn.dataset.mode;
      try {
        await send({ type: "PATCH_SETTINGS", patch: { tunnel: { mode } } });
      } catch (err) {
        console.error("Mode switch failed:", err);
      }
    });
  });

  // Per-site relaxation. "This site broke" lowers the heavy JS noise for the
  // tab's host only; the tunnel and the whole identity stay, so it is never a
  // real-IP escape hatch the way DIRECT-routing compat mode is.
  $("btnSoften").addEventListener("click", async () => {
    const host = activeHostName;
    if (!host) return;
    const level = Math.max(1, (currentLevel || 5) - 2);
    const r = await send({ type: "SOFTEN_HOST", host, level });
    if (r && r.ok) {
      if (field) field.pulse("warmup", 700);
      await loadStatus(0);
    }
  });

  $("btnRestore").addEventListener("click", async () => {
    const host = activeHostName;
    if (!host) return;
    const r = await send({ type: "RESTORE_HOST", host });
    if (r && r.ok) await loadStatus(0);
  });

  // Action buttons. The worker does the work; the button only hands off the
  // request and restores itself, so a slow worker can never freeze it.
  bindAction($("btnProbe"), "PROBE_NOW", "SCANNING...");
  bindAction($("btnGeo"), "REFRESH_GEO", "REFRESHING...");
  const qualityBtn = $("btnQuality");
  if (qualityBtn) qualityBtn.addEventListener("click", runQualityCheck);

  $("btnOptions").addEventListener("click", () => {
    try { chrome.runtime.openOptionsPage(); } catch (e) {}
  });

  // The worker broadcasts every change; re-render on it rather than asking
  // again, and reflect a switch change the moment it lands in storage.
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area !== "local") return;
    const settingsChanged = !!changes.settings;
    if (settingsChanged) {
      const settings = changes.settings.newValue;
      syncSwitches(settings);
      // A level change made in the options page shows here at once, without
      // waiting for the slow poll.
      const p = settings && settings.protection;
      if (p && p.level && levelPresets.length) {
        levelCustom = p.custom === true;
        paintLevel(p.level);
      }
    }
    // A full reload also refreshes the level panel, the host override and
    // the profile badge; render() alone only knew about tunnel values and
    // left those stale after a background state write.
    if (changes.runtime || settingsChanged) scheduleReload(40);
  });

  // The worker broadcasts every state change. It writes storage first, but
  // handling the message directly removes any dependency on a listener that
  // another popup tab might not have installed yet.
  chrome.runtime.onMessage.addListener((msg) => {
    if (!msg || (msg.type !== "RUNTIME_UPDATED" && msg.type !== "VPN_STATUS")) return;
    scheduleReload(40);
  });

  // Slow safety poll: catches anything a broadcast missed.
  setInterval(() => loadStatus(0), 5000);

  // Initial load: GET_STATUS is a storage read, so geo is on screen well
  // inside a second even while the worker is waking up.
  await loadStatus(0);

  // Ask for a geo refresh without making the popup wait for it. The worker
  // answers with the stored measurement at once and re-measures in the
  // background; the storage listener above repaints when that lands.
  const geo = await send({ type: "REFRESH_GEO" });
  if (geo && geo.ok && geo.runtime) render(geo.runtime);

  window.addEventListener("unload", () => { if (field) field.destroy(); if (clockTimer) clearInterval(clockTimer); });
});