// privacy-audit.js - static scan of page-facing + core sources for
// region markers, stray external endpoints and unsafe patterns.
"use strict";

const fs = require("fs");
const path = require("path");

const ROOT = path.join(__dirname, "..");
let failures = 0;
let checks = 0;
function ok(cond, label) {
  checks++;
  if (cond) console.log("  ok  " + label);
  else { failures++; console.log("  FAIL " + label); }
}

function read(f) { return fs.readFileSync(path.join(ROOT, f), "utf8"); }

const PAGE_FACING = ["spoof.js", "inject-loader.js"];
const CORE = ["background.js", "popup.js", "options.js", "manifest.json"];
const IRAN_PATTERN = /Tehran|fa-IR|fa_IR|Asia\/Tehran/i;
const PERSIAN = /[\u0600-\u06FF]/;

// Allowed external endpoints (probe/geo only - no telemetry).
const ALLOWED_URLS = [
  "https://www.cloudflare.com/cdn-cgi/trace",
  "https://ipwho.is/",
  "https://ipapi.co/",
  "https://ipinfo.io/",
  "https://api.ipify.org",
  "https://ifconfig.me/",
  // Reliable public geo/address echo endpoints (no telemetry, no keys): ip.sb
  // answers a plain geo record and country.is an address->country record. They
  // do not rate-limit or 403 the way ipinfo/ipapi do from datacenter/Tor exits,
  // so they are part of the probe set (mirror of the Chrome build - NN cycle 6).
  "https://api.ip.sb/",
  "https://api.country.is/",
  // Exit-node quality checks: public registry (RDAP) + org lookup, on demand.
  "https://rdap.org/",
  "https://rdap.arin.net/",
  "https://rdap.db.ripe.net/",
  "https://rdap.apnic.net/",
  "https://rdap.lacnic.net/",
  "https://rdap.afrinic.net/",
  // Loopback only: local proxy auto-detect probes never leave the machine.
  "http://127.0.0.1:",
  "http://localhost:"
];

// Chrome API URL patterns (not external endpoints)
const CHROME_API_PATTERNS = [
  "http://*/*",
  "https://*/*",
  "chrome://*/*",
  "chrome-extension://*/*"
];

function externalUrls(src) {
  const re = /https?:\/\/[^\s"'`)]+/g;
  const out = [];
  let m;
  while ((m = re.exec(src))) out.push(m[0]);
  return out;
}

console.log("page-facing sources (injected into every page):");
for (const f of PAGE_FACING) {
  const src = read(f);
  ok(!PERSIAN.test(src), f + ": no Persian strings");
  ok(!IRAN_PATTERN.test(src), f + ": no region markers");
  ok(!/eval\s*\(|new Function\s*\(/.test(src), f + ": no eval/dynamic-code");
  ok(src.indexOf("innerHTML") === -1, f + ": no innerHTML");
  const urls = externalUrls(src);
  ok(urls.length === 0, f + ": no external URLs (" + urls.join(",") + ")");
}

console.log("core sources:");
for (const f of CORE) {
  const src = read(f);
  ok(!IRAN_PATTERN.test(src), f + ": no hardcoded real-region profile markers");
}

// background: only the sanctioned probe endpoints may appear
const bg = read("background.js");
const bgUrls = externalUrls(bg).filter((u) => !u.startsWith("https://www.w3.org"));
const bad = bgUrls.filter((u) => {
  // Allow Chrome API patterns (tab queries, etc.)
  if (CHROME_API_PATTERNS.some(p => u.indexOf(p) === 0)) return false;
  return !ALLOWED_URLS.some((a) => u.indexOf(a) === 0);
});
ok(bad.length === 0, "background.js endpoints restricted to probe/geo APIs (" + bad.join(",") + ")");

// defaults must never announce the real origin
const hooksMatch = bg.match(/const DEFAULT_SETTINGS = \{[\s\S]*?\n\};/);
ok(!!hooksMatch, "DEFAULT_SETTINGS present");
ok(hooksMatch && !IRAN_PATTERN.test(hooksMatch[0]), "DEFAULT_SETTINGS has no real-region markers");
ok(hooksMatch && /"\*\.ir"/.test(hooksMatch[0]), "DEFAULT_SETTINGS carries the Iranian-DIRECT bypass");

// no telemetry patterns in core
for (const f of ["background.js", "spoof.js", "inject-loader.js"]) {
  const src = read(f);
  // Allow XMLHttpRequest for Accept-Language spoofing in spoof.js (not telemetry)
  // Word boundaries matter here: without them "gtag" also matches the tail of
  // Symbol.toStringTag, which every honest spoof of a DOM object needs.
  const hasTelemetry = /\b(?:sendBeacon|gtag|analytics)\b|fetch\(.*(?:analytics|telemetry|track)/i.test(src);
  ok(!hasTelemetry, f + ": no telemetry patterns");
}

// manifest sanity
const manifest = JSON.parse(read("manifest.json"));
ok(manifest.manifest_version === 3, "manifest v3");
ok(!manifest.web_accessible_resources, "no web_accessible_resources (page cannot fetch extension files)");
ok(manifest.permissions.includes("proxy"), "proxy permission");
ok(manifest.permissions.includes("declarativeNetRequest"), "dnr permission");
ok(manifest.host_permissions.includes("<all_urls>"), "host permissions for all sites");
ok(manifest.content_scripts.length === 2 &&
  manifest.content_scripts[0].world === "ISOLATED" &&
  manifest.content_scripts[1].world === "MAIN", "two-entry content script pattern (ISOLATED + MAIN)");
ok(manifest.content_scripts.every((c) => c.run_at === "document_start"), "document_start injection");

console.log("\n" + (checks - failures) + "/" + checks + " checks passed");
if (failures) process.exit(1);
