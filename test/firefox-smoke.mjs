// ================================================================
// test/firefox-smoke.mjs
// ================================================================
// Real-Firefox smoke test. Loads the extension into a THROWAWAY Firefox
// profile (never the user's) via web-ext and verifies that Firefox:
//   - parses the manifest without a validation error,
//   - INSTALLS the extension as a temporary add-on (proving the MV3
//     manifest, all requested permissions, the content scripts and the
//     background script are all accepted by a real Firefox build),
//   - does not report a manifest/permission rejection.
//
// Console forwarding to stdout is unreliable across Firefox builds, so the
// background's runtime behaviour is proven separately by the vm harness
// (test/firefox-routing-test.js), which executes the whole of background.js
// against a Firefox-shaped API. This test proves the browser ACCEPTS it.
//
// Usage: node test/firefox-smoke.mjs
//   WEB_EXT_BIN=/path/to/web-ext  (optional)
"use strict";

import { spawn } from "node:child_process";
import { mkdtempSync, rmSync, existsSync, mkdirSync } from "node:fs";
import { tmpdir, homedir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(__dirname, "..");

// A snap-packaged Firefox can only read profiles under the snap's own
// directories, so prefer a snap-accessible temp root when one exists.
// (A /tmp profile makes the snap Firefox fail to start, which looks like a
// debugger connection refusal rather than the profile problem it is.)
const snapCommon = path.join(homedir(), "snap", "firefox", "common");
let tempRoot = tmpdir();
if (existsSync(snapCommon)) {
  const d = path.join(snapCommon, ".asg-fx-smoke");
  try { mkdirSync(d, { recursive: true }); tempRoot = d; } catch (e) {}
}
const profileDir = mkdtempSync(path.join(tempRoot, "profile-"));
const RUN_MS = 40000;

console.log("Firefox smoke: temp profile =", profileDir);

const webExt = process.env.WEB_EXT_BIN || "web-ext";
const args = [
  "run",
  "--verbose",
  "--source-dir", ".",
  "--firefox-profile", profileDir,
  "--keep-profile-changes",
  "--no-reload",
  "--no-input",
  "--args=-headless",
];

let out = "";
let done = false;
let installed = false;

const child = spawn(webExt, args, { cwd: root, env: process.env });

function maybeFinish() {
  if (done) return;
  let finished = false;
  const finish = () => {
    if (finished) return;
    finished = true;
    done = true;
    clearTimeout(killer);
    clearInterval(poller);

    const results = [];
    const check = (cond, label) => results.push({ ok: !!cond, label });

    check(installed, "Firefox installed the extension as a temporary add-on");
    check(!/WebExtError[\s\S]*manifest/i.test(out) && !/"code":\s*"MANIFEST/i.test(out),
      "no manifest validation error");
    check(!/(denied|rejected).*permission|permission.*(denied|rejected)/i.test(out),
      "no permission rejection");
    check(!/Could not (install|load)/i.test(out), "no load failure");

    let fails = 0;
    for (const r of results) {
      console.log((r.ok ? "  ok  " : "  FAIL ") + r.label);
      if (!r.ok) fails++;
    }

    try { child.kill("SIGTERM"); } catch (e) {}
    try { rmSync(profileDir, { recursive: true, force: true }); } catch (e) {}

    if (fails === 0) { console.log("\nALL PASS (real-Firefox smoke)"); process.exit(0); }
    console.log("\n" + fails + " SMOKE CHECK(S) FAILED");
    console.log("--- output tail ---");
    console.log(out.slice(-4000));
    process.exit(1);
  };

  // web-ext prints the install line as soon as Firefox confirms it; give it a
  // moment, then finish regardless so the test never hangs.
  setTimeout(finish, 2500);
}

const killer = setTimeout(() => {
  try { child.kill("SIGTERM"); } catch (e) {}
  setTimeout(() => { try { child.kill("SIGKILL"); } catch (e) {} }, 2000);
  maybeFinish();
}, RUN_MS);

const poller = setInterval(() => {
  if (/Installed .* as a temporary add-on/.test(out)) {
    installed = true;
    maybeFinish();
  }
}, 500);

child.stdout.on("data", (d) => { out += d.toString(); });
child.stderr.on("data", (d) => { out += d.toString(); });
child.on("exit", () => maybeFinish());
child.on("error", (e) => {
  console.error("Could not launch web-ext:", e.message);
  console.error("Install it with: npm i -g web-ext   (or set WEB_EXT_BIN)");
  done = true;
  clearTimeout(killer);
  clearInterval(poller);
  try { rmSync(profileDir, { recursive: true, force: true }); } catch (er) {}
  process.exit(2);
});
