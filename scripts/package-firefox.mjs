// ================================================================
// scripts/package-firefox.mjs
// ================================================================
// Build a distributable .zip (and, when web-ext is available, a signed
// .xpi path via `web-ext build`). Mirrors scripts/package.sh in the Chrome
// project but packages the Firefox source set.
//
// Usage: node scripts/package-firefox.mjs
"use strict";

import { execFileSync } from "node:child_process";
import { readFileSync, mkdirSync, existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(__dirname, "..");
const pkg = JSON.parse(readFileSync(path.join(root, "package.json"), "utf8"));
const outDir = path.join(root, "dist");
mkdirSync(outDir, { recursive: true });

const ignore = [
  "test/**", "scripts/**", "scratch/**", "dist/**", "web-ext-artifacts/**",
  "node_modules/**", "*.md", ".git/**", ".gitignore", "package.json",
  "package-lock.json"
];

// The packaged surface: everything the manifest references, plus LICENSE.
const files = [
  "manifest.json", "background.js", "spoof.js", "inject-loader.js",
  "fx-compat.js", "popup.html", "popup.js", "popup.css",
  "options.html", "options.js", "options.css", "theme.js", "theme.css",
  "signature.css", "icons", "LICENSE"
].filter((f) => existsSync(path.join(root, f)));

const zipName = `anti-sanction-guard-firefox-${pkg.version}.zip`;
const zipPath = path.join(outDir, zipName);

try {
  execFileSync("zip", ["-r", "-X", zipPath, ...files], { cwd: root, stdio: "inherit" });
  console.log("\nPackaged:", zipPath);
} catch (e) {
  console.error("zip failed:", e.message);
  process.exit(1);
}

// Optional: if web-ext is on PATH, also produce a signed-ready build folder.
try {
  execFileSync("npx", ["--no-install", "web-ext", "build", "--source-dir", ".", "--artifacts-dir", "dist"],
    { cwd: root, stdio: "inherit" });
} catch (e) {
  console.log("(web-ext build skipped:", e.message, ")");
}
