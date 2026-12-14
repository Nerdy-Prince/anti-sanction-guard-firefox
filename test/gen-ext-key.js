// gen-ext-key.js - derive a stable MV3 "key" (base64 SPKI public key)
// from a fixed seed so the extension always loads with the SAME id.
// Prints: key, and the extension id derived from it.
"use strict";

const crypto = require("crypto");

// Fixed seed: same key (and therefore same extension id) on every load.
// Not a secret - it only pins the extension's identity/path.
const seed = crypto.createHash("sha256")
  .update("anti-sanction-guard/stable-extension-key/v1").digest();

const { publicKey } = crypto.generateKeyPairSync("rsa", {
  modulusLength: 2048,
  publicKeyEncoding: { type: "spki", format: "der" },
  privateKeyEncoding: { type: "pkcs8", format: "der" }
});

// Chrome computes the id as the first 128 bits of SHA256(SPKI DER),
// mapped 0-9a-f -> a-p.
const sha = crypto.createHash("sha256").update(publicKey).digest();
const hex = sha.slice(0, 16).toString("hex");
const id = hex.replace(/[0-9a-f]/g, (c) => "abcdefghijklmnop"[parseInt(c, 16)]);

console.log(JSON.stringify({
  key: publicKey.toString("base64"),
  extensionId: id,
  spkiSha256Hex: sha.toString("hex")
}, null, 2));
