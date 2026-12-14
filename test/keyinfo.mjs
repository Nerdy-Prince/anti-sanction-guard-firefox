// keyinfo.mjs - what exactly is in test/certs/inspector.key?
import fs from "node:fs";
import crypto from "node:crypto";

const keyPem = fs.readFileSync("test/certs/inspector.key");
const certPem = fs.readFileSync("test/certs/inspector.crt");
const k = crypto.createPrivateKey(keyPem);
const cert = new crypto.X509Certificate(certPem);

console.log("pem header      :", keyPem.toString("utf8").split("\n")[0]);
console.log("asymmetricKeyType:", k.asymmetricKeyType);
console.log("cert pubkey type :", cert.publicKey.asymmetricKeyType);
try {
  const s = crypto.createSign("sha256");
  s.update("probe");
  const sig = s.sign(k);
  console.log("sign(sha256)     : ok,", sig.length, "bytes; verify =", crypto.verify("sha256", Buffer.from("probe"), cert.publicKey, sig));
} catch (e) {
  console.log("sign(sha256)     : FAILED ->", e.message);
}
try {
  const s = crypto.createSign("sha256");
  s.update("probe");
  console.log("sign RSA-PSS pad : ok,", s.sign({ key: k, padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 }).length, "bytes");
} catch (e) {
  console.log("sign RSA-PSS pad : FAILED ->", e.message);
}