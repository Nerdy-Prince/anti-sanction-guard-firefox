// tls-matrix.mjs - bisect why the stub's TLS listener rejects every handshake.
import fs from "node:fs";
import os from "node:os";
import tls from "node:tls";
import https from "node:https";
import { execFileSync } from "node:child_process";
import path from "node:path";

const key = fs.readFileSync("test/certs/inspector.key");
const cert = fs.readFileSync("test/certs/inspector.crt");
const WIN = process.platform === "win32";
const OPENSSL = process.env.ASG_OPENSSL || (WIN ? "C:\\Program Files\\Git\\usr\\bin\\openssl.exe" : "openssl");
const TMP = process.env.ASG_TMP || (WIN ? "D:\\Mahdi\\dsh-agent\\tmp" : os.tmpdir());

function freshPair() {
  // same X509 shape, freshly generated with the local openssl binary
  execFileSync(OPENSSL, ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "3650",
    "-subj", "/CN=ASG Fresh/o=Local",
    "-addext", "subjectAltName=DNS:localhost,DNS:*.asg-audit.test,IP:127.0.0.1",
    "-addext", "basicConstraints=critical,CA:FALSE",
    "-addext", "keyUsage=critical,digitalSignature,keyEncipherment",
    "-addext", "extendedKeyUsage=serverAuth",
    "-keyout", path.join(TMP, "fresh.key"), "-out", path.join(TMP, "fresh.crt")], { stdio: "ignore" });
  return { key: fs.readFileSync(path.join(TMP, "fresh.key")), cert: fs.readFileSync(path.join(TMP, "fresh.crt")) };
}

async function trial(name, makeServer, port) {
  return new Promise((resolve) => {
    let serverErr = null;
    const srv = makeServer((e) => { serverErr = (e.code || "") + " " + e.message.split("\n")[0]; });
    srv.on("error", (e) => { serverErr = "listen " + e.message; });
    srv.listen(port, "127.0.0.1", () => {
      const c = tls.connect({ host: "127.0.0.1", port, servername: "audit.asg-audit.test", rejectUnauthorized: false },
        () => {
          console.log(name.padEnd(34), "HANDSHAKE OK   proto=" + c.getProtocol());
          c.end(); try { srv.close(); } catch (e) {}
          resolve(true);
        });
      c.on("error", (e) => {
        console.log(name.padEnd(34), "FAILED        client=" + (e.code || e.message));
        try { srv.close(); } catch (ee) {}
        resolve(false);
      });
      setTimeout(() => { try { c.destroy(); srv.close(); } catch (e) {} resolve(false); }, 6000);
    });
  });
}

const fresh = freshPair();
console.log("fresh pair generated\n");

await trial("tls: {secureContext}", (onErr) => {
  const s = tls.createServer({ secureContext: tls.createSecureContext({ key, cert }) });
  s.on("tlsClientError", onErr); return s;
}, 14501);

await trial("tls: {key, cert}", (onErr) => {
  const s = tls.createServer({ key, cert });
  s.on("tlsClientError", onErr); return s;
}, 14502);

await trial("https: {key, cert}", (onErr) => {
  const s = https.createServer({ key, cert }, (q, r) => r.end("ok"));
  s.on("tlsClientError", onErr); return s;
}, 14503);

await trial("tls: fresh {key, cert}", (onErr) => {
  const s = tls.createServer(fresh);
  s.on("tlsClientError", onErr); return s;
}, 14504);

await trial("https: fresh {key, cert}", (onErr) => {
  const s = https.createServer(fresh, (q, r) => r.end("ok"));
  s.on("tlsClientError", onErr); return s;
}, 14505);

await trial("tls: {key,cert} @SECLEVEL=0", (onErr) => {
  const s = tls.createServer({ key, cert, ciphers: "DEFAULT@SECLEVEL=0", minVersion: "TLSv1" });
  s.on("tlsClientError", onErr); return s;
}, 14506);

process.exit(0);