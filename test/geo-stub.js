// geo-stub.js - deterministic tunnel-exit double for the consistency audit.
//
// A no-auth SOCKS5 server that does three jobs at once:
//
//  1. Terminates TCP for every connection the browser makes through the
//     proxy, so the extension's "exit IP" is something we chose, not
//     whatever the real network happens to be.
//  2. Intercepts TLS for the exit-geo endpoints the extension probes
//     (ipapi.co, ipinfo.io, ifconfig.me, api.ipify.org) and answers them
//     locally with a synthetic country. This makes the measured exit
//     deterministic and offline.
//  3. Parses the TLS ClientHello of every connection and computes the
//     JA3 fingerprint, so the audit can prove whether the browser's TLS
//     stack matches the platform the profile claims.
//
// Usage:
//   node test/geo-stub.js --port 11080 --country JP --ip 203.0.113.9 [--ja3 out.jsonl]
//
// Own answers are printed as single-line JSON events on stdout, prefixed
// with "@EV " so the harness can consume them as a stream and humans can
// still read them.
"use strict";

const net = require("node:net");
const tls = require("node:tls");
const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");

// ---------------------------------------------------------------- args
const argv = process.argv.slice(2);
function arg(name, dflt) {
  const i = argv.indexOf("--" + name);
  return i === -1 ? dflt : argv[i + 1];
}
const LISTEN_PORT = parseInt(arg("port", "11080"), 10);
const COUNTRY = String(arg("country", "JP")).toUpperCase();
const EXIT_IP = String(arg("ip", "203.0.113.9"));
const INTERCEPT_PORT = parseInt(arg("tls-port", "14443"), 10);
// Plain-HTTP twin of the TLS listener. Same page, same header capture, but
// reachable without any proxy at all: it keeps the identity audit alive when
// the transport under test is the very thing that is broken.
const HTTP_PORT = parseInt(arg("http-port", "11082"), 10);
const CERT_DIR = path.join(__dirname, "certs");
const JA3_FILE = arg("ja3", "");

// Country -> the geo facts a real exit in that country would report.
// Kept deliberately in sync with GEO_PROFILES in background.js so the
// audit tests the contract between the two, not a third invention.
const COUNTRIES = {
  JP: { country: "Japan", city: "Tokyo", lat: 35.6762, lng: 139.6503, tz: "Asia/Tokyo", isp: "NTT Communications", asn: "AS4713", region: "Tokyo" },
  DE: { country: "Germany", city: "Berlin", lat: 52.52, lng: 13.405, tz: "Europe/Berlin", isp: "Deutsche Telekom AG", asn: "AS3320", region: "Berlin" },
  US: { country: "United States", city: "New York", lat: 40.7143, lng: -74.006, tz: "America/New_York", isp: "Verizon Business", asn: "AS701", region: "New York" },
  NL: { country: "Netherlands", city: "Amsterdam", lat: 52.374, lng: 4.8897, tz: "Europe/Amsterdam", isp: "KPN B.V.", asn: "AS1136", region: "North Holland" },
  TR: { country: "Turkey", city: "Istanbul", lat: 41.0138, lng: 28.9497, tz: "Europe/Istanbul", isp: "Turk Telekom", asn: "AS9121", region: "Istanbul" },
  IR: { country: "Iran", city: "Tehran", lat: 35.6944, lng: 51.4215, tz: "Asia/Tehran", isp: "Iran Telecom", asn: "AS58224", region: "Tehran" }
};
const GEO = COUNTRIES[COUNTRY] || COUNTRIES.JP;

// ------------------------------------------------------------- eventing
function emit(type, payload) {
  process.stdout.write("@EV " + JSON.stringify({ type, t: Date.now(), ...payload }) + "\n");
}

if (JA3_FILE) {
  try { fs.writeFileSync(JA3_FILE, ""); } catch (e) {}
  emit("ja3file", { file: JA3_FILE });
}
function recordJa3(entry) {
  if (!JA3_FILE) return;
  try { fs.appendFileSync(JA3_FILE, JSON.stringify(entry) + "\n"); } catch (e) {}
}

// --------------------------------------------------- TLS ClientHello -> JA3
// GREASE values (RFC 8701) are excluded from the fingerprint, exactly as
// the JA3 specification requires. A capture that is truncated mid-message
// yields null rather than a wrong hash.
function isGrease(v) {
  if ((v & 0x0f0f) !== 0x0a0a) return false;
  return ((v >> 8) & 0xff) === (v & 0xff);
}

function parseClientHello(buf) {
  if (!buf || buf.length < 6 || buf[0] !== 0x16) return null;
  const recLen = buf.readUInt16BE(3);
  if (buf.length < 5 + recLen) return null; // still fragmented
  if (buf[5] !== 0x01) return null;         // not a ClientHello
  let p = 9;                                 // 5 record + 1 type + 3 length
  const legacyVersion = buf.readUInt16BE(p); p += 2;
  if (buf.length < p + 32) return null;
  p += 32;                                   // random
  if (buf.length < p + 1) return null;
  const sidLen = buf[p]; p += 1 + sidLen;
  if (buf.length < p + 2) return null;
  const csLen = buf.readUInt16BE(p); p += 2;
  if (buf.length < p + csLen) return null;
  const ciphers = [];
  for (let i = 0; i < csLen; i += 2) {
    const v = buf.readUInt16BE(p + i);
    if (!isGrease(v)) ciphers.push(v);
  }
  p += csLen;
  if (buf.length < p + 1) return null;
  const compLen = buf[p]; p += 1 + compLen;
  const extensions = [];
  let sni = null, alpn = [], supportedVersions = [];
  if (buf.length >= p + 2) {
    const extLen = buf.readUInt16BE(p); p += 2;
    const extEnd = Math.min(buf.length, p + extLen);
    let q = p;
    while (q + 4 <= extEnd) {
      const type = buf.readUInt16BE(q);
      const len = buf.readUInt16BE(q + 2);
      const body = q + 4;
      if (body + len > extEnd) break;
      if (!isGrease(type)) extensions.push(type);
      if (type === 0x0000 && len >= 5) {                 // server_name
        const nl = buf.readUInt16BE(body + 3);
        sni = buf.slice(body + 5, body + 5 + nl).toString("latin1");
      } else if (type === 0x0010 && len >= 2) {          // ALPN
        let r = body + 2;
        const end = body + len;
        while (r < end) { const l = buf[r]; r += 1; alpn.push(buf.slice(r, r + l).toString("latin1")); r += l; }
      } else if (type === 0x002b && len >= 1) {          // supported_versions
        const n = buf[body];
        for (let i = 0; i + 1 < n; i += 2) {
          const v = buf.readUInt16BE(body + 1 + i);
          if (!isGrease(v)) supportedVersions.push(v);
        }
      }
      q = body + len;
    }
  }
  if (!ciphers.length) return null;
  const ja3 = [legacyVersion, ciphers.join("-"), extensions.join("-"), "", ""].join(",");
  // JA3N keeps the cipher/extension lists but drops the legacy version and
  // the EC point formats, which are exactly the parts that differ between
  // two browsers on the same machine. Useful for "is this really Chrome"
  // questions without the noise of TLS-version negotiation changes.
  const ja3n = [ciphers.join("-"), extensions.join("-")].join(",");
  return {
    ja3,
    ja3Hash: crypto.createHash("md5").update(ja3).digest("hex"),
    ja3N: ja3n,
    ja3NHash: crypto.createHash("md5").update(ja3n).digest("hex"),
    legacyVersion: "0x" + legacyVersion.toString(16),
    cipherCount: ciphers.length,
    extCount: extensions.length,
    sni, alpn, supportedVersions: supportedVersions.map((v) => "0x" + v.toString(16))
  };
}

// Raw request head -> a flat, comparison-friendly header map. Repeated
// headers are folded with ", " so "accept-language" can be compared as a
// single wire string, which is what a server actually parses.
function parseHeaderBlock(text) {
  const head = text.split("\r\n\r\n")[0];
  const lines = head.split("\r\n");
  const requestLine = lines.shift() || "";
  const headers = {};
  for (const line of lines) {
    const i = line.indexOf(":");
    if (i <= 0) continue;
    const k = line.slice(0, i).trim().toLowerCase();
    const v = line.slice(i + 1).trim();
    headers[k] = headers[k] ? headers[k] + ", " + v : v;
  }
  return { requestLine, headers };
}

// --------------------------------------------------- synthetic geo answers
const SSTYLE = { "content-type": "application/json; charset=utf-8", "access-control-allow-origin": "*", "cache-control": "no-store" };

function geoBodyFor(host, urlPath) {
  if (host === "ipapi.co") {
    return { ip: EXIT_IP, network: EXIT_IP + "/32", version: "IPv4", city: GEO.city, region: GEO.region,
      country: GEO.country, country_code: COUNTRY, country_name: GEO.country, latitude: GEO.lat,
      longitude: GEO.lng, timezone: GEO.tz, asn: GEO.asn, org: GEO.isp };
  }
  if (host === "ipinfo.io") {
    return { ip: EXIT_IP, city: GEO.city, region: GEO.region, country: COUNTRY,
      loc: GEO.lat + "," + GEO.lng, org: GEO.asn + " " + GEO.isp, timezone: GEO.tz };
  }
  if (host === "ifconfig.me") {
    return { ip_addr: EXIT_IP, country: GEO.country, country_code: COUNTRY, city: GEO.city,
      latitude: GEO.lat, longitude: GEO.lng, isp: GEO.isp };
  }
  if (host === "api.ipify.org" || host === "ipify.org") return { ip: EXIT_IP };
  return null;
}

const PAGES = {
  "/leak": "LEAK-PAGE-OK",
  "/": "LEAK-PAGE-OK"
};
function pageHtml(marker) {
  return "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>" + marker +
    "</title></head><body><h1>" + marker + "</h1><p id=\"ok\">ok</p></body></html>";
}

const INTERCEPT_HOSTS = new Set([
  "ipapi.co", "ipinfo.io", "ifconfig.me", "api.ipify.org", "ipify.org",
  "www.cloudflare.com", "cloudflare.com", "ipwho.is", "api.ipwho.is"
]);

// --------------------------------------------------------- intercepted TLS
// Shared with the plain-HTTP twin below: record the request exactly as the
// server received it, plus the individual header values the audit rules read.
function recordHit(via, host, urlPath, method, extra, headers) {
  emit("hit", Object.assign({ via, host, path: urlPath, method, headers }, extra || {}));
  for (const k of Object.keys(headers)) {
    const v = headers[k];
    if (k === "accept-language" || k.startsWith("sec-ch-ua") || k === "user-agent" ||
        k === "accept-encoding" || k === "sec-fetch-site" || k === "sec-fetch-mode") {
      emit("hdr", { via, host, path: urlPath, name: k, value: v });
    }
  }
}
// NOTE: pass key/cert straight to createServer, never a pre-built
// tls.createSecureContext(). A standalone context carries no default
// signature algorithms, so every TLS 1.3 handshake dies with
// ERR_SSL_NO_SUITABLE_SIGNATURE_ALGORITHM on the server side and the double
// serves nothing at all. { key, cert } inherits the server defaults and works.
let tlsCert = null, tlsKey = null;
try {
  tlsCert = fs.readFileSync(path.join(CERT_DIR, "inspector.crt"));
  tlsKey = fs.readFileSync(path.join(CERT_DIR, "inspector.key"));
  tls.createSecureContext({ cert: tlsCert, key: tlsKey }); // fail fast if unusable
  emit("tlsready", { cert: "inspector.crt" });
} catch (e) {
  emit("tlserror", { message: String(e && e.message) });
}

const tlsServer = tls.createServer({ cert: tlsCert, key: tlsKey, ALPNProtocols: ["http/1.1"] }, (socket) => {
  socket.on("error", () => {});
  let buf = Buffer.alloc(0);
  let handled = false;
  socket.on("data", (d) => {
    if (handled) return;
    buf = Buffer.concat([buf, d]);
    const head = buf.indexOf("\r\n\r\n");
    if (head === -1) { if (buf.length > 262144) socket.destroy(); return; }
    handled = true;
    const parsed = parseHeaderBlock(buf.slice(0, head + 4).toString("latin1"));
    const m = /^([A-Z]+)\s+(\S+)\s+HTTP/.exec(parsed.requestLine);
    const method = m ? m[1] : "GET";
    const full = m ? m[2] : "/";
    let host = "", urlPath = full;
    try {
      if (/^https?:\/\//i.test(full)) { const u = new URL(full); host = u.hostname; urlPath = u.pathname + u.search; }
    } catch (e) {}
    if (!host) {
      const h = parsed.headers["host"] || socket.servername || "";
      host = String(h).split(":")[0].toLowerCase();
    }
    // The header set a server actually sees, recorded verbatim. This is the
    // only trustworthy place to check Accept-Language and Sec-CH-UA: both
    // are invisible from page JS and can only be observed on the wire.
    recordHit("tls", host, urlPath, method, {
      tlsVersion: (() => { try { return socket.getProtocol(); } catch (e) { return null; } })(),
      alpn: (() => { try { return socket.alpnProtocol; } catch (e) { return null; } })(),
      servername: socket.servername || null
    }, parsed.headers);

    const geo = geoBodyFor(host, urlPath);
    let body, type = SSTYLE["content-type"], code = "200 OK";
    if (geo) { body = JSON.stringify(geo); }
    else {
      type = "text/html; charset=utf-8";
      body = pageHtml(PAGES[urlPath] || PAGES["/"] || "LEAK-PAGE-OK");
    }
    const head_ = "HTTP/1.1 " + code + "\r\ncontent-type: " + type +
      "\r\ncontent-length: " + Buffer.byteLength(body) + "\r\naccess-control-allow-origin: *" +
      "\r\nconnection: close\r\n\r\n";
    try { socket.write(head_ + body); } catch (e) {}
    socket.end();
  });
});
tlsServer.on("error", (e) => emit("tlsservererror", { message: String(e && e.message) }));
// A failed handshake must never be silent: otherwise the audit sees "no data"
// and cannot tell a broken double from a browser that used the wrong route.
tlsServer.on("tlsClientError", (e) => emit("tlsclienterror", { code: e && e.code || null, message: String(e && e.message || "").split("\n")[0] }));
tlsServer.listen(INTERCEPT_PORT, "127.0.0.1", () => emit("tlslisten", { port: INTERCEPT_PORT }));

// ------------------------------------------- plain-HTTP twin of the double
// No proxy, no certificate, no tunnel: the one channel that must work even when
// the transport being audited is completely broken.
const httpServer = http.createServer((req, res) => {
  const host = String(req.headers.host || "127.0.0.1").split(":")[0].toLowerCase();
  const urlPath = req.url || "/";
  recordHit("http", host, urlPath, req.method || "GET", { remote: req.socket.remoteAddress || null }, req.headers);
  const geo = geoBodyFor(host, urlPath);
  const body = geo ? JSON.stringify(geo) : pageHtml(PAGES[urlPath] || PAGES["/"] || "LEAK-PAGE-OK");
  res.writeHead(200, {
    "content-type": geo ? SSTYLE["content-type"] : "text/html; charset=utf-8",
    "cache-control": "no-store",
    "access-control-allow-origin": "*"
  });
  res.end(body);
});
httpServer.on("error", (e) => emit("httpservererror", { message: String(e && e.message) }));
httpServer.listen(HTTP_PORT, "127.0.0.1", () => emit("httplisten", { port: HTTP_PORT }));

// what the extension's own HTTPS probe would present if it were made
// against the interceptor instead of the network
emit("config", { listenPort: LISTEN_PORT, country: COUNTRY, exitIp: EXIT_IP, geo: GEO });

// ------------------------------------------------------------- SOCKS5 core
let connSeq = 0;

function handleSocks(sock) {
  const id = ++connSeq;
  let stage = "greeting";
  sock.on("error", () => {});
  sock.once("data", (greet) => {
    if (greet[0] !== 0x05) { sock.destroy(); return; }
    sock.write(Buffer.from([0x05, 0x00])); // no auth
    sock.once("data", (req) => {
      if (req[0] !== 0x05 || req[1] !== 0x01) {
        try { sock.write(Buffer.from([0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])); } catch (e) {}
        sock.destroy();
        return;
      }
      let host, off;
      const atyp = req[3];
      if (atyp === 0x01) { host = [req[4], req[5], req[6], req[7]].join("."); off = 8; }
      else if (atyp === 0x03) { const l = req[4]; host = req.slice(5, 5 + l).toString("utf8"); off = 5 + l; }
      else if (atyp === 0x04) {
        const parts = [];
        for (let i = 0; i < 16; i += 2) parts.push(req.readUInt16BE(4 + i).toString(16));
        host = parts.join(":"); off = 20;
      } else { sock.destroy(); return; }
      const dport = req.readUInt16BE(off);
      stage = "connected";
      emit("socks", { id, host, port: dport });

      // Every request is satisfied locally. This is intentional: the audit
      // must not depend on the real network being reachable or on which
      // country a real exit happens to live in.
      const up = net.connect(INTERCEPT_PORT, "127.0.0.1", () => {
        try { sock.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])); } catch (e) {}
        captureClientHello(sock, up, host, dport, id);
      });
      up.on("error", () => {
        try { sock.write(Buffer.from([0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])); } catch (e) {}
        sock.destroy();
      });
      sock.on("error", () => up.destroy());
    });
  });
}

// Sniff the TLS ClientHello on the client->server direction while still
// forwarding every byte untouched. The first record is buffered until the
// full handshake message has arrived; anything that is not TLS passes
// through without being recorded.
function captureClientHello(client, upstream, host, dport, id) {
  let buf = Buffer.alloc(0);
  let done = false;
  client.on("data", (d) => {
    if (!done && buf.length < 65536 && d.length && d[0] !== undefined) {
      buf = Buffer.concat([buf, d]);
      if (buf[0] !== 0x16) { done = true; }
      else if (buf.length >= 5) {
        const need = 5 + buf.readUInt16BE(3);
        if (buf.length >= need) {
          done = true;
          const info = parseClientHello(buf.slice(0, need));
          if (info) {
            const entry = { id, host, port: dport, sni: info.sni, alpn: info.alpn,
              ja3Hash: info.ja3Hash, ja3: info.ja3, legacyVersion: info.legacyVersion,
              cipherCount: info.cipherCount, extCount: info.extCount,
              supportedVersions: info.supportedVersions, at: Date.now() };
            emit("ja3", entry);
            recordJa3(entry);
          }
        }
      }
    }
    if (!upstream.destroyed) upstream.write(d);
  });
  upstream.on("data", (d) => { if (!client.destroyed) client.write(d); });
  upstream.on("close", () => { try { client.end(); } catch (e) {} });
  client.on("close", () => { try { upstream.destroy(); } catch (e) {} });
}

const server = net.createServer(handleSocks);
server.on("error", (e) => { emit("fatal", { message: String(e && e.message) }); process.exit(1); });
server.listen(LISTEN_PORT, "127.0.0.1", () => {
  console.log("GEO-STUB-READY " + LISTEN_PORT + " tls=" + INTERCEPT_PORT + " http=" + HTTP_PORT);
  emit("listen", { port: LISTEN_PORT, tlsPort: INTERCEPT_PORT, httpPort: HTTP_PORT });
});

for (const sig of ["SIGINT", "SIGTERM"]) {
  process.on(sig, () => { try { server.close(); tlsServer.close(); httpServer.close(); } catch (e) {} process.exit(0); });
}
