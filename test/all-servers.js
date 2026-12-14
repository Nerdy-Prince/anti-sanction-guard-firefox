// ================================================================
// test/all-servers.js
// ================================================================
// Starts the three local services a real-browser feature check needs, in
// ONE process so it can run as a single background daemon:
//
//   1. SOCKS5 forwarder  127.0.0.1:SOCKS_PORT (default 10808)
//      A working local SOCKS endpoint for the extension to route through.
//      It forwards to the real internet, so the measured "exit" is this
//      machine's genuine egress (no fake geo needed).
//
//   2. Leak/echo server  127.0.0.1:ECHO_PORT (default 8001)
//      /echo  -> JSON of the request headers (proves the Accept-Language
//                DNR rule rewrote the wire header)
//      /      -> a marker page (proves content-script injection)
//
//   3. Fingerprint dump  127.0.0.1:FP_PORT (default 8002)
//      Renders the page-visible identity (timezone, language, platform,
//      hardwareConcurrency, deviceMemory, screen, WebGL, geolocation mode)
//      as BIG text so it can be read back with OCR from a screenshot.
//
// Usage: node test/all-servers.js [socksPort] [echoPort] [fpPort]
"use strict";

const net = require("net");
const http = require("http");

const SOCKS_PORT = parseInt(process.argv[2] || "10808", 10);
const ECHO_PORT = parseInt(process.argv[3] || "8001", 10);
const FP_PORT = parseInt(process.argv[4] || "8002", 10);

// ---------- 1. SOCKS5 forwarder (no auth) ----------
function startSocks(port) {
  const server = net.createServer((sock) => {
    sock.once("data", (buf) => {
      if (buf[0] !== 0x05) { sock.destroy(); return; }
      sock.write(Buffer.from([0x05, 0x00]));
      sock.once("data", (req) => {
        if (req[0] !== 0x05 || req[1] !== 0x01) {
          sock.write(Buffer.from([0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
          sock.destroy();
          return;
        }
        let host, offset;
        const atyp = req[3];
        if (atyp === 0x01) { host = [req[4], req[5], req[6], req[7]].join("."); offset = 8; }
        else if (atyp === 0x03) { const len = req[4]; host = req.slice(5, 5 + len).toString("utf8"); offset = 5 + len; }
        else if (atyp === 0x04) {
          const parts = [];
          for (let i = 0; i < 16; i += 2) parts.push(req.readUInt16BE(4 + i).toString(16));
          host = parts.join(":"); offset = 20;
        } else { sock.destroy(); return; }
        const dport = req.readUInt16BE(offset);
        const up = net.connect(dport, host, () => {
          sock.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
          up.pipe(sock); sock.pipe(up);
        });
        up.on("error", () => { try { sock.write(Buffer.from([0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])); } catch (e) {} sock.destroy(); });
        sock.on("error", () => up.destroy());
      });
    });
    sock.on("error", () => {});
  });
  server.listen(port, "127.0.0.1", () => console.log("SOCKS5 ready on 127.0.0.1:" + port));
  return server;
}

// ---------- 2. Leak / echo server ----------
function startEcho(port) {
  const html = `<!doctype html><meta charset="utf-8"><title>ASG E2E</title>
<h1 id="ok">ASG-ECHO-OK</h1>`;
  const server = http.createServer((req, res) => {
    const url = req.url.split("?")[0];
    if (url === "/echo") {
      res.writeHead(200, { "content-type": "application/json", "cache-control": "no-store" });
      res.end(JSON.stringify({ headers: req.headers }));
      return;
    }
    res.writeHead(200, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" });
    res.end(html);
  });
  server.listen(port, "127.0.0.1", () => console.log("ECHO ready on http://127.0.0.1:" + port));
  return server;
}

// ---------- 3. Fingerprint dump page ----------
function startFp(port) {
  const page = `<!doctype html><meta charset="utf-8"><title>ASG FP</title>
<style>body{font:34px/1.5 monospace;background:#fff;color:#000;margin:20px}
b{display:inline-block;min-width:340px}</style>
<pre id="out">loading…</pre>
<script>
function glRenderer(){
  try{
    const c=document.createElement("canvas");
    const g=c.getContext("webgl")||c.getContext("experimental-webgl");
    if(!g) return "no-webgl";
    const e=g.getExtension("WEBGL_debug_renderer_info");
    if(!e) return "no-dbg-ext";
    return g.getParameter(e.UNMASKED_RENDERER_WEBGL)+" | "+g.getParameter(e.UNMASKED_VENDOR_WEBGL);
  }catch(e){return "err:"+e.message;}
}
function geoMode(){
  return new Promise((res)=>{
    if(!navigator.geolocation){res("no-geo");return;}
    const t=setTimeout(()=>res("timeout"),1500);
    navigator.geolocation.getCurrentPosition(
      (p)=>{clearTimeout(t);res("ALLOW "+p.coords.latitude.toFixed(3)+","+p.coords.longitude.toFixed(3));},
      (e)=>{clearTimeout(t);res("BLOCK/ERR code="+e.code);},
      {timeout:1200});
  });
}
async function dump(){
  const tz=Intl.DateTimeFormat().resolvedOptions().timeZone;
  const off=new Date().getTimezoneOffset();
  const lang=navigator.language;
  const langs=(navigator.languages||[]).join(",");
  const plat=navigator.platform;
  const ua=navigator.userAgent;
  const hc=navigator.hardwareConcurrency;
  const dm=(navigator.deviceMemory===undefined?"undefined":navigator.deviceMemory);
  const sw=screen.width, sh=screen.height;
  const cd=screen.colorDepth;
  const gl=glRenderer();
  const g=await geoMode();
  const loc=new Date().toLocaleString();
  let al="(fetch failed)";
  try{
    const r=await fetch("/echo",{cache:"no-store"});
    const j=await r.json();
    al=(j.headers&&j.headers["accept-language"])||"(none)";
  }catch(e){al="err:"+e.message;}
  const out=
    "TZ="+tz+"\\n"+
    "TZOFFSET="+off+"\\n"+
    "LANG="+lang+"\\n"+
    "LANGS="+langs+"\\n"+
    "ACCEPTLANG="+al+"\\n"+
    "PLATFORM="+plat+"\\n"+
    "UA="+ua+"\\n"+
    "CORES="+hc+"\\n"+
    "MEM="+dm+"\\n"+
    "SCREEN="+sw+"x"+sh+"\\n"+
    "DEPTH="+cd+"\\n"+
    "GL="+gl+"\\n"+
    "GEO="+g+"\\n"+
    "LOCALE_STR="+loc;
  document.getElementById("out").textContent=out;
  document.title="ASG-FP "+tz+" "+lang;
}
dump();
</script>`;
  const server = http.createServer((req, res) => {
    res.writeHead(200, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" });
    res.end(page);
  });
  server.listen(port, "127.0.0.1", () => console.log("FP page ready on http://127.0.0.1:" + port));
  return server;
}

startSocks(SOCKS_PORT);
startEcho(ECHO_PORT);
startFp(FP_PORT);
console.log("ALL-SERVERS up");
