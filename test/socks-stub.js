// socks-stub.js - minimal SOCKS5 server (no auth) that forwards TCP
// directly (exit IP = this machine's real IP). Used by the E2E test to
// give the extension a *working* local SOCKS endpoint on a throwaway
// port. Usage: node socks-stub.js <port>
"use strict";

const net = require("net");

const port = parseInt(process.argv[2] || "11080", 10);

const server = net.createServer((sock) => {
  sock.once("data", (buf) => {
    // greeting: VER NMETHODS METHODS...
    if (buf[0] !== 0x05) { sock.destroy(); return; }
    sock.write(Buffer.from([0x05, 0x00])); // no-auth

    sock.once("data", (req) => {
      // request: VER CMD RSV ATYP DST.ADDR DST.PORT
      if (req[0] !== 0x05 || req[1] !== 0x01) {
        sock.write(Buffer.from([0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])); // cmd not supported
        sock.destroy();
        return;
      }
      let host, offset, portEnd;
      const atyp = req[3];
      if (atyp === 0x01) {            // IPv4
        host = [req[4], req[5], req[6], req[7]].join(".");
        offset = 8;
      } else if (atyp === 0x03) {      // domain
        const len = req[4];
        host = req.slice(5, 5 + len).toString("utf8");
        offset = 5 + len;
      } else if (atyp === 0x04) {      // IPv6
        const parts = [];
        for (let i = 0; i < 16; i += 2) parts.push(req.readUInt16BE(4 + i).toString(16));
        host = parts.join(":");
        offset = 20;
      } else { sock.destroy(); return; }
      const dport = req.readUInt16BE(offset);

      const up = net.connect(dport, host, () => {
        sock.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
        up.pipe(sock);
        sock.pipe(up);
      });
      up.on("error", () => {
        try { sock.write(Buffer.from([0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])); } catch (e) {}
        sock.destroy();
      });
      sock.on("error", () => up.destroy());
    });
  });
  sock.on("error", () => {});
});

server.listen(port, "127.0.0.1", () => {
  console.log("SOCKS-STUB-READY " + port);
});
