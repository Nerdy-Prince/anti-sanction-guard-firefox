// tls-diag.mjs - why does the stub's TLS listener fail the handshake?
import fs from "node:fs";
import tls from "node:tls";

const cert = fs.readFileSync("test/certs/inspector.crt");
const key = fs.readFileSync("test/certs/inspector.key");
console.log("cert bytes", cert.length, "key bytes", key.length);

const ctx = tls.createSecureContext({ cert, key });
const srv = tls.createServer({ secureContext: ctx, ALPNProtocols: ["http/1.1"], minVersion: "TLSv1.2" }, (sock) => {
  console.log("server: connection, proto=", sock.getProtocol(), "alpn=", sock.alpnProtocol, "sni=", sock.servername);
  sock.on("data", (d) => console.log("server: got", d.length, "bytes:", JSON.stringify(d.toString("latin1").slice(0, 60))));
  sock.end("HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok");
});
srv.on("tlsClientError", (e) => console.log("server: tlsClientError", e.code, e.message));
srv.on("error", (e) => console.log("server: error", e.code, e.message));
srv.listen(14495, "127.0.0.1", () => {
  console.log("listening 14495");
  const c = tls.connect({ host: "127.0.0.1", port: 14495, servername: "audit.asg-audit.test", rejectUnauthorized: false,
    ALPNProtocols: ["http/1.1"] }, () => {
    console.log("client: secure", c.getProtocol(), c.alpnProtocol, c.authorized, c.authorizationError);
    c.write("GET /leak HTTP/1.1\r\nHost: audit.asg-audit.test\r\n\r\n");
  });
  c.on("data", (d) => { console.log("client: got", d.length, "bytes"); c.end(); });
  c.on("error", (e) => console.log("client: error", e.code, e.message));
  c.on("close", () => setTimeout(() => { srv.close(); process.exit(0); }, 300));
});