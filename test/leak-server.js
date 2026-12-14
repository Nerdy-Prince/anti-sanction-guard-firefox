// leak-server.js - tiny HTTP server for the E2E leak battery.
//   GET /leak.html        -> marker page (content scripts inject there)
//   GET /echo             -> JSON of the request headers (verifies the
//                            Accept-Language rule on the wire)
// Usage: node leak-server.js <port>
"use strict";

const http = require("http");

const port = parseInt(process.argv[2] || "8001", 10);

const LEAK_HTML = `<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>E2E Leak Battery</title></head>
<body>
<h1>LEAK-PAGE-OK</h1>
<p>Served for the AntiSanction Guard E2E battery.</p>
</body>
</html>`;

const server = http.createServer((req, res) => {
  const url = req.url.split("?")[0];
  if (url === "/echo") {
    res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
    res.end(JSON.stringify({ headers: req.headers }));
    return;
  }
  res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" });
  res.end(LEAK_HTML);
});

server.listen(port, "127.0.0.1", () => {
  console.log("LEAK-SERVER-READY " + port);
});
