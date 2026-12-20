#!/usr/bin/env python3
"""Render $PORT shim: /health local, /api/* -> Hermes API 8642, else dashboard 9119."""
import http.client, os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

class H(BaseHTTPRequestHandler):
    def _handle(self):
        if self.path in ("/health", "/healthz"):
            body = b'{"ok":true,"service":"hermes"}'
            self.send_response(200); self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body))); self.end_headers()
            self.wfile.write(body); return
        port = 8642 if self.path.startswith(("/api/", "/v1/")) else 9119
        length = int(self.headers.get("Content-Length") or 0)
        data = self.rfile.read(length) if length else None
        headers = {k: v for k, v in self.headers.items() if k.lower() not in ("host", "content-length")}
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=120)
            conn.request(self.command, self.path, body=data, headers=headers)
            resp = conn.getresponse(); body = resp.read()
            self.send_response(resp.status)
            for k, v in resp.getheaders():
                if k.lower() not in ("transfer-encoding", "content-length", "connection"):
                    self.send_header(k, v)
            self.send_header("Content-Length", str(len(body))); self.end_headers()
            self.wfile.write(body)
        except Exception as e:
            body = ('{"ok":false,"error":"hermes starting: %s"}' % type(e).__name__).encode()
            self.send_response(503); self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body))); self.end_headers()
            self.wfile.write(body)
    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = _handle
    def log_message(self, *a): pass

if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "10000"))), H).serve_forever()
