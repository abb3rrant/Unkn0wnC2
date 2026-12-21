#!/usr/bin/env python3
"""Serve the LIVE Archon web UI (through the SSH tunnel) alongside the lab page.

  http://<vm>:9913/lab        -> lab shell (page list + iframe of the real app)
  http://<vm>:9913/<anything> -> reverse-proxied to Archon at https://127.0.0.1:9443

Why a proxy: the Archon web listener is bound to the C2 host and only reachable
from this VM via the SSH tunnel, and the lab page must share an origin with the
app so it can read the iframe's current path to keep the page list in sync.
The only response rewriting is dropping the Secure flag from Set-Cookie (this
hop is plain http on the LAN) and removing frame-blocking headers.
"""
import http.client
import os
import re
import ssl
import http.server
import select
import socket

UPSTREAM_HOST = "127.0.0.1"
UPSTREAM_PORT = int(os.environ.get("UPSTREAM_PORT", "9443"))
ROOT = os.path.dirname(os.path.abspath(__file__))
LAB_FILE = os.path.join(ROOT, "lab.html")
PORT = int(os.environ.get("PORT", "9913"))

HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
       "te", "trailers", "transfer-encoding", "upgrade"}

CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE


class Proxy(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _lab(self):
        try:
            with open(LAB_FILE, "rb") as f:
                body = f.read()
        except OSError:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _proxy(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else None
        headers = {}
        for k, v in self.headers.items():
            if k.lower() in HOP:
                continue
            headers[k] = v
        headers["Host"] = f"{UPSTREAM_HOST}:{UPSTREAM_PORT}"
        conn = http.client.HTTPSConnection(UPSTREAM_HOST, UPSTREAM_PORT, context=CTX, timeout=60)
        try:
            conn.request(self.command, self.path, body=body, headers=headers)
            resp = conn.getresponse()
            data = resp.read()
            self.send_response(resp.status)
            for k, v in resp.getheaders():
                lk = k.lower()
                if lk in HOP or lk == "content-length":
                    continue
                if lk == "set-cookie":
                    # plain http hop: a Secure cookie would be dropped by the browser
                    v = re.sub(r";\s*Secure\b", "", v, flags=re.I)
                if lk == "x-frame-options":
                    # the lab embeds the app in an iframe
                    continue
                if lk == "content-security-policy":
                    v = re.sub(r";?\s*frame-ancestors[^;]*", "", v, flags=re.I)
                if lk == "location" and v.startswith("/"):
                    pass  # relative already; browser resolves against this origin
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)
        except Exception as e:  # noqa: BLE001
            msg = f"proxy error: {e}".encode()
            self.send_response(502)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(msg)))
            self.end_headers()
            self.wfile.write(msg)
        finally:
            conn.close()


    def _ws(self):
        """Raw WebSocket tunnel to Archon's /ws so the dashboard shows live state."""
        try:
            raw = socket.create_connection((UPSTREAM_HOST, UPSTREAM_PORT), timeout=10)
            u = CTX.wrap_socket(raw, server_hostname=UPSTREAM_HOST)
        except OSError as e:
            self.send_error(502, f"ws upstream: {e}")
            return
        lines = [f"GET {self.path} HTTP/1.1"]
        for k, v in self.headers.items():
            lines.append(f"Host: {UPSTREAM_HOST}:{UPSTREAM_PORT}" if k.lower() == "host" else f"{k}: {v}")
        u.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
        client = self.connection
        u.setblocking(False)
        client.setblocking(False)
        try:
            while True:
                r, _, _ = select.select([client, u], [], [], 300)
                if not r:
                    break
                for sk in r:
                    data = sk.recv(65536)
                    if not data:
                        return
                    (u if sk is client else client).sendall(data)
        except Exception:  # noqa: BLE001
            pass
        finally:
            u.close()
            self.close_connection = True

    def do_GET(self):
        if self.path in ("/", "/lab", "/lab/"):
            return self._lab()
        if self.headers.get("Upgrade", "").lower() == "websocket":
            return self._ws()
        self._proxy()

    def do_POST(self):
        self._proxy()

    do_PUT = do_POST
    do_DELETE = do_POST
    do_PATCH = do_POST
    do_OPTIONS = do_POST
    do_HEAD = do_POST


if __name__ == "__main__":
    httpd = http.server.ThreadingHTTPServer(("0.0.0.0", PORT), Proxy)
    print(f"app proxy + lab on http://0.0.0.0:{PORT}")
    httpd.serve_forever()
