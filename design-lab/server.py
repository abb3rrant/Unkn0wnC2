#!/usr/bin/env python3
"""UI lab server: serves the studio page and saves designs.

GET  /                 -> studio.html
GET  /api/designs      -> {"designs": ["dashboard", ...]}
GET  /api/design/<n>   -> {"name","html","css","js"}
POST /save             -> {"name","html","css","js"} -> writes designs/<name>.json
"""
import json
import os
import re
import http.server

ROOT = os.path.dirname(os.path.abspath(__file__))
DESIGNS = os.path.join(ROOT, "designs")
os.makedirs(DESIGNS, exist_ok=True)


def safe_name(name):
    n = re.sub(r"[^a-zA-Z0-9_-]+", "-", (name or "untitled")).strip("-")[:60]
    return n or "untitled"


class Handler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *a, **kw):
        super().__init__(*a, directory=ROOT, **kw)

    def _json(self, obj, code=200):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/api/designs":
            names = sorted(f[:-5] for f in os.listdir(DESIGNS) if f.endswith(".json"))
            return self._json({"designs": names})
        if self.path.startswith("/api/design/"):
            name = safe_name(self.path.split("/api/design/", 1)[1])
            path = os.path.join(DESIGNS, name + ".json")
            if not os.path.exists(path):
                return self._json({"error": "not found"}, 404)
            with open(path) as f:
                return self._json(json.load(f))
        return super().do_GET()

    def do_POST(self):
        if self.path != "/save":
            return self._json({"error": "not found"}, 404)
        try:
            n = int(self.headers.get("Content-Length", "0"))
            data = json.loads(self.rfile.read(n) or b"{}")
            name = safe_name(data.get("name"))
            # Store whatever document the client sends (the visual designer posts a
            # model; the code studio posts html/css/js). Both round-trip unchanged.
            doc = dict(data)
            doc["name"] = name
            path = os.path.join(DESIGNS, name + ".json")
            with open(path, "w") as f:
                json.dump(doc, f)
            return self._json({"ok": True, "name": name})
        except Exception as e:  # noqa: BLE001
            return self._json({"error": str(e)}, 400)

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "9912"))
    httpd = http.server.ThreadingHTTPServer(("0.0.0.0", port), Handler)
    print(f"UI lab on http://0.0.0.0:{port}")
    httpd.serve_forever()
