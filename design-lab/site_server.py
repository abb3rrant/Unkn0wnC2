#!/usr/bin/env python3
"""Static lab site: the REAL Archon web pages + a tiny mock API + an editor.

  http://<vm>:9914/dashboard        -> site/dashboard.html   (all pages, real nav works)
  http://<vm>:9914/api/stats        -> site/api/stats.json   (captured fixtures, no live calls)
  http://<vm>:9914/__edit           -> browse + edit the HTML/CSS files, live preview

Nothing here talks to the running Archon instance.
"""
import json
import os
import re
import http.server

ROOT = os.path.dirname(os.path.abspath(__file__))
SITE = os.path.join(ROOT, "site")
API = os.path.join(SITE, "api")
EDITABLE = (".html", ".css", ".js", ".json")
PORT = int(os.environ.get("PORT", "9914"))

PAGES = [
    ("dashboard", "Dashboard"), ("builder", "Builder"), ("listeners", "Listeners"),
    ("stager", "Stager"), ("exfils", "Exfils"), ("logs", "Logs"),
    ("report", "Report"), ("users", "Users"), ("beacon", "Beacon"), ("login", "Login"),
]


def site_rev():
    """Cheap change token: newest mtime + total size of the editable files."""
    newest, total = 0.0, 0
    for base in (SITE, os.path.join(SITE, "static")):
        try:
            for f in os.listdir(base):
                if f.endswith(EDITABLE):
                    st = os.stat(os.path.join(base, f))
                    newest = max(newest, st.st_mtime)
                    total += st.st_size
        except OSError:
            pass
    return f"{newest:.3f}-{total}"


LIVE_RELOAD = """<script>
(() => {
  let rev = null;
  async function poll() {
    try {
      const r = await fetch('/__rev', {cache: 'no-store'});
      const j = await r.json();
      if (rev === null) rev = j.rev;
      else if (j.rev !== rev) { location.reload(); return; }
    } catch (e) {}
    setTimeout(poll, 900);
  }
  poll();
})();
</script>"""


def safe_rel(p):
    p = (p or "").lstrip("/")
    if ".." in p.split("/") or p.startswith("__"):
        return None
    return p


class Handler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *a, **kw):
        super().__init__(*a, directory=SITE, **kw)

    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, obj, code=200):
        self._send(code, json.dumps(obj), "application/json")

    # ---------- editor ----------
    def _files(self):
        out = []
        for base in (SITE, os.path.join(SITE, "static")):
            for f in sorted(os.listdir(base)):
                if f.endswith(EDITABLE) and os.path.isfile(os.path.join(base, f)):
                    rel = os.path.relpath(os.path.join(base, f), SITE)
                    out.append(rel)
        return out

    def _edit_page(self):
        with open(os.path.join(ROOT, "edit.html"), "rb") as f:
            self._send(200, f.read())

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path in ("/", "/__edit", "/__edit/"):
            if path == "/":
                self.send_response(302)
                self.send_header("Location", "/dashboard")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            return self._edit_page()
        if path == "/__rev":
            return self._json({"rev": site_rev()})
        if path == "/__api/files":
            return self._json({"files": self._files()})
        if path == "/__api/file":
            from urllib.parse import parse_qs, urlparse
            rel = safe_rel(parse_qs(urlparse(self.path).query).get("path", [""])[0])
            full = os.path.join(SITE, rel or "")
            if not rel or not os.path.isfile(full):
                return self._json({"error": "not found"}, 404)
            with open(full, "r", errors="replace") as f:
                return self._json({"path": rel, "content": f.read()})
        if path.startswith("/api/"):
            name = path[len("/api/"):].strip("/")
            full = os.path.join(API, name.replace("/", "-") + ".json")
            if os.path.isfile(full):
                with open(full, "rb") as f:
                    return self._send(200, f.read(), "application/json")
            # unknown API: empty-but-valid so pages render their empty states
            return self._json({"success": True, "data": []})
        if "." not in os.path.basename(path):
            candidate = os.path.join(SITE, path.strip("/") + ".html")
            if os.path.isfile(candidate):
                self.path = path.strip("/") + ".html"
                path = self.path
        if path.endswith(".html"):
            full = os.path.join(SITE, safe_rel(path) or "")
            if os.path.isfile(full):
                with open(full, "r", errors="replace") as f:
                    html = f.read()
                html = html.replace("</body>", LIVE_RELOAD + "</body>", 1) if "</body>" in html else html + LIVE_RELOAD
                # cache-bust static assets so a reload always picks up edited CSS/JS
                rev = site_rev()
                html = re.sub(r'((?:href|src)=")(/static/[^"?]+)(")', r'\1\2?v=' + rev + r'\3', html)
                return self._send(200, html)
        return super().do_GET()

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        if path.startswith("/api/"):
            # lab mock: accept mutations so the UI flows work end to end
            n = int(self.headers.get("Content-Length") or 0)
            try:
                body = json.loads(self.rfile.read(n) or b"{}")
            except Exception:
                body = {}
            return self._json({"success": True, "data": {"accepted": True, "command": body.get("command", ""), "beacon_ids": body.get("beacon_ids", [])}})
        if path != "/__save":
            return self._json({"error": "not found"}, 404)
        n = int(self.headers.get("Content-Length") or 0)
        try:
            data = json.loads(self.rfile.read(n) or b"{}")
            rel = safe_rel(data.get("path"))
            full = os.path.join(SITE, rel or "")
            if not rel or not rel.endswith(EDITABLE) or not os.path.abspath(full).startswith(SITE):
                return self._json({"error": "bad path"}, 400)
            with open(full, "w") as f:
                f.write(data.get("content", ""))
            return self._json({"ok": True, "path": rel})
        except Exception as e:  # noqa: BLE001
            return self._json({"error": str(e)}, 400)


if __name__ == "__main__":
    httpd = http.server.ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    print(f"lab site on http://0.0.0.0:{PORT}")
    httpd.serve_forever()
