# -*- coding: utf-8 -*-
"""本地 HTTP 控制接口：仅 127.0.0.1，随机令牌鉴权（令牌存于应用数据目录）。"""
from __future__ import annotations

import json
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs

from config import app_home

UI_DIR = Path(__file__).parent / "ui"


def token_path() -> Path:
    return app_home() / "api-token.txt"


def get_token() -> str:
    p = token_path()
    if p.is_file():
        t = p.read_text(encoding="utf-8").strip()
        if t:
            return t
    t = secrets.token_hex(24)
    p.write_text(t, encoding="utf-8")
    try:
        from engine import _harden_acl
        _harden_acl(p)
    except Exception:
        pass
    return t


class ApiServer:
    def __init__(self, state, actions, port: int = 17892):
        self.state = state          # callable -> dict
        self.actions = actions      # dict[str, callable(payload)->dict]
        self.port = port
        self.token = get_token()
        self.httpd: ThreadingHTTPServer | None = None
        self.thread: threading.Thread | None = None

    def start(self):
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, code: int, obj, ctype="application/json"):
                body = obj if isinstance(obj, bytes) else json.dumps(obj, ensure_ascii=False).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", ctype + ("; charset=utf-8" if "json" in ctype or "html" in ctype else ""))
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)

            def _authed(self) -> bool:
                qs = parse_qs(urlparse(self.path).query)
                hdr = self.headers.get("X-Guard-Token", "")
                tok = hdr or (qs.get("token", [""])[0])
                return secrets.compare_digest(tok, outer.token)

            def do_GET(self):
                path = urlparse(self.path).path
                if path in ("/", "/index.html"):
                    f = UI_DIR / "index.html"
                    if f.is_file():
                        self._send(200, f.read_bytes(), "text/html")
                    else:
                        self._send(404, {"error": "ui missing"})
                    return
                if path.startswith(("/styles.css", "/renderer.js", "/assets/", "/leak.html")):
                    rel = path.lstrip("/")
                    f = (UI_DIR / rel).resolve()
                    try:
                        f.relative_to(UI_DIR.resolve())
                    except ValueError:
                        self._send(404, {"error": "not found"})
                        return
                    if f.is_file():
                        ctype = {".css": "text/css", ".js": "application/javascript",
                                 ".html": "text/html",
                                 ".png": "image/png", ".svg": "image/svg+xml",
                                 ".ico": "image/x-icon"}.get(f.suffix, "application/octet-stream")
                        self._send(200, f.read_bytes(), ctype)
                    else:
                        self._send(404, {"error": "not found"})
                    return
                if path == "/api/state":
                    if not self._authed():
                        self._send(401, {"error": "unauthorized"})
                        return
                    try:
                        self._send(200, outer.state())
                    except Exception as e:
                        self._send(500, {"error": str(e)})
                    return
                self._send(404, {"error": "not found"})

            def do_POST(self):
                path = urlparse(self.path).path
                if not self._authed():
                    self._send(401, {"error": "unauthorized"})
                    return
                name = path.rsplit("/", 1)[-1]
                fn = outer.actions.get(name)
                if fn is None:
                    self._send(404, {"error": "unknown action"})
                    return
                try:
                    length = int(self.headers.get("Content-Length", 0))
                    payload = json.loads(self.rfile.read(length) or b"{}")
                except (ValueError, OSError):
                    payload = {}
                try:
                    result = fn(payload)
                    self._send(200, {"ok": True, "result": result})
                except Exception as e:
                    self._send(200, {"ok": False, "error": str(e)})

        self.httpd = ThreadingHTTPServer(("127.0.0.1", self.port), Handler)
        self.thread = threading.Thread(target=self.httpd.serve_forever,
                                       daemon=True, name="api")
        self.thread.start()

    def stop(self):
        if self.httpd:
            self.httpd.shutdown()
            self.httpd.server_close()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/?token={self.token}"
