"""Dual-Transport Cloud Connector v1.5.0 — Cloudflare Worker/Tunnel & Dead-Man's Switch."""
import json
import threading
import time
from . import exporter
from .util import lazy

urllib_request = lazy("urllib.request")

_LAST_PUSH = 0.0
_LAST_PING = 0.0


def execute_action(act):
    return False, "Cloud mode is one-way (remote execution disabled)"


def _http_call(url, body=None, headers=None, timeout=6):
    req = urllib_request.Request(url, data=body, headers=headers or {"User-Agent": "Umon-Edge/1.4"})
    with urllib_request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="replace")


def push_tick(cfg):
    global _LAST_PUSH, _LAST_PING
    ccfg = cfg.get("cloud") or {}
    now = time.time()

    ping_url = ccfg.get("ping_url", "").strip()
    if ping_url and now - _LAST_PING >= int(ccfg.get("ping_interval_sec", 60)):
        _LAST_PING = now
        try:
            _http_call(ping_url, timeout=5)
        except Exception:
            pass

    worker_url = ccfg.get("worker_url", "").strip()
    if worker_url and now - _LAST_PUSH >= int(ccfg.get("push_interval_sec", 15)):
        _LAST_PUSH = now
        payload = exporter.to_json(cfg, compact=True).encode("utf-8")
        hdrs = {"Content-Type": "application/json", "User-Agent": "Umon-Edge/1.4"}
        if ccfg.get("api_key"):
            hdrs["Authorization"] = f"Bearer {ccfg['api_key']}"
        try:
            raw = _http_call(worker_url, body=payload, headers=hdrs, timeout=6)
            data = json.loads(raw) if raw.startswith("{") else {}
            for act in data.get("actions", []):
                try:
                    execute_action(act)
                except Exception:
                    pass
        except Exception:
            pass


def start_tunnel_api(cfg):
    try:
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    except ImportError:
        from http.server import BaseHTTPRequestHandler, HTTPServer
        from socketserver import ThreadingMixIn

        class ThreadingHTTPServer(ThreadingMixIn, HTTPServer):
            daemon_threads = True
    ccfg = cfg.get("cloud") or {}
    tcfg = ccfg.get("tunnel_api") or {}
    if not tcfg.get("enabled", False):
        return None
    host = tcfg.get("bind", "127.0.0.1")
    port = int(tcfg.get("port", 8787))
    secret = tcfg.get("secret") or ccfg.get("api_key", "")

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            return

        def _auth(self):
            if not secret:
                return True
            hdr = self.headers.get("X-Umon-Key", "") or self.headers.get("Authorization", "").replace("Bearer ", "")
            return hdr == secret

        def _send_json(self, code, raw_str):
            b = raw_str.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Access-Control-Allow-Origin", tcfg.get("cors_origin", "*"))
            self.send_header("Access-Control-Allow-Headers", "Content-Type, X-Umon-Key, Authorization")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        def do_OPTIONS(self):
            self._send_json(204, "")

        def do_GET(self):
            if not self._auth():
                self._send_json(401, '{"ok":false,"error":"unauthorized"}')
                return
            if self.path.startswith("/api/state"):
                self._send_json(200, exporter.to_json(cfg, compact=True))
            else:
                self._send_json(404, '{"ok":false,"error":"not_found"}')

        def do_POST(self):
            if not self._auth():
                self._send_json(401, '{"ok":false,"error":"unauthorized"}')
                return
            if self.path.startswith("/api/action"):
                ln = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(ln) or b"{}")
                ok, msg = execute_action(body)
                self._send_json(200 if ok else 400, json.dumps({"ok": ok, "msg": msg}))
            else:
                self._send_json(404, '{"ok":false,"error":"not_found"}')

    srv = ThreadingHTTPServer((host, port), Handler)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    return srv
