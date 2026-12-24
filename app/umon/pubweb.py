"""Public status server: serves one static page and nothing else.

Runs as its own unprivileged user (umonstatus.service): no login, no API, no config, no umon imports, GET/HEAD only.
Usage: pubweb.py <index.html> [port]"""
import socketserver
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

MAX_CLIENTS = 32
HEADERS = (("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff"), ("X-Frame-Options", "DENY"),
           ("Referrer-Policy", "no-referrer"),
           ("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
                                       "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"))


class Handler(BaseHTTPRequestHandler):
    timeout = 10                      # slow or idle clients are dropped
    server_version, sys_version = "status", ""
    page = ""

    def do_GET(self, body=True):
        if self.path.split("?", 1)[0] != "/":
            self.send_error(404)
            return
        try:
            with open(self.page, "rb") as f:
                data = f.read()
        except OSError:
            self.send_error(503)
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        for k, v in HEADERS:
            self.send_header(k, v)
        self.end_headers()
        if body:
            self.wfile.write(data)

    def do_HEAD(self):
        self.do_GET(False)

    def log_message(self, *args):     # no visitor addresses in the logs
        pass


class Server(socketserver.ThreadingMixIn, HTTPServer):
    daemon_threads = True
    slots = threading.BoundedSemaphore(MAX_CLIENTS)

    def process_request(self, request, address):
        if not self.slots.acquire(False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            self.slots.release()

    def handle_error(self, request, address):
        pass


if __name__ == "__main__":
    Handler.page = sys.argv[1]
    Server(("0.0.0.0", int(sys.argv[2]) if len(sys.argv) > 2 else 8788), Handler).serve_forever()
