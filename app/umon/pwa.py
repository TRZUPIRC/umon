"""Installable-app files for the web panel: manifest and icons (drawn here, no binary files in the repo)."""
import json
import struct
import zlib

BG, LINE, DOT = (8, 12, 17), (88, 166, 255), (63, 185, 80)
# a pulse line on a 100 x 100 field, kept inside the middle 80% so a round launcher mask does not cut it
PULSE = ((16, 54), (32, 54), (42, 30), (55, 72), (64, 54), (74, 54))
SIZES = {"/icon-192.png": 192, "/icon-512.png": 512, "/apple-touch-icon.png": 180}
HEAD = ('<link rel="manifest" href="/app.webmanifest"><meta name="theme-color" content="#080c11">'
        '<link rel="icon" href="/icon-192.png"><link rel="apple-touch-icon" href="/apple-touch-icon.png">'
        '<meta name="mobile-web-app-capable" content="yes"><meta name="apple-mobile-web-app-capable" content="yes">'
        '<meta name="apple-mobile-web-app-status-bar-style" content="black"><meta name="apple-mobile-web-app-title" content="Umon">')
_cache = {}


def _near(px, py, a, b, r):
    dx, dy = b[0] - a[0], b[1] - a[1]
    t = max(0.0, min(1.0, ((px - a[0]) * dx + (py - a[1]) * dy) / float(dx * dx + dy * dy)))
    return (px - a[0] - t * dx) ** 2 + (py - a[1] - t * dy) ** 2 <= r * r


def _png(size):
    k, rows = 100.0 / size, []
    for y in range(size):
        py, row = (y + 0.5) * k, bytearray(b"\x00")          # filter type 0
        segs = [(a, b) for a, b in zip(PULSE, PULSE[1:]) if min(a[1], b[1]) - 4 <= py <= max(a[1], b[1]) + 4]
        for x in range(size):
            px = (x + 0.5) * k
            if (px - 81) ** 2 + (py - 54) ** 2 <= 36:
                row += bytes(DOT)
            elif any(_near(px, py, a, b, 3.5) for a, b in segs):
                row += bytes(LINE)
            else:
                row += bytes(BG)
        rows.append(bytes(row))

    def chunk(tag, data):
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xffffffff)

    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(b"".join(rows), 9)) + chunk(b"IEND", b""))


def asset(path):
    """-> (content type, bytes) for an app file, or None."""
    if path == "/app.webmanifest":
        icons = [{"src": "/icon-%d.png" % n, "sizes": "%dx%d" % (n, n), "type": "image/png", "purpose": p}
                 for n in (192, 512) for p in ("any", "maskable")]
        return "application/manifest+json", json.dumps({
            "id": "/", "name": "Umon", "short_name": "Umon", "start_url": "/", "scope": "/", "display": "standalone",
            "background_color": "#080c11", "theme_color": "#080c11", "icons": icons}).encode("utf-8")
    if path in SIZES:
        if path not in _cache:
            _cache[path] = _png(SIZES[path])
        return "image/png", _cache[path]
    return None
