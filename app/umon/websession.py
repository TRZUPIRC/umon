"""Server-side Web UI sessions: revocable, idle + absolute lifetime, bound to the client IP.

The cookie holds a random token; only its SHA-256 is stored. A record is tied to the account secret, so changing
the password or 2FA ends every session. Any read error means "no session" (fail closed)."""
import hashlib
import json
import os
import secrets
import threading
import time
from pathlib import Path

FILE = "web_sessions.json"
IDLE = 3600              # seconds without user activity
ABSOLUTE = 12 * 3600     # re-login required, however active
MAX_SESSIONS = 8         # oldest is dropped
TOUCH_EVERY = 30         # limits disk writes
_LOCK = threading.Lock()


from .cli_i18n import say

def _h(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _load(folder):
    try:
        d = json.loads((Path(folder) / FILE).read_text(encoding="utf-8"))
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _save(folder, data):
    Path(folder).mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = str(Path(folder) / (FILE + ".tmp"))
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(data, f)
    if os.geteuid() == 0:                 # CLI via sudo: the web account must keep read access
        st = os.stat(str(folder))
        os.chown(tmp, st.st_uid, st.st_gid)
    os.replace(tmp, str(Path(folder) / FILE))


def _alive(r, now):
    return now - r["seen"] < IDLE and now - r["made"] < ABSOLUTE


def create(folder, secret, ip=None, now=None):
    """-> new token."""
    now = time.time() if now is None else now
    token = secrets.token_urlsafe(32)
    with _LOCK:
        d = {k: r for k, r in _load(folder).items() if _alive(r, now)}
        while len(d) >= MAX_SESSIONS:
            d.pop(min(d, key=lambda k: d[k]["seen"]))
        d[_h(token)] = {"made": now, "seen": now, "key": _h(secret), "ip": ip}
        _save(folder, d)
    return token


def check(folder, token, secret, ip=None, now=None):
    now = time.time() if now is None else now
    try:
        r = _load(folder).get(_h(token))
        return bool(r) and _alive(r, now) and r["key"] == _h(secret) and (r["ip"] is None or r["ip"] == ip)
    except (KeyError, TypeError, UnicodeError):
        return False


def touch(folder, token, now=None):
    """User activity: restart the idle timer (never the absolute one)."""
    now = time.time() if now is None else now
    with _LOCK:
        d = _load(folder)
        r = d.get(_h(token))
        if r and _alive(r, now) and now - r["seen"] >= TOUCH_EVERY:
            r["seen"] = now
            _save(folder, d)


def revoke(folder, token):
    with _LOCK:
        d = _load(folder)
        if d.pop(_h(token), None) is not None:
            _save(folder, d)


def listing(folder, now=None):
    """-> active sessions, newest activity first. The id is part of the token hash, useless as a cookie."""
    now = time.time() if now is None else now
    out = [{"id": k[:8], "ip": r.get("ip"), "made": r["made"], "seen": r["seen"]}
           for k, r in _load(folder).items() if _alive(r, now)]
    return sorted(out, key=lambda r: -r["seen"])


def end(folder, which="all"):
    """End one session by id, or all. -> number ended; OSError if it cannot be saved."""
    with _LOCK:
        d = _load(folder)
        drop = [k for k in d if which == "all" or k[:8] == which]
        if drop:
            for k in drop:
                del d[k]
            _save(folder, d)
    return len(drop)


def cli(args, folder):
    """`umon web sessions [end <id>|end all]`"""
    if not args or args == ["list"]:
        rows = listing(folder)
        if not rows:
            say("No active web sessions.")
        for r in rows:
            say("%s  %s  login %s  active %s" % (r["id"], r["ip"] or "-",
                  time.strftime("%d %b %H:%M", time.localtime(r["made"])),
                  time.strftime("%H:%M", time.localtime(r["seen"]))))
        return 0
    if len(args) == 2 and args[0] == "end":
        try:
            n = end(folder, args[1])
        except OSError as e:
            say("[FAIL] %s" % e)
            return 1
        say("[OK] %d session(s) ended." % n)
        return 0 if n or args[1] == "all" else 1
    say("Usage: umon web sessions [end <id>|end all]")
    return 1
