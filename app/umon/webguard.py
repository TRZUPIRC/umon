"""Protection for a public Web UI: TOTP, IP allowlist, audit log, admin notifications. All off by default.
No guard file = not applied; present but corrupt/unreadable = everything is refused (fail closed)."""
import base64, hashlib, hmac, json, os, re, secrets, struct, threading, time
from pathlib import Path

from . import adminlease, redact

GUARD, AUDIT, MARK = "web_guard.json", "web_audit.log", "admin_granted.json"
AUDIT_MAX = 512 * 1024
_LOCK = threading.Lock()
_V = r"(\"[^\"]*\"|'[^']*'|[^\s'\"]+)"
_EXTRA = [(re.compile(p), r) for p, r in (
    (r"(?i)([A-Z0-9_]*(?:PASS|SECRET|TOKEN|KEY)[A-Z0-9_]*=)" + _V, r"\1***"),
    (r"(?i)(--?(?:password|passwd|pass|token|secret|api-key)[ =]+)" + _V, r"\1***"),
    (r"(://[^/\s:@]+:)[^@\s]+@", r"\1***@"),
    (r"((?:-u|--user)[ =]*[^\s:'\"]+:)" + _V, r"\1***"),
    (r"(\bsshpass\s+-p\s*)" + _V, r"\1***"),
    (r"(\b(?:mysql\w*|mariadb\w*)\b.*?\s-p)(?=\S)" + _V, r"\1***"),
    (r"(\b(?:echo|printf)\s+).+?(?=\|\s*(?:sudo|passwd|chpasswd|su)\b)", r"\1*** "),
)]


from .cli_i18n import say, text

def load(d):
    """{} = not configured; None = corrupt (refuse all)."""
    try:
        g = json.loads((Path(d) / GUARD).read_text(encoding="utf-8"))
        return g if isinstance(g, dict) else None
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):
        return None


def _own(path, d):
    os.chmod(path, 0o600)
    if os.geteuid() == 0:                       # CLI via sudo: hand over to the web account
        st = os.stat(d)
        os.chown(path, st.st_uid, st.st_gid)


def save(d, g):
    d = Path(d)
    d.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = d / (GUARD + ".tmp")
    tmp.write_text(json.dumps(g), encoding="utf-8")
    _own(tmp, d)
    os.replace(tmp, d / GUARD)


def totp(secret, counter):
    h = hmac.new(base64.b32decode(secret), struct.pack(">Q", counter), hashlib.sha1).digest()
    o = h[-1] & 15
    return "%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000)


def match_step(secret, code, now=None):
    step = int((time.time() if now is None else now) // 30)
    code = str(code or "").replace(" ", "")
    for c in (step - 1, step, step + 1):
        if hmac.compare_digest(totp(secret, c).encode(), code.encode()):
            return c
    return None


def check_otp(d, code, now=None):
    """True if 2FA is off, or the code is correct and unused."""
    with _LOCK:
        g = load(d)
        if g is None:
            return False
        if "totp" not in g:
            return True
        try:
            c = match_step(g["totp"], code, now)
            if c is None or c <= int(g.get("last", 0)):
                return False
            g["last"] = c
            save(d, g)
            return True
        except Exception:
            return False


def metrics_on(d):
    g = load(d)
    return bool(g) and isinstance(g.get("metrics"), str) and bool(g["metrics"])


def metrics_token_ok(d, authorization):
    """Authorization: Bearer <token>; only its SHA-256 is stored. Any error = refuse."""
    scheme, _, tok = str(authorization or "").partition(" ")
    if not metrics_on(d) or scheme.lower() != "bearer" or not tok.strip():
        return False
    got = hashlib.sha256(tok.strip().encode("utf-8")).hexdigest()
    return hmac.compare_digest(got.encode(), load(d).get("metrics", "").encode("utf-8"))


def ip_allowed(d, peer, headers, trust_proxy):
    g = load(d)
    if g is None:
        return False
    if "allow" not in g:
        return True
    import ipaddress
    ips = []
    if trust_proxy and peer in ("127.0.0.1", "::1", "::ffff:127.0.0.1"):
        # every proxy claim must pass: client-sent headers cannot be used to impersonate
        ips = [x for x in (headers.get("CF-Connecting-IP", "").strip(),
                           headers.get("X-Forwarded-For", "").split(",")[-1].strip()) if x]
    try:
        nets = [ipaddress.ip_network(x, strict=False) for x in g["allow"]]
        for raw in ips or [peer]:
            a = ipaddress.ip_address(raw)
            a = getattr(a, "ipv4_mapped", None) or a
            if not any(a in n for n in nets):
                return False
        return True
    except (ValueError, TypeError):
        return False


def clean(text):
    text = str(text)
    for rx, rep in _EXTRA:
        text = rx.sub(rep, text)
    return redact.redact(text)


def audit(d, ip, action, detail="", ok=True):
    """Returns False if logging fails; callers of admin actions must refuse the action."""
    try:
        d = Path(d)
        line = json.dumps({"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "ip": str(ip)[:64],
                           "act": action, "ok": bool(ok), "detail": clean(detail)[:500]}) + "\n"
        with _LOCK:
            d.mkdir(mode=0o700, parents=True, exist_ok=True)
            p = d / AUDIT
            if p.exists() and p.stat().st_size > AUDIT_MAX:
                os.replace(p, d / (AUDIT + ".1"))
            fd = os.open(str(p), os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
            try:
                os.write(fd, line.encode("utf-8"))
            finally:
                os.close(fd)
        return True
    except Exception:
        return False


class AdminWatch(object):
    """Called by the daemon every cycle. The grant marker keeps short sessions between cycles reported."""

    def __init__(self):
        self.since, self.on = None, False

    def poll(self, send, node=""):
        try:
            m = json.loads((adminlease.run_dir() / MARK).read_text())
            since, feats = float(m["since"]), ", ".join(m["features"])
        except (OSError, ValueError, KeyError, TypeError):
            since, feats = 0.0, ""
        st = adminlease.status()
        new = since > self.since if self.since is not None else bool(st["active"])
        self.since = since
        if new:
            send("umon %s: web admin ON (%s)" % (node, feats))
        if (self.on or new) and not st["active"]:
            send("umon %s: web admin OFF (%s)" % (node, st["reason"] or "turned off"))
        self.on = bool(st["active"])


def cli(av, d, tg_ctx=False, tty=None, input_fn=input):
    """av = ['2fa', on|off|status] | ['allow', <ip/cidr>...|off] | ['audit', n] | ['metrics', on|off|status]."""
    cmd, args = av[0].lower(), av[1:]
    sub = args[0].lower() if args else ("20" if cmd == "audit" else "status")
    if tg_ctx:
        say("[FAIL] refused: cannot be set or read from the bot")
        return 1
    if cmd == "audit":
        try:
            lines = (Path(d) / AUDIT).read_text(encoding="utf-8").splitlines()
        except FileNotFoundError:
            lines = []
        say("\n".join(lines[-(int(sub) if sub.isdigit() else 20):]) or "(audit is empty)")
        return 0
    g = load(d)
    if cmd == "metrics" and sub == "status" and g is not None:
        say("Metrik Prometheus: %s" % ("ON (/metrics)" if g.get("metrics") else "OFF"))
        return 0
    if sub == "status":
        if g is None:
            say("[FAIL] guard file is corrupt: the web refuses everything. Recover: umon web 2fa off")
            return 1
        say("2FA: %s | allowlist: %s" % ("ON" if "totp" in g else "OFF", ", ".join(g.get("allow", [])) or "OFF"))
        return 0
    if not (os.isatty(0) if tty is None else tty):
        say("[FAIL] an interactive session (TTY) is required")
        return 1
    new_token = None
    g = g or {}                                 # a corrupt file is rewritten (recovery path)
    if os.geteuid() == 0 and sub != "off" and (not os.path.isdir(d) or os.stat(d).st_uid == 0):
        say("[FAIL] the web state directory is not owned by the web account yet; run first: umon web on")
        return 1
    if cmd == "2fa" and sub == "on":
        sec = base64.b32encode(secrets.token_bytes(20)).decode()
        say("Add to your authenticator app:\n  key: %s\n  URI  : otpauth://totp/umon?secret=%s&issuer=umon" % (sec, sec))
        if match_step(sec, input_fn(text("6-digit code to confirm: "))) is None:
            say("[FAIL] wrong code; 2FA was not enabled")
            return 1
        g["totp"] = sec
        g.pop("last", None)
    elif cmd == "2fa" and sub == "off":
        g.pop("totp", None)
        g.pop("last", None)
    elif cmd == "allow" and sub == "off":
        g.pop("allow", None)
    elif cmd == "allow":
        import ipaddress
        try:
            g["allow"] = [str(ipaddress.ip_network(x, strict=False)) for x in args]
        except ValueError as e:
            say("[FAIL] invalid IP/CIDR: %s" % e)
            return 1
    elif cmd == "metrics" and sub == "on":
        tok = secrets.token_urlsafe(32)
        g["metrics"] = hashlib.sha256(tok.encode()).hexdigest()
        new_token = tok
    elif cmd == "metrics" and sub == "off":
        g.pop("metrics", None)
    else:
        say("Usage: umon web 2fa <on|off|status> | allow <ip/cidr...|off> | audit [n] | metrics <on|off|status>")
        return 1
    save(d, g)
    if new_token:
        say("/metrics token (shown only once; 'metrics on' again = new token):\n  %s\n"
              "Prometheus: metrics_path: /metrics, authorization: {credentials: <token>}\n"
              "The web must be running (umon web on). Outside access only over HTTPS or an SSH tunnel." % new_token)
    say("[OK] saved (2FA: %s, allowlist: %s)" % ("ON" if "totp" in g else "OFF", ", ".join(g.get("allow", [])) or "OFF"))
    return 0
