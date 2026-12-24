"""Light security detection (T8): SSH logins, key file integrity, accounts/sudo/authorized_keys, ufw/fail2ban status, new listening ports.
Off by default (security.enabled). Read only; no new process except journalctl when auth.log/secure is missing; events go to security.jsonl."""
import json, os, re, stat, tempfile, time

try:                                   # CPython built-in sha256: does not load OpenSSL
    from _sha256 import sha256 as _sha256
except ImportError:                    # Python 3.12+
    try:
        from _sha2 import sha256 as _sha256
    except ImportError:                # pragma: no cover
        from hashlib import sha256 as _sha256

from . import logs, util
from .redact import one_line

AUTH_LOGS = ("/var/log/auth.log", "/var/log/secure")
UFW_CONF = "/etc/ufw/ufw.conf"
F2B_PID = "/var/run/fail2ban/fail2ban.pid"
KEEP = 300                             # history rows
KNOWN_MAX = 200                        # remembered user@ip pairs
FAIL_MAX = 2000
MAX_FILE = 1 << 20
PASSWD, GROUP, SUDOERS_D = "/etc/passwd", "/etc/group", "/etc/sudoers.d"
SUDO_GROUPS = ("sudo", "wheel", "admin")
NO_LOGIN = ("nologin", "false", "sync", "shutdown", "halt")
USERS_MAX = 1000

# Anchored to line start: an attacker-chosen user name cannot fake an "Accepted" line.
_HEAD = (r"^(?:\d{4}-\d\d-\d\dT\S+|[A-Z][a-z]{2}\s+\d{1,2}\s+[\d:]{8})\s+\S+\s+"
         r"sshd(?:-session)?(?:\[\d+\])?:\s+")
_OK = re.compile(_HEAD + r"Accepted (\S+) for (\S+) from (\S+) port \d+")
_FAIL = re.compile(_HEAD + r"(?:Failed (?:password|keyboard-interactive\S*) for (?!invalid user ).* from "
                   r"|Invalid user .* from |Connection (?:closed|reset) by authenticating user \S+ )"
                   r"([0-9A-Fa-f:.]+) port \d+")


def events_path(cfg):
    return os.path.join(os.path.dirname(cfg["paths"]["ledger"]), "security.jsonl")


def read_events(path, limit=KEEP):
    out = []
    try:
        with open(path, "rb") as f:
            for raw in f.read(MAX_FILE).splitlines():
                try:
                    e = json.loads(raw.decode("utf-8"))
                    out.append({"t": float(e["t"]), "sev": str(e["sev"]), "code": str(e["code"]),
                                "text": one_line(str(e["text"]), 200)})
                except (ValueError, KeyError, TypeError):
                    continue
    except (IOError, OSError):
        return []
    return out[-limit:]


def record(path, rows):
    """Append [(epoch, level, code, text)] to the event history."""
    old = read_events(path) + [{"t": t, "sev": s, "code": c, "text": one_line(x, 200)} for t, s, c, x in rows]
    _write(path, old[-KEEP:])


def history_lines(path, limit=8, since=0):
    """The security section for `umon history` (CLI and Telegram); [] if there are no events."""
    rows = [e for e in read_events(path) if e["t"] >= since][-limit:]
    if not rows:
        return []
    return ["security & containers:"] + ["• %s · %s · %s" % (time.strftime("%d %b %H:%M", time.localtime(e["t"])), e["code"], e["text"])
                            for e in reversed(rows)]


def _write(path, rows):
    d = os.path.dirname(path)
    fd, tmp = tempfile.mkstemp(prefix=".sec-", dir=d)      # O_EXCL: the data directory is writable by run_user
    try:
        with os.fdopen(fd, "wb") as f:
            f.write("".join(json.dumps(r, separators=(",", ":")) + "\n" for r in rows).encode("utf-8"))
            os.fchmod(f.fileno(), 0o640)
            try:
                os.fchown(f.fileno(), -1, os.stat(d).st_gid)      # so run_user (bot/CLI) can read it
            except OSError:
                pass
        os.rename(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def file_digest(path):
    """-> sha256 hex, "" if missing, None if it cannot be judged (permissions, not a regular file, too large)."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)      # a FIFO cannot hang us
    except FileNotFoundError:
        return ""
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_FILE:
            return None
        with os.fdopen(fd, "rb", closefd=False) as f:
            return _sha256(f.read(MAX_FILE)).hexdigest()
    except OSError:
        return None
    finally:
        os.close(fd)


def _colon_rows(path, n):
    """-> rows of a passwd/group style file with n columns; [] if unreadable."""
    try:
        with open(path, "rb") as f:
            text = f.read(MAX_FILE).decode("utf-8", "replace")
    except (IOError, OSError):
        return []
    rows = (l.split(":") for l in text.splitlines() if not l.startswith("#"))
    return [r for r in rows if len(r) == n and r[0] and r[0][0] not in "+-"]


def accounts(passwd=PASSWD, group=GROUP):
    """-> ({user: [uid, can_login, home]}, sudo group members) or None if unreadable."""
    pw, gr = _colon_rows(passwd, 7), _colon_rows(group, 4)
    if not pw or not gr:
        return None
    gids, sudo = set(), set()
    for name, _, gid, members in gr:
        if name in SUDO_GROUPS:
            gids.add(gid)
            sudo.update(m for m in members.split(",") if m)
    users = {}
    for name, _, uid, gid, _, home, shell in pw[:USERS_MAX]:
        users[name] = [uid, shell.rsplit("/", 1)[-1] not in NO_LOGIN, home]
        if gid in gids:
            sudo.add(name)
    return users, sorted(sudo)


def ufw_on(path=UFW_CONF):
    try:
        with open(path) as f:
            return any(l.strip().lower().replace('"', "") == "enabled=yes" for l in f)
    except (IOError, OSError):
        return None


def f2b_on(pidfile=F2B_PID, proc="/proc"):
    try:
        with open(pidfile) as f:
            pid = int(f.read(32).strip())
        with open("%s/%d/cmdline" % (proc, pid), "rb") as f:
            return b"fail2ban" in f.read(512)
    except FileNotFoundError:
        return False
    except (IOError, OSError, ValueError):
        return None


def listen_ports(proc="/proc"):
    """-> {(port, local)} TCP LISTEN sockets, None if unreadable."""
    out, ok = set(), False
    for name in ("tcp", "tcp6"):
        try:
            with open("%s/net/%s" % (proc, name)) as f:
                next(f, None)
                for line in f:
                    p = line.split()
                    if len(p) > 3 and p[3] == "0A":
                        addr, port = p[1].split(":")
                        # little-endian hex address: 127.x, ::1, ::ffff:127.x
                        local = (addr == "0" * 24 + "01000000"
                                 or (addr.endswith("7F") and (len(addr) == 8 or addr.startswith("0" * 16 + "FFFF0000"))))
                        out.add((int(port, 16), local))
            ok = True
        except (IOError, OSError, ValueError):
            continue
    return out if ok else None


class Watcher(object):
    def __init__(self, cfg, state, now_fn=util.now_ms):
        self.c, self.st = cfg["security"], state
        self.path = events_path(cfg)
        given = self.c["auth_log"]
        self.auth = given or next((p for p in AUTH_LOGS if os.path.exists(p)), AUTH_LOGS[0])
        self.journal = False
        if not given and not os.path.exists(self.auth):
            from . import journal                 # lazy: loads subprocess
            if journal.available():
                self.journal, self.auth, self.tail = True, "journald", journal.SshTail()
        if not self.journal:
            self.tail = logs.LogTail(self.auth, 20, 262144, line_filter=lambda l: "sshd" in l, now_fn=now_fn)
        pos = state.get("pos")                    # resume position: logins while the daemon was down are not missed
        if pos and pos[0] == self.auth:
            if self.journal:
                self.tail.cursor = pos[1]
            else:
                self.tail.ino, self.tail.pos = pos[1], pos[2]
        self.ufw, self.f2b = ufw_on, f2b_on

    def poll(self, now):
        """now = epoch seconds. -> [(key, level, text)] new events; also saved to history."""
        out = []

        def add(sev, code, text, ident=""):
            out.append((now, sev, code, one_line(text, 200), ident))

        self._ssh(now, add)
        self._files(add)
        self._accounts(add)
        self._services(add)
        self._ports(add)
        if out:
            record(self.path, [e[:4] for e in out])
        icon = {"critical": "\U0001F6A8", "warning": "\u26A0\uFE0F", "info": "\u2139\uFE0F"}
        return [("sec:%s:%s" % (c, i), s, "%s %s\n%s" % (icon[s], c, x)) for _, s, c, x, i in out]

    def _ssh(self, now, add):
        st, window = self.st, self.c["window_minutes"] * 60
        fails = [f for f in st.get("fails", []) if now - f[0] <= window]
        known = st.setdefault("known", [])
        for ts, line in self.tail.poll():
            t = ts / 1000.0
            m = _OK.match(line)
            if m:
                how, user, ip = m.groups()
                ident = "%s@%s" % (one_line(user, 32), one_line(ip, 45))
                prior = sum(1 for f in fails if f[1] == ip and f[0] <= t)
                if prior >= self.c["fail_threshold"]:
                    add("critical", "SSH_LOGIN_AFTER_FAILS", "%s logged in (%s) after %d failures" % (ident, how, prior), ident)
                elif ident not in known:
                    add("critical" if user == "root" else "warning", "SSH_NEW_LOGIN", "new login %s (%s)" % (ident, how), ident)
                if ident in known:
                    known.remove(ident)
                known.append(ident)
                continue
            m = _FAIL.match(line)
            if m and now - t <= window:
                fails.append([t, m.group(1)])
        del known[:-KNOWN_MAX]
        del fails[:-FAIL_MAX]
        st["fails"] = fails
        if len(fails) >= self.c["fail_threshold"]:
            if not st.get("brute"):
                ips = [f[1] for f in fails]
                top = max(set(ips), key=ips.count)
                add("warning", "SSH_BRUTE", "%d failed logins in %d minutes; top %s (%d)"
                    % (len(fails), self.c["window_minutes"], top, ips.count(top)), str(int(now)))
                st["brute"] = True
        else:
            st["brute"] = False
        if self.journal:
            if self.tail.cursor:
                st["pos"] = [self.auth, self.tail.cursor]
        elif self.tail.ino is not None:
            st["pos"] = [self.auth, self.tail.ino, self.tail.pos - len(self.tail.buf)]
        if self.tail.ok is False:
            if not st.get("blind"):
                add("warning", "SSH_LOG_UNREADABLE", "%s is unreadable; SSH logins are not monitored" % self.auth)
            st["blind"] = True
        elif self.tail.ok:
            st["blind"] = False

    def _ports(self, add):
        cur = listen_ports()
        if cur is None:
            return
        keys = dict(("%s%d" % ("l" if local else "p", port), (port, local)) for port, local in cur)
        known = self.st.get("ports")
        if known is None:                          # first run: existing ports are accepted
            self.st["ports"] = sorted(keys)
            return
        seen = set(known)
        for k in sorted(set(keys) - seen):
            port, local = keys[k]
            add("warning", "NEW_PORT", "TCP port %d started listening (%s)" % (port, "local only" if local else "open to the network"), k)
            known.append(k)
        del known[:-1000]

    def _files(self, add):
        seen = self.st.setdefault("files", {})
        for p in self.c["watch_files"]:
            new = file_digest(p)
            if new is None:
                continue
            old = seen.get(p)
            seen[p] = new
            if old is not None and old != new:
                what = "removed" if not new else "created" if not old else "changed"
                add("critical", "FILE_CHANGED", "%s %s" % (p, what), "%s:%s" % (p, new[:12]))
        for p in list(seen):
            if p not in self.c["watch_files"]:
                del seen[p]

    def _accounts(self, add):
        cur = accounts()
        if cur is not None:
            users, sudo = cur
            old = self.st.get("accounts")
            if old is not None:                    # first run: record only
                for u in sorted(users):
                    uid, login, _ = users[u]
                    if u not in old:
                        add("critical" if uid == "0" else "warning", "ACCOUNT_NEW", "account %s created (uid %s)" % (u, uid), "%s:%s" % (u, uid))
                        continue
                    if uid == "0" and old[u][0] != "0":
                        add("critical", "ACCOUNT_UID0", "account %s now has uid 0" % u, u)
                    if login and not old[u][1]:
                        add("warning", "ACCOUNT_SHELL", "account %s can now log in" % u, u)
                for u in sorted(set(old) - set(users)):
                    add("warning", "ACCOUNT_REMOVED", "account %s removed" % u, u)
                before = set(self.st.get("sudo", []))
                for u in sorted(set(sudo) - before):
                    add("critical", "SUDO_MEMBER", "%s joined the sudo group" % u, "+" + u)
                for u in sorted(before - set(sudo)):
                    add("info", "SUDO_MEMBER", "%s left the sudo group" % u, "-" + u)
            self.st["accounts"] = dict((u, v[:2]) for u, v in users.items())
            self.st["sudo"] = sudo
            keys = [os.path.join(v[2], ".ssh", n) for v in users.values() if v[2].startswith("/")
                    for n in ("authorized_keys", "authorized_keys2")]
            self._digests("keys", "SSH_KEY_CHANGED", [p for p in keys if p not in self.c["watch_files"]], add)
        try:
            names = os.listdir(SUDOERS_D)
        except (IOError, OSError):
            return
        self._digests("sudoers_d", "SUDOERS_CHANGED", [os.path.join(SUDOERS_D, n) for n in names], add)

    def _digests(self, key, code, paths, add):
        old = self.st.get(key)
        new = {}
        for p in set(paths):
            d = file_digest(p)
            if d is None and old and p in old:     # briefly unreadable: keep the old value
                d = old[p]
            if d:
                new[p] = d
        if old is not None:
            gone = set(old) - set(new)
            if key == "keys":                      # paths of removed accounts were already reported by ACCOUNT_REMOVED
                gone &= set(paths)
            for p in sorted(set(new) | gone):
                a, b = old.get(p), new.get(p)
                if a != b:
                    what = "removed" if not b else "created" if not a else "changed"
                    add("critical", code, "%s %s" % (p, what), "%s:%s" % (p, (b or "")[:12]))
        self.st[key] = new

    def _services(self, add):
        for name, code, probe in (("ufw", "UFW", self.ufw), ("fail2ban", "FAIL2BAN", self.f2b)):
            cur, old = probe(), self.st.get(name)
            if cur is None:
                continue
            if old is True and not cur:
                add("warning", code + "_OFF", "%s is off" % name, str(int(time.time())))
            elif old is False and cur:
                add("info", code + "_ON", "%s is back on" % name, str(int(time.time())))
            self.st[name] = cur
