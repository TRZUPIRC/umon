"""Layer: block single IP addresses that keep failing SSH logins. Off until `sudo umon block on`.

One address per rule (never a range), in its own iptables chain UMON_BLOCK. State lives in config/blocker.json
(root only writes it) and data/blocked.json. Needs root, iptables and sshd logs. Python 3.6, standard library."""
import ipaddress
import json
import os
import re
import subprocess
import sys
import time

from umon_env import UMON_HOME
from . import util

shutil = util.lazy("shutil")

CHAIN = "UMON_BLOCK"
MODES = {   # failures within window seconds -> blocked for ban seconds (0 = until removed by hand)
    "normal": {"fails": 5, "window": 600, "ban": 86400},
    "strict": {"fails": 3, "window": 3600, "ban": 0},
}
MAX_BLOCKED = 5000
LOGS = ("/var/log/auth.log", "/var/log/secure")
STATE = os.path.join(str(UMON_HOME), "config", "blocker.json")
LIST = os.path.join(str(UMON_HOME), "secret", "blocked.json")     # root-only folder the collector can write
SSHD = re.compile(r"sshd(?:-session)?\[(\d+)\]: ")
# the greedy ".*" picks the LAST "from <ip> port", so a user name that contains such text cannot forge the address
PASSWORD = re.compile(r"^(?:error: )?Failed (?:password|keyboard-interactive/pam) for .* from (\S+) port \d+")
PROBE = re.compile(r"^(?:Invalid user .* from (\S+) port \d+|Connection (?:closed|reset) by (?:invalid|authenticating) "
                   r"user .* (\S+) port \d+ \[preauth\])")


from .cli_i18n import say, text


def mode():
    """Active mode name, or None when blocking is off."""
    m = (util.read_json(STATE, {}) or {}).get("mode")
    return m if m in MODES else None


def single_ip(text):
    """Canonical single address that may be blocked, else None (ranges and loopback are rejected)."""
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return None
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return None if ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local else str(ip)


def _fw(ip_or_six, *args):
    six = ip_or_six if isinstance(ip_or_six, bool) else ":" in ip_or_six
    tool = shutil.which("ip6tables" if six else "iptables")
    if not tool:
        return False
    try:
        return subprocess.call([tool] + list(args), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                               timeout=10) == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def ensure(blocked):
    """Create the chain and re-add rules that vanished (reboot, firewall reload)."""
    ok = False
    for six in (False, True):
        _fw(six, "-N", CHAIN)
        if _fw(six, "-C", "INPUT", "-j", CHAIN) or _fw(six, "-I", "INPUT", "-j", CHAIN):
            ok = ok or not six
    for ip in blocked:
        if not _fw(ip, "-C", CHAIN, "-s", ip, "-j", "DROP"):
            _fw(ip, "-A", CHAIN, "-s", ip, "-j", "DROP")
    return ok


def flush():
    for six in (False, True):
        _fw(six, "-D", "INPUT", "-j", CHAIN)
        _fw(six, "-F", CHAIN)
        _fw(six, "-X", CHAIN)


def load():
    data = util.read_json(LIST, {}) or {}       # ip -> expiry (0 = permanent)
    return {ip: until for ip, until in data.items() if single_ip(ip) == ip}


def save(blocked):
    util.atomic_write(LIST, util.dumps_compact(blocked), 0o644, sync=False)


def unblock(ip):
    blocked = load()
    blocked.pop(ip, None)
    save(blocked)
    while _fw(ip, "-D", CHAIN, "-s", ip, "-j", "DROP"):
        pass


class Blocker(object):
    """Owned by the collector: call poll() often, it does nothing while blocking is off."""

    def __init__(self):
        self.hits, self.pids, self.files, self.cursor = {}, set(), {}, None
        self.next_check = self.next_journal = 0.0
        self.active = False

    def _lines(self, now):
        path = next((p for p in LOGS if os.path.isfile(p)), None)
        if path:
            st = os.stat(path)
            ino, pos = self.files.get(path, (st.st_ino, st.st_size))     # first look: only what comes next
            if ino != st.st_ino or st.st_size < pos:
                pos = 0
            with open(path, "rb") as f:
                f.seek(pos)
                data = f.read(1 << 20)
            end = data.rfind(b"\n") + 1
            self.files[path] = (st.st_ino, pos + end)
            out = []
            for line in data[:end].decode("utf-8", "replace").splitlines():
                m = SSHD.search(line)
                if m:
                    out.append((m.group(1), line[m.end():]))
            return out
        if now < self.next_journal or not shutil.which("journalctl"):
            return []
        self.next_journal = now + 5
        cmd = ["journalctl", "-q", "--no-pager", "-o", "short", "--show-cursor", "-t", "sshd", "-t", "sshd-session"]
        cmd += ["--after-cursor", self.cursor] if self.cursor else ["-n", "1"]
        first = self.cursor is None
        try:
            raw = subprocess.check_output(cmd, stderr=subprocess.DEVNULL, timeout=5).decode("utf-8", "replace")
        except (OSError, subprocess.SubprocessError):
            return []
        out = []
        for line in raw.splitlines():
            if line.startswith("-- cursor: "):
                self.cursor = line[11:]
            elif not first:
                m = SSHD.search(line)
                if m:
                    out.append((m.group(1), line[m.end():]))
        return out

    def poll(self, notify=None):
        now = time.time()
        m = mode()
        if not m:
            if self.active:
                flush()
                self.__init__()
            return []
        rule, blocked = MODES[m], load()
        if now >= self.next_check:
            self.next_check = now + 60
            for ip in [i for i, until in blocked.items() if until and until <= now]:
                unblock(ip)
                blocked.pop(ip)
            ensure(blocked)
            self.pids.clear() if len(self.pids) > 5000 else None
        self.active = True
        new = []
        for pid, text in self._lines(now):
            hit = PASSWORD.match(text)
            if not hit:
                hit = PROBE.match(text)
                if not hit or pid in self.pids:
                    continue
            self.pids.add(pid)
            ip = single_ip(next(g for g in hit.groups() if g))
            if not ip or ip in blocked:
                continue
            seen = [t for t in self.hits.get(ip, []) if now - t < rule["window"]] + [now]
            self.hits[ip] = seen
            if len(seen) >= rule["fails"] and len(blocked) < MAX_BLOCKED:
                blocked[ip] = now + rule["ban"] if rule["ban"] else 0
                del self.hits[ip]
                new.append(ip)
        if len(self.hits) > 20000:
            self.hits.clear()
        if new:
            save(blocked)
            ensure(blocked)
            for ip in new:
                if notify:
                    notify("[UMON BLOCK] %s blocked (%s).\nUndo: sudo umon block del %s" % (ip, m, ip))
        return new


def cli(args):
    """sudo umon block on [strict] | off | list | del <ip> | status"""
    cmd = args[0] if args else "status"
    if os.geteuid() != 0:
        say("Run with sudo: sudo umon block %s" % " ".join(args))
        return 1
    if cmd == "on":
        name = "strict" if args[1:2] == ["strict"] else "normal"
        rule = MODES[name]
        if not sys.stdin.isatty():
            say("Turn this on from an interactive terminal.")
            return 1
        say("AUTOMATIC IP BLOCKING, mode %s\n%d failed SSH logins in %d min = blocked %s.\n"
              "YOUR OWN address is not exempt. If you get locked out, you need your provider's console:\n"
              "  sudo umon block off\n"
              % (name.upper(), rule["fails"], rule["window"] // 60,
                 "for %d h" % (rule["ban"] // 3600) if rule["ban"] else "PERMANENTLY"))
        if input(text("Do you have console access? Type  I UNDERSTAND  to continue: ")).strip() != "I UNDERSTAND":
            say("Cancelled.")
            return 1
        if not ensure(load()):
            flush()
            say("[FAIL] iptables is not usable on this server, nothing changed.")
            return 1
        util.atomic_write(STATE, util.dumps_compact({"mode": name}), 0o644, sync=True)
        say("[OK] Blocking is ON (%s)." % name)
    elif cmd == "off":
        if os.path.exists(STATE):
            os.remove(STATE)
        flush()
        say("[OK] Blocking is OFF, all UMON firewall rules removed.")
    elif cmd == "del" and len(args) == 2 and single_ip(args[1]):
        unblock(single_ip(args[1]))
        say("[OK] %s unblocked." % single_ip(args[1]))
    elif cmd == "list":
        for ip, until in sorted(load().items()):
            say("%-40s %s" % (ip, "permanent" if not until else time.strftime("until %d %b %H:%M", time.localtime(until))))
    elif cmd == "status":
        say("Blocking: %s | blocked addresses: %d" % (mode() or "OFF", len(load())))
    else:
        say(cli.__doc__)
        return 1
    return 0
