import sys as _s; from pathlib import Path as _P; _s.path.insert(0, str(_P(__file__).resolve().parents[2])); from umon_env import UMON_HOME
"""UMON v2.4.5 umon-helper: the only root-privileged part serving actions from the bot (umon-ctl, non-root).

Privilege separation: the bot reads Telegram (the largest attack surface) without root; actions needing root (killing another
user's processes, systemctl restart|start|stop) go to the helper over a Unix socket. The helper does NOT trust the client:
1. Identity from the kernel: SO_PEERCRED (peer uid) must be run_user or root; not from the message or file permissions alone.
2. Operation allowlist: only `kill` and `unit`. Everything else is rejected.
3. Target allowlist: only units in the config (processes[].unit) or helper.allow_units, and not protected
   units (umon itself); kill refuses pid 1, umon itself, sshd, kernel threads, root/uid<1000 processes
   (unless helper.kill_system_procs=true), and pids whose starttime changed (reused pid).
4. The telegram.commands.kill.enabled switch is RE-read from the config on every request (off = all actions refused).
5. Protocol: one JSON line (max 4 KiB), 5 s timeout, 20 requests/minute limit, every decision is logged.
systemd socket activation (umon-helper.socket); exits by itself when idle. Standard library only; Python 3.6.
"""
import json
import logging
import os
import re
import select
import socket
import struct
import sys
import time

from . import cfg as cfgmod
from . import procfs, units, vps

log = logging.getLogger("umon.helper")

MAX_REQ = 4096
IO_TIMEOUT = 5.0
RATE_PER_MIN = 20
MAX_PIDS = 50
UNIT_ACTIONS = ("restart", "start", "stop")
_UNIT_RX = re.compile(r"^[A-Za-z0-9@._:-]{1,80}\.service$")
DEFAULT_SOCKET = "/run/umon/helper.sock"


def peer_uid(conn):
    """Peer uid according to the kernel (SO_PEERCRED: pid, uid, gid at connect())."""
    raw = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    pid, uid, gid = struct.unpack("3i", raw)
    return pid, uid, gid


class Policy(object):
    """Permission decisions. Pure (easy to test): never touches the socket."""

    def __init__(self, conf, run_uid, sysctl=None, kill_many=None, scan=None):
        self.conf = conf
        h = conf.get("helper") or {}
        self.allowed_uids = {0, int(run_uid)}
        try:                              # the web panel; same switches and allowlists as the bot
            import pwd
            self.allowed_uids.add(pwd.getpwnam("umon-panel").pw_uid)
        except KeyError:
            pass
        self.allow_units = set(pc["unit"] for pc in conf["processes"] if pc.get("unit")) | set(h.get("allow_units") or [])
        self.kill_system = bool(h.get("kill_system_procs"))
        self.sysctl = sysctl or self._sysctl
        self.kill_many = kill_many or vps.kill_many
        self.scan = scan or procfs.scan

    def kill_cfg(self):
        """Re-read from disk on every request so `/umon kill off` applies at once."""
        try:
            return cfgmod.load(self.conf["_path"])["telegram"]["commands"]["kill"] if self.conf.get("_path") else \
                self.conf["telegram"]["commands"]["kill"]
        except Exception:        # broken config: fail closed
            return {"enabled": False}

    @staticmethod
    def _sysctl(args, timeout=30):
        import subprocess
        try:
            p = subprocess.run(["systemctl", "--no-pager", "--no-ask-password"] + list(args), stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, timeout=timeout, env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"})
            return p.returncode, p.stdout.decode("utf-8", "replace")
        except Exception as exc:           # noqa: BLE001
            return 127, "systemctl failed: %s" % type(exc).__name__

    def handle(self, uid, req):
        """-> response dict. `uid` = peer uid from the kernel."""
        if uid not in self.allowed_uids:
            return {"ok": False, "error": "peer uid %d is not allowed" % uid}
        op = req.get("op") if isinstance(req, dict) else None
        if op not in ("kill", "unit"):
            return {"ok": False, "error": "unknown operation"}
        kc = self.kill_cfg()
        if not kc.get("enabled"):
            return {"ok": False, "error": "kill is disabled in the config (/umon kill on)"}
        return self._kill(req, kc) if op == "kill" else self._unit(req, kc)

    def _unit(self, req, kc):
        action, unit = req.get("action"), req.get("unit")
        if action not in UNIT_ACTIONS or not isinstance(unit, str) or not _UNIT_RX.match(unit):
            return {"ok": False, "error": "invalid action/unit"}
        extra = tuple(kc.get("protect_extra") or ())
        if unit in units.protected_units() or unit in extra:
            return {"ok": False, "error": "%s is protected" % unit}
        if unit not in self.allow_units:
            return {"ok": False, "error": "%s is not on the allowlist (config processes[].unit / helper.allow_units)" % unit}
        rc, out = self.sysctl([action, unit], 40)
        log.warning("unit %s %s -> code %s", action, unit, rc)
        res = {"ok": rc == 0, "rc": rc, "out": out[:300]}
        if rc == 0:
            rc2, st = self.sysctl(["show", "-p", "ActiveState,SubState,MainPID", unit], 10)
            res["state"] = st[:200] if rc2 == 0 else ""
        return res

    def _kill(self, req, kc):
        tg = req.get("targets")
        if not isinstance(tg, list) or not 0 < len(tg) <= MAX_PIDS or \
                not all(isinstance(t, list) and len(t) == 2 and all(isinstance(x, int) for x in t) for t in tg):
            return {"ok": False, "error": "targets must be [[pid, starttime], ...] (1-%d)" % MAX_PIDS}
        scan, lines, ok_pids = self.scan(), [], []
        for pid, st in tg:
            info = scan.get(pid)
            if info is None:
                lines.append("pid %d: not found" % pid)
            elif info["starttime"] != st:
                lines.append("pid %d: REFUSED, starttime changed (pid reused)" % pid)
            elif not self.kill_system and self._uid_of(pid) < 1000:
                lines.append("pid %d: REFUSED, owned by root/system (helper.kill_system_procs=false)" % pid)
            else:
                ok_pids.append(pid)
        done = 0
        if ok_pids:
            wait = min(10.0, max(1.0, float(kc.get("term_wait_seconds", 4))))
            done, more = self.kill_many(ok_pids, bool(req.get("force")), wait, kc.get("protect_extra") or [])
            lines += more
        log.warning("kill %s%s -> %d/%d", [t[0] for t in tg], " force" if req.get("force") else "", done, len(tg))
        return {"ok": True, "done": done, "lines": lines}

    @staticmethod
    def _uid_of(pid):
        try:
            return os.stat("/proc/%d" % pid).st_uid
        except OSError:
            return 0       # unreadable -> treat as system (refuse)


class Server(object):
    def __init__(self, policy, listener, idle_s=60.0, rate=RATE_PER_MIN):
        self.policy, self.sock, self.idle_s, self.rate = policy, listener, idle_s, rate
        self.hits = []

    def _limited(self, now):
        self.hits = [t for t in self.hits if now - t < 60]
        if len(self.hits) >= self.rate:
            return True
        self.hits.append(now)
        return False

    def serve_one(self, conn):
        conn.settimeout(IO_TIMEOUT)
        try:
            pid, uid, _gid = peer_uid(conn)
            buf = b""
            while b"\n" not in buf and len(buf) <= MAX_REQ:
                chunk = conn.recv(1024)
                if not chunk:
                    break
                buf += chunk
            if len(buf) > MAX_REQ or b"\n" not in buf:
                res = {"ok": False, "error": "request incomplete or too large"}
            elif uid not in self.policy.allowed_uids:
                res = {"ok": False, "error": "peer uid %d is not allowed" % uid}      # refuse before parsing anything
                log.warning("REFUSED peer pid=%d uid=%d", pid, uid)
            elif self._limited(time.time()):
                res = {"ok": False, "error": "too many requests"}
            else:
                try:
                    req = json.loads(buf.split(b"\n", 1)[0].decode("utf-8"))
                except ValueError:
                    req = None
                res = self.policy.handle(uid, req)
            conn.sendall((json.dumps(res, ensure_ascii=False) + "\n").encode("utf-8"))
        except (OSError, socket.timeout) as exc:
            log.info("connection dropped: %s", exc)
        finally:
            conn.close()

    def run(self, stop=lambda: False):
        last = time.time()
        while not stop():
            r, _, _ = select.select([self.sock], [], [], 1.0)
            if r:
                try:
                    conn, _ = self.sock.accept()
                except OSError:
                    continue
                self.serve_one(conn)
                last = time.time()
            elif self.idle_s and time.time() - last > self.idle_s:
                return 0
        return 0


def listen_fd_socket():
    """Socket from systemd activation (fd 3) or None."""
    if os.environ.get("LISTEN_PID") == str(os.getpid()) and os.environ.get("LISTEN_FDS") == "1":
        return socket.fromfd(3, socket.AF_UNIX, socket.SOCK_STREAM)
    return None


def bind_socket(path):
    d = os.path.dirname(path)
    os.makedirs(d, 0o750, exist_ok=True)
    if os.path.exists(path):
        os.unlink(path)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.bind(path)
    os.chmod(path, 0o660)
    s.listen(4)
    return s


# ---------------------------------------------------------------- client (used by the non-root bot)
class Client(object):
    def __init__(self, path=DEFAULT_SOCKET, timeout=60.0):
        self.path, self.timeout = path, timeout

    def available(self):
        return os.path.exists(self.path)

    def call(self, req, timeout=None):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(timeout or self.timeout)
        try:
            s.connect(self.path)
            s.sendall((json.dumps(req) + "\n").encode("utf-8"))
            buf = b""
            while b"\n" not in buf and len(buf) < 65536:
                c = s.recv(4096)
                if not c:
                    break
                buf += c
            return json.loads(buf.split(b"\n", 1)[0].decode("utf-8"))
        except (OSError, ValueError) as exc:
            return {"ok": False, "error": "helper unreachable: %s" % type(exc).__name__}
        finally:
            s.close()

    def kill(self, pids, force=False):
        """-> (killed_count, lines). starttime is sent along so a reused pid is not killed."""
        scan = procfs.scan()
        tg = [[p, scan[p]["starttime"]] for p in pids if p in scan]
        lines = ["pid %d: not found" % p for p in pids if p not in scan]
        if not tg:
            return 0, lines
        r = self.call({"op": "kill", "targets": tg, "force": bool(force)})
        if not r.get("ok"):
            return 0, lines + ["REFUSED by helper: %s" % r.get("error")]
        return r.get("done", 0), lines + r.get("lines", [])

    def unit(self, action, unit):
        """-> (code, text) like systemctl."""
        r = self.call({"op": "unit", "action": action, "unit": unit})
        if "rc" in r:
            return r["rc"], r.get("out", "")
        return 1, "REFUSED by helper: %s" % r.get("error")


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    path = str(UMON_HOME / "config" / "config.json")
    if "--config" in argv:
        path = argv[argv.index("--config") + 1]
    logging.basicConfig(stream=sys.stderr, level=logging.INFO, format="%(levelname)s %(message)s")
    try:
        conf = cfgmod.load(path)
    except cfgmod.ConfigError as exc:
        log.error("invalid config: %s", exc)
        return 2
    conf["_path"] = path
    import pwd
    try:
        run_uid = pwd.getpwnam(conf.get("run_user") or "").pw_uid
    except KeyError:
        log.error("unknown run_user; helper refuses all non-root peers")
        run_uid = 0
    h = conf["helper"]
    sock = listen_fd_socket() or bind_socket(h["socket"])
    log.info("umon-helper ready (allowed uids: 0,%d; allowlisted units: %s)", run_uid,
             ", ".join(sorted(Policy(conf, run_uid).allow_units)) or "-")
    return Server(Policy(conf, run_uid), sock, float(h["idle_exit_seconds"])).run()


if __name__ == "__main__":
    sys.exit(main())
