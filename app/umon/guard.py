"""Intrusion Guard (micro /proc HIDS) — detects /tmp execution, (deleted), and hidden shells."""
import os
import sys
from . import procfs, quarantine
import signal
import json
import threading
import time
import subprocess
import logging
from .util import lazy

urllib_request = lazy("urllib.request")
shutil = lazy("shutil")          # only the drill needs these two: keep the collector light
tempfile = lazy("tempfile")


def _send_webhook(url, payload):
    if not url:
        return
    try:
        data = json.dumps(payload).encode("utf-8")
        req = urllib_request.Request(url, data=data, headers={"Content-Type": "application/json", "User-Agent": "Umon-Guard/1.0"})
        urllib_request.urlopen(req, timeout=6).read()
    except Exception:
        pass


_SEEN_PIDS = set()
log = logging.getLogger("umon.guard")

# only these are certain enough to stop a process without a human looking first
FREEZE_TYPES = ("TEMP_EXEC", "DELETED_BINARY", "REVERSE_SHELL")


def _freeze(a):
    """SIGSTOP: nothing is lost, `umon resume` undoes it. The real init/sshd are never stopped."""
    pid = a["pid"]
    if a["type"] not in FREEZE_TYPES or pid <= 2 or pid == os.getpid():
        return False
    # the name alone can be faked, so it only protects a program that runs from a system folder
    if a["comm"] in ("systemd", "init", "sshd") and _exe_target(pid).startswith(("/usr/", "/sbin/", "/lib/")):
        return False
    try:
        os.kill(pid, signal.SIGSTOP)
    except OSError:
        return False
    a["frozenAt"] = time.monotonic()      # same clock as the kernel exec event
    return True


def enforce_and_alert(procs=None, auto_kill=False, sender=None, webhook_url="", node="", only=None, freeze=False):
    node_tag = f"[{node or socket.gethostname()}]"
    alerts = scan_intrusions(procs)
    if only is None:        # full scan: forget processes that are gone
        _SEEN_PIDS.intersection_update({a["pid"] for a in alerts})
    else:                   # exec event: report just the new process, keep the rest of the memory
        alerts = [a for a in alerts if a["pid"] == only]
    fresh = [a for a in alerts if a["pid"] not in _SEEN_PIDS]
    for a in fresh:
        _SEEN_PIDS.add(a["pid"])
        killed = False
        if auto_kill and a["type"] in ("TEMP_EXEC", "DELETED_BINARY", "REVERSE_SHELL"):
            try:
                quarantine.quarantine_pid(a["pid"], reason=a["type"])
                killed = True
            except Exception:
                try:
                    os.kill(a["pid"], signal.SIGKILL)
                    killed = True
                except OSError:
                    pass
        a["killed"] = killed
        a["frozen"] = not killed and freeze and _freeze(a)
        act = "KILLED (SIGKILL)" if killed else "FROZEN" if a["frozen"] else "DETECTED"
        log.warning("%s %s pid=%s comm=%s exe=%s", act, a["type"], a["pid"], a["comm"], a["exe"])
        if webhook_url:     # never let a slow endpoint delay the next detection
            threading.Thread(target=_send_webhook, args=(webhook_url, {"node": node_tag, "action": act, **a}),
                             daemon=True).start()
        if sender:
            msg = f"🚨 [UMON GUARD] {node_tag} {act}\nTipe: {a['type']} ({a['level']})\nPID: {a['pid']} ({a['comm']})\nInduk: {a['parent']}\nTarget: {a['exe'] or a['cmd']}"
            if a["frozen"]:
                msg += ("\nDibekukan, belum dihapus. Pilih:\nsudo umon q %d  (karantina)\nsudo umon resume %d  (lepaskan)"
                        % (a["pid"], a["pid"]))
            try:
                sender.put(msg)
            except Exception:
                pass
    return fresh


import socket
import struct

SHELL_NET_COMMS = {"sh", "bash", "dash", "zsh", "nc", "ncat", "netcat", "socat", "perl", "ruby", "php"}


def _decode_ipv4(hex_ip_port):
    hip, hport = hex_ip_port.split(":")
    ip = socket.inet_ntoa(struct.pack("<L", int(hip, 16)))
    return ip, int(hport, 16)


def scan_reverse_shells(procs=None):
    procs = procs if procs is not None else procfs.scan()
    if not any(i.get("comm", "") in SHELL_NET_COMMS for i in procs.values()):
        return []
    inode_map = {}
    for path in ("/proc/net/tcp",):
        try:
            with open(path, "r", encoding="utf-8") as f:
                next(f, None)
                for line in f:
                    parts = line.split()
                    if len(parts) < 10 or parts[3] != "01":
                        continue
                    rip, rport = _decode_ipv4(parts[2])
                    if rip.startswith("127.") or rip == "0.0.0.0":
                        continue
                    inode_map[parts[9]] = f"{rip}:{rport}"
        except OSError:
            continue
    if not inode_map:
        return []

    alerts = []
    for pid, info in sorted(procs.items()):
        comm = info.get("comm", "")
        if comm not in SHELL_NET_COMMS:
            continue
        fd_dir = f"/proc/{pid}/fd"
        try:
            fds = os.listdir(fd_dir)
        except OSError:
            continue
        for fd in fds:
            try:
                target = os.readlink(f"{fd_dir}/{fd}")
            except OSError:
                continue
            if target.startswith("socket:[") and target[8:-1] in inode_map:
                remote = inode_map[target[8:-1]]
                ppid = info.get("ppid", 0)
                pcomm = procs.get(ppid, {}).get("comm", "")
                alerts.append({
                    "level": "CRITICAL",
                    "type": "REVERSE_SHELL",
                    "pid": pid,
                    "comm": comm,
                    "parent": f"{pcomm}({ppid})",
                    "exe": f"tcp->{remote}",
                    "cmd": (procfs.cmdline(pid) or comm)[:120],
                })
                break
    return alerts


def check_local_ports(ports):
    if not ports:
        return []
    listening = set()
    for path in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(path, "r", encoding="utf-8") as f:
                next(f, None)
                for line in f:
                    parts = line.split()
                    if len(parts) >= 4 and parts[3] == "0A":
                        listening.add(int(parts[1].split(":")[1], 16))
        except OSError:
            continue
    return [p for p in ports if int(p) not in listening]


TEMP_EXEC_PREFIXES = ("/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/")


def _with_user_tmp(base):
    """Adds the user's own TMPDIR (e.g. ~/.tmp on shell hosts). Only folders named *tmp*, so TMPDIR=$HOME does not flag every program."""
    t = os.environ.get("TMPDIR", "").rstrip("/")
    if not os.path.isabs(t) or "tmp" not in os.path.basename(t).lower():
        return base
    return base + tuple(sorted({t + "/", os.path.realpath(t) + "/"}))


TEMP_EXEC_PREFIXES = _with_user_tmp(TEMP_EXEC_PREFIXES)
PUBLIC_PARENTS = {"nginx", "apache2", "httpd", "php-fpm", "unrealircd", "ergo", "icecast2"}
SUSPICIOUS_CHILDREN = {"sh", "bash", "dash", "zsh", "nc", "ncat", "netcat", "curl", "wget", "perl", "ruby", "socat"}


def _exe_target(pid):
    try:
        return os.readlink(f"/proc/{pid}/exe")
    except OSError:
        return ""


def scan_intrusions(procs=None):
    procs = procs if procs is not None else procfs.scan()
    alerts = []
    for pid, info in sorted(procs.items()):
        comm = info.get("comm", "")
        exe = _exe_target(pid)
        cl = procfs.cmdline(pid) or comm
        ppid = info.get("ppid", 0)
        pcomm = procs.get(ppid, {}).get("comm", "")

        if exe.startswith(TEMP_EXEC_PREFIXES):
            alerts.append({
                "level": "CRITICAL",
                "type": "TEMP_EXEC",
                "pid": pid,
                "comm": comm,
                "parent": f"{pcomm}({ppid})",
                "exe": exe,
                "cmd": cl[:120],
            })
        elif exe.endswith(" (deleted)") and not exe.startswith("/usr/") and not exe.startswith("/opt/umon/"):
            alerts.append({
                "level": "CRITICAL",
                "type": "DELETED_BINARY",
                "pid": pid,
                "comm": comm,
                "parent": f"{pcomm}({ppid})",
                "exe": exe,
                "cmd": cl[:120],
            })
        elif pcomm in PUBLIC_PARENTS and comm in SUSPICIOUS_CHILDREN:
            alerts.append({
                "level": "HIGH",
                "type": "SUSPICIOUS_SPAWN",
                "pid": pid,
                "comm": comm,
                "parent": f"{pcomm}({ppid})",
                "exe": exe,
                "cmd": cl[:120],
            })
    alerts.extend(scan_reverse_shells(procs))
    return alerts


def check_exec(pid, **kw):
    """Check one process that just ran exec (plus its parent, for the spawn rules)."""
    me = procfs.stat_one(pid)
    if me is None:
        return []            # already gone
    procs = {pid: me}
    parent = procfs.stat_one(me["ppid"])
    if parent is not None:
        procs[me["ppid"]] = parent
    return enforce_and_alert(procs=procs, only=pid, **kw)


def dummy_process(exe, seconds):
    """Harmless test process running from `exe`. A copy of Python, not of sleep: with uutils/busybox
    coreutils, `sleep` is a multi-call binary that exits at once when copied under another name."""
    shutil.copy(os.path.realpath(sys.executable), exe)
    os.chmod(exe, 0o755)
    return subprocess.Popen([exe, "-I", "-S", "-c", "import time; time.sleep(%d)" % seconds])


def drill(wait=40.0):
    """`umon guard test`: run a harmless test process from /tmp and time how long until it is frozen."""
    folder = tempfile.mkdtemp(prefix="umon-drill-", dir="/tmp")
    exe, child = os.path.join(folder, "drill"), None
    try:
        os.chmod(folder, 0o755)
        start = time.monotonic()
        child = dummy_process(exe, int(wait) + 5)
        while time.monotonic() - start < wait:
            try:
                with open("/proc/%d/stat" % child.pid) as f:
                    state = f.read().rsplit(")", 1)[1].split()[0]
            except (IOError, OSError, IndexError):
                state = "?"
            if state == "T":
                return "[DRILL] frozen after %.1f ms" % ((time.monotonic() - start) * 1000.0)
            if state in ("Z", "X", "?"):
                return "[DRILL] the test process ended early; is /tmp mounted noexec?"
            time.sleep(0.001)
        return "[DRILL] NOT frozen within %d s. Check guard.auto_freeze and that umondb is running." % wait
    except OSError as exc:
        return "[DRILL] could not run: %s" % exc
    finally:
        if child is not None:
            child.kill()          # works on a stopped process too
            child.wait()
        shutil.rmtree(folder, ignore_errors=True)


def format_report(alerts):
    if not alerts:
        return "[GUARD] SAFE — no /tmp execution, (deleted), or hidden shell found."
    lines = [f"[GUARD] {len(alerts)} ANOMALIES DETECTED:"]
    for a in alerts:
        lines.append(f"  - [{a['level']}] {a['type']} | PID {a['pid']} ({a['comm']}) <- {a['parent']} | {a['exe'] or a['cmd']}")
    return "\n".join(lines)


if __name__ == "__main__":
    print(format_report(scan_intrusions()))


def listening_ports():
    ports = set()
    for path in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(path, encoding="utf-8") as f:
                next(f, None)
                for line in f:
                    parts = line.split()
                    if len(parts) >= 4 and parts[3] == "0A":
                        local = parts[1].split(":")[-1]
                        ports.add(int(local, 16))
        except OSError:
            pass
    return sorted(ports)
