"""Autonomous Self-Healing Engine v1.5.0 — 3-Zona (Whitelist, Blacklist, SIGSTOP Suspend)."""
import os
import signal
import subprocess
import time
from . import guard, procfs

_COOLDOWN = {}
_HOT_STREAK = {}
_SUSPENDED = {}
COOLDOWN_SEC = 300

DEFAULT_WHITELIST = {
    "systemd", "sshd", "init", "kthreadd", "journald", "systemd-journald",
    "dbus-daemon", "umondb", "umontg", "mysqld", "mariadbd", "postgres",
    "mongod", "redis-server", "unrealircd", "ergo", "nginx", "caddy", "apt", "apt-get", "dpkg", "yum", "dnf", "rpm", "tar", "gzip", "zstd", "ffmpeg", "git", "certbot", "cloudflared", "python3",
}
DEFAULT_BLACKLIST = {
    "xmrig", "minerd", "kinsing", "kdevtmpfsi", "cpuminer", "ethminer", "nbminer",
}


def _can_act(key):
    now = time.time()
    if now - _COOLDOWN.get(key, 0) < COOLDOWN_SEC:
        return False
    _COOLDOWN[key] = now
    return True


def _restart_unit(unit):
    if not unit:
        return False
    cmd = ["systemctl", "restart", unit] if os.geteuid() == 0 else ["systemctl", "--user", "restart", unit]
    return subprocess.run(cmd, capture_output=True).returncode == 0


def _mem_used_pct():
    try:
        info = {}
        with open("/proc/meminfo", "r", encoding="utf-8") as f:
            for line in f:
                k, v = line.split(":", 1)
                info[k] = int(v.strip().split()[0])
        tot = info.get("MemTotal", 0)
        from .util import mem_avail
        avail = mem_avail(info)
        return ((tot - avail) / tot * 100.0) if tot else 0.0
    except OSError:
        return 0.0


def run_self_heal(cfg, sender=None, webhook_url="", node=""):
    hcfg = cfg.get("auto_heal") or {}
    if not hcfg.get("enabled", True):
        return []

    whitelist = set(DEFAULT_WHITELIST) | set(hcfg.get("whitelist", []))
    for p in cfg.get("processes", []):
        if p.get("comm"):
            whitelist.add(p["comm"])
    blacklist = set(DEFAULT_BLACKLIST) | set(hcfg.get("blacklist", []))

    actions = []
    node_tag = f"[{node or os.uname().nodename}]"

    # 1. Auto-restart registered services if their port is dead
    for p in cfg.get("processes", []):
        port, unit = p.get("port"), p.get("unit")
        name = p.get("name", unit or "service")
        if port and unit and guard.check_local_ports([port]):
            if _can_act(f"port:{unit}") and _restart_unit(unit):
                actions.append(f"RESTART {name} (port {port} dead)")

    # 2. Evaluate processes: Blacklist (Kill), Whitelist (Renice), Others (SIGSTOP Suspend)
    max_cpu = float(hcfg.get("hang_cpu_pct", 92.0))
    mem_pct = _mem_used_pct()
    procs = procfs.scan()
    seen_hot = set()

    for pid, info in procs.items():
        comm = info.get("comm", "")
        if pid <= 2 or comm.startswith("["):
            continue

        # A. Blacklist -> Langsung SIGKILL
        if comm.lower() in blacklist:
            try:
                os.kill(pid, signal.SIGKILL)
                actions.append(f"BLACKLIST KILL {comm} (PID {pid})")
            except OSError:
                pass
            continue

        cpu = float(info.get("cpu_pct", 0.0))
        rss_mb = float(info.get("rss_kb", 0)) / 1024.0
        state = info.get("state", "")

        # Skip already frozen ones (state T)
        if state == "T":
            continue

        # B. Whitelist -> if CPU is extreme, lower priority (renice +10) without killing
        if comm in whitelist:
            if cpu >= max_cpu and _can_act(f"renice:{pid}"):
                subprocess.run(["renice", "+10", "-p", str(pid)], capture_output=True)
                actions.append(f"WHITELIST RENICE +10 {comm} (PID {pid}, CPU {cpu:.0f}%)")
            continue

        # C. Non-whitelisted resource hog -> SIGSTOP (temporary suspend so the admin can check)
        hot = cpu >= max_cpu or (mem_pct >= 90.0 and rss_mb >= 512.0)
        if hot:
            seen_hot.add(pid)
            _HOT_STREAK[pid] = _HOT_STREAK.get(pid, 0) + 1
            if _HOT_STREAK[pid] >= 3 and _can_act(f"suspend:{pid}"):
                try:
                    os.kill(pid, signal.SIGSTOP)
                    _SUSPENDED[pid] = {"comm": comm, "cpu": cpu, "rss_mb": round(rss_mb, 1), "ts": int(time.time())}
                    actions.append(f"SUSPEND (SIGSTOP) {comm} (PID {pid}, CPU {cpu:.0f}%, RAM {rss_mb:.0f}MB) -> type: umon resume {pid} or umon kill {pid}")
                except OSError:
                    pass
                _HOT_STREAK.pop(pid, None)

    for old_pid in list(_HOT_STREAK):
        if old_pid not in seen_hot:
            _HOT_STREAK.pop(old_pid, None)

    for act in actions:
        msg = f"🛠️ [UMON v1.4 AUTO-HEAL] {node_tag}\n{act}"
        guard._send_webhook(webhook_url, {"node": node_tag, "type": "AUTO_HEAL", "action": act})
        if sender:
            try:
                sender.put(msg)
            except Exception:
                pass
    return actions
