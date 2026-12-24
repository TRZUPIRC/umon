"""RAM budget (T1): automatic lean profile, web idle limit, and RSS reading. Pure stdlib, no heavy imports."""
import json
import os

BUDGET_MB = 25.0                  # anggaran RSS daemon (G5)
LEAN_BELOW_KB = 1048576           # RAM < 1 GiB -> lean profile turns on automatically
WEB_IDLE_NORMAL_MIN = 60
WEB_IDLE_LEAN_MIN = 15
WEB_IDLE_MAX_MIN = 1440


def mem_total_kb(path="/proc/meminfo"):
    try:
        with open(path) as f:
            for ln in f:
                if ln.startswith("MemTotal:"):
                    return int(ln.split()[1])
    except (OSError, ValueError, IndexError):
        pass
    return None


def is_lean(cfg, meminfo="/proc/meminfo"):
    """profile: "lean" (force lean) | "normal" (force) | "auto" (default: lean if RAM < 1 GiB; unreadable RAM = normal)."""
    p = str((cfg or {}).get("profile") or "auto").strip().lower()
    if p == "lean":
        return True
    if p == "normal":
        return False
    kb = mem_total_kb(meminfo)
    return kb is not None and kb < LEAN_BELOW_KB


def web_idle_seconds(cfg, meminfo="/proc/meminfo"):
    """Seconds without a valid session before the web stops itself. 0 = never (web.idle_minutes = 0)."""
    v = ((cfg or {}).get("web") or {}).get("idle_minutes")
    if v is None or isinstance(v, bool):
        v = WEB_IDLE_LEAN_MIN if is_lean(cfg, meminfo) else WEB_IDLE_NORMAL_MIN
    try:
        v = int(v)
    except (TypeError, ValueError):
        v = WEB_IDLE_NORMAL_MIN
    return max(0, min(v, WEB_IDLE_MAX_MIN)) * 60


def apply_lean(cfg, meminfo="/proc/meminfo"):
    """Shrinks in-memory log buffers in the lean profile (blackbox/ledger evidence unchanged). -> True if lean."""
    if not is_lean(cfg, meminfo):
        return False
    lg = cfg.get("logs")
    if isinstance(lg, dict):
        lg["ring_lines"] = min(int(lg.get("ring_lines") or 200), 100)
        lg["max_read_bytes"] = min(int(lg.get("max_read_bytes") or 262144), 131072)
    return True


def rss_mb(pid="self"):
    try:
        with open("/proc/%s/status" % pid) as f:
            for ln in f:
                if ln.startswith("VmRSS:"):
                    return round(int(ln.split()[1]) / 1024.0, 1)
    except (OSError, ValueError, IndexError):
        pass
    return None


def read_cfg_best_effort(path=None):
    """Reads raw config.json; {} if unreadable (e.g. non-root web and config 0750 root:umon)."""
    for p in (path, os.environ.get("UMON_CONFIG")):
        if p:
            try:
                with open(p, encoding="utf-8") as f:
                    return json.load(f)
            except (OSError, ValueError):
                return {}
    try:
        from umon_env import UMON_HOME
        with open(os.path.join(str(UMON_HOME), "config", "config.json"), encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError, ImportError):
        return {}


def daemon_rss(proc="/proc"):
    """-> (pid, rss_mb) of the running umon collector, or None."""
    try:
        names = os.listdir(proc)
    except OSError:
        return None
    for n in names:
        if not n.isdigit() or int(n) == os.getpid():
            continue
        try:
            with open("%s/%s/cmdline" % (proc, n), "rb") as f:
                cl = f.read(512)
        except OSError:
            continue
        if b"umon.collector" in cl and b"python" in cl.split(b"\0")[0]:
            mb = rss_mb(n) if proc == "/proc" else None
            if mb is not None:
                return int(n), mb
    return None
