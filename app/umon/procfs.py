"""Reads /proc directly (no subprocess). Designed for old kernels (OpenVZ 2.6.32)."""
import os

CLK_TCK = os.sysconf("SC_CLK_TCK")


def uptime_seconds():
    with open("/proc/uptime") as f:
        return float(f.read().split()[0])


def scan():
    """One scan of /proc/*/stat -> {pid: info}. Cheap (~100 processes)."""
    out = {}
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        try:
            with open("/proc/%s/stat" % name) as f:
                raw = f.read()
        except (IOError, OSError):
            continue  # process vanished first
        i, j = raw.rfind(")"), raw.find("(")
        if i < 0 or j < 0:
            continue
        f_ = raw[i + 2:].split()
        if len(f_) < 20:
            continue
        out[int(name)] = {
            "comm": raw[j + 1:i],
            "state": f_[0],
            "ppid": int(f_[1]),
            "ticks": int(f_[11]) + int(f_[12]),   # utime + stime
            "cticks": int(f_[13]) + int(f_[14]),  # cutime + cstime: CPU of dead children already waited on by the parent
            "threads": int(f_[17]),
            "starttime": int(f_[19]),             # ticks since container boot
        }
    return out


def stat_one(pid):
    """{comm, ppid} of one process, or None."""
    try:
        with open("/proc/%d/stat" % pid) as f:
            raw = f.read()
        i, j = raw.rfind(")"), raw.find("(")
        return {"comm": raw[j + 1:i], "ppid": int(raw[i + 2:].split()[1])}
    except (IOError, OSError, ValueError, IndexError):
        return None


def cmdline(pid):
    try:
        with open("/proc/%d/cmdline" % pid, "rb") as f:
            return " ".join(f.read().decode("utf-8", "replace").split("\0")).strip()
    except (IOError, OSError):
        return None


def find_process(procs, pcfg, exclude_pid=None):
    """Finds the main process per config. Returns a pid or None.

    Forked children (same comm, same cmdline, ppid = a parent that also matches) are dropped.
    """
    hits = {}
    for pid, info in procs.items():
        if pid == exclude_pid or (pcfg.get("comm") and info["comm"] != pcfg["comm"]):
            continue
        cl = cmdline(pid)
        if not cl:
            continue
        if pcfg["match_exact"] and cl not in pcfg["match_exact"]:
            continue
        if any(s not in cl for s in pcfg["match_contains"]):
            continue
        if any(s in cl for s in pcfg["exclude_contains"]):
            continue
        hits[pid] = info
    roots = [p for p, i in hits.items() if i["ppid"] not in hits]
    if not roots:
        return None
    return sorted(roots, key=lambda p: (hits[p]["starttime"], p))[0]


def start_ms(starttime_ticks, now_ms):
    """Process start time (epoch ms), computed from /proc/uptime to stay consistent on OpenVZ."""
    age = uptime_seconds() - float(starttime_ticks) / CLK_TCK
    return int(now_ms - max(age, 0.0) * 1000)


def status_mb(pid):
    """(VmRSS, VmHWM) in MB or (None, None)."""
    rss = hwm = None
    try:
        with open("/proc/%d/status" % pid) as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    rss = int(line.split()[1]) / 1024.0
                elif line.startswith("VmHWM:"):
                    hwm = int(line.split()[1]) / 1024.0
    except (IOError, OSError, ValueError):
        pass
    return rss, hwm


def count_fds(pid):
    try:
        return len(os.listdir("/proc/%d/fd" % pid))
    except OSError:
        return None


def children_count(procs, pid):
    return sum(1 for i in procs.values() if i["ppid"] == pid)


def cpu_percent(prev, ticks, now_s):
    """prev = previous sample (ticks, time) or None. Returns a percentage or None."""
    if not prev:
        return None
    dt = now_s - prev[1]
    if dt <= 0:
        return None
    return max(0.0, round((ticks - prev[0]) / float(CLK_TCK) / dt * 100.0, 1))


_STAT_FIELDS = ("user", "nice", "system", "idle", "iowait", "irq", "softirq", "steal")


def cpu_times():
    """Aggregate 'cpu' line of /proc/stat -> {user,nice,system,idle,iowait,irq,softirq,steal} (ticks) or None.
    This is the WHOLE container's CPU as the kernel sees it (including kernel work and dead processes) = same source as top."""
    try:
        with open("/proc/stat") as f:
            p = f.readline().split()
    except (IOError, OSError):
        return None
    if not p or p[0] != "cpu":
        return None
    try:
        vals = [int(x) for x in p[1:9]]
    except ValueError:
        return None
    vals += [0] * (len(_STAT_FIELDS) - len(vals))
    return dict(zip(_STAT_FIELDS, vals))


def cpu_split(a, b):
    """Two cpu_times() results -> percent of time per type + 'busy' (= 100 - idle - iowait), or None if invalid."""
    if not a or not b:
        return None
    d = dict((k, b[k] - a[k]) for k in _STAT_FIELDS)
    tot = sum(d.values())
    if tot <= 0 or any(v < 0 for v in d.values()):
        return None
    out = dict((k, d[k] * 100.0 / tot) for k in _STAT_FIELDS)
    out["busy"] = max(0.0, 100.0 - out["idle"] - out["iowait"])
    return out


def last_pid():
    """Last PID handed out by the kernel (5th field of /proc/loadavg) or None. The difference = number of new processes (forks)."""
    try:
        with open("/proc/loadavg") as f:
            return int(f.read().split()[4])
    except (IOError, OSError, ValueError, IndexError):
        return None


def fork_rate(a, b, dt):
    """New processes per second from two last_pid(); None if it cannot be determined (number wrapped / data missing)."""
    if a is None or b is None or dt <= 0 or b < a:
        return None
    return (b - a) / float(dt)


def self_rss_mb():
    rss, _ = status_mb(os.getpid())
    return round(rss, 1) if rss is not None else None
