"""System condition: load, memory, disk, OpenVZ beancounters, certificate age."""
import os
import time

from . import procfs
from .util import lazy

ssl = lazy("ssl")


def loadavg():
    try:
        with open("/proc/loadavg") as f:
            return [float(x) for x in f.read().split()[:3]]
    except (IOError, OSError, ValueError):
        return None


def meminfo():
    """MemAvailable is missing on kernels < 3.14: use MemFree+Buffers+Cached."""
    d = {}
    try:
        with open("/proc/meminfo") as f:
            for line in f:
                k, _, v = line.partition(":")
                parts = v.split()
                if parts:
                    d[k] = int(parts[0])
    except (IOError, OSError, ValueError):
        return None
    total = d.get("MemTotal")
    if total is None:
        return None
    avail = d.get("MemAvailable")
    if avail is None:
        avail = d.get("MemFree", 0) + d.get("Buffers", 0) + d.get("Cached", 0)
    swt = d.get("SwapTotal", 0)
    return {
        "totalMb": round(total / 1024.0),
        "availableMb": round(avail / 1024.0),
        "swapTotalMb": round(swt / 1024.0),
        "swapUsedMb": round((swt - d.get("SwapFree", 0)) / 1024.0),
    }


def disk_free(path):
    try:
        s = os.statvfs(path)
    except OSError:
        return None
    total = s.f_blocks * s.f_frsize
    free = s.f_bavail * s.f_frsize
    used_pct = round((total - s.f_bfree * s.f_frsize) * 100.0 / total) if total else None
    return {"path": path, "freeMb": round(free / 1048576.0), "usedPercent": used_pct,
            "totalMb": round(total / 1048576.0), "usedMb": round((total - s.f_bfree * s.f_frsize) / 1048576.0)}     # ZG-3f: Disk column in /umon status


def beancounters(bc_copy_path):
    """-> ({resource: {held,maxheld,barrier,limit,failcnt}}, source_ok).

    Read directly if permitted; otherwise from the copy written by the root hook.
    """
    text = None
    for p in ("/proc/user_beancounters", bc_copy_path):
        try:
            with open(p) as f:
                text = f.read()
            break
        except (IOError, OSError):
            continue
    if text is None:
        return {}, False
    out = {}
    for line in text.splitlines():
        t = line.split()
        if t and t[0].endswith(":"):
            t = t[1:]
        if len(t) == 6 and t[0] != "resource":
            try:
                out[t[0]] = dict(zip(("held", "maxheld", "barrier", "limit", "failcnt"),
                                     [int(x) for x in t[1:]]))
            except ValueError:
                pass
    return out, bool(out)


BC_UNITS = {"numfile": "count", "numproc": "count", "physpages": "pages", "kmemsize": "bytes"}


def cert_days_left(pem_path):
    """Days left on the first certificate in a PEM file (None if unreadable). Uses a private ssl API, wrapped in try."""
    if not pem_path:
        return None
    try:
        info = ssl._ssl._test_decode_cert(pem_path)
        return int((ssl.cert_time_to_seconds(info["notAfter"]) - time.time()) // 86400)
    except Exception:
        return None


def system_block(cfg, state, now_ms):
    """The `system` object for the snapshot. All members may be null."""
    bc, ok = beancounters(cfg["paths"]["bc_copy"])
    now_s = now_ms / 1000.0
    bc_out = {}
    if ok:
        state.bc_update(now_ms, bc, cfg["bc_resources"])
        for r in cfg["bc_resources"]:
            if r in bc:
                bc_out[r] = {"held": bc[r]["held"], "limit": bc[r]["limit"],
                             "failcntDelta24h": state.bc_delta(r, now_ms - 86400000),
                             "unit": BC_UNITS.get(r, "count")}
    notes = []
    for r, v in bc_out.items():
        if v["failcntDelta24h"]:
            notes.append("beancounter %s failcnt up %d in 24 hours" % (r, v["failcntDelta24h"]))
    return {
        "loadAvg": loadavg(),
        "cpuCount": os.cpu_count(),
        "uptimeSeconds": int(procfs.uptime_seconds()),
        "memory": meminfo(),
        "diskFree": disk_free(cfg["paths"]["disk_path"]),
        "oomKillsLast24h": None,   # filled by T3 only if detected from logs
        "timeSynced": None,        # cannot be checked on OpenVZ
        "beancounters": bc_out or None,
        "kernelNotes": notes[:5],
    }, ok


def clock_synced():
    """-> True/False per the kernel (read-only adjtimex, no root), None if it cannot be asked."""
    try:
        import ctypes                          # lazy: ~1 MB, only when the clock check is on
        buf = ctypes.create_string_buffer(512)  # empty struct timex: modes=0 = changes nothing
        state = ctypes.CDLL(None).adjtimex(buf)
    except (ImportError, OSError, AttributeError):
        return None
    return None if state < 0 else state != 5   # 5 = TIME_ERROR
