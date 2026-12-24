"""Builds the snapshot object per the schemaVersion 2 contract and writes it atomically."""
from . import SCHEMA_VERSION, VERSION, util
from .redact import one_line, redact, truncate_middle

MAX_BYTES = 200000


def derive_state(running, pstate, thr, now_ms):
    if running:
        return "hung" if pstate.get("port_fail_streak", 0) >= thr["hung_after_cycles"] else "running"
    unit = pstate.get("unit_state")
    if unit == "failed":
        return "failed"
    if unit == "inactive":
        return "stopped"
    ds = pstate.get("down_since")
    if ds is None:
        return "unknown"
    return "restarting" if now_ms - ds <= thr["restarting_grace_seconds"] * 1000 else "failed"


def process_entry(pcfg, pstate, live, restarts24h, thr, now_ms):
    """live = dict from the main loop or None if the process is not found."""
    running = live is not None
    e = {
        "name": pcfg["name"], "running": running,
        "pid": live["pid"] if running else None,
        "uptimeSeconds": int((now_ms - live["start_ms"]) / 1000) if running else None,
        "displayName": pcfg["display_name"], "unit": pcfg["unit"],
        "state": derive_state(running, pstate, thr, now_ms),
        "startedAt": live["start_ms"] if running else None,
        "restartCount24h": restarts24h, "restartCountTotal": pstate.get("restart_total", 0),
        "lastExit": pstate.get("last_exit"),
        "memoryRssMb": None, "memoryPeakMb": None, "cpuPercentAvg": None,
        "threads": None, "openFds": None, "children": None, "health": None,
    }
    if running:
        for k in ("memoryRssMb", "memoryPeakMb", "cpuPercentAvg", "threads", "openFds",
                  "children", "health"):
            e[k] = live.get(k)
    return e


def crash_entry(rec, index):
    """Applies size limits and redaction (second layer; the first is at collection time)."""
    c = dict(rec)
    c["message"] = one_line(redact(c.get("message") or ""), 200)
    full = index < 10
    c["traceback"] = truncate_middle(redact(c["traceback"]), 8192 if full else 2048) if c.get("traceback") else None
    c["logExcerpt"] = truncate_middle(redact(c["logExcerpt"]), 4096) if full and c.get("logExcerpt") else None
    if c.get("rootCauseHint"):
        c["rootCauseHint"] = one_line(redact(c["rootCauseHint"]), 600)
    return c


def compute_warnings(cfg, state, now_ms, procs, system, visible_total_recent, extra=None):
    """procs = list of process entries; system = system object. -> list of warnings."""
    t = cfg["thresholds"]
    out = []

    def add(level, code, msg, present, key=None):
        since = state.warn_since(key or code, present, now_ms)
        if present:
            out.append({"level": level, "code": code, "message": msg, "since": since})

    mem = (system or {}).get("memory") or {}
    av = mem.get("availableMb")
    add("critical" if av is not None and av < t["low_mem_mb"] / 2.0 else "warning", "LOW_MEMORY",
        "MemAvailable %s MB, swap used %s of %s MB" % (av, mem.get("swapUsedMb"), mem.get("swapTotalMb")),
        av is not None and av < t["low_mem_mb"])
    du = ((system or {}).get("diskFree") or {}).get("usedPercent")
    add("warning", "DISK_FULL", "disk used %s%%" % du, du is not None and du >= t["disk_used_percent"])
    bc = (system or {}).get("beancounters") or {}
    nf = bc.get("numfile")
    add("warning", "NUMFILE_HIGH", "numfile %s of %s" % (nf and nf["held"], nf and nf["limit"]),
        bool(nf and nf["limit"] and nf["held"] * 100.0 / nf["limit"] >= t["numfile_percent"]))
    rose = [r for r, v in bc.items() if v.get("failcntDelta24h")]
    add("warning", "NUMFILE_FAILCNT", "beancounter failcnt rising: %s" % ", ".join(sorted(rose)), bool(rose))
    for p in procs:
        n = p["name"]
        add("critical", "PROCESS_DOWN", "%s is not running (state %s)" % (n, p["state"]),
            not p["running"], "PROCESS_DOWN:" + n)
        add("critical", "PROCESS_HUNG", "%s is alive but its port does not respond" % n,
            p["state"] == "hung", "PROCESS_HUNG:" + n)
        add("warning", "RESTARTS_HIGH", "%s restarted %s times in 24 hours" % (n, p["restartCount24h"]),
            (p["restartCount24h"] or 0) >= t["restarts_24h"], "RESTARTS_HIGH:" + n)
        add("critical", "CRASH_LOOP", "%s crashed %d times in %d minutes" % (
            n, visible_total_recent.get(n, 0), t["crash_loop_window_seconds"] // 60),
            visible_total_recent.get(n, 0) >= t["crash_loop_count"], "CRASH_LOOP:" + n)
        h = state.proc(n)["fd_hist"]
        leak = len(h) >= 6 and all(h[i][1] <= h[i + 1][1] for i in range(len(h) - 1)) \
            and h[-1][1] - h[0][1] >= 100 and h[-1][1] >= h[0][1] * 1.5
        add("warning", "FD_LEAK", "%s: fd keeps rising (%d -> %d)" % (n, h[0][1], h[-1][1]) if h else "", leak,
            "FD_LEAK:" + n)
    out.extend(extra or [])
    return out


def build(cfg, state, ledger, now_ms, proc_entries, system, collector, recent_by_proc, extra=None):
    crashes, total = ledger.visible(now_ms, 50)
    warnings = compute_warnings(cfg, state, now_ms, proc_entries, system, recent_by_proc, extra)
    snap = {
        "schemaVersion": SCHEMA_VERSION, "checkedAt": now_ms,
        "processes": proc_entries,
        "crashes": [crash_entry(c, i) for i, c in enumerate(crashes)],
        "crashesTotal": total, "crashesTruncated": total > len(crashes),
        "system": system, "collector": collector, "warnings": warnings,
    }
    # keep total size in check: shrink old crashes first, then drop the oldest
    data = util.dumps_compact(snap)
    while len(data) > MAX_BYTES and snap["crashes"]:
        for c in snap["crashes"][5:]:
            c["traceback"] = truncate_middle(c["traceback"], 512) if c["traceback"] else None
            c["logExcerpt"] = None
        data = util.dumps_compact(snap)
        if len(data) > MAX_BYTES:
            snap["crashes"].pop()
            snap["crashesTruncated"] = True
            data = util.dumps_compact(snap)
    return snap, data


def collector_block(cfg, started_ms, cycle_ms, errors24h, degraded, sources_ok, self_mb):
    interval = cfg["slow_interval_seconds"] if degraded else cfg["interval_seconds"]
    return {
        "version": VERSION, "startedAt": started_ms, "intervalSeconds": interval,
        "lastCycleMs": cycle_ms, "healthy": errors24h < 50, "errorsLast24h": errors24h,
        "selfMemoryMb": self_mb, "staleAfterSeconds": 3 * interval + 30,
        "degraded": degraded, "sourcesOk": sources_ok,
    }


def write(path, data):
    util.atomic_write(path, data, 0o644, sync=False)
