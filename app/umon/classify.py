"""Mapping of process exit signals -> crash type (kind), severity, message, and probable cause.

Probable-cause messages are deliberately honest about uncertainty: no cause is claimed without supporting evidence.
"""
import re
import signal as _sig

from . import cgroup as _cgm

CLD_EXITED, CLD_KILLED, CLD_DUMPED = 1, 2, 3
CLEAN_SIGNALS = ("SIGTERM", "SIGINT", "SIGHUP", "SIGQUIT")


def signame(n):
    try:
        return _sig.Signals(int(n)).name
    except (ValueError, AttributeError, TypeError):
        return "SIG%s" % n


def _mem_note(mem_mb, low_mem_mb):
    if mem_mb is not None and mem_mb < low_mem_mb:
        return " MemAvailable was only %d MB at the time of the event." % mem_mb
    return ""


def classify_exit(name, code, status, result=None, run_seconds=None, bc_rose=None,
                  mem_mb=None, oom=False, low_mem_mb=80, cg=None):
    """-> dict(kind, severity, signal, exitCode, message, hint).

    code/status = systemd ExecMainCode/ExecMainStatus (1=exited by itself, 2=killed by a signal, 3=signal+core).
    cg = result of cgroup_verdict() (cgroup v2 evidence) or None. A systemd 'oom-kill' Result (it reads the
    unit cgroup oom_kill counter itself) is treated as OOM evidence.
    """
    r = {"kind": "unknown", "severity": "error", "signal": None, "exitCode": None,
         "message": "%s stopped (cause unknown)" % name, "hint": None}
    if code in (CLD_KILLED, CLD_DUMPED) and status is not None:
        sig = signame(status)
        r["signal"] = sig
        if sig == "SIGSEGV":
            r.update(kind="segfault", severity="critical", message="%s exited: SIGSEGV (segfault)" % name,
                     hint="Memory crash in native code; the exact cause needs a Python dump or core dump.")
        elif sig == "SIGABRT":
            r.update(kind="abort", severity="critical", message="%s exited: SIGABRT" % name,
                     hint="The process stopped itself (abort), usually a corrupted heap or an assert in native code; "
                          "the triggering module cannot be determined yet.")
        elif sig == "SIGKILL":
            if oom:
                r.update(kind="oom_killed", severity="critical",
                         message="%s killed by SIGKILL; OOM recorded in the system log" % name,
                         hint="An OOM kill was recorded in the system log around the event." + _mem_note(mem_mb, low_mem_mb))
            elif (result or "").strip() == "oom-kill":
                r.update(kind="oom_killed", severity="critical",
                         message="%s killed by SIGKILL; systemd recorded the result 'oom-kill'" % name,
                         hint="systemd (reading the unit cgroup oom_kill counter) marked the unit as OOM-killed."
                              + _mem_note(mem_mb, low_mem_mb))
            elif cg and cg.get("oom"):
                where = "unit" if cg.get("scope") == "unit" else "parent cgroup"
                r.update(kind="oom_killed", severity="critical",
                         message="%s killed by SIGKILL; kernel OOM killer seen in the %s" % (name, where),
                         hint="cgroup v2 evidence (kernel counters, not log lines) points to OOM."
                              + _mem_note(mem_mb, low_mem_mb))
            elif bc_rose:
                res = ", ".join(sorted(bc_rose))
                r.update(kind="resource_limit", severity="critical",
                         message="%s killed by SIGKILL; container limit exceeded (failcnt rose: %s)" % (name, res),
                         hint=("An OpenVZ limit was probably reached (%s)." % res) + _mem_note(mem_mb, low_mem_mb))
            else:
                r.update(kind="killed_signal", severity="error",
                         message="%s killed by SIGKILL" % name,
                         hint="SIGKILL without OOM evidence or a failcnt increase: could be a manual kill, OOM on the host, "
                              "or another killer; cannot be determined." + _mem_note(mem_mb, low_mem_mb))
        elif sig in CLEAN_SIGNALS:
            r.update(kind="external_restart", severity="warning",
                     message="%s stopped cleanly (%s)" % (name, sig),
                     hint="Stopped from outside (systemctl, a watchdog script, or kill); not a crash.")
        else:
            r.update(kind="killed_signal", severity="critical" if sig in ("SIGBUS", "SIGILL", "SIGFPE") else "error",
                     message="%s stopped by signal %s" % (name, sig),
                     hint="Stopped by signal %s; the sender is unknown." % sig)
        return r
    if code == CLD_EXITED and status is not None:
        r["exitCode"] = int(status)
        if int(status) == 0:
            r.update(kind="external_restart", severity="warning",
                     message="%s stopped with code 0 (clean restart/stop)" % name,
                     hint="Normal exit; usually systemctl restart/stop or a watchdog script.")
        elif run_seconds is not None and run_seconds < 10:
            r.update(kind="start_failed", severity="critical",
                     message="%s failed to start (exit code %d after %d s)" % (name, int(status), run_seconds),
                     hint="The process exited right at start; check the configuration, port, or certificate file.")
        else:
            r.update(kind="exit_nonzero", severity="error",
                     message="%s exited with code %d" % (name, int(status)),
                     hint="The process exited by itself with an error code; see logExcerpt if present.")
        return r
    res = (result or "").strip()
    if res == "oom-kill":
        r.update(kind="oom_killed", severity="critical", message="%s killed for OOM (systemd: oom-kill)" % name,
                 hint="systemd marked the unit as OOM-killed (cgroup oom_kill counter)." + _mem_note(mem_mb, low_mem_mb))
    elif res == "watchdog":
        r.update(kind="hang_watchdog", severity="error", message="%s killed by the systemd watchdog" % name,
                 hint="systemd considered the process unresponsive.")
    elif res in ("start-limit", "resources", "timeout", "exit-code"):
        r.update(kind="start_failed", severity="critical",
                 message="%s failed to start (systemd: %s)" % (name, res),
                 hint="systemd failed to run the unit; see the unit journal for details.")
    return r


# ---- evidence from log / journal text -------------------------------------------
_TEXT_RULES = [   # order = priority
    ("oom_killed", re.compile(r"(?i)out of memory|oom-killer|oom_kill|killed process \d+|"
                              r"killed by the oom killer|result 'oom-kill'|killed \S+ due to memory pressure")),
    ("segfault", re.compile(r"(?i)segfault at|general protection")),
    ("abort", re.compile(r"(?i)double free|free\(\): |malloc\(\): |malloc_consolidate|corrupted|"
                         r"invalid pointer|munmap_chunk|realloc\(\): |stack smashing")),
    ("config_error", re.compile(r"(?i)address already in use|couldn't (?:bind|listen)|could not (?:read|parse|open)|"
                                r"unable to (?:read|open|parse)|error (?:reading|parsing) .*(?:\.conf|\.pem)|"
                                r"invalid (?:config|configuration)")),
]
OOM_RX = _TEXT_RULES[0][1]
INTERESTING_RX = re.compile(r"(?i)segfault|out of memory|oom|killed process|dumped core|core dumped|"
                            r"double free|corrupted|malloc\(\)|free\(\)|abort|general protection|"
                            r"Main process exited|Failed to start|start request repeated")


_SD_EXIT_RX = re.compile(r"(?i)code=(exited|killed|dumped),\s*status=(\d+)")
_SD_CODE = {"exited": CLD_EXITED, "killed": CLD_KILLED, "dumped": CLD_DUMPED}


def parse_systemd_exit(rows, t_ms=None):
    """rows = [(ts_ms|None, text)]. Find systemd journal 'code=killed, status=9/KILL' lines.

    -> (code, status, exit_line_count) for the line closest to t_ms (without timestamps: the last one), or None.
    """
    best, n = None, 0
    for ts, ln in rows:
        m = _SD_EXIT_RX.search(ln or "")
        if not m:
            continue
        status = int(m.group(2))
        if status > 255:
            continue
        n += 1
        d = abs(ts - t_ms) if ts is not None and t_ms is not None else 10 ** 12
        if best is None or d <= best[0]:
            best = (d, _SD_CODE[m.group(1).lower()], status)
    return (best[1], best[2], n) if best else None


def text_hints(lines):
    """lines = list of strings. -> (kind|None, hint_sentence|None, trigger_line|None). Picks the highest priority."""
    for kind, rx in _TEXT_RULES:
        for ln in lines:
            if rx.search(ln):
                snippet = " ".join(ln.split())[:160]
                if kind == "abort":
                    return kind, "glibc message in the log: %s" % snippet, ln
                if kind == "segfault":
                    return kind, "The kernel/system log recorded a segfault: %s" % snippet, ln
                if kind == "oom_killed":
                    return kind, "The system log recorded OOM: %s" % snippet, ln
                return kind, "The log points to a configuration/port problem: %s" % snippet, ln
    return None, None, None


# ---- cgroup v2 evidence (see cgroup.py) ----------------------------------------
def _win(sec):
    sec = int(sec or 0)
    return "%d min" % max(1, sec // 60) if sec >= 90 else "%d s" % sec


def cgroup_verdict(ev):
    """Interpret cgroup evidence (cgroup.Tracker.evidence) -> dict:
    oom (bool: may raise kind to oom_killed), level ('strong'|'medium'|'weak'|None), scope ('unit'|'parent'|None),
    lines (sentences about OOM, including NEGATIVE evidence), notes (pids/CPU/memory pressure), neg (not a kernel OOM).

    strong: the oom_kill counter of the unit itself rose, or the parent recorded an OOM kill while the unit was at its memory.max.
    medium: the parent recorded an OOM kill in a matching time window but the victim may be another unit under that parent.
    No claim goes beyond the counter figures; the sentences include the figures so they can be checked.
    """
    v = {"oom": False, "level": None, "scope": None, "lines": [], "notes": [], "neg": False}
    if not ev or ev.get("stale"):
        return v
    L, N = v["lines"], v["notes"]
    mmax, pct = ev.get("mem_max"), ev.get("mem_pct")
    d_kill = ev.get("d_oom_kill") or 0
    near = (ev.get("anc") or [None])[0]
    a_kill = near.get("d_oom_kill") if near else None
    a_ok = near is not None and a_kill is not None and ev.get("anc_win_s", 0) <= _cgm.ANC_WINDOW_S
    full = mmax and pct is not None
    lim = _cgm.fmt_bytes(mmax) if mmax else None
    if d_kill > 0:
        v.update(level="strong", scope="unit")
        L.append("The unit's memory.events recorded %d OOM kill(s) since the unit started (the kernel killed a process in %s)."
                 % (d_kill, ev.get("path")))
    elif a_ok and a_kill > 0:
        if full and pct >= _cgm.SOME_LIMIT_PCT:
            v.update(level="strong", scope="unit")
            L.append("Unit usage %.0f%% of memory.max %s and %s memory.events recorded +%d OOM kill(s) within %s: "
                     "OOM due to the unit limit." % (pct, lim, near["path"], a_kill, _win(ev["anc_win_s"])))
        else:
            v.update(level="medium", scope="parent")
            L.append("%s memory.events recorded +%d OOM kill(s) in the last %s; the victim may be this unit or another unit "
                     "below it (%s)." % (near["path"], a_kill, _win(ev["anc_win_s"]),
                                            "usage %.0f%% of memory.max %s" % (pct, lim) if full
                                            else "unit without memory.max"))
    elif a_ok and a_kill == 0:
        v["neg"] = True
        L.append("The oom_kill counter of %s has not risen since the last unit sample (%s): a kernel OOM kill is unlikely "
                 "(could be a manual kill, systemd-oomd, or another supervisor)." % (near["path"], _win(ev["anc_win_s"])))
    if v["level"] is None:
        if full and pct >= _cgm.NEAR_LIMIT_PCT and (ev.get("d_max") or 0) > 0:
            v["level"] = "weak"
            L.append("The unit is at its limit: %.0f%% of memory.max %s, max events +%d within %s." % (
                pct, lim, ev["d_max"], _win(ev.get("win_s"))))
        elif (ev.get("d_high") or 0) > 0:
            v["level"] = "weak"
            L.append("memory.high exceeded %d times within %s (memory reclaim/throttling)." % (ev["d_high"], _win(ev.get("win_s"))))
    v["oom"] = v["level"] in ("strong", "medium")
    pmax, pcur = ev.get("pids_max"), ev.get("pids_cur")
    if pmax and ((pcur is not None and pcur * 100.0 / pmax >= _cgm.PIDS_NEAR_PCT) or (ev.get("d_pids_max") or 0) > 0):
        N.append("pids.max=%d reached (pids.current=%s, fork failures +%d): fork/pthread_create may fail "
                 "(e.g. std::system_error -> SIGABRT)." % (pmax, pcur, ev.get("d_pids_max") or 0))
    if ev.get("cpu_quota_pct") and (ev.get("throttle_pct") or 0) >= _cgm.THROTTLE_PCT:
        N.append("CPUQuota %.0f%% is holding the unit back: %.0f%% of periods throttled within %s." % (
            ev["cpu_quota_pct"], ev["throttle_pct"], _win(ev.get("win_s"))))
    s10, f10 = ev.get("psi_some10"), ev.get("psi_full10")
    if (s10 is not None and s10 >= _cgm.PSI_SOME_PCT) or (f10 is not None and f10 >= _cgm.PSI_FULL_PCT):
        N.append("The unit's memory.pressure was high at the last sample (some avg10 %.0f%%, full %.0f%%)." % (s10 or 0, f10 or 0))
    return v
