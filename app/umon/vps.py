import sys as _s; from pathlib import Path as _P; _s.path.insert(0, str(_P(__file__).resolve().parents[2])); from umon_env import UMON_HOME
"""Whole-VPS view: all processes (including root) grouped by account -> service (systemd cgroup), with REAL CPU.

Unlike `ps pcpu` (the average over the process lifetime, so a newly runaway process looks small): CPU here is computed from
the tick DELTA of /proc/<pid>/stat between two scans. Direct /proc only (no subprocess/ps), so it keeps working even when fork
fails because of the numproc limit. Python 3.6, standard library.

Used by:
  - umon-ctl (root)   : /umon procs, /umon vps, /umon kill  (take(), kill_many())
  - umon-col (run_user): Tracker (24-hour peak, hot samples, VPS_HOT warning) and the daily report (daily_text())
  - SSH               : umon status
"""
import os
import pwd
import re
import signal
import socket
import subprocess
import sys
import time

from . import procfs, redact, sysinfo, util
from .i18n import phrase, tr, why as why_text

CLK = procfs.CLK_TCK
DAY_MS = 86400000
# OpenVZ built-in units that normally "fail" in a container (from cek_vps.py)
IGNORED_UNITS = ("vzquota.service", "iptables.service", "systemd-sysctl.service", "systemd-tmpfiles-setup.service",
                 "systemd-vconsole-setup.service", "xinetd.service")
# Protected from /umon kill (always; the config can only add to it)
PROTECT_PREFIX = ("/usr/lib/systemd/", "/lib/systemd/", "/sbin/init", "/usr/sbin/init", "/usr/sbin/sshd -D", "/usr/bin/sshd -D")
PROTECT_CONTAINS = ("umon.collector", "umon.ctl")
_SVC_RX = re.compile(r"/system\.slice/([^/\s]+\.service)")
_CTRL_RX = re.compile(r"[\x00-\x1f\x7f]")
_uid_cache = {}


# ====================================================================================================== scan /proc
def user_name(uid):
    if uid not in _uid_cache:
        try:
            _uid_cache[uid] = pwd.getpwuid(uid).pw_name
        except KeyError:
            _uid_cache[uid] = str(uid)
    return _uid_cache[uid]


def service_of(pid):
    """systemd service name from the cgroup (same as cek_vps.py); user-session / standalone if not a service."""
    try:
        with open("/proc/%d/cgroup" % pid) as f:
            txt = f.read()
    except (IOError, OSError):
        return "standalone"
    m = _SVC_RX.search(txt)
    if m:
        return m.group(1)
    return "user-session" if "/user.slice/" in txt else "standalone"


def _status(pid):
    uid = rss = None
    try:
        with open("/proc/%d/status" % pid) as f:
            for line in f:
                if line.startswith("Uid:"):
                    uid = int(line.split()[1])
                elif line.startswith("VmRSS:"):
                    rss = int(line.split()[1])
    except (IOError, OSError, ValueError, IndexError):
        return None
    return (uid if uid is not None else -1), (rss or 0)


def _uptime():
    try:
        return procfs.uptime_seconds()
    except (IOError, OSError, ValueError):
        return 0.0


def enrich(pid, info):
    """Complete one procfs.scan() entry with owner, RSS, command line, service. None if the process has already gone."""
    st = _status(pid)
    if st is None:
        return None
    uid, rss_kb = st
    args = procfs.cmdline(pid)
    kernel = not args
    return {"pid": pid, "ppid": info["ppid"], "state": info["state"], "comm": info["comm"], "uid": uid,
            "user": user_name(uid), "rssMb": round(rss_kb / 1024.0, 1), "kernel": kernel,
            "args": args or "[%s]" % info["comm"], "svc": "kernel" if kernel else service_of(pid),
            "starttime": info["starttime"], "threads": info["threads"]}


def cpu_between(a, b, dt):
    """{pid: %CPU (100 = one full core)} from two procfs.scan() results taken dt seconds apart."""
    out = {}
    if dt <= 0:
        return out
    for pid, info in b.items():
        prev = a.get(pid)
        if prev is None or prev["starttime"] != info["starttime"]:
            used = info["ticks"]                      # process born within the window: all of its ticks were used in this window
        else:
            used = info["ticks"] - prev["ticks"]
        out[pid] = max(0.0, used / float(CLK) / dt * 100.0)
    return out


def child_between(a, b, dt):
    """{pid: %CPU (100 = one core) used by the CHILDREN of that parent that died in this window} from two procfs.scan() results.
    Short processes (curl, small python, shell) are never seen by a scan, but their ticks go into the parent's cutime/cstime.
    Slightly overstates reality if a child was already alive before the window began (its whole life is counted in the window it died)."""
    out = {}
    if dt <= 0:
        return out
    for pid, info in b.items():
        prev = a.get(pid)
        cur = info.get("cticks", 0)
        used = cur if (prev is None or prev["starttime"] != info["starttime"]) else cur - prev.get("cticks", 0)
        if used > 0:
            out[pid] = used / float(CLK) / dt * 100.0
    return out


def spawners(a, b, top=3, min_n=3):
    """Parents that spawned the most new processes between two scans -> [{n, ppid, label}].
    Only those still alive at the second scan are visible; those born and dead in between only count through fork_rate."""
    born = {}
    for pid, info in b.items():
        p0 = a.get(pid)
        if p0 is None or p0["starttime"] != info["starttime"]:
            born[info["ppid"]] = born.get(info["ppid"], 0) + 1
    out = []
    for ppid, n in sorted(born.items(), key=lambda kv: -kv[1])[:top]:
        if n < min_n:
            continue
        e = enrich(ppid, b[ppid]) if ppid in b else None
        label = ("%s/%s %s" % (e["user"], re.sub(r"\.service$", "", e["svc"])[:24], _cmd(e, 40))) if e else "pid %d (gone)" % ppid
        out.append({"n": n, "ppid": ppid, "label": label})
    return out


def build(scan, cpu, kid=None):
    up = _uptime()
    procs = []
    for pid, info in scan.items():
        p = enrich(pid, info)
        if p is None:
            continue
        p["cpu"] = round(cpu.get(pid, 0.0), 1)
        p["ccpu"] = round((kid or {}).get(pid, 0.0), 1)     # CPU of dead children spawned by this process
        p["age"] = max(0.0, up - info["starttime"] / float(CLK))
        procs.append(p)
    return procs


def group(procs):
    users = {}
    for p in procs:
        u = users.setdefault(p["user"], {"user": p["user"], "cpu": 0.0, "ccpu": 0.0, "rss": 0.0, "n": 0, "svcs": {}})
        s = u["svcs"].setdefault(p["svc"], {"user": p["user"], "svc": p["svc"], "cpu": 0.0, "ccpu": 0.0, "rss": 0.0, "n": 0, "procs": []})
        for x in (u, s):
            x["cpu"] += p["cpu"]
            x["ccpu"] += p.get("ccpu", 0.0)
            x["rss"] += p["rssMb"]
            x["n"] += 1
        s["procs"].append(p)
    return users


def _cmd(p, n=48):
    return redact.one_line(_CTRL_RX.sub(" ", redact.redact(p["args"])), n)


def top_group(S, by):
    """Largest group (account/service) by 'cpu' or 'ram' -> compact dict or None."""
    key, pk = ("cpu", "cpu") if by == "cpu" else ("rss", "rssMb")
    wt = (lambda x: x["cpu"] + x.get("ccpu", 0.0)) if by == "cpu" else (lambda x: x[key])     # group CPU = own + dead children
    gs = [g for g in S["groups"] if wt(g) > 0]
    if not gs:
        return None
    g = max(gs, key=lambda x: (wt(x), x["n"]))
    top = max(g["procs"], key=lambda p: p[pk])
    if by == "cpu":
        share = g["cpu"] * 100.0 / S["cpuTotal"] if S["cpuTotal"] else 0.0
    else:
        share = g["rss"] * 100.0 / S["ramTotalMb"] if S["ramTotalMb"] else 0.0
    return {"g": "%s/%s" % (g["user"], g["svc"]), "cpu": round(g["cpu"], 1), "rss": round(g["rss"], 1), "n": g["n"],
            "pid": top["pid"], "cmd": _cmd(top, 60), "share": round(share, 1), "by": by}


def culprit(S, floor=50.0):
    """Suspect: the largest group on the most pressed resource. None if both are below `floor` percent."""
    if max(S["cpuPct"], S["ramPct"]) < floor:
        return None
    return top_group(S, "cpu" if S["cpuPct"] >= S["ramPct"] else "ram")


def summarize(procs, memory, load, v=None, cpu_stat=None, fork=None, spawn=None):
    """cpu_stat (from procfs.cpu_split) = the actual CPU of the whole VPS according to the kernel; if present, IT becomes S['cpuPct'].
    The sum of live process CPU (cpuProcPct) is always smaller: it omits dead short processes, kernel work, network."""
    v = v or {}
    ncpu = os.cpu_count() or 1
    cap = float(v.get("cpu_cap_percent") or ncpu * 100)
    cpu_total = sum(p["cpu"] for p in procs)
    cpu_kid = sum(p.get("ccpu", 0.0) for p in procs)
    users = group(procs)
    mem = memory or {}
    total = mem.get("totalMb") or 0
    avail = mem.get("availableMb")
    used = (total - avail) if (total and avail is not None) else 0
    cpu_proc_pct = cpu_total * 100.0 / cap if cap else 0.0
    cpu_kid_pct = cpu_kid * 100.0 / cap if cap else 0.0
    cpu_pct = cpu_stat["busy"] if cpu_stat else cpu_proc_pct
    S = {"procs": procs, "users": sorted(users.values(), key=lambda u: (-u["cpu"], -u["rss"])),
         "groups": [s for u in users.values() for s in u["svcs"].values()],
         "cpuTotal": cpu_total, "cpuCap": cap, "cpuPct": cpu_pct,
         "cpuProcPct": cpu_proc_pct, "cpuStat": cpu_stat, "cpuKidPct": cpu_kid_pct,
         "cpuHidden": max(0.0, cpu_pct - cpu_proc_pct - cpu_kid_pct) if cpu_stat else 0.0,
         "fork": fork, "spawn": spawn or [],
         "ramUsedMb": used, "ramTotalMb": total, "ramPct": used * 100.0 / total if total else 0.0,
         "swapUsedMb": mem.get("swapUsedMb"), "swapTotalMb": mem.get("swapTotalMb"), "load": load, "ncpu": ncpu, "n": len(procs),
         "zombies": sum(1 for p in procs if p["state"] == "Z"), "uptime": _uptime(), "at": time.time()}
    S["culprit"] = culprit(S)
    return S


def take(v=None, sleep=time.sleep, clock=time.time):
    """Measure now: two scans sample_seconds apart -> full summary (real CPU per process)."""
    v = v or {}
    a, sa, la = procfs.scan(), procfs.cpu_times(), procfs.last_pid()
    t0 = clock()
    sleep(float(v.get("sample_seconds", 1.0)))
    b, sb, lb = procfs.scan(), procfs.cpu_times(), procfs.last_pid()
    dt = clock() - t0
    S = summarize(build(b, cpu_between(a, b, dt), child_between(a, b, dt)), sysinfo.meminfo(), sysinfo.loadavg(), v,
                  procfs.cpu_split(sa, sb), procfs.fork_rate(la, lb, dt), spawners(a, b, top=12, min_n=2))
    S["sampleDt"] = dt                                  # T28-10: length of the measurement window (for fork count = rate x dt)
    return S


def take_avg(v=None, windows=3, sleep=time.sleep, clock=time.time):
    """Like take(), but each process CPU is averaged over `windows` consecutive windows (default 3 x sample_seconds)
    so a momentary spike does not distort the 'heaviest' ordering."""
    v = v or {}
    gap = float(v.get("sample_seconds", 1.0))
    scans, times = [procfs.scan()], [clock()]
    sa, la = procfs.cpu_times(), procfs.last_pid()
    for _ in range(max(1, windows)):
        sleep(gap)
        scans.append(procfs.scan())
        times.append(clock())
    acc, kacc = {}, {}
    for i in range(len(scans) - 1):
        dt_i = times[i + 1] - times[i]
        for pid, c in cpu_between(scans[i], scans[i + 1], dt_i).items():
            acc.setdefault(pid, []).append(c)
        for pid, c in child_between(scans[i], scans[i + 1], dt_i).items():
            kacc.setdefault(pid, []).append(c)
    cpu = dict((pid, sum(c) / len(c)) for pid, c in acc.items())
    kid = dict((pid, sum(c) / float(len(scans) - 1)) for pid, c in kacc.items())
    sb, lb = procfs.cpu_times(), procfs.last_pid()
    S = summarize(build(scans[-1], cpu, kid), sysinfo.meminfo(), sysinfo.loadavg(), v,
                  procfs.cpu_split(sa, sb), procfs.fork_rate(la, lb, times[-1] - times[0]), spawners(scans[0], scans[-1], top=12, min_n=2))
    S["sampleDt"] = times[-1] - times[0]
    return S


def failed_units(timeout=5, extra_ignore=()):
    """Failed systemd units (without the OpenVZ built-in units). [] if systemctl is not available."""
    try:
        r = subprocess.run(["systemctl", "list-units", "--state=failed", "--no-legend", "--plain"], stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=timeout,
                           env={"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LANG": "C"})
    except (OSError, subprocess.SubprocessError):
        return []
    skip = set(IGNORED_UNITS) | set(extra_ignore or ())
    names = [ln.split()[0] for ln in r.stdout.decode("utf-8", "replace").splitlines() if ln.split()]
    return [n for n in names if n not in skip]


# ====================================================================================================== project names, watcher, causes
_SKIP_LABEL = ("standalone", "user-session", "kernel")


def slug(s):
    return re.sub(r"[^a-z0-9._-]+", "-", (s or "").lower()).strip("-")[:40]


def make_labeler(v, processes=()):
    """-> function(p) -> short project name (slug): manual vps.labels rules > process in config (name) > systemd service >
    script name (my_app.py -> my_app) > program name. Used for /umon kill <name> without needing to know the pid."""
    rules = [(x["match"], slug(x["name"])) for x in (v.get("labels") or [])]

    def label(p):
        args = p.get("args") or ""
        for m, n in rules:
            if m in args:
                return n
        for pc in processes or ():
            ex, ct = pc.get("match_exact") or [], pc.get("match_contains") or []
            if (ex and args in ex) or (ct and all(c in args for c in ct)):
                return slug(pc.get("name") or pc.get("display_name"))
        svc = p.get("svc") or ""
        if svc and svc not in _SKIP_LABEL:
            return slug(re.sub(r"\.service$", "", svc))
        toks = args.split()
        for t in toks[:8]:
            b = os.path.basename(t)
            if b.endswith((".py", ".sh", ".js", ".pl", ".rb")):
                return slug(re.sub(r"\.[a-z]+$", "", b))
        return slug(os.path.basename(toks[0]) if toks else p.get("comm") or "?") or "?"
    return label


def _is_protected_args(args, extra=()):
    if any(args.startswith(s) for s in PROTECT_PREFIX):
        return True
    return any(s and s in args for s in PROTECT_CONTAINS + tuple(extra or ())) or args.startswith("sshd") or "/sshd" in args.split(" ")[0]


def group_labels(procs, labeler):
    """{name: {label, cpu, rss, n, pids, procs, protected}} — all processes with the same name form one group."""
    out = {}
    for p in procs:
        if p["kernel"]:
            continue
        k = labeler(p)
        g = out.setdefault(k, {"label": k, "cpu": 0.0, "ccpu": 0.0, "rss": 0.0, "n": 0, "pids": [], "procs": [], "prot": 0})
        g["cpu"] += p["cpu"]
        g["ccpu"] += p.get("ccpu", 0.0)
        g["rss"] += p["rssMb"]
        g["n"] += 1
        g["pids"].append(p["pid"])
        g["procs"].append(p)
        g["prot"] += 1 if _is_protected_args(p["args"]) else 0
    return out


def resolve_label(procs, text, labeler):
    """-> (list of matching names, all groups). Exact match first, then name substring, then service/comm substring."""
    q = slug(text)
    groups = group_labels(procs, labeler)
    if not q:
        return [], groups
    if q in groups:
        return [q], groups
    c = sorted(k for k in groups if q in k)
    if not c:
        c = sorted(k for k, g in groups.items() if any(q in slug(p["svc"]) or q in slug(p["comm"]) for p in g["procs"]))
    return c, groups


def churn_probe(seconds=3.0, interval=0.03, labeler=None, sleep=time.sleep, clock=time.time, listdir=os.listdir):
    """Watch /proc for `seconds` and record NEW processes with their parents: catches short processes that never appear
    in two ordinary scans. -> {n, seconds, rate, top: [{cmd, n, parent}]}."""
    def pids():
        return set(int(x) for x in listdir("/proc") if x.isdigit())
    seen = pids()
    born = {}
    end = clock() + float(seconds)
    while clock() < end:
        sleep(interval)
        for pid in pids() - seen:
            seen.add(pid)
            args = procfs.cmdline(pid)
            try:
                with open("/proc/%d/stat" % pid) as f:
                    raw = f.read()
                ppid = int(raw[raw.rfind(")") + 2:].split()[1])
                comm = raw[raw.find("(") + 1:raw.rfind(")")]
            except (IOError, OSError, ValueError, IndexError):
                ppid, comm = 0, "?"
            born[pid] = (ppid, comm, args or "")
    agg = {}
    plab = {}
    for pid, (ppid, comm, args) in born.items():
        toks = args.split()
        cmd = " ".join(os.path.basename(toks[0]) if i == 0 else t for i, t in enumerate(toks[:2])) if toks else comm
        if ppid not in plab:
            pa = procfs.cmdline(ppid) or ""
            pp = {"args": pa, "svc": service_of(ppid) if pa else "standalone", "comm": "?", "kernel": False}
            plab[ppid] = labeler(pp) if (labeler and pa) else (os.path.basename(pa.split()[0]) if pa else "pid %d (dead)" % ppid)
        key = (redact.one_line(redact.redact(cmd), 40), plab[ppid])
        agg[key] = agg.get(key, 0) + 1
    top = [{"cmd": k[0], "parent": k[1], "n": n} for k, n in sorted(agg.items(), key=lambda kv: -kv[1])[:4]]
    return {"n": len(born), "seconds": float(seconds), "rate": len(born) / float(seconds) if seconds else 0.0, "top": top}


KILL_MIN_CPU = 5.0      # % CPU (own + dead children, 100 = full capacity) for a group to be worth suggesting to stop
KILL_MIN_RAM = 30.0     # or % of total RAM


def kill_lines(S, labeler, kill_on=True, limit=3, extra=()):
    """READY-TO-COPY kill commands by project name (no pid). Only groups that really press (CPU >= 5% or RAM >= 30%);
    idle groups (e.g. a service at 0% CPU) are not suggested (T19). If there are none, one line of explanation."""
    gs = group_labels(S["procs"], labeler)
    cap, tot = S["cpuCap"] or 1.0, S["ramTotalMb"] or 1.0

    def cpu_pct(g):
        return (g["cpu"] + g.get("ccpu", 0.0)) * 100.0 / cap

    def ram_pct(g):
        return g["rss"] * 100.0 / tot
    rows = sorted((g for g in gs.values() if g["prot"] < g["n"] and (cpu_pct(g) >= KILL_MIN_CPU or ram_pct(g) >= KILL_MIN_RAM)),
                  key=lambda g: -(cpu_pct(g) + ram_pct(g)))
    L = []
    for g in rows[:limit]:
        kid = (" + dead-children %.0f%%" % g["ccpu"]) if g.get("ccpu", 0) >= 3 else ""
        L.append("[%s] CPU %.0f%%%s · RAM %s · %d procs ➜ /umon kill %s" % (g["label"], g["cpu"], kid, _mb(g["rss"]), g["n"], g["label"]))
    if L and not kill_on:
        L.append("[Kill] ⚠️ not enabled: send /umon kill on")
    if not L:
        L.append("[Kill] nothing worth stopping: no project is using notably much CPU/RAM (load comes from short-lived processes, not one process)")
    return L


GENERIC_LABELS = ("sh", "bash", "dash", "curl", "timeout", "env", "standalone", "user-session", "kernel", "?", "")


def curl_counts(S, labeler, comm="curl"):
    """curl processes running NOW grouped by parent project -> ([(label, n, average_age_s)] most first, total).
    The label comes from the curl process itself (service/config) and, if generic, climbs the parents (sh -> parent) up to 4 levels."""
    byp = dict((p["pid"], p) for p in S["procs"])
    agg = {}
    for p in S["procs"]:
        if p["kernel"] or os.path.basename((p["args"] or "").split(" ")[0]) != comm and p["comm"] != comm:
            continue
        cur, lab = p, labeler(p)
        for _ in range(4):
            if lab not in GENERIC_LABELS:
                break
            par = byp.get(cur["ppid"])
            if not par:
                break
            cur, lab = par, labeler(par)
        a = agg.setdefault(lab if lab not in GENERIC_LABELS else "unknown", [0, 0.0])
        a[0] += 1
        a[1] += p.get("age", 0.0)
    rows = sorted(((k, n, t / n) for k, (n, t) in agg.items()), key=lambda r: (-r[1], r[0]))
    return rows, sum(r[1] for r in rows)


def curl_line(S, labeler):
    """'[Curl running] 10 now: app1 6 · app2 3 · app3 1' or None if there is no curl."""
    rows, tot = curl_counts(S, labeler)
    if not tot:
        return None
    avg = sum(r[1] * r[2] for r in rows) / float(tot)
    return "[Curl running] %d now: %s (average age %.0f s; long-poll/API polling usually looks like this)" % (
        tot, " · ".join("%s %d" % (r[0], r[1]) for r in rows[:6]), avg)


def bc_delta_lines(delta, since_s, limits=None):
    """'[OpenVZ limit]' line from the failcnt DELTA since the last reading, not the lifetime total.
    delta = {resource: increase}; since_s = time span (s); limits = {resource: (held, limit)} optional. -> [] if there is no data."""
    if not delta:
        return []
    rose = sorted((r, n) for r, n in delta.items() if n > 0)
    span = fmt_age(since_s)
    if rose:
        return ["[OpenVZ limit] 🔴 failcnt ROSE in %s: %s (the container limit really was reached)" % (span, ", ".join("%s +%d" % (r, n) for r, n in rose))]
    near = []
    for r, (held, lim) in sorted((limits or {}).items()):
        if lim and held * 100.0 / lim >= 90:
            near.append("%s %d of %d" % (r, held, lim))
    return ["[OpenVZ limit] ✅ failcnt did not rise in %s%s" % (span, (" · but near the limit: " + ", ".join(near)) if near else "")]


def cause_lines(S, probe, labeler):
    L = []
    gs = sorted(group_labels(S["procs"], labeler).values(), key=lambda g: -(g["cpu"] + g.get("ccpu", 0.0) + g["rss"] / 10.0))
    cs = S.get("cpuStat")
    if cs:
        sy = cs["system"] + cs["irq"] + cs["softirq"]
        if sy >= 30:
            L.append("[Type] CPU is mostly SYSTEM (%.0f%%): kernel work (fork/network/IO), not code computation" % sy)
        elif cs["nice"] >= 30:
            L.append("[Type] CPU is mostly niced processes (%.0f%%): background work (e.g. media or batch jobs) using up the quota" % cs["nice"])
        elif cs["user"] >= 30:
            L.append("[Type] CPU is mostly USER (%.0f%%): some program is computing heavily" % cs["user"])
        if cs["steal"] >= 5:
            L.append("[Type] steal %.0f%%: the physical host/node is busy, not your processes" % cs["steal"])
    cl = curl_line(S, labeler)
    if cl:
        L.append(cl)
    for g in gs[:4]:
        L.append("[Heaviest] %s · own CPU %.0f%%%s · RAM %s · %d procs" % (
            g["label"], g["cpu"], (" + dead-children %.0f%%" % g["ccpu"]) if g.get("ccpu", 0) >= 3 else "", _mb(g["rss"]), g["n"]))
    kids = [g for g in sorted(group_labels(S["procs"], labeler).values(), key=lambda g: -g.get("ccpu", 0.0)) if g.get("ccpu", 0) >= 5]
    for g in kids[:2]:
        L.append("[CPU spawner] %s spawns short-lived processes using %.0f%% CPU (already dead, not in the process list)" % (g["label"], g["ccpu"]))
    if probe is not None:
        if probe["n"] >= 5:
            L.append("[Short-lived] %d processes born in %.0f s (≈%.0f/s):" % (probe["n"], probe["seconds"], probe["rate"]))
            for t in probe["top"]:
                L.append("   %d× %s · parent: %s" % (t["n"], t["cmd"], t["parent"]))
        else:
            L.append("[Short-lived] only %d caught in %.0f s" % (probe["n"], probe["seconds"]))
        exp = (S.get("fork") or 0.0) * probe["seconds"]
        if exp >= 6 and probe["n"] < exp * 0.6:
            L.append("[Note] fork rate %.1f/s ≈ %.0f processes in %.0f s, the watcher saw only %d: the rest died before being read; see [CPU spawner] for the parent" % (
                S["fork"], exp, probe["seconds"], probe["n"]))
    if S.get("cpuHidden", 0) >= 15:
        L.append("[Note] %.0f%% CPU is still untraced even with dead children counted: kernel/IO/network work, or processes that are not direct children (detached daemons)" % S["cpuHidden"])
    return L


def alert_text(S, probe, labeler, v, kill_on, held_s, why, note=None, title="VPS CROWDED", bc_lines=None, lang="en"):
    """Crowded notice. T19: if the assessment is NOT 'HEAVY' (load purely nice/system), the title becomes 'VPS BUSY' with a yellow icon, not 🚨 'CROWDED'."""
    bad, _warn = assess(S, v)
    if not bad and _light_user(S, v):
        title, icon = title.replace("CROWDED", "BUSY"), "\u26a0\ufe0f"
    else:
        icon = "\U0001F6A8"
    L = ["%s %s %s%s — %s" % (icon, title, time.strftime("%H:%M:%S"), (" (already %d s)" % held_s) if held_s else "", why),
         verdict(S, v, lang=lang), ""] + _server(S)
    if bc_lines:
        L += list(bc_lines)
    L += ["", "\U0001F50E CAUSE"] + cause_lines(S, probe, labeler)
    kl = kill_lines(S, labeler, kill_on)
    if kl:
        L += ["", "\U0001F3AF STOP WITHOUT A PID (copy)"] + kl
    if note:
        L += ["", note]
    return why_text(lang, "\n".join(L))[:3900]


def alert_compact(S, probe, labeler, v, kill_on, held_s, why, note=None, title="VPS CROWDED", bc_lines=None):
    """COMPACT crowded notice (guardian): title + '[Label] value' lines. Full details remain in /umon why (alert_text) and /umon report."""
    bad, _warn = assess(S, v)
    if not bad and _light_user(S, v):
        title, icon = title.replace("CROWDED", "BUSY"), "\u26a0\ufe0f"
    else:
        icon = "\U0001F6A8"
    la = S["load"] or [0.0, 0.0, 0.0]
    cs = S.get("cpuStat")
    L = ["%s %s %s%s" % (icon, title, time.strftime("%H:%M:%S"), (" \u00b7 %d s" % held_s) if held_s else ""),
         "[Cause] %s" % why,
         verdict(S, v).split(" \u2014 ")[0]]
    if cs:
        L.append("[CPU] %.0f%% = user %.0f + nice %.0f + sys %.0f%s" % (
            S["cpuPct"], cs["user"], cs["nice"], cs["system"] + cs["irq"] + cs["softirq"],
            (" + steal %.0f" % cs["steal"]) if cs["steal"] >= 1 else ""))
    else:
        L.append("[CPU] %.0f%%" % S["cpuPct"])
    L.append("[RAM] %s/%s %.0f%%" % (_mb(S["ramUsedMb"]), _mb(S["ramTotalMb"]), S["ramPct"]))
    L.append("[Load] %.1f \u00b7 %.1f \u00b7 %.1f" % (la[0], la[1], la[2]))
    if bc_lines:
        L += [re.sub(r"\s*\([^()]*\)\s*$", "", ln) for ln in bc_lines]
    gs = sorted(group_labels(S["procs"], labeler).values(), key=lambda g: -(g["cpu"] + g.get("ccpu", 0.0) + g["rss"] / 10.0))
    for g in gs[:3]:
        L.append("[Heaviest] %s \u00b7 CPU %.0f%% \u00b7 RAM %s \u00b7 %d procs" % (g["label"], g["cpu"], _mb(g["rss"]), g["n"]))
    rows, tot = curl_counts(S, labeler)
    if tot:
        L.append("[Curl] %d running \u00b7 %s" % (tot, " \u00b7 ".join("%s %d" % (r[0], r[1]) for r in rows[:4])))
    if probe is not None and probe["n"] >= 5:
        L.append("[Short-lived] %d in %.0f s (\u2248%.0f/s)" % (probe["n"], probe["seconds"], probe["rate"]))
        for t in probe["top"][:2]:
            L.append("   %d\u00d7 %s \u00b7 parent %s" % (t["n"], t["cmd"], t["parent"]))
    if S.get("cpuHidden", 0) >= 15:
        L.append("[Untraced] %.0f%% CPU (kernel/IO/short-lived processes)" % S["cpuHidden"])
    for ln in kill_lines(S, labeler, kill_on, 2):
        L.append("[Kill] nothing worth stopping" if ln.startswith("[Kill] none") else ln)
    if note:
        L.append("[Note] " + note)
    return "\n".join(L)[:3900]


# ====================================================================================================== text format
def fmt_age(sec, short=False):
    """Age/duration: '11 h 39 min' (short: '11h39m')."""
    sec = int(max(sec or 0, 0))
    d, r = divmod(sec, 86400)
    h, r = divmod(r, 3600)
    m, s = divmod(r, 60)
    if short:
        if d:
            return "%dd%02dh" % (d, h)
        if h:
            return "%dh%02dm" % (h, m)
        return "%dm" % m if m else "%ds" % s
    if d:
        return "%d d %d h" % (d, h)
    if h:
        return "%d h %d min" % (h, m)
    return "%d min" % m if m else "%d s" % s


def _mb(x):
    return "%dM" % round(x) if x < 10240 else "%.1fG" % (x / 1024.0)


def _server(S, disk=None):
    """SERVER CONDITION block: one '[Label] value' line per item."""
    la = S["load"] or [0.0, 0.0, 0.0]
    cs = S.get("cpuStat")
    if cs:
        L = ["[CPU] %.0f%% = user %.0f + nice %.0f + system %.0f%s" % (
            S["cpuPct"], cs["user"], cs["nice"], cs["system"] + cs["irq"] + cs["softirq"],
            (" + steal %.0f" % cs["steal"]) if cs["steal"] >= 1 else "")]
        if S.get("cpuHidden", 0) >= 15 or S.get("cpuKidPct", 0) >= 10:
            L.append("[CPU traced] %.0f%% live processes + %.0f%% dead children (short-lived) = %.0f%% · %.0f%% NOT traced (kernel/IO)" % (
                S["cpuProcPct"], S.get("cpuKidPct", 0.0), S["cpuProcPct"] + S.get("cpuKidPct", 0.0), S["cpuHidden"]))
    else:
        L = ["[CPU] %.0f%% (%.0f of %.0f; live processes only, may be lower than the panel)" % (S["cpuPct"], S["cpuTotal"], S["cpuCap"])]
    L += ["[RAM] %s / %s (%.0f%%)" % (_mb(S["ramUsedMb"]), _mb(S["ramTotalMb"]), S["ramPct"]),
         "[Load] %.2f · %.2f · %.2f" % (la[0], la[1], la[2])]
    if S.get("fork") is not None:
        L.append("[Fork] %.1f new processes/s" % S["fork"])
    for sp in (S.get("spawn") or [])[:2]:
        L.append("[Spawner] %d new processes from %s" % (sp["n"], sp["label"]))
    if disk:
        L.append("[Disk] %s %s%% used, %s free" % (disk["path"], disk["usedPercent"], _mb(disk["freeMb"])))
    L.append("[Procs] %d%s" % (S["n"], " (zombie %d)" % S["zombies"] if S["zombies"] else ""))
    return L


def _head(S, title, disk=None):
    return [title, "[Time] %s · up %s" % (time.strftime("%d %b %H:%M"), fmt_age(S["uptime"])), "", "\u2699\ufe0f SERVER"] + _server(S, disk)


def _culprit_line(S):
    c = S.get("culprit")
    if c and S.get("cpuHidden", 0) >= 15 and c["by"] == "cpu":
        return "[Suspect] not certain: %.0f%% CPU cannot be traced to a process · largest visible %s (CPU %.0f%%) pid %d %s" % (
            S["cpuHidden"], c["g"], c["cpu"], c["pid"], c["cmd"])
    if not c:
        return "[Suspect] none (CPU %.0f%%, RAM %.0f%%; both below 50%%)" % (S["cpuPct"], S["ramPct"])
    if c["by"] == "cpu":
        return "[Suspect] %s · CPU %.0f%% (%.0f%% of all load) · pid %d %s" % (c["g"], c["cpu"], c["share"], c["pid"], c["cmd"])
    return "[Suspect] %s · RAM %s (%.0f%% of RAM) · pid %d %s" % (c["g"], _mb(c["rss"]), c["share"], c["pid"], c["cmd"])


def _accounts(S, limit=6):
    L = ["\U0001F464 ACCOUNTS"]
    for u in S["users"][:limit]:
        L.append("[%s] CPU %.1f%% · RAM %s · %d procs" % (u["user"][:12], u["cpu"], _mb(u["rss"]), u["n"]))
    if len(S["users"]) > limit:
        L.append("[+%d other accounts] small, not shown" % (len(S["users"]) - limit))
    return L


def _rank_groups(S):
    cap, tot = S["cpuCap"] or 1.0, S["ramTotalMb"] or 1.0
    return sorted(S["groups"], key=lambda g: -max(g["cpu"] * 100.0 / cap, g["rss"] * 100.0 / tot))


def _svc_name(g):
    return re.sub(r"\.service$", "", g["svc"])[:28]


def _groups(S, limit=8):
    L = ["\U0001F9E9 HEAVIEST SERVICES (ordered by CPU/RAM pressure)"]
    for g in _rank_groups(S)[:limit]:
        L.append("[%s/%s] CPU %.1f%% · RAM %s · %d procs" % (g["user"], _svc_name(g), g["cpu"], _mb(g["rss"]), g["n"]))
    return L


def _procs(S, limit=6, items=None, by="cpu"):
    ps = items if items is not None else S["procs"]
    ps = sorted((p for p in ps if not p["kernel"]), key=lambda p: (-(p["cpu"] if by == "cpu" else p["rssMb"]), -p["rssMb"]))
    L = ["\U0001F4CC HEAVIEST PROCESSES"]
    for p in ps[:limit]:
        L.append("[pid %d] %s · CPU %.0f%% · RAM %s · age %s · %s" % (p["pid"], p["user"][:10], p["cpu"], _mb(p["rssMb"]), fmt_age(p["age"], True), _cmd(p)))
    return L


def fmt_summary(S, title="VPS"):
    L = _head(S, "\U0001F5A5 %s %s" % (title, socket.gethostname()))
    L.append(_culprit_line(S))
    L += [""] + _accounts(S) + [""] + _groups(S) + [""] + _procs(S)
    L += ["", "\u27a1\ufe0f /umon procs all (full file) · /umon kill <pid>"]
    return "\n".join(L)


def fmt_pid_cheat(S, limit=8, kill_on=True, extra=(), scan=None, labeler=None):
    """/umon pid — cheat sheet: heaviest processes (average share of CPU & RAM capacity, heaviest on top) + ready-to-copy kill commands."""
    scan = scan if scan is not None else procfs.scan()
    cap, tot = S["cpuCap"] or 1.0, S["ramTotalMb"] or 1.0
    rows = []
    for p in S["procs"]:
        if p["kernel"]:
            continue
        cp, rp = p["cpu"] * 100.0 / cap, p["rssMb"] * 100.0 / tot
        rows.append(((cp + rp) / 2.0, p))
    rows.sort(key=lambda r: (-r[0], -r[1]["rssMb"]))
    L = ["\U0001F3AF KILL CHEAT SHEET · %d heaviest processes" % min(limit, len(rows)),
         "[Order] average of CPU & RAM share (CPU averaged ±3 s); number 1 = heaviest",
         "[Server] CPU %.0f%% · RAM %.0f%%" % (S["cpuPct"], S["ramPct"])]
    if not kill_on:
        L.append("[Kill] \u26a0\ufe0f not enabled: send /umon kill on (no SSH)")
    L.append("")
    if labeler:
        kl = kill_lines(S, labeler, True, 4, extra)
        if kl:
            L += ["\U0001F3AF BY PROJECT NAME (no pid; stops ALL processes with that name)"] + kl + [""]
    for i, (score, p) in enumerate(rows[:limit], 1):
        L.append("%d. [pid %d] load %.1f%% · %s/%s%s" % (i, p["pid"], score, p["user"][:10], re.sub(r"\.service$", "", p["svc"])[:24],
                 (" · name: %s" % labeler(p)) if labeler else ""))
        L.append("   CPU %.1f%% · RAM %s · age %s" % (p["cpu"], _mb(p["rssMb"]), fmt_age(p["age"], True)))
        L.append("   " + _cmd(p, 60))
        why = protected_reason(p["pid"], scan, extra)
        L.append(("   \U0001F512 %s (cannot be killed)" % why) if why else "   \u279c /umon kill %d" % p["pid"])
    if not rows:
        L.append("no processes.")
    L += ["", "[Note] systemd units with Restart= come back after a kill; stop the whole unit: /umon kill svc:<name>.service",
          "[Force] add the word force at the end of the command for an immediate SIGKILL",
          "[Details] /umon procs · /umon pid <number> for one process"]
    return "\n".join(L)


def parse_filter(arg):
    """'user:root' | 'svc:nginx' | 'pid:12' | 'all' | '' -> (kind, value)."""
    a = (arg or "").strip()
    low = a.lower()
    if low in ("all", "full"):
        return "all", ""
    for k in ("user", "account", "svc", "service", "pid"):
        if low.startswith(k + ":") and a[len(k) + 1:].strip():
            kind = {"account": "user", "service": "svc"}.get(k, k)
            return kind, a[len(k) + 1:].strip()
    return "", ""


def select(S, kind, val):
    ps = S["procs"]
    if kind == "user":
        return [p for p in ps if p["user"] == val]
    if kind == "svc":
        return [p for p in ps if val.lower() in p["svc"].lower()]
    if kind == "pid":
        return [p for p in ps if str(p["pid"]) == val]
    return ps


def fmt_filtered(S, kind, val, limit=18):
    ps = select(S, kind, val)
    L = _head(S, "\U0001F5A5 %s:%s" % (kind, val))
    if not ps:
        return "\n".join(L + ["", "no matching process (%s:%s)." % (kind, val)])
    L += ["", "[Match] %d procs · CPU %.1f%% · RAM %s" % (len(ps), sum(p["cpu"] for p in ps), _mb(sum(p["rssMb"] for p in ps))), ""]
    L += _procs(S, limit, items=ps)
    return "\n".join(L)


def fmt_full(S):
    """Full .txt file: all accounts -> services -> processes (redacted). cek_vps.py style without color."""
    L = _head(S, "VPS DETAILS " + socket.gethostname()) + [_culprit_line(S), "=" * 78]
    for u in S["users"]:
        L.append("[ACCOUNT %s] CPU %.1f%% · RAM %s · P:%d · service:%d" % (u["user"], u["cpu"], _mb(u["rss"]), u["n"], len(u["svcs"])))
        for s in sorted(u["svcs"].values(), key=lambda s: (-s["cpu"], -s["rss"])):
            L.append(" > %s · CPU %.1f%% · RAM %s · P:%d" % (s["svc"], s["cpu"], _mb(s["rss"]), s["n"]))
            for p in sorted(s["procs"], key=lambda p: (-p["cpu"], -p["rssMb"])):
                flag = "ZOMBIE" if p["state"] == "Z" else ("HIGH!" if p["cpu"] >= 70 else ("HIGH" if p["cpu"] >= 35 else "ok"))
                L.append("   %-6d %-9s %5.1f%% %7s  %-6s %s" % (p["pid"], fmt_age(p["age"], True), p["cpu"], _mb(p["rssMb"]), flag, _cmd(p, 140)))
        L.append("")
    return "\n".join(L) + "\n"


# ====================================================================================================== tracker (collector)
class Tracker(object):
    """Called by the collector every cycle with the procfs.scan() result. Stores in state.d['vps']: peak CPU/RAM since the last
    report, 'hot' samples (CPU/RAM above threshold) with the causing group. `sustained()` -> VPS_HOT warning."""

    HOT_KEEP = 300

    def __init__(self, state, v):
        self.state, self.v = state, v
        self.d = state.d.setdefault("vps", {})
        self.d.setdefault("hot", [])
        self.d.setdefault("peak", {})
        self.d.setdefault("since", util.now_ms())
        self.prev = None
        self.expect_s = None                       # the collector cycle interval in effect (set by the collector; slow mode = longer)
        self.streak = 0
        self.last_hot = None

    def _who(self, scan, cpu, memory, load, kid=None):
        S = summarize(build(scan, cpu, kid), memory, load, self.v)
        return {"cpu": top_group(S, "cpu"), "ram": top_group(S, "ram")}

    def tick(self, scan, now_ms, memory, load):
        """-> dict {hot, cpuPct, ramPct} or None (no comparison point yet / gap too short).
        CPU% comes from /proc/stat (kernel figure = panel/top); the culprit is found from live process ticks."""
        if not scan:
            return None
        t = now_ms / 1000.0
        if self.prev and t - self.prev[1] < 1.0:
            return None
        st, lp = procfs.cpu_times(), procfs.last_pid()
        prev, self.prev = self.prev, (scan, t, st, lp)
        if not prev:
            return None
        v = self.v
        dt = t - prev[1]
        cpu = cpu_between(prev[0], scan, dt)
        kid = child_between(prev[0], scan, dt)
        split = procfs.cpu_split(prev[2], st)
        cap = float(v.get("cpu_cap_percent") or (os.cpu_count() or 1) * 100)
        proc_pct = sum(cpu.values()) * 100.0 / cap if cap else 0.0
        cpu_pct = split["busy"] if split else proc_pct
        kid_pct = sum(kid.values()) * 100.0 / cap if cap else 0.0
        hidden = max(0.0, cpu_pct - proc_pct - kid_pct) if split else 0.0
        fork = procfs.fork_rate(prev[3], lp, dt)
        mem = memory or {}
        total, avail = mem.get("totalMb") or 0, mem.get("availableMb")
        ram_pct = (total - avail) * 100.0 / total if (total and avail is not None) else 0.0
        load1 = (load or [0.0])[0]
        hot_c, hot_m, hot_l = float(v["hot_cpu_percent"]), float(v["hot_mem_percent"]), float(v.get("hot_load", 8.0))
        eff_pct = cpu_pct if (not split or v.get("count_nice")) else max(0.0, cpu_pct - split["nice"])   # T20: nice does not count as hot
        light = bool(split) and split["user"] < float(v.get("light_user_percent", 15)) and split.get("steal", 0) < 20
        hot = eff_pct >= hot_c or ram_pct >= hot_m or (load1 >= hot_l and not light)
        extra = {"sys": round(split["system"] + split["irq"] + split["softirq"]) if split else None, "hid": round(hidden),
                 "fork": round(fork, 1) if fork is not None else None, "load": round(load1, 1)}
        peak = self.d["peak"]
        new_cpu = cpu_pct >= 30 and cpu_pct > (peak.get("cpu") or [0, 0, None])[1] + 1
        new_ram = ram_pct >= 50 and ram_pct > (peak.get("ram") or [0, 0, None])[1] + 1
        who = self._who(scan, cpu, memory, load, kid) if (hot or new_cpu or new_ram) else None
        if new_cpu:
            peak["cpu"] = [now_ms, round(cpu_pct), who["cpu"] if who else None, extra]
            self.state.dirty = True
        if new_ram:
            peak["ram"] = [now_ms, round(ram_pct), who["ram"] if who else None]
            self.state.dirty = True
        # ---- accumulator since the last report (basis for the add/reduce load decision)
        acc = self.d.setdefault("acc", {})
        if dt <= 1800:
            acc["s"] = acc.get("s", 0.0) + dt
            acc["cpu"] = acc.get("cpu", 0.0) + cpu_pct * dt
            acc["ram"] = acc.get("ram", 0.0) + ram_pct * dt
            acc["load"] = acc.get("load", 0.0) + load1 * dt
            if cpu_pct >= hot_c * 0.7:
                acc["warn_s"] = acc.get("warn_s", 0.0) + dt
            if cpu_pct >= hot_c:
                acc["hot_s"] = acc.get("hot_s", 0.0) + dt
            acc["maxload"] = max(acc.get("maxload", 0.0), load1)
            if fork is not None and fork > acc.get("maxfork", 0.0):
                acc["maxfork"] = fork
            lim = max(90.0, (self.expect_s or 0) * 1.5 + 10)     # an intentional pause (slow mode 120 s) is not a stall
            if dt >= lim and dt > acc.get("stall", [0, 0])[0]:
                acc["stall"] = [round(dt), now_ms]     # the collector itself was stalled: sign of a crowded VPS
            self.state.dirty = True
        if hot:
            ratios = {"cpu": cpu_pct / hot_c, "ram": ram_pct / hot_m, "load": load1 / hot_l}
            dom = max(ratios, key=lambda k: ratios[k])
            w = (who or {}).get("cpu" if dom == "load" else dom) or {}
            rec = {"t": now_ms, "cpu": round(cpu_pct), "ram": round(ram_pct), "by": dom, "g": w.get("g"),
                   "gcpu": w.get("cpu"), "grss": w.get("rss"), "pid": w.get("pid"), "cmd": w.get("cmd"),
                   "hid": round(hidden), "load": round(load1, 1)}
            self.d["hot"].append(rec)
            del self.d["hot"][:-self.HOT_KEEP]
            self.d["hot"] = [h for h in self.d["hot"] if h["t"] >= now_ms - DAY_MS]
            self.last_hot = rec
            self.streak += 1
            self.state.dirty = True
        else:
            self.streak = 0
        return {"hot": hot, "cpuPct": cpu_pct, "ramPct": ram_pct}

    def sustained(self):
        return self.streak >= self.v["hot_cycles"]

    def hot_message(self):
        h = self.last_hot
        if not h:
            return "VPS is hot"
        who = "?"
        if h.get("g"):
            who = "%s (CPU %.0f%%, RAM %s) pid %s %s" % (h["g"], h.get("gcpu") or 0, _mb(h.get("grss") or 0), h.get("pid"), h.get("cmd") or "")
        unk = (" · %d%% CPU untraced" % h["hid"]) if h.get("hid", 0) >= 15 else ""
        return "CPU %d%% · RAM %d%% · load %s · trigger %s · heaviest %s%s" % (
            h["cpu"], h["ram"], h.get("load", "?"), h["by"].upper(), who, unk)

    def reset_day(self, now_ms):
        self.d["peak"], self.d["hot"], self.d["since"], self.d["acc"] = {}, [], now_ms, {}
        self.state.dirty = True


def hot_summary(hot, now_ms):
    """-> (sample_count, estimated_minutes, [(group, n) most first])."""
    hs = sorted((h for h in hot if now_ms - h["t"] <= DAY_MS), key=lambda h: h["t"])
    mins = 0.0
    cnt = {}
    for i, h in enumerate(hs):
        nxt = hs[i + 1]["t"] if i + 1 < len(hs) else h["t"] + 60000
        mins += min(nxt - h["t"], 300000) / 60000.0
        cnt[h.get("g") or "unknown"] = cnt.get(h.get("g") or "unknown", 0) + 1
    return len(hs), mins, sorted(cnt.items(), key=lambda kv: -kv[1])


def _hhmm(ms):
    return time.strftime("%H:%M", time.localtime(ms / 1000.0))


def _light_user(S, v):
    """True if USER CPU is small (< vps.light_user_percent, default 15%): high load/CPU comes from nice/system
    (fork curl, polling, network), not from a program computing heavily. Without /proc/stat -> False (cannot judge)."""
    cs = S.get("cpuStat")
    return bool(cs) and cs["user"] < float(v.get("light_user_percent", 15)) and cs.get("steal", 0) < 20


def assess(S, v, proc_lines=None, failed=None, disk=None, stall=None):
    """-> (bad, warn): two lists of reasons. High load/CPU that is PURELY nice/system (small user) only goes into warn (T19)."""
    hot_c, hot_m = float(v.get("hot_cpu_percent", 85)), float(v.get("hot_mem_percent", 90))
    hot_l, warn_f = float(v.get("hot_load", 8.0)), float(v.get("warn_fork", 20))
    bad, warn = [], []
    cs = S.get("cpuStat")
    light = _light_user(S, v)
    sysp = (cs["system"] + cs["irq"] + cs["softirq"]) if cs else 0.0
    if S["cpuPct"] >= hot_c:
        if light and sysp < 50:
            warn.append("CPU %.0f%% almost all nice %.0f%% (background work, user %.0f%%)" % (S["cpuPct"], cs["nice"], cs["user"]))
        else:
            bad.append("CPU %.0f%%" % S["cpuPct"])
    elif S["cpuPct"] >= hot_c * 0.7:
        warn.append("CPU %.0f%% high" % S["cpuPct"])
    if cs and S["cpuPct"] >= 50 and sysp >= 30:
        warn.append("system CPU %.0f%% (kernel work: excess fork/network/IO)" % sysp)
    la = (S.get("load") or [0.0])[0]
    if la >= hot_l:
        if light:
            warn.append("load %.1f is high but user CPU is only %.0f%% (nice %.0f%% + system %.0f%%: fork/polling, not a heavy program)" % (
                la, cs["user"], cs["nice"], sysp))
        else:
            bad.append("load %.1f" % la)
    elif la >= hot_l * 0.7:
        warn.append("load %.1f high" % la)
    if S["ramPct"] >= hot_m:
        bad.append("RAM %.0f%%" % S["ramPct"])
    elif S["ramPct"] >= hot_m * 0.7:
        warn.append("RAM %.0f%% high" % S["ramPct"])
    sw, sw_tot = S.get("swapUsedMb"), S.get("swapTotalMb")
    if sw and sw_tot and sw * 100.0 / sw_tot >= 25:
        warn.append("swap %.0f%%" % (sw * 100.0 / sw_tot))
    if S.get("fork") is not None and S["fork"] >= warn_f:
        warn.append("heavy forking %.0f/s" % S["fork"])
    for z in proc_lines or []:
        name, _, st = z.rpartition(": ")
        w0 = st.split(" ")[0]
        if w0 in ("DOWN", "down"):
            bad.append("%s down" % (name or "service"))
        elif w0 in ("hung", "failed"):                              # T21: alive but port not answering / failed unit
            bad.append("%s %s (%s)" % (name or "service", w0, "port not responding" if w0 == "hung" else "unit failed"))
    if stall and stall[0] >= 90 and (stall[1] is None or stall[2] is None or stall[2] - stall[1] <= 1800 * 1000):
        warn.append("umon collector stalled %d s (sign of CPU starvation, nice adds pressure)" % stall[0])
    if failed:
        warn.append("unit failed: %s" % ", ".join(failed[:3]))
    if disk:
        if disk["usedPercent"] >= 90:
            bad.append("disk %s%%" % disk["usedPercent"])
        elif disk["usedPercent"] >= 80:
            warn.append("disk %s%%" % disk["usedPercent"])
    if S["zombies"]:
        warn.append("%d zombie" % S["zombies"])
    return bad, warn


def verdict(S, v, proc_lines=None, failed=None, disk=None, stall=None, lang="en"):
    """-> '[Health] ...' (HEALTHY / ATTENTION / HEAVY with the reasons)."""
    bad, warn = assess(S, v, proc_lines, failed, disk, stall)
    bad, warn = [phrase(lang, x) for x in bad], [phrase(lang, x) for x in warn]
    if bad:
        return tr(lang, "[Health] \U0001F534 HEAVY: ") + "; ".join(bad + warn)
    if warn:
        return tr(lang, "[Health] \u26a0\ufe0f ATTENTION — ") + "; ".join(warn)
    return tr(lang, "[Health] \u2705 HEALTHY: all normal")


def acc_lines(d, v, now_ms=None):
    """'📊 LOAD SINCE THE LAST REPORT' block from the Tracker accumulator (average, time above threshold, peak load, stalled collector)."""
    acc = (d or {}).get("acc") or {}
    s = acc.get("s") or 0
    if s < 60:
        return []
    hot_c = float(v.get("hot_cpu_percent", 85))
    L = ["\U0001F4CA AVERAGE LOAD (over %s of observation)" % fmt_age(s)]
    L.append("[CPU] average %.0f%% · ≥%.0f%% for ≈%s · ≥%.0f%% for ≈%s" % (
        acc.get("cpu", 0) / s, hot_c * 0.7, fmt_age(acc.get("warn_s", 0)), hot_c, fmt_age(acc.get("hot_s", 0))))
    L.append("[Load] average %.1f · peak %.1f%s" % (acc.get("load", 0) / s, acc.get("maxload", 0),
             (" · peak fork %.0f/s" % acc["maxfork"]) if acc.get("maxfork") else ""))
    L.append("[RAM] average %.0f%%" % (acc.get("ram", 0) / s))
    st = acc.get("stall")
    if st:
        L.append("[Collector] stalled %d s at %s: sign of a crowded VPS (umon was CPU-starved too)" % (st[0], _hhmm(st[1])))
    return L


def limits_text(S, v, d=None, disk=None, bc=None, bc_rose=None):
    """/umon limits — what is monitored, current figures vs their limits, and rules for adding/reducing load (e.g. number of bots)."""
    hot_c, hot_m = float(v.get("hot_cpu_percent", 85)), float(v.get("hot_mem_percent", 90))
    hot_l, warn_f = float(v.get("hot_load", 8.0)), float(v.get("warn_fork", 20))

    def lamp(x, yel, red):
        return "\U0001F534" if x >= red else ("\U0001F7E1" if x >= yel else "\U0001F7E2")
    la = (S.get("load") or [0.0, 0.0, 0.0])
    cs = S.get("cpuStat")
    L = ["\U0001F4CF LIMITS & RULES OF THUMB", "\U0001F7E2 safe · \U0001F7E1 caution · \U0001F534 reduce load", ""]
    L.append("[CPU] %s %.0f%% · yellow ≥%.0f%% · red ≥%.0f%% (kernel figure, same as top/panel)" % (lamp(S["cpuPct"], hot_c * .7, hot_c), S["cpuPct"], hot_c * .7, hot_c))
    if cs:
        sy = cs["system"] + cs["irq"] + cs["softirq"]
        L.append("[System CPU] %s %.0f%% · yellow ≥30%% when CPU ≥50%% (high = too many forks/network/IO, not heavy code)" % (
            lamp(sy if S["cpuPct"] >= 50 else 0, 30, 60), sy))
    L.append("[Load 1/5/15 min] %s %.1f · %.1f · %.1f · yellow ≥%.1f · red ≥%.1f (high 15 min = long stall)" % (lamp(la[0], hot_l * .7, hot_l), la[0], la[1], la[2], hot_l * .7, hot_l))
    L.append("[RAM] %s %.0f%% · yellow ≥%.0f%% · red ≥%.0f%% (without cache)" % (lamp(S["ramPct"], hot_m * .7, hot_m), S["ramPct"], hot_m * .7, hot_m))
    sw, swt = S.get("swapUsedMb") or 0, S.get("swapTotalMb") or 0
    if swt:
        L.append("[Swap] %s %.0f%% used · yellow ≥25%% (swap in use = RAM is tight, the VPS slows down)" % (lamp(sw * 100.0 / swt, 25, 60), sw * 100.0 / swt))
    if S.get("fork") is not None:
        L.append("[Fork] %s %.1f new processes/s · yellow ≥%.0f (initial guess; see your normal figure in the daily report)" % (lamp(S["fork"], warn_f, warn_f * 3), S["fork"], warn_f))
    if disk:
        L.append("[Disk] %s %s%% · yellow ≥80%% · red ≥90%%" % (lamp(disk["usedPercent"], 80, 90), disk["usedPercent"]))
    L.append("[Zombie] %s %d · if any: find the parent (the process not calling wait)" % ("\U0001F7E1" if S["zombies"] else "\U0001F7E2", S["zombies"]))
    for r, lab in (("numproc", "Process count"), ("numfile", "Open files")):
        b = (bc or {}).get(r)
        if b and b.get("limit"):
            rose = (bc_rose or {}).get(r)
            L.append("[%s] %s %d of limit %d · failcnt %s" % (lab, lamp(b["held"] * 100.0 / b["limit"], 70, 90), b["held"], b["limit"],
                     ("🔴 rose %d in 24 h" % rose) if rose else ("no rise in 24 h (old total %d ignored)" % b.get("failcnt", 0) if bc_rose is not None else "total %d" % b.get("failcnt", 0))))
    ac = acc_lines(d, v)
    if ac:
        L += [""] + ac
    L += ["", "\U0001F9ED HOW TO DECIDE TO ADD/REMOVE BOTS",
          "[Add] only if average CPU < %.0f%%, never ≥%.0f%% since the last report, and average RAM < %.0f%%. Add a little, wait 15 min, check /umon status." % (hot_c * .6, hot_c, hot_m * .6),
          "[Remove] if CPU ≥%.0f%% stays long, 15-min load ≥%.1f, or RAM is yellow/red." % (hot_c * .7, hot_l * .7),
          "[Note] 'units' in the panel (e.g. 3500) are only a relative weight, not a CPU quota. The real quota = the 100% in the panel (umon uses /proc/stat).",
          "[Note] large untraced CPU = many short-lived processes (fork). That is usually what stalls the VPS; see the [Spawner] line."]
    return "\n".join(L)


def daily_text(S, d, v, proc_lines=None, failed=None, disk=None, now_ms=None, title="DAILY STATUS"):
    """Daily status (one Telegram message), grouped '[Label] value' format. d = state.d['vps'] (peaks & hot samples)."""
    now_ms = now_ms or util.now_ms()
    L = _head(S, "\U0001F4CB %s %s" % (title, socket.gethostname()), disk)
    _st = ((d or {}).get("acc") or {}).get("stall")
    L.insert(2, verdict(S, v, proc_lines, failed, disk, (_st[0], _st[1], now_ms) if _st else None))
    if failed is not None:
        L.append("[Failed units] " + (", ".join(failed[:6]) if failed else "none"))
    if proc_lines:
        _w = [z.rpartition(": ")[2].split(" ")[0] for z in proc_lines]
        L += ["", ("\U0001F534" if any(x in ("DOWN", "down", "hung", "failed") for x in _w) else "\U0001F7E2") + " SERVICES"]
        for z in proc_lines:
            name, _, st = z.rpartition(": ")
            w0 = st.split(" ")[0]
            L.append("[%s] %s" % (name or "service", "\u274c DOWN" if w0 in ("DOWN", "down") else ("\u26a0\ufe0f HUNG: port not responding" + st[4:] if w0 == "hung" else st)))
    since = d.get("since")
    L += ["", "\U0001F4C8 SINCE THE LAST REPORT" + (" (%s)" % fmt_age((now_ms - since) / 1000.0) if since else "")]
    peak = d.get("peak") or {}
    for key, label in (("cpu", "CPU"), ("ram", "RAM")):
        pk = peak.get(key)
        if pk:
            w = pk[2] or {}
            ex = pk[3] if len(pk) > 3 and isinstance(pk[3], dict) else {}
            unsure = (key == "cpu" and (ex.get("hid") or 0) >= 15)
            L.append("[Peak %s] %d%% at %s · %s%s%s" % (label, pk[1], _hhmm(pk[0]),
                     ("culprit not certain, largest visible: " if unsure else "") + (w.get("g") or "culprit unknown"),
                     " (pid %s %s)" % (w.get("pid"), w.get("cmd")) if w.get("pid") else "",
                     (" · system %s%% · untraced %s%% · load %s" % (ex.get("sys"), ex.get("hid"), ex.get("load"))) if ex and ex.get("sys") is not None else ""))
    n, mins, who = hot_summary(d.get("hot") or [], now_ms)
    if n:
        L.append("[Hot] \U0001F525 %d samples ≈ %.0f min · cause: %s (threshold CPU %s%% / RAM %s%%)" % (
            n, mins, ", ".join("%s ×%d" % kv for kv in who[:3]), v["hot_cpu_percent"], v["hot_mem_percent"]))
    else:
        L.append("[Hot] no spikes (threshold CPU %s%% / RAM %s%%)" % (v["hot_cpu_percent"], v["hot_mem_percent"]))
    L.append(_culprit_line(S))
    ac = acc_lines(d, v, now_ms)
    if ac:
        L += [""] + ac
    L += [""] + _accounts(S, 5) + [""] + _groups(S, 6)
    return "\n".join(L)


# ====================================================================================================== kill (umon-ctl, root)
def protected_reason(pid, scan, extra=(), self_pid=None):
    """Reason for refusal (str) or None if it may be killed."""
    if pid <= 1:
        return "pid 1 (init/systemd) must not be killed"
    anc, p = set(), self_pid or os.getpid()
    while p and p > 1 and p in scan and p not in anc:
        anc.add(p)
        p = scan[p]["ppid"]
    if pid in anc:
        return "this is umon-ctl itself (or its parent)"
    if pid not in scan:
        return None
    args = procfs.cmdline(pid)
    if not args:
        return "kernel thread / process without a command line refused"
    for s in PROTECT_PREFIX:
        if args.startswith(s):
            return "protected (%s)" % s.strip()
    for s in PROTECT_CONTAINS + tuple(extra or ()):
        if s and s in args:
            return "protected (%s)" % s
    return None


def _alive(pid, starttime, scan_fn):
    """(alive?, state). A zombie counts as not alive but is reported."""
    info = scan_fn().get(pid)
    if info is None or info["starttime"] != starttime:
        return False, None
    return info["state"] != "Z", info["state"]


def kill_many(pids, force=False, wait_s=4.0, extra=(), scan_fn=procfs.scan, kill_fn=os.kill, sleep=time.sleep, self_pid=None):
    """Kill a list of pids. TERM first, wait, SIGKILL for those still alive (or SIGKILL at once if force).
    -> (killed_count, [report lines]). Process identity is guarded by starttime (a reused pid is not killed)."""
    scan = scan_fn()
    lines, targets = [], {}
    for pid in pids:
        info = scan.get(pid)
        if info is None:
            lines.append("pid %d: not found" % pid)
            continue
        why = protected_reason(pid, scan, extra, self_pid)
        if why:
            lines.append("pid %d: REFUSED: %s" % (pid, why))
            continue
        p = enrich(pid, info)
        desc = ("%s/%s %s" % (p["user"], p["svc"], _cmd(p, 50))) if p else "?"
        targets[pid] = (info["starttime"], desc)

    def send(sig):
        for pid, (st, _) in list(targets.items()):
            try:
                kill_fn(pid, sig)
            except ProcessLookupError:
                pass
            except PermissionError:
                lines.append("pid %d: refused by the OS (permission)" % pid)
                targets.pop(pid, None)

    def survivors(cands):
        return dict((pid, v) for pid, v in cands.items() if _alive(pid, v[0], scan_fn)[0])

    how = dict((pid, "SIGKILL" if force else "SIGTERM") for pid in targets)
    send(signal.SIGKILL if force else signal.SIGTERM)
    t0 = time.time()
    left = survivors(targets)
    limit = 2.0 if force else wait_s
    while left and time.time() - t0 < limit:
        sleep(0.25)
        left = survivors(left)
    if left and not force:                                   # SIGTERM was not enough: SIGKILL only for the SAME process (starttime)
        for pid, (st, _) in left.items():
            how[pid] = "SIGKILL (SIGTERM for %.0f s was not enough)" % wait_s
            try:
                kill_fn(pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
        sleep(0.5)
    done = 0
    for pid, (st, desc) in sorted(targets.items()):
        alive, state = _alive(pid, st, scan_fn)
        if not alive:
            done += 1
            lines.append("\u2714 pid %d stopped (%s): %s%s" % (pid, how[pid], desc, " [zombie: waiting for its parent]" if state == "Z" else ""))
        else:
            hint = ": state D (waiting for I/O): the kernel cannot kill it until the I/O finishes" if state == "D" else ""
            lines.append("\u2718 pid %d STILL alive (state %s): %s%s" % (pid, state, desc, hint))
    return done, lines


def pids_of_service(name, scan):
    return sorted(pid for pid in scan if service_of(pid) == name)


# ====================================================================================================== CLI (SSH)
def main(argv=None):
    from . import cfg as cfgmod
    argv = list(sys.argv[1:] if argv is None else argv)
    path = os.environ.get("UMON_CONFIG", str(UMON_HOME / "config" / "config.json"))
    if "--config" in argv:
        i = argv.index("--config")
        path = argv[i + 1]
        del argv[i:i + 2]
    try:
        v = cfgmod.load(path)["vps"]
    except cfgmod.ConfigError:
        v = dict(cfgmod.DEFAULTS["vps"])
    kind, val = parse_filter(" ".join(argv))
    S = take(v)
    if kind == "all":
        out = fmt_full(S)
    elif kind:
        out = fmt_filtered(S, kind, val)
    else:
        out = fmt_summary(S)
    sys.stdout.buffer.write((out + "\n").encode("utf-8", "replace"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
