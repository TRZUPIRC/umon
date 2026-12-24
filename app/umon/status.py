import sys as _s; from pathlib import Path as _P; _s.path.insert(0, str(_P(__file__).resolve().parents[2])); from umon_env import UMON_HOME
"""Compact `/umon status` view (v1.14.0, T22; v1.15.0 TOP 5 + history in a box): cek_vps-style blocks (RAM/CPU, account -> project -> process) + HISTORY of the last 1 hour.

Top part (monospace, <pre> in Telegram):
======================================
[ CentOS 7 OpenVZ | 2.6.32 | Up 8d 1h ]
======================================
RAM : 1.00GB  / 235MB(23%)   789MB(77%)      total / used / free
CPU : 1.40GHz / 0.47GHz(33%) 0.93GHz(67%)
[ alice  1000  0.78GHz(55.6%) 226MB(22%) ]  per account, then per project:  NAME[process count] main-pid CPU RAM

Bottom part (plain text, may wrap): health + spikes/errors within the last `vps.status.history_minutes`
(hot collector samples, peaks, stalled collector, service crashes from the ledger, OpenVZ failcnt rises).

CPU GHz = CPU percent from /proc/stat x capacity (cpu_cap_percent/100 cores) x MHz from /proc/cpuinfo; or set `vps.status.cpu_ghz`
(total GHz quota of the VPS) when the MHz in the container is not representative. Parent CPU already includes dead children (short curl/shell), so
polling that spawns many processes shows on the parent row.

Project grouping: per FOLDER under /home/<account>/ (cwd or path on the command line; `vps.status.group_by`: folder|label,
`folder_depth`), manual `vps.labels` names always win.

Used by: umon-ctl (`/umon status`) and SSH: `python3 -m umon.status` / `umon status`. Only /proc + state files; Python 3.6.
"""
import html
import os
import re
import sys
import textwrap
import time

from . import diskuse, heartbeat, history, statusmodel, util, vps
from .i18n import tr

GROUP_W = 46              # max line width inside a group block (name + unit/PID + CPU(%) + RAM(%) with aligned columns)
BAR_W = 38                # max block line width (phone screen about 40 chars; longer wraps)
NEW_W = 38                # frame/line width of the new format (T28-9): name 15 + CPU column 11 + space + RAM column 11 = 38 (phones fit about 40)
NAME_W = 15               # name column width of the new format
W_CPU, W_RAM, W_DSK = 7, 7, 9   # ZG-3f: three number columns (CPU GHz, RAM GB, Disk GB) without percent; 15 + 7 + 7 + 9 = 38
TOTAL_MAX = 3400          # message text limit (Telegram 4096; notify.MAX_TEXT 3500) after HTML escaping
ALWAYS_HIDE = ("su", "sudo")   # login wrappers, not projects: never a block of their own (CPU/RAM still counted in Other)
SMALL_PCT = 5.0           # system accounts (uid < 1000) below this (CPU and RAM) get one line only
HELPERS = vps.GENERIC_LABELS + ("ffmpeg", "ffprobe", "sleep", "wget", "grep", "awk", "sed", "cat", "tail", "head", "xargs",
                                "nice", "ionice", "flock", "setsid", "nohup", "import", "convert")
_HOST = re.compile(r"^(python[0-9.]*|perl|ruby|node|php|bash|sh|dash|zsh)$")
# default project names (v1.15.1; UTILITIES = umon); your vps.labels always win. Matches when the text is in the process command line.
DEFAULT_RULES = (("umon.collector", "utilities"), ("umon.ctl", "utilities"))
BC_LABEL = {"numproc": "process count", "numfile": "open files", "physpages": "RAM", "kmemsize": "kernel memory"}


# ------------------------------------------------------------------------------------------------ system info
def _read(path, n=4096):
    try:
        with open(path, "r", errors="replace") as f:
            return f.read(n)
    except (IOError, OSError):
        return ""


def os_name():
    for path in ("/etc/centos-release", "/etc/redhat-release"):
        m = re.search(r"^(.+?)(?:\s+Linux)?\s+release\s+(\d+)", _read(path))
        if m:
            return "%s %s" % (m.group(1).strip(), m.group(2))
    d = {}
    for line in _read("/etc/os-release").splitlines():
        k, _, val = line.partition("=")
        d[k] = val.strip().strip('"')
    if d.get("NAME"):
        name = re.sub(r"\s+(GNU/)?Linux$", "", d["NAME"])
        return ("%s %s" % (name, d.get("VERSION_ID", ""))).strip()
    return "Linux"


def virt_name():
    if os.path.exists("/proc/vz") and not os.path.exists("/proc/bc"):
        return "OpenVZ"
    if os.path.exists("/proc/user_beancounters"):
        return "OpenVZ"
    if os.path.exists("/.dockerenv"):
        return "Docker"
    if "lxc" in _read("/proc/1/cgroup") or "container=lxc" in _read("/proc/1/environ"):
        return "LXC"
    if " hypervisor" in _read("/proc/cpuinfo", 65536):
        return "VM"
    return ""


def kernel_short():
    try:
        return os.uname().release.split("-")[0]
    except (AttributeError, OSError):
        return "?"


def fmt_up(sec):
    sec = int(max(sec or 0, 0))
    d, r = divmod(sec, 86400)
    h, r = divmod(r, 3600)
    m = r // 60
    if d:
        return "%dd %dh" % (d, h)
    return "%dh %dm" % (h, m) if h else "%dm" % m


def cpu_mhz():
    """Average 'cpu MHz' from /proc/cpuinfo (None if absent)."""
    vals = []
    for line in _read("/proc/cpuinfo", 262144).splitlines():
        if line.lower().startswith("cpu mhz"):
            try:
                x = float(line.split(":", 1)[1])
                if x > 0:
                    vals.append(x)
            except (IndexError, ValueError):
                pass
    return sum(vals) / len(vals) if vals else None


def total_ghz(S, v):
    """Total VPS GHz quota: vps.status.cpu_ghz if set, else MHz x capacity (cap/100 cores). None if unknown."""
    st = (v or {}).get("status") or {}
    if st.get("cpu_ghz"):
        return float(st["cpu_ghz"])
    mhz = cpu_mhz()
    cap = S.get("cpuCap") or 0
    return mhz * cap / 100.0 / 1000.0 if (mhz and cap) else None


# ------------------------------------------------------------------------------------------------ number formats
def _p(x):
    return max(0.0, min(100.0, x))


def f_size(mb):
    """GB with 2 decimals, no unit: 240 MB -> 0.23."""
    return "%.2f" % (mb / 1024.0)


def f_cpu(share, ghz, dec=1):
    """share = % of total VPS CPU -> 'GHz percent' without units: '0.43 30.7%'."""
    if ghz:
        return "%.2f %.1f%%" % (ghz * share / 100.0, share)
    return "%.1f%%" % share


def f_ram(mb, total, dec=1):
    return "%s %.1f%%" % (f_size(mb), mb * 100.0 / total if total else 0.0)


def proc_name(p):
    """Short process name: script name for python/bash/...; `python3 -m umon.collector` -> umon; else program name."""
    toks = (p.get("args") or "").split()
    if not toks:
        return (p.get("comm") or "?")[:16]
    base = os.path.basename(toks[0]).lstrip("-").rstrip(":,") or (p.get("comm") or "?")
    if _HOST.match(base):
        i = 1
        while i < len(toks):
            t = toks[i]
            if t == "-m" and i + 1 < len(toks):
                return re.sub(r"[^A-Za-z0-9._-]", "", toks[i + 1].split(".")[0])[:16] or base
            if t == "-c":
                return base
            if t.startswith("-"):
                i += 1
                continue
            return re.sub(r"\.[A-Za-z0-9]{1,4}$", "", os.path.basename(t))[:16] or base
    return base[:16]


# ------------------------------------------------------------------------------------------------ account -> project -> process tree
_HOME = re.compile(r"^/home/[^/]+/((?:[^/\s]+/){0,%d}[^/\s]+)/")


def folder_of(p, depth=1, readlink=os.readlink):
    """Project folder under /home/<account>/ (e.g. /home/<user>/myapp/run.py -> 'myapp'). From the process cwd (needs root/owner), then from command-line paths. Hidden folders (.config, .local) and files directly in home are ignored. None if none."""
    rx = re.compile(_HOME.pattern % (max(1, depth) - 1))
    cands = []
    try:
        cands.append(readlink("/proc/%d/cwd" % p["pid"]) + "/")
    except OSError:
        pass
    cands += [t.split("=", 1)[-1] for t in (p.get("args") or "").split()]
    for c in cands:
        m = rx.match(c if c.endswith("/") or "/" in c[1:] else c)
        if m and not any(part.startswith(".") for part in m.group(1).split("/")):
            return m.group(1).replace("/", "-")
    return None


def _project_label(p, by_pid, labeler, helpers, depth=12, group_by="folder", fdepth=1, rules=()):
    """Project name of process p. Helper processes (curl, ffmpeg, sh, ...) follow their parent's project (ppid chain, same account)."""
    def key(q):
        args = q.get("args") or ""
        for m, n in rules:                         # manual vps.labels names always win
            if m in args:
                return n
        if group_by == "folder":
            f = folder_of(q, fdepth)
            if f:
                return vps.slug(f)
        return labeler(q)
    lab = key(p)
    q = p
    while (labeler(q) in helpers or not lab) and depth > 0:
        par = by_pid.get(q["ppid"])
        if par is None or par["user"] != p["user"] or par["pid"] == q["pid"]:
            break
        lab, q, depth = key(par), par, depth - 1
    return lab if (lab and labeler(q) not in helpers) else key(p)


def tree(S, labeler, helpers=HELPERS, group_by="folder", fdepth=1, rules=(), hide=()):
    """-> list of accounts (CPU desc): {user, uid, share, rss, groups: [{name, n, pid, share, rss, rows: [(name, pid, share, rss)]}]}.
    share = % of total VPS CPU. Process CPU = own + dead children (short processes it spawned).
    """
    cap = S.get("cpuCap") or 100.0
    by_pid = dict((p["pid"], p) for p in S["procs"] if not p.get("kernel"))
    users = {}
    for p in by_pid.values():
        u = users.setdefault(p["user"], {"user": p["user"], "uid": p["uid"], "cpu": 0.0, "rss": 0.0, "g": {}})
        c = p["cpu"] + p.get("ccpu", 0.0)
        name = _project_label(p, by_pid, labeler, helpers, 12, group_by, fdepth, rules)
        g = u["g"].setdefault(name, {"name": name, "cpu": 0.0, "rss": 0.0, "procs": []})
        for x in (u, g):
            x["cpu"] += c
            x["rss"] += p["rssMb"]
        g["procs"].append((p, c))
    out = []
    for u in users.values():
        groups = []
        for g in u["g"].values():
            ps = sorted(g["procs"], key=lambda pc: (-pc[1], -pc[0]["rssMb"], pc[0]["pid"]))
            agg = {}                               # v1.17.1: one row per process NAME: count, highest PID, summed CPU/RAM
            for q, c in ps:
                a = agg.setdefault(proc_name(q), {"n": 0, "pid": 0, "cpu": 0.0, "rss": 0.0})
                a["n"] += q.get("nproc", 1)
                a["pid"] = max(a["pid"], q["pid"])
                a["cpu"] += c
                a["rss"] += q["rssMb"]
            rows = [("%s(%d)" % (nm, a["n"]) if a["n"] > 1 else nm, a["pid"], a["cpu"] * 100.0 / cap, a["rss"])
                    for nm, a in sorted(agg.items(), key=lambda kv: (-kv[1]["cpu"], -kv[1]["rss"], kv[0]))]
            svc = {}                               # group systemd unit = the service with the most CPU (user-session/standalone are not units)
            for q, c in ps:
                sv = q.get("svc") or ""
                if sv.endswith(".service"):
                    svc[sv] = svc.get(sv, 0.0) + c
            unit = re.sub(r"\.service$", "", sorted(svc.items(), key=lambda kv: (-kv[1], kv[0]))[0][0]) if svc else ""     # '.service' hidden; /umon restart|start|stop|status app1 still use it behind the scenes
            groups.append({"name": g["name"], "n": sum(pc[0].get("nproc", 1) for pc in ps), "pid": max(pc[0]["pid"] for pc in ps), "unit": unit,
                           "share": g["cpu"] * 100.0 / cap, "rss": g["rss"], "rows": rows})
        groups = [g for g in groups if g["name"] not in hide]      # e.g. sshd: not a project (account total still counts it)
        groups.sort(key=lambda g: (-g["share"], -g["rss"], g["name"]))
        out.append({"user": u["user"], "uid": u["uid"], "share": u["cpu"] * 100.0 / cap, "rss": u["rss"], "groups": groups})
    out.sort(key=lambda u: (-u["share"], -u["rss"], u["user"]))
    return out


def _bar(w=BAR_W):
    return "=" * min(w, BAR_W)


def _cut(line, w=BAR_W):
    return line if len(line) <= w else line[:w]


def _user_head(u, ghz, rtot):
    h = "[ %s %s %s %s ]" % (u["user"], u["uid"], f_cpu(u["share"], ghz), f_ram(u["rss"], rtot))
    return h if len(h) <= BAR_W else _cut(h.replace("[ ", "[").replace(" ]", "]"))


def _user_block(u, ghz, rtot, max_rows, merge_tiny=False):
    head = _user_head(u, ghz, rtot)
    blocks = []                                    # per group: [(name, column2, cpu, ram)], first row = group title
    tiny = [g for g in u["groups"] if merge_tiny and g["share"] < 0.3 and (g["rss"] * 100.0 / rtot if rtot else 0) < 2.0]
    if len(tiny) < 2:
        tiny = []
    cp = lambda sh: ("%.2f(%.1f%%)" % (ghz * sh / 100.0, sh)) if ghz else "%.1f%%" % sh
    rp = lambda mb: "%s(%.1f%%)" % (f_size(mb), mb * 100.0 / rtot if rtot else 0.0)
    for g in u["groups"]:
        if g in tiny:
            continue
        rows = g["rows"]
        if max_rows is not None and len(rows) > max_rows:
            rest = rows[max_rows:]
            rows = rows[:max_rows] + [("+%d more" % len(rest), "", sum(r[2] for r in rest), sum(r[3] for r in rest))]
        lines = [("%s[%d]" % (g["name"].upper(), g["n"]), g.get("unit") or g["pid"], g["share"], g["rss"])] + list(rows)
        blocks.append([(n, str(pid), cp(sh), rp(rs)) for n, pid, sh, rs in lines])
    if tiny:
        blocks.append([("+%d small projects" % len(tiny), "", cp(sum(g["share"] for g in tiny)), rp(sum(g["rss"] for g in tiny)))])
    bar = _bar()
    _s = globals().get("S") or {}
    _don = bool(globals().get("don", True))
    ku = "%s · %s" % (kernel_short(), fmt_up(_s.get("uptime", 0)))
    ku = ku.replace(" · ", "·") if len(ku) > NAME_W else ku
    L = [bar, head, bar, _line3(ku[:NAME_W], "CPU", "RAM", "DISK" if _don else "")]
    for b in blocks:                               # column widths computed PER GROUP: straight, aligned, one space between columns
        nw0 = max(len(c[0]) for c in b)
        cw, rw = [max(len(c[i]) for c in b) for i in (2, 3)]
        pw = max(len(c[1]) for c in b)
        if nw0 + pw + cw + rw + 3 > GROUP_W:
            pw_rows = max([len(c[1]) for c in b[1:]] or [0])             # the PID column of process rows must not be cut
            pw = max(pw_rows, min(pw, GROUP_W - nw0 - cw - rw - 3), 4)
            b = [(c[0], c[1][:pw], c[2], c[3]) for c in b]
        nw = min(nw0, GROUP_W - pw - cw - rw - 3)                         # name is cut only if still too wide
        def nm(c, first):                          # group title: cut the name, NOT the count ('MY-APP[2]' -> 'MY-AP[2]')
            n = c[0]
            if first and len(n) > nw and "[" in n:
                head, _, rest = n.partition("[")
                n = head[:max(1, nw - len(rest) - 1)] + "[" + rest
            return n[:nw]
        body = [_cut("%-*s %-*s %*s %*s" % (nw, nm(c, i == 0), pw, c[1], cw, c[2], rw, c[3]), GROUP_W) for i, c in enumerate(b)]
        width = min(max(len(l) for l in body), GROUP_W)
        L += [body[0], "-" * width] + body[1:] + [""] if len(body) > 1 else [body[0], ""]
    return L


def top5_block(S, ghz, rtot, n=5):
    """Two side-by-side columns: 5 largest PROCESS NAMES by CPU | RAM (v1.15.2). Same-named processes of all accounts are summed
    (e.g. all curl become one 'curl' row); parent CPU already includes dead children, as in the process rows above.
    Each column 18 chars: name(7) GHz(4) percent -> '0.25 17.9%'; line <= BAR_W."""
    cap = S.get("cpuCap") or 100.0
    apps = {}
    for p in S["procs"]:
        if p.get("kernel") or proc_name(p) in ALWAYS_HIDE:
            continue
        a = apps.setdefault(proc_name(p), [0.0, 0.0])
        a[0] += (p["cpu"] + p.get("ccpu", 0.0)) * 100.0 / cap
        a[1] += p["rssMb"]
    if not apps:
        return []
    cpu = sorted(apps.items(), key=lambda kv: (-kv[1][0], -kv[1][1], kv[0]))[:n]
    ram = sorted(apps.items(), key=lambda kv: (-kv[1][1], -kv[1][0], kv[0]))[:n]

    def c_cpu(name, share):
        val = ("%.2f %.1f%%" % (ghz * share / 100.0, share)) if ghz else ("%.1f%%" % share)
        return ("%-7s %s" % (name[:7], val))[:18]

    def c_ram(name, mb):
        pct = mb * 100.0 / rtot if rtot else 0.0
        return ("%-7s %s %.1f%%" % (name[:7], f_size(mb), pct))[:18]
    bar = _bar()
    L = [bar, "%-18s  %s" % ("TOP 5 CPU", "TOP 5 RAM"), bar]
    for i in range(max(len(cpu), len(ram))):
        x = c_cpu(cpu[i][0], cpu[i][1][0]) if i < len(cpu) else ""
        y = c_ram(ram[i][0], ram[i][1][1]) if i < len(ram) else ""
        L.append(("%-18s  %s" % (x, y)).rstrip())
    return L                                       # v1.16.0: no closing line; history has its own ==== frame


def render_top_legacy(S, v, labeler, max_rows=8, helpers=HELPERS, merge_tiny=False):
    """Monospace part -> text, OLD layout (account -> project -> process). Used when `vps.status.layout` = \"old\"."""
    ghz = total_ghz(S, v)
    rtot = S.get("ramTotalMb") or 0
    head = _cut("[ %s%s %s Up %s ]" % (os_name(), (" " + virt_name()) if virt_name() else "", kernel_short(), fmt_up(S.get("uptime", 0))))
    bar = _bar()
    L = [bar, head, bar, ""]
    st = (v or {}).get("status") or {}
    rules = [(x["match"], vps.slug(x["name"])) for x in (v or {}).get("labels") or []] + list(DEFAULT_RULES)
    users = tree(S, labeler, helpers, st.get("group_by", "folder"), int(st.get("folder_depth", 1)), rules,
                 set(vps.slug(x) for x in list(st.get("hide", ["sshd"])) + list(ALWAYS_HIDE)))
    shown = [u for u in users if u["groups"] and (u["uid"] >= 1000 or u["share"] >= SMALL_PCT)]     # accounts detailed below
    if rtot:
        used = min(float(S["ramUsedMb"]), float(rtot))
        up = int(round(_p(used * 100.0 / rtot)))
        up = round(_p(used * 100.0 / rtot), 1)
        L.append(_cut("RAM GB  %s | %s %.1f%% | %s %.1f%%" % (f_size(rtot), f_size(used), up, f_size(rtot - used), 100 - up)))
    cp = _p(S["cpuPct"])
    if ghz:
        L.append(_cut("CPU GHz %.2f | %.2f %.1f%% | %.2f %.1f%%" % (ghz, ghz * cp / 100.0, cp, ghz * (100 - cp) / 100.0, 100 - cp)))
    else:
        L.append("CPU %.1f%% used · %.1f%% free" % (cp, 100 - cp))
    # Other = VPS total minus all accounts detailed below: system processes (root etc.), kernel, untraced short processes.
    o_cpu = max(0.0, cp - sum(u["share"] for u in shown))
    o = "CPU " + (("%.2f %.1f%%" % (ghz * o_cpu / 100.0, o_cpu)) if ghz else ("%.1f%%" % o_cpu))
    if rtot:
        o_ram = max(0.0, min(float(S["ramUsedMb"]), float(rtot)) - sum(u["rss"] for u in shown))
        o += " | RAM %s %.1f%%" % (f_size(o_ram), _p(o_ram * 100.0 / rtot))
    L.append(_cut("Other " + o))                 # one line: VPS total minus detailed accounts
    L.append("")
    for u in shown:
        L += _user_block(u, ghz, rtot, max_rows, merge_tiny)
    t5 = top5_block(S, ghz, rtot)
    if t5:
        L += t5
    while L and L[-1] == "":
        L.pop()
    return "\n".join(L)


# ------------------------------------------------------------------------------------------------ new format (v1.18.0, T28-2)
def _fit(name, suffix, w=NAME_W):
    """'name[suffix]' <= w chars: the NAME is cut, not the count ('systemd-journald[1]' -> 'systemd-journal[1]')."""
    return name[:max(1, w - len(suffix))] + suffix


def _pct(x):
    return "%d%%" % round(x) if x >= 99.95 else "%.1f%%" % x      # 100.0% -> 100% (still fits 11 chars)


def _c_cpu(share, ghz):
    return ("%.2f(%s)" % (ghz * share / 100.0, _pct(share))) if ghz else _pct(share)


def _c_ram(mb, total):
    return ("%.2f(%s)" % (mb / 1024.0, _pct(mb * 100.0 / total if total else 0.0))) if total else "%.2f" % (mb / 1024.0)


def _line(label, cpu, ram):
    return ("%-*s%11s %11s" % (NAME_W, label, cpu, ram)).rstrip()


def _dec(st):
    """Decimals in the status view (ZG-3f): default 1, `vps.status.decimals` 0-2."""
    try:
        return max(0, min(2, int((st or {}).get("decimals", 1))))
    except (TypeError, ValueError):
        return 1


def _n_cpu(share, ghz, dec):
    return ("%.*f" % (dec, ghz * share / 100.0)) if ghz else _pct(share)       # without GHz (unknown) keep percent: it is all there is


def _n_ram(mb, total, dec):
    return ("%.*f" % (dec, mb / 1024.0)) if total else ""


def _n_dsk(v, dec, on=True):
    """MB -> GB. None = row without a folder ('-'); False = not computed yet ('?'); on=False = disk column off."""
    if not on:
        return ""
    return "-" if v is None else ("?" if v is False else "%.*f" % (dec, v / 1024.0))


def _line3(label, cpu, ram, dsk):
    return ("%-*s%*s%*s%*s" % (NAME_W, label, W_CPU, cpu, W_RAM, ram, W_DSK, dsk)).rstrip()


def _dsum(rs):
    """Disk total of rows merged into ('+N more'): number if any, '?' if some not computed, None if none has a folder."""
    vals = [r.get("dsk") for r in rs]
    nums = [v for v in vals if isinstance(v, float)]
    if any(v is False for v in vals):
        return False
    return sum(nums) if nums else None


def _tiny(r, total):
    return r["n"] > 0 and r["share"] < 0.1 and (r["rss"] * 100.0 / total if total else r["rss"]) < 0.5


def _merge_tiny(clusters, total, only=None):
    """Near-zero rows in each group are merged into one '+N more' row (only if >= 2)."""
    out = []
    for g in clusters:
        tn = [r for r in g if _tiny(r, total)]
        if len(tn) < 2:
            out.append(g)
            continue
        keep = [r for r in g if r not in tn]
        keep.append({"name": "+%d more" % len(tn), "n": sum(r["n"] for r in tn), "share": sum(r["share"] for r in tn), "rss": sum(r["rss"] for r in tn), "pids": [], "dsk": _dsum(tn)})
        out.append(keep)
    return out


def _prune(blocks, total, level):
    """level 0 = full; 1 = OTHERS: zero rows merged; 2 = projects too; 3 = OTHERS top 5 rows + '+N more' only; 4 = OTHERS title only."""
    out = []
    for b in blocks:
        b = dict(b)
        oth = b["name"] == statusmodel.DEFAULT_OTHERS
        if level >= (1 if oth else 2):
            b["clusters"] = _merge_tiny(b["clusters"], total)
        if oth and level >= 3:
            flat = sorted((r for g in b["clusters"] for r in g), key=lambda r: (-r["share"], -r["rss"], r["name"]))
            keep, rest = flat[:5], flat[5:]
            if rest:
                keep.append({"name": "+%d more" % len(rest), "n": sum(r["n"] for r in rest), "share": sum(r["share"] for r in rest), "rss": sum(r["rss"] for r in rest), "pids": [], "dsk": _dsum(rest)})
            b["clusters"] = [keep]
        if oth and level >= 4:
            b["clusters"] = []
        out.append(b)
    return out


def top5_new(S, ghz, rtot, n=5, dec=1, T=None):
    """TOP 5 CPU | TOP 5 RAM side by side, GHz / GB without percent (ZG-3f); left column 18 chars, gap 1 (title and rows aligned).
    T = M["top"] (diskuse.attach): if filled, THREE columns CPU | RAM | DISK (largest folders in data accounts, GB); cell 12 chars + 2 spaces = 38."""
    cap = S.get("cpuCap") or 100.0
    apps = {}
    for p in S["procs"]:
        if p.get("kernel") or proc_name(p) in ALWAYS_HIDE:
            continue
        a = apps.setdefault(proc_name(p), [0.0, 0.0])
        a[0] += (p["cpu"] + p.get("ccpu", 0.0)) * 100.0 / cap
        a[1] += p["rssMb"]
    if not apps:
        return []
    cpu = sorted(apps.items(), key=lambda kv: (-kv[1][0], -kv[1][1], kv[0]))[:n]
    ram = sorted(apps.items(), key=lambda kv: (-kv[1][1], -kv[1][0], kv[0]))[:n]
    bar = "=" * NEW_W
    if T and (T["items"] or T["pending"]):
        w = (NEW_W - 2) // 3

        def cell(name, val):
            return ("%-*s %s" % (max(1, w - 1 - len(val)), name[:max(1, w - 1 - len(val))], val)).ljust(w)
        L = [bar, " ".join(x.ljust(w) for x in ("TOP %d CPU" % n, "TOP %d RAM" % n, "TOP %d DISK" % n)).rstrip(), bar]
        for i in range(max(len(cpu), len(ram), len(T["items"][:n]))):
            c = cell(cpu[i][0], _n_cpu(cpu[i][1][0], ghz, dec)) if i < len(cpu) else " " * w
            r = cell(ram[i][0], "%.*f" % (dec, ram[i][1][1] / 1024.0)) if i < len(ram) else " " * w
            d = cell(T["items"][i][0], "%.*f" % (dec, T["items"][i][1] / 1024.0)) if i < len(T["items"][:n]) else ""
            L.append((c + " " + r + " " + d).rstrip())
        if T["pending"]:
            L.append("(DISK: some still being counted)" if T["items"] else "(DISK: counting...)")
        return L
    L = [bar, "%-18s %s" % ("TOP 5 CPU", "TOP 5 RAM"), bar]
    for i in range(max(len(cpu), len(ram))):
        x = ("%-6s %s" % (cpu[i][0][:6], _n_cpu(cpu[i][1][0], ghz, dec))) if i < len(cpu) else ""
        y = ("%-6s %s" % (ram[i][0][:6], _n_ram(ram[i][1][1], rtot, dec) or "%.*f" % (dec, ram[i][1][1] / 1024.0))) if i < len(ram) else ""
        L.append(("%-18s %s" % (x, y)).rstrip())
    return L


def render_new(S, v, level=0, disk=None, dwait=False, dcache=None):
    """New layout: 4-column title (name, CPU GHz, RAM GB, Disk GB), USED/IDLE, project + OTHERS blocks (one row per service, groups split by a line), TOP 5.
    ZG-3f: numbers without percent, `vps.status.decimals` (default 1) decimals; Disk column = app folder size (diskuse.py), OTHERS = rest of used disk."""
    st = (v or {}).get("status") or {}
    ghz = total_ghz(S, v)
    dec = _dec(st)
    don = st.get("disk", True) is not False
    M = statusmodel.status_model(S, st, ghz, (v or {}).get("labels"))
    fs_total = (disk or {}).get("totalMb")
    fs_used = (disk or {}).get("usedMb")
    if don:
        diskuse.attach(M, S, st, dcache, dwait, fs_used)
    rtot = M["ramTotalMb"]
    bar, rule = "=" * NEW_W, "-" * NEW_W
    head = _line3(os_name()[:NAME_W], ("%.*fGHz" % (dec, ghz)) if ghz else "", ("%.*fGB" % (dec, rtot / 1024.0)) if rtot else "",
                  ("%.*fGB" % (dec, fs_total / 1024.0)) if (don and fs_total) else "")
    ku = "%s · %s" % (kernel_short(), fmt_up(S.get("uptime", 0)))
    if len(ku) > NAME_W:
        ku = ku.replace(" · ", "·")
    L = [bar, head, bar, _line3(ku[:NAME_W], "CPU", "RAM", "DISK" if don else "")]
    for lab, key in (("USED", "used"), ("IDLE", "idle")):
        if don and fs_total and fs_used is not None:
            dv = fs_used if key == "used" else max(0.0, fs_total - fs_used)
        else:
            dv = None
        L.append(_line3(lab, _n_cpu(M["cpu"][key], ghz, dec), _n_ram(M["ram"][key], rtot, dec), _n_dsk(dv, dec, don and dv is not None)))
    for b in _prune(M["blocks"], rtot, level):
        L += ["", _line3(_fit(b["name"].upper(), "[%d/%d]" % (b["rows"], b["procs"])), _n_cpu(b["share"], ghz, dec), _n_ram(b["rss"], rtot, dec),
                         _n_dsk(b.get("dsk"), dec, don and b.get("dsk") is not None)), bar]
        for i, g in enumerate(b["clusters"]):
            if i:
                L.append(rule)
            for r in g:
                lab = _fit(r["name"], (("[%d]" % r["n"]) + ("+" if r.get("est") else "")) if r["n"] else ("[1]" if r["name"] == statusmodel.RESIDUAL else ""))
                L.append(_line3(lab, _n_cpu(r["share"], ghz, dec), _n_ram(r["rss"], rtot, dec), _n_dsk(r.get("dsk"), dec, don)))
                for sb in r.get("sub") or []:      # T28-10: estimated breakdown of kernel+short: who spawned the short processes
                    lab = ("\u2514 %s x%d" % (sb["name"][:8], sb["n"])) if sb["n"] else "\u2514 " + sb["name"]
                    c = _n_cpu(sb["share"], ghz, dec)
                    L.append(_line3(lab[:NAME_W], ("~" + c) if sb.get("est") else c, "", ""))
        if not b["clusters"]:
            L.pop()                                # OTHERS without rows: title only, no bottom frame
    t5 = top5_new(S, ghz, rtot, dec=dec, T=M.get("top"))
    if t5:
        L += [""] + t5
    return "\n".join(L)


def render_top(S, v, labeler=None, max_rows=8, helpers=HELPERS, merge_tiny=False, level=0, disk=None, dwait=False, dcache=None):
    """Monospace part -> text. `vps.status.layout`: \"new\" (default, T28) or \"old\" (account -> project -> process).
    disk = result of sysinfo.disk_free (total/used for title, USED, IDLE, OTHERS); dwait=True = wait for folder sizing (SSH); dcache = fallback cache file."""
    if ((v or {}).get("status") or {}).get("layout", "new") == "old":
        return render_top_legacy(S, v, labeler, max_rows, helpers, merge_tiny)
    return render_new(S, v, level, disk, dwait, dcache)


# ------------------------------------------------------------------------------------------------ history
def _hm(ms):
    return time.strftime("%H:%M", time.localtime(ms / 1000.0))


def _short(g):
    return re.sub(r"\.service$", "", g or "?")


def hot_episodes(hot, start_ms, now_ms, gap_ms=360000):
    """Hot samples in the window -> episodes [{start, end, n, cpu, ram, load, who, hid}] (gaps <= gap_ms merged)."""
    eps = []
    for h in sorted((h for h in hot or [] if start_ms <= h.get("t", 0) <= now_ms), key=lambda h: h["t"]):
        e = eps[-1] if eps else None
        if e and h["t"] - e["end"] <= gap_ms:
            e["end"] = h["t"]
            e["n"] += 1
        else:
            e = {"start": h["t"], "end": h["t"], "n": 1, "cpu": 0, "ram": 0, "load": 0.0, "hid": 0, "who": {}}
            eps.append(e)
        e["cpu"], e["ram"] = max(e["cpu"], h.get("cpu") or 0), max(e["ram"], h.get("ram") or 0)
        e["load"], e["hid"] = max(e["load"], h.get("load") or 0.0), max(e["hid"], h.get("hid") or 0)
        w = h.get("g") or "culprit unknown"
        e["who"][w] = e["who"].get(w, 0) + 1
    return eps


def history_lines(S, v, now_ms, d, recs, bc_hist, proc_lines=None, failed=None, disk=None, names=None, minutes=60, daily=False, lang="en"):
    """-> (title, [lines]) HISTORY for the last `minutes`. Pure: all input from arguments (easy to test)."""
    names = names or {}
    start = now_ms - minutes * 60000
    lab = "1 h" if minutes % 60 == 0 and minutes == 60 else (("%d h" % (minutes // 60)) if minutes % 60 == 0 else "%d min" % minutes)
    lab = tr(lang, lab) if lab == "1 h" else (tr(lang, "%d h") % (minutes // 60) if minutes % 60 == 0 else lab)
    d = d or {}
    st = (d.get("acc") or {}).get("stall")
    L = [vps.verdict(S, v, proc_lines, failed, disk, (st[0], st[1], now_ms) if st else None, lang)]
    items = []
    eps = hot_episodes(d.get("hot"), start, now_ms)
    more_eps = 0
    if daily and len(eps) > 4:                     # daily report: only the 4 heaviest spikes, in time order
        keep = sorted(sorted(eps, key=lambda e: -e["cpu"])[:4], key=lambda e: e["start"])
        more_eps, eps = len(eps) - 4, keep
    for e in eps:
        who = sorted(e["who"].items(), key=lambda kv: -kv[1])[0][0]
        span = "%s–%s (≈%s)" % (_hm(e["start"]), _hm(e["end"]), vps.fmt_age(max(e["end"] - e["start"], 60000) / 1000.0)) if e["end"] - e["start"] >= 60000 else _hm(e["start"])
        items.append(tr(lang, "\U0001F525 %s · CPU peak %d%% · RAM %d%% · load %.1f · culprit %s%s") % (
            span, e["cpu"], e["ram"], e["load"], _short(who), (tr(lang, " · %d%% untraced") % e["hid"]) if e["hid"] >= 15 else ""))
    if more_eps:
        items.append(tr(lang, "(+%d lighter spikes)") % more_eps)
    if daily or not eps:                           # daily peak shown only if inside the window and not a hot episode (daily report: always)
        for key, nm in (("cpu", "CPU"), ("ram", "RAM")):
            pk = (d.get("peak") or {}).get(key)
            if pk and start <= pk[0] <= now_ms:
                w = pk[2] or {}
                items.append(tr(lang, "\U0001F4C8 Peak %s %d%% at %s%s") % (nm, pk[1], _hm(pk[0]), (" · " + _short(w.get("g"))) if w.get("g") else ""))
    if st and start <= st[1] <= now_ms and st[0] >= 90:
        items.append(tr(lang, "⏸ umon collector stalled %d s at %s (sign of a crowded VPS)") % (st[0], _hm(st[1])))
    crashes = [r for r in recs or [] if start <= r.get("occurredAt", 0) <= now_ms]
    for r in crashes[-4:][::-1]:
        icon = "⚠️" if (r.get("severity") == "warning" or r.get("kind") == "external_restart") else "❌"
        back = (tr(lang, "recovered %s") % vps.fmt_age(r["downtimeSeconds"])) if (r.get("recovered") and r.get("downtimeSeconds") is not None) else (
            tr(lang, "recovered") if r.get("recovered") else tr(lang, "NOT recovered"))
        items.append("%s %s %s · %s%s · %s" % (icon, _hm(r["occurredAt"]), names.get(r.get("process"), r.get("process")), r.get("kind") or tr(lang, "unknown"),
                                               (" (%s)" % r["signal"]) if r.get("signal") else "", back))
    if len(crashes) > 4:
        items.append(tr(lang, "(+%d older events in this window · /umon history)") % (len(crashes) - 4))
    for res, h in sorted((bc_hist or {}).items()):
        if h:
            base = h[0][1]
            for ts, val in h:
                if ts <= start:
                    base = val
            rose = max(0, h[-1][1] - base)
            if rose:
                items.append(tr(lang, "\U0001F6A7 OpenVZ limit: %s refused %d times (failcnt rising)") % (BC_LABEL.get(res, res), rose))
    if not items:
        items.append(tr(lang, "✅ No spikes or errors in the last %s.") % lab)
    since = d.get("since")
    if since and since > start:
        items.append(tr(lang, "(note: spike data is recorded since %s because of the daily reset)") % _hm(since))
    return tr(lang, "HISTORY, LAST %s") % lab.upper(), L + items


def hist_text(title, hl, w=36, lead_bar=True):
    """Body of the HISTORY box (<pre>): framed title, each item wrapped to <= w chars with hanging indent, [Health] reasons split per line.
    Text inside <pre> does not wrap by itself, so it is wrapped here to stay tidy and one COPY CODE tap copies everything."""
    out = ([_bar()] if lead_bar else []) + [title, _bar()]

    def put(text, first="", rest="   "):
        out.extend(textwrap.wrap(text, w, initial_indent=first, subsequent_indent=rest, break_long_words=True, break_on_hyphens=False) or [first.rstrip()])
    for i, line in enumerate(hl):
        if i == 0 and line.startswith("[Health]") and " — " in line:
            head, _, why = line.partition(" — ")
            out.append(head)
            for r in [x.strip() for x in why.split(";") if x.strip()]:
                put(r, "• ", "  ")
        elif line.startswith("("):
            put(line, "", " ")
        else:
            put(line)
    return "\n".join(out)


# ------------------------------------------------------------------------------------------------ assembly
def inputs(cfg):
    """Read state/snapshot/ledger from disk -> (d, recs, bc_hist, proc_lines, names). Never raises."""
    st = util.read_json(cfg["paths"]["state"], {}) or {}
    snap = util.read_json(cfg["paths"]["snapshot"], None)
    names = dict((p["name"], p.get("display_name") or p["name"]) for p in cfg["processes"])
    try:
        recs = history.load_ledger(cfg["paths"]["ledger"])
    except Exception:                              # noqa: BLE001
        recs = []
    return st.get("vps") or {}, recs, st.get("bc") or {}, history._live(snap, dict((k, v) for k, v in names.items())), names


def compose(cfg, S, labeler, failed=None, disk=None, now_ms=None, data=None, daily=False, dwait=False):
    """-> (html, plain). html = <pre>blocks</pre> + history (plain text, HTML-encoded); plain = for SSH / fallback if HTML is rejected."""
    v = cfg["vps"]
    st = v.get("status") or {}
    now_ms = now_ms or util.now_ms()
    d, recs, bc_hist, proc_lines, names = data if data is not None else inputs(cfg)
    title, hl = history_lines(S, v, now_ms, d, recs, bc_hist, proc_lines, failed, disk, names, 1440 if daily else int(st.get("history_minutes", 60)), daily,
                              cfg.get("language", "en"))
    _snap_chk = util.read_json(cfg["paths"]["snapshot"], None)
    _max_age_ms = max(90000, int(cfg.get("interval_seconds", 30)) * 3000)
    if not _snap_chk or not _snap_chk.get("timestampMs") or (now_ms - int(_snap_chk["timestampMs"])) > _max_age_ms:
        hl = [tr(cfg.get("language", "en"), "[Health] NOT MONITORED: umon collector is down or data is stale; history is inactive.")] + [x for x in hl[1:] if not x.startswith("✅")]
    head = None
    if daily:
        lang, lt = cfg.get("language", "en"), time.localtime(now_ms / 1000.0)
        head = tr(lang, "DAILY REPORT \u00b7 ") + time.strftime("%d ", lt) + tr(lang, time.strftime("%b", lt)) + time.strftime(" %Y", lt)
    helpers = tuple(HELPERS) + tuple(st.get("helpers") or ())
    rows = st.get("max_rows", 8)
    # T28-15: no command footer (command list is in /umon help)

    try:                                           # ZQ-4: heartbeat line (only if heartbeat.enabled); read failure = no line
        hb_line = heartbeat.status_line(cfg.get("heartbeat"), util.read_json(cfg["paths"]["snapshot"], None), now_ms)
    except Exception:                              # noqa: BLE001
        hb_line = None

    try:                                           # ZG-3f: folder size cache next to the state file
        dcache = os.path.join(os.path.dirname(cfg["paths"]["state"]), "disk.json")
    except (KeyError, TypeError):
        dcache = None

    def build(r, tiny=False, level=0):
        top = render_top(S, v, labeler, r, helpers, tiny, level, disk, dwait, dcache)
        hist = hist_text(title, hl)
        box = "%s\n\n%s" % (top, hist)                 # one box: blocks + history, COPY CODE copies everything
        if head:                                       # daily report: framed title on top, the rest same as /umon status
            box = "%s\n%s\n%s" % (_bar(), head, box)
        if hb_line:
            box += "\n" + hb_line
        plain = box
        h = "<pre>%s</pre>" % html.escape(box, quote=False)
        return h, plain
    rows = max(1, int(rows if rows is not None else 8))
    if st.get("layout", "new") == "old":
        stages = [(rows, False, 0)] + [(r, False, 0) for r in (5, 3) if r < rows] + [(r, True, 0) for r in (min(rows, 3), 2, 1) if r <= rows]
    else:                                          # new format: trim step by step by level (zero rows merged, OTHERS summarized)
        stages = [(rows, False, lv) for lv in range(5)]
    for r, tiny, lv in stages:                     # trim in steps; never down to 0 rows
        h, plain = build(r, tiny, lv)
        if len(plain) <= TOTAL_MAX and len(h) <= TOTAL_MAX + 400:
            break
    if len(h) > TOTAL_MAX + 400:                   # still too long: drop extra history from the end
        hl = hl[:1] + hl[1:7]
        h, plain = build(1, True, 4)
    return h, plain[:4000]


def main(argv=None):
    from . import cfg as cfgmod
    from . import sysinfo
    argv = list(sys.argv[1:] if argv is None else argv)
    path = os.environ.get("UMON_CONFIG", str(UMON_HOME / "config" / "config.json"))
    if "--config" in argv:
        i = argv.index("--config")
        path = argv[i + 1]
    try:
        cfg = cfgmod.load(path)
    except cfgmod.ConfigError as e:
        sys.stderr.write("invalid config: %s\n" % e)
        return 2
    v = cfg["vps"]
    S = vps.take_avg(v, 3)
    if "--rows" in argv:                          # T28-3: processes per status row + reason (for rename/clusters/labels)
        sys.stdout.buffer.write((statusmodel.explain(S, v.get("status"), v.get("labels")) + "\n").encode("utf-8", "replace"))
        return 0
    names = [a for i, a in enumerate(argv) if not a.startswith("--") and not (i > 0 and argv[i - 1] == "--config")]
    if names:                                      # T28-6: umon status <name> over SSH
        from . import detail, tgcmd
        R, view = detail.status_for(S, v, names[0], tgcmd.CommandPoller._sysctl, None, total_ghz(S, v))
        sys.stdout.buffer.write(((view[1] if view else R["msg"]) + "\n").encode("utf-8", "replace"))
        return 0 if view else 1
    _h, plain = compose(cfg, S, vps.make_labeler(v, cfg["processes"]), vps.failed_units(5, v["ignore_units"]), sysinfo.disk_free(cfg["paths"]["disk_path"]), dwait=True)
    sys.stdout.buffer.write((plain + "\n").encode("utf-8", "replace"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
