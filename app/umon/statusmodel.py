"""Data model for the new `/umon status` format (T28-1): pure functions, no rendering and no /proc reads.

status_model(S, st, ghz) -> dict:
  {"ghz": float|None, "ramTotalMb": float,
   "cpu": {"used": %, "kern": %, "idle": %},          # % of total VPS CPU; used = sum of blocks (PROJECT + OTHERS); "kern" = leftover, now the `kernel+short` row in OTHERS
   "ram": {"used": MB, "kern": MB, "idle": MB},
   "blocks": [{"name": "PROJECT", "rows": 12, "procs": 27, "share": %, "rss": MB,
               "clusters": [[{"name": "app2", "n": 5, "share": %, "rss": MB, "pids": [..]}, ...], ...]},
              {"name": "OTHERS", ...}]}

Rules:
- Project block members: processes whose name matches a `clusters` pattern, or owned by uid >= 1000 and not a shell/login. The rest is OTHERS.
- Row name: in the project = systemd unit name (without .service), else program name; in OTHERS = program name (kernel: comm; helpers such as curl under a unit use the unit name).
  `rename` {name: new_name} fixes names. Unit-less helpers (curl, ffmpeg, sh, ...) follow their parent (same account, parent not login/sshd).
- `vps.labels` ({match, name}) always wins: a process whose command line contains `match` becomes row `name` in the project block.
- Group patterns may be `args:<piece>` = matches when the command line contains it (e.g. `args:/myapp/`).
- Row groups = order of `clusters` / `other_clusters` (fnmatch, lowercase); unmatched rows go to the last 'other' group; kernel is always last.
  Within a group: CPU desc, RAM desc, smallest PID (older first), name.
- Row CPU/RAM = own + dead children (CPU) / RSS. Leftover (kernel, untraced short processes) = `kernel+short` row (n=0) in OTHERS, always last, so USED = PROJECT + OTHERS ALWAYS (T28-9).
  If rows exceed 100% CPU or RSS exceeds used RAM (shared pages counted twice), rows are scaled proportionally.
Standard library only; Python 3.6.
"""
import fnmatch

LOGIN = ("bash", "sh", "dash", "zsh", "su", "sudo", "sshd", "sftp-server", "ssh", "scp", "login", "agetty", "getty")
DEFAULT_CLUSTERS = [["umon*"], ["cloudflared", "nginx"]]
DEFAULT_OTHER_CLUSTERS = [["sshd", "bash", "su", "sudo", "agetty", "getty*", "login"],
                          ["systemd*", "rsyslog*", "crond", "dbus*", "udev*"],
                          ["sendmail", "sm-*", "oidentd", "saslauthd"]]
DEFAULT_PROJECT = "USER"
DEFAULT_OTHERS = "OTHERS"
UNKNOWN = "unclear"
RESIDUAL = "Kernel"        # leftover row in OTHERS: kernel work + processes born and dead between two samples (n = 0, no PID)


def _prog(p):
    if p.get("kernel"):
        return p.get("comm") or "?"
    from . import status                      # deferred import: status.py later uses this module
    return status.proc_name(p)


def _unit(p):
    sv = p.get("svc") or ""
    return sv[:-8] if sv.endswith(".service") else ""


def _match(name, pats, args=""):
    """fnmatch pattern on the name (lowercase), or `args:piece` on the command line. -> matching pattern or None."""
    n = (name or "").lower()
    a = (args or "").lower()
    for x in pats:
        x = str(x).lower()
        if x.startswith("args:"):
            if x[5:] and x[5:] in a:
                return x
        elif fnmatch.fnmatchcase(n, x):
            return x
    return None


def _cluster_index(names, args, clusters):
    for i, pats in enumerate(clusters):
        if any(_match(n, pats, args) for n in names if n) or _match("", pats, args):
            return i
    return len(clusters)                       # 'other' group


def _helpers():
    from . import status
    return set(status.HELPERS)


def _root(p, by_pid, helpers):
    """Helper without a unit (curl, sh, ...) -> nearest non-helper parent (same account, parent not login/sshd)."""
    depth = 12
    while depth > 0 and not p.get("kernel") and not _unit(p) and _prog(p) in helpers:
        q = by_pid.get(p["ppid"])
        if q is None or q["pid"] == p["pid"] or q.get("kernel") or q["user"] != p["user"] or _prog(q) in LOGIN:
            break
        p, depth = q, depth - 1
    return p


def _slug(x):
    from . import vps
    return vps.slug(x)


def _classify(S, st=None, labels=None):
    """-> list of {p, root, block 'proj'|'oth', name, why, hidden}: one entry per process, each process in exactly one row."""
    st = st or {}
    clusters = st.get("clusters") or DEFAULT_CLUSTERS
    rename = dict((str(k).lower(), v) for k, v in (st.get("rename") or {}).items())
    hide = set(str(x).lower() for x in (st.get("hide_rows") or ()))
    rules = [(x["match"], _slug(x["name"])) for x in (labels or []) if x.get("match") and x.get("name")]
    helpers = _helpers()
    procs = list(S.get("procs") or [])
    by_pid = dict((p["pid"], p) for p in procs)
    out = []
    for p in procs:
        r = _root(p, by_pid, helpers)
        unit, prog = _unit(r), _prog(r)
        args = r.get("args") or ""
        why = "follows parent %d" % r["pid"] if r is not p else ""
        lab = next((n for m, n in rules if m in args), None)
        pat = None if r.get("kernel") else next((m for m in (_match(x, c, args) for c in clusters for x in (unit, prog)) if m), None) or \
            next((m for m in (_match("", c, args) for c in clusters) if m), None)
        user_proj = (not r.get("kernel")) and r.get("uid", 0) >= 1000 and prog not in LOGIN
        if lab:
            block, name, why = "proj", lab, (why + "; " if why else "") + "vps.labels"
        elif pat or user_proj:
            block, name = "proj", (unit or prog)
            why = (why + "; " if why else "") + ("pattern %s" % pat if pat else "account uid %d" % r.get("uid", 0))
        else:
            block = "oth"
            name = unit if (unit and prog in helpers) else prog
            why = (why + "; " if why else "") + ("kernel" if r.get("kernel") else "not a project")
        name = str(rename.get(name.lower(), name))
        out.append({"p": p, "root": r, "block": block, "name": name, "why": why, "hidden": name.lower() in hide})
    return out


def _residual_sub(S, cls, kern_cpu):
    """ESTIMATED breakdown of the `kernel+short` leftover (T28-10/11): parents of short processes (S['spawn']) -> same ROW names as status.
    A parent with a row (e.g. app1 in PROJECT) gets its share in its own row (fair, T28-11); others stay under kernel+short.
    Leftover CPU is split by spawned count, only for the visible fork fraction (visible / all forks = rate x dt).
    The rest is `unclear` (kernel/IO work, processes that died too fast, detached daemons). -> [{name, n, share, est}]"""
    sp = [x for x in (S.get("spawn") or []) if x.get("n")]
    seen = sum(x["n"] for x in sp)
    rate, dt = S.get("fork"), S.get("sampleDt")
    total = (rate * dt) if (rate is not None and dt) else 0.0
    cover = min(1.0, seen / total) if total > 0 else (1.0 if seen else 0.0)
    byname = dict((c["p"]["pid"], (c["block"], c["name"])) for c in cls if not c["hidden"])
    agg = {}
    for x in sp:
        blk, nm = byname.get(x.get("ppid")) or (None, "pid %d" % x["ppid"] if x.get("ppid") else "?")
        e = agg.setdefault((blk, nm), 0)
        agg[(blk, nm)] = e + x["n"]
    sub = []
    if seen and cover > 0:
        for (blk, nm), n in sorted(agg.items(), key=lambda kv: (-kv[1], kv[0][1])):
            sub.append({"name": nm, "block": blk, "n": n, "share": kern_cpu * cover * n / float(seen), "est": True})
    return sub


def status_model(S, st=None, ghz=None, labels=None):
    st = st or {}
    clusters = st.get("clusters") or DEFAULT_CLUSTERS
    others_cl = st.get("other_clusters") or DEFAULT_OTHER_CLUSTERS
    pname = st.get("project_name") or DEFAULT_PROJECT
    cap = float(S.get("cpuCap") or 100.0)
    rows = {"proj": {}, "oth": {}}            # block -> {name: row}
    cls = _classify(S, st, labels)
    for c in cls:
        if c["hidden"]:
            continue
        p = c["p"]
        row = rows[c["block"]].setdefault(c["name"], {"name": c["name"], "n": 0, "share": 0.0, "rss": 0.0, "pids": [], "args": ""})
        row["n"] += p.get("nproc", 1)
        row["share"] += (p.get("cpu", 0.0) + p.get("ccpu", 0.0)) * 100.0 / cap
        row["rss"] += p.get("rssMb", 0.0)
        row["pids"].append(p["pid"])
        if not row["args"] or p["pid"] == min(row["pids"]):
            row["args"] = c["root"].get("args") or ""
        row["kernel"] = row.get("kernel", True) and bool(p.get("kernel"))
    allrows = [r for b in rows.values() for r in b.values()]
    tracked = sum(r["share"] for r in allrows)
    if tracked > 100.0:                        # rows must not add up to more than the whole CPU
        f = 100.0 / tracked
        for r in allrows:
            r["share"] *= f
        tracked = 100.0
    cpu_used = min(100.0, max(float(S.get("cpuPct") or 0.0), tracked))
    total = float(S.get("ramTotalMb") or 0.0)
    used = min(float(S.get("ramUsedMb") or 0.0), total) if total else float(S.get("ramUsedMb") or 0.0)
    trk = sum(r["rss"] for r in allrows)
    if trk > used > 0:                         # RSS counts shared pages repeatedly -> scale to used RAM
        f = used / trk
        for r in allrows:
            r["rss"] *= f
        trk = used
    ram_used = max(used, trk)
    kern_cpu, kern_ram = max(0.0, cpu_used - tracked), max(0.0, ram_used - trk)
    if kern_cpu >= 0.05 or kern_ram >= 1.0:   # T28-9: leftover 'KERN' (kernel + untraced short processes) = an honest row in OTHERS, not a row of its own
        sub = _residual_sub(S, cls, kern_cpu) if kern_cpu >= 0.05 else []
        left = []
        for x in sub:                              # T28-11: the share of a parent that has a row moves TO that row (est flag), the rest stays in kernel+short
            r = rows.get(x["block"], {}).get(x["name"]) if x["block"] else None
            if r is not None:
                r["share"] += x["share"]
                r["est"] = r.get("est", 0.0) + x["share"]
                r["estn"] = r.get("estn", 0) + x["n"]
                kern_cpu -= x["share"]
            else:
                left.append(x)
        if left:
            left.append({"name": UNKNOWN, "block": None, "n": 0, "share": max(0.0, kern_cpu - sum(x["share"] for x in left)), "est": False})
        if kern_cpu >= 0.05 or kern_ram >= 1.0:
            rows["oth"][RESIDUAL] = {"name": RESIDUAL, "n": 0, "share": max(0.0, kern_cpu), "rss": kern_ram, "pids": [], "args": "", "kernel": True, "sub": left}
    blocks = []
    for key, title, cl in (("proj", pname, clusters), ("oth", DEFAULT_OTHERS, others_cl)):
        groups = {}
        for r in rows[key].values():
            idx = -1 if r["name"] == RESIDUAL else (len(cl) + 1 if r.get("kernel") else _cluster_index([r["name"]], r["args"], cl))
            groups.setdefault(idx, []).append(r)
        out = []
        for idx in sorted(groups):
            g = sorted(groups[idx], key=lambda r: (r["name"] == RESIDUAL, -r["share"], -r["rss"], min(r["pids"] or [0]), r["name"]))
            out.append([dict((k, v) for k, v in r.items() if k not in ("kernel", "args")) for r in g])
        flat = [r for g in out for r in g]
        if flat:
            blocks.append({"name": title, "rows": len([r for r in flat if r["n"]]), "procs": sum(r["n"] for r in flat), "share": sum(r["share"] for r in flat),
                           "rss": sum(r["rss"] for r in flat), "clusters": out})
    return {"ghz": ghz, "ramTotalMb": total,
            "cpu": {"used": cpu_used, "kern": kern_cpu, "idle": 100.0 - cpu_used},
            "ram": {"used": ram_used, "kern": kern_ram, "idle": max(0.0, total - ram_used)},
            "blocks": blocks}


def row_est(M, R, st=None):
    """Estimated short-lived processes charged to the row/block from `resolve` (T28-14): -> (CPU percent, spawned count) or None."""
    pname = (st or {}).get("project_name") or DEFAULT_PROJECT
    if R.get("kind") == "project":
        rs = [r for b in M["blocks"] if b["name"].lower() == (R.get("name") or "").lower() for g in b["clusters"] for r in g]
    elif R.get("kind") == "row":
        want = pname if R.get("block") == "proj" else DEFAULT_OTHERS
        rs = [r for b in M["blocks"] if b["name"] == want for g in b["clusters"] for r in g if r["name"] == R.get("name")]
    else:
        return None
    sh, n = sum(r.get("est", 0.0) for r in rs), sum(r.get("estn", 0) for r in rs)
    return (sh, n) if sh > 0 else None


def explain(S, st=None, labels=None):
    """Text for `python3 -m umon.status --rows`: each status row + its processes and WHY they are in that row (input for
    tuning vps.status.rename / clusters / vps.labels on a real server)."""
    cl = _classify(S, st, labels)
    by = {}
    for c in cl:
        by.setdefault((c["block"], c["name"]), []).append(c)
    M = status_model(S, st, None, labels)
    out = []
    for b in M["blocks"]:
        key = "proj" if b["name"] != DEFAULT_OTHERS else "oth"
        out.append("%s[%d/%d]" % (b["name"], b["rows"], b["procs"]))
        for gi, g in enumerate(b["clusters"]):
            for r in g:
                items = by.get((key, r["name"]), [])
                out.append("  %s[%d]  group %d" % (r["name"], r["n"], gi + 1))
                for c in sorted(items, key=lambda c: c["p"]["pid"])[:6]:
                    p = c["p"]
                    out.append("    pid %-6d %-10s unit=%-14s %-44s  <- %s" % (p["pid"], p.get("user", "?")[:10], (_unit(p) or "-")[:14], (p.get("args") or "")[:44], c["why"]))
                if len(items) > 6:
                    out.append("    (+%d other processes)" % (len(items) - 6))
    return "\n".join(out)


# ====================================================================================================== T28-4: `/umon status <name>` resolver
import difflib
import re

_TARGET_RX = re.compile(r"^[A-Za-z0-9][A-Za-z0-9@._/-]{0,59}$")
_PID_TARGET_RX = re.compile(r"^(?:pid:)?(\d{1,8})$", re.I)
MAX_SUGGEST = 3


def _descendants(procs, pid):
    kids = {}
    for p in procs:
        kids.setdefault(p["ppid"], []).append(p["pid"])
    out, todo = [], [pid]
    while todo and len(out) < 500:
        x = todo.pop(0)
        if x in out:
            continue
        out.append(x)
        todo += kids.get(x, [])
    return out


def resolve(S, st, labels, text):
    """User-typed name -> set of PIDs, using the SAME ROW NAMES as `/umon status` (safe: read-only).

    -> {kind, name, block, pids, rows, suggest, msg}
       kind: 'row' (one row) | 'project' (whole PROJECT/OTHERS block) | 'pid' (that process + descendants) |
             'ambiguous' (several rows match: `suggest`) | 'none' (nothing; `suggest` = similar names) | 'bad' (invalid name).
    Order: pid:N / number -> exact row name -> block name -> unique prefix/substring -> similar (edit distance). `.service` / `svc:` allowed.
    """
    st = st or {}
    out = {"kind": "none", "name": "", "block": "", "pids": [], "rows": [], "suggest": [], "msg": ""}
    t = (text or "").strip()
    if t.lower().startswith("svc:"):
        t = t[4:]
    if t.lower().endswith(".service"):
        t = t[:-8]
    if ".." in t or not (_TARGET_RX.match(t) or _PID_TARGET_RX.match(t)):
        out.update(kind="bad", msg="invalid name (only letters, digits, @ . _ / -, max 60).")
        return out
    procs = list(S.get("procs") or [])
    cl = [c for c in _classify(S, st, labels) if not c["hidden"]]
    m = _PID_TARGET_RX.match(t)
    if m:
        pid = int(m.group(1))
        me = next((c for c in cl if c["p"]["pid"] == pid), None)
        if me is None:
            out.update(msg="pid %d does not exist." % pid)
            return out
        out.update(kind="pid", name="pid:%d" % pid, block=me["block"], pids=_descendants(procs, pid), rows=[me["name"]])
        return out
    rows = {}
    for c in cl:
        r = rows.setdefault((c["block"], c["name"]), {"block": c["block"], "name": c["name"], "pids": []})
        r["pids"].append(c["p"]["pid"])
    low = t.lower()
    exact = sorted((r for r in rows.values() if r["name"].lower() == low), key=lambda r: r["block"] != "proj")   # projects first
    if exact:
        r = exact[0]
        out.update(kind="row", name=r["name"], block=r["block"], pids=sorted(r["pids"]), rows=[r["name"]])
        return out
    pname = (st.get("project_name") or DEFAULT_PROJECT, DEFAULT_OTHERS)
    for key, title in zip(("proj", "oth"), pname):
        if low == title.lower():
            rs = sorted((r for r in rows.values() if r["block"] == key), key=lambda r: r["name"])
            out.update(kind="project", name=title, block=key, rows=[r["name"] for r in rs], pids=sorted(p for r in rs for p in r["pids"]))
            if not rs:
                out.update(kind="none", msg="block %s is empty." % title)
            return out
    part = sorted(set(r["name"] for r in rows.values() if r["name"].lower().startswith(low) or (len(low) >= 3 and low in r["name"].lower())))
    if len(part) == 1:
        r = sorted((r for r in rows.values() if r["name"] == part[0]), key=lambda r: r["block"] != "proj")[0]
        out.update(kind="row", name=r["name"], block=r["block"], pids=sorted(r["pids"]), rows=[r["name"]])
        return out
    if len(part) > 1:
        out.update(kind="ambiguous", suggest=part[:8], msg="'%s' matches %d names: %s. Name one exactly." % (t[:30], len(part), ", ".join(part[:8])))
        return out
    names = sorted(set(r["name"] for r in rows.values()))
    close = difflib.get_close_matches(low, [n.lower() for n in names], n=MAX_SUGGEST, cutoff=0.6)
    back = dict((n.lower(), n) for n in names)
    out["suggest"] = [back[c] for c in close]
    out["msg"] = ("no '%s'. Did you mean %s?" % (t[:30], " or ".join(out["suggest"]))) if out["suggest"] else \
        ("no '%s'. See the row names in /umon status." % t[:30])
    return out
