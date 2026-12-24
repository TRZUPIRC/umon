"""Detailed view for `/umon status <name>` (T28-5): process tree of one service/project/pid. Pure functions + one injectable /proc reader.

detail_view(S, R, ghz=None, unit=None, extra=None, protect=None, limit=3400) -> (html, plain text)
  S      result of vps.take_avg (S["procs"], cpuCap, ramTotalMb)
  R      result of statusmodel.resolve (kind row|project|pid; name; pids)
  unit   {"name": "my-app", "state": "active (running)"} when the name is a systemd unit, else None
  extra  result of gather(): {"fd": {pid: n}, "cwd": {pid: path}, "ports": {pid: [port]}}
  protect  function(pid, args) -> True if protected (default: vps._is_protected_args)
  est    (CPU percent, spawned count) estimated short processes charged to this row by /umon status (T28-14)
One T23-style box (title ====, sections ----), copy commands below the box. Message trimmed to `limit` chars ("+N more processes").
Standard library only; Python 3.6.
"""
import os

from . import redact, views

CMD_W = 34                      # command line width (second line of each process)
MAX_FD_SCAN = 40                # processes scanned for FD/ports (cheap, no need for more)


def fmt_age(sec):
    """Short age: 45s, 8m, 2h, 3d."""
    s = int(max(0, sec))
    if s < 60:
        return "%ds" % s
    if s < 3600:
        return "%dm" % (s // 60)
    if s < 86400:
        return "%dh" % (s // 3600)
    return "%dd" % (s // 86400)


def fmt_age_long(sec):
    """Age as the two largest units: '2 d 3 h', '3 h 5 min', '8 min', '45 s' (no legend)."""
    t = int(max(0, sec))
    d, r = divmod(t, 86400)
    h, r = divmod(r, 3600)
    m, sc = divmod(r, 60)
    if d:
        return "%d d" % d + ((" %d h" % h) if h else "")
    if h:
        return "%d h" % h + ((" %d min" % m) if m else "")
    return ("%d min" % m) if m else "%d s" % sc


def _mb(x):
    return "%dM" % round(x) if x < 10240 else "%.1fG" % (x / 1024.0)


def _listen_map(root):
    """{inode: port} for LISTEN TCP sockets (IPv4+IPv6) from /proc/net."""
    out = {}
    for f in ("tcp", "tcp6"):
        try:
            with open("%s/net/%s" % (root, f)) as fh:
                lines = fh.read().splitlines()[1:]
        except (IOError, OSError):
            continue
        for ln in lines:
            c = ln.split()
            if len(c) > 9 and c[3] == "0A":
                try:
                    out[c[9]] = int(c[1].rsplit(":", 1)[1], 16)
                except (ValueError, IndexError):
                    continue
    return out


def gather(pids, root="/proc", readlink=os.readlink, listdir=os.listdir):
    """Read FD, working dir and LISTEN ports per pid (unreadable ones skipped; other accounts need root). Never raises."""
    out = {"fd": {}, "cwd": {}, "ports": {}}
    try:
        socks = _listen_map(root)
    except Exception:                                 # noqa: BLE001
        socks = {}
    for pid in list(pids)[:MAX_FD_SCAN]:
        try:
            fds = listdir("%s/%d/fd" % (root, pid))
        except OSError:
            fds = None
        if fds is not None:
            out["fd"][pid] = len(fds)
            ports = set()
            for fd in fds:
                try:
                    t = readlink("%s/%d/fd/%s" % (root, pid, fd))
                except OSError:
                    continue
                if t.startswith("socket:[") and t[8:-1] in socks:
                    ports.add(socks[t[8:-1]])
            if ports:
                out["ports"][pid] = sorted(ports)
        try:
            out["cwd"][pid] = readlink("%s/%d/cwd" % (root, pid))
        except OSError:
            pass
    return out


def _cmd(p):
    a = redact.one_line(redact.redact(p.get("args") or p.get("comm") or "?"), CMD_W + 20)
    toks = a.split(" ")
    toks[0] = os.path.basename(toks[0]) or toks[0]
    return " ".join(toks)[:CMD_W]


def _tree(procs, pids):
    """-> [(depth, process, closer)] ordered: roots first (CPU desc), children under their parent."""
    cap_w = lambda p: -(p.get("cpu", 0.0) + p.get("ccpu", 0.0))
    me = dict((p["pid"], p) for p in procs if p["pid"] in pids)
    kids = {}
    for p in me.values():
        kids.setdefault(p["ppid"] if p["ppid"] in me and p["ppid"] != p["pid"] else 0, []).append(p)
    out, seen = [], set()

    def walk(parent, depth):
        ch = sorted(kids.get(parent, []), key=lambda p: (cap_w(p), p["pid"]))
        for i, p in enumerate(ch):
            if p["pid"] in seen:
                continue
            seen.add(p["pid"])
            out.append((depth, p, i == len(ch) - 1))
            walk(p["pid"], depth + 1)
    walk(0, 0)
    return out


def detail_view(S, R, ghz=None, unit=None, extra=None, protect=None, limit=3400, est=None):
    from . import vps
    extra = extra or {}
    protect = protect or (lambda pid, args: vps._is_protected_args(args or ""))
    cap, tot = float(S.get("cpuCap") or 100.0), float(S.get("ramTotalMb") or 1.0)
    pids = set(R.get("pids") or [])
    procs = [p for p in S.get("procs") or [] if p["pid"] in pids]
    rows = _tree(S.get("procs") or [], pids)
    cpu = sum(p.get("cpu", 0.0) for p in procs) * 100.0 / cap
    kid = sum(p.get("ccpu", 0.0) for p in procs) * 100.0 / cap
    rss = sum(p.get("rssMb", 0.0) for p in procs)
    n = sum(p.get("nproc", 1) for p in procs)
    from . import status as st
    est_sh, est_n = (est or (0.0, 0))
    bar, rule = views.bar(), views.rule()
    name = (R.get("name") or "?")
    head = "%s[%d]%s" % (name, n, "+" if est_sh else "")
    if unit:
        head += "   unit %s" % unit.get("name", "")
    L = [bar] + views.wrap(head, "", "  ", 38) + [bar]
    root = rows[0][1] if rows else None
    if unit and root is not None:
        L.append("Status   %s · %s" % (unit.get("state") or "?", fmt_age_long(root.get("age", 0.0))))
    c_cpu = lambda x: st._c_cpu(x, ghz)
    L.append("CPU      %s" % c_cpu(cpu + kid + est_sh))
    if kid >= 0.05 or est_sh:                                  # breakdown only when there is something to break down (no long explanation)
        L.append("  live   %s" % c_cpu(cpu))
        if kid >= 0.05:
            L.append("  dead   %s" % c_cpu(kid))
        if est_sh:
            L.append("  short   %s x%d" % ("~" + c_cpu(est_sh) if len(c_cpu(est_sh)) < 11 else c_cpu(est_sh), est_n))
    L.append("RAM      %s" % st._c_ram(rss, tot))
    users = sorted(set(p.get("user", "?") for p in procs))
    cwd = (extra.get("cwd") or {}).get(root["pid"]) if root else None
    L += views.wrap("Account  %s%s" % (",".join(users)[:20], (" " + cwd) if cwd else ""), "", "         ")
    ports = sorted(set(x for pl in (extra.get("ports") or {}).values() for x in pl))
    fd = sum((extra.get("fd") or {}).values())
    bits = [",".join(str(x) for x in ports[:6]) if ports else "-"]
    if extra.get("fd"):
        bits.append("FD %d" % fd)
    bits.append("thread %d" % sum(p.get("threads", 1) for p in procs))
    L.append("Port     " + " · ".join(bits))
    L += [rule, "%-8s %11s %11s %s" % ("PID", "CPU", "RAM", "UMUR"), rule]
    lock_all, items = True, []
    for depth, p, last in rows:
        prot = protect(p["pid"], p.get("args"))
        lock_all = lock_all and prot
        pre = "" if depth == 0 else ("  " * (depth - 1)) + (" └" if last else " ├")
        items.append(["%-8s %11s %11s %3s%s" % (pre + str(p["pid"]), c_cpu((p.get("cpu", 0.0) + p.get("ccpu", 0.0)) * 100.0 / cap),
                                               st._c_ram(p.get("rssMb", 0.0), tot), fmt_age(p.get("age", 0.0)), " 🔒" if prot else ""), "  " + _cmd(p)])
    cmds = []                                                  # T28-15: no "Tap to copy" (kill/restart are in /umon help)
    tail = ""
    foot = []                                                  # T28-14: no legend (age, 🔒) to stay compact
    keep = len(items)
    while True:
        body = [x.rstrip() for it in items[:keep] for x in it] if items else ["no processes."]
        if keep < len(items):
            body.append("+%d more processes" % (len(items) - keep))
        h, plain = views.pack(L + body + [rule] + foot, cmds, tail, limit=limit + 600)
        if len(plain) <= limit or keep <= 1:
            return h, plain
        keep -= 1


# ====================================================================================================== T28-6: assembler (used by tgcmd and the CLI)
def unit_info(unit, sysctl):
    """{"name", "state"} from `systemctl show` ('active (running)'); None if the unit is not loaded. sysctl(args, timeout) -> (rc, text)."""
    if not unit:
        return None
    rc, out = sysctl(["show", "-p", "LoadState,ActiveState,SubState", unit], 10)
    kv = dict(l.split("=", 1) for l in (out or "").splitlines() if "=" in l)
    if rc != 0 or kv.get("LoadState") != "loaded":
        return None
    return {"name": unit[:-8] if unit.endswith(".service") else unit, "state": "%s (%s)" % (kv.get("ActiveState", "?"), kv.get("SubState", "?"))}


def status_for(S, v, text, sysctl=None, unit_fn=None, ghz=None, extra_protect=(), gather_fn=None):
    """Full `/umon status <name>`: -> (R, view). view = (html, text) on a match, else None (R["msg"] holds the explanation/suggestion).
    unit_fn(name) -> systemd unit name or None (default: <name>.service). gather_fn(pids) -> extra (default: gather)."""
    from . import statusmodel, vps
    R = statusmodel.resolve(S, v.get("status"), v.get("labels"), text)
    if R["kind"] not in ("row", "project", "pid"):
        return R, None
    unit = None
    if R["kind"] == "row" and sysctl is not None:
        u = unit_fn(R["name"]) if unit_fn else R["name"] + ".service"
        unit = unit_info(u, sysctl) if u else None
        if unit:
            unit["name"] = R["name"]
    extra = (gather_fn or gather)(R["pids"])
    protect = lambda pid, args: vps._is_protected_args(args or "", tuple(extra_protect or ()))
    est = None
    try:
        est = statusmodel.row_est(statusmodel.status_model(S, v.get("status"), ghz, v.get("labels")), R, v.get("status"))
    except Exception:                                       # noqa: BLE001  extra detail must not break the view
        est = None
    return R, detail_view(S, R, ghz, unit, extra, protect, est=est)
