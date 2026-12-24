"""Container awareness (T9): per-container OOM evidence, top RAM/CPU, Docker/containerd status.
Read-only (cgroup v2, Docker config.v2.json, kernel log); no Docker socket, no new processes. Off by default."""
import json, os, re, time

from . import secwatch
from .cgroup import parse_keyed
from .redact import one_line

CG_ROOT = "/sys/fs/cgroup"
DOCKER_DIR = "/var/lib/docker/containers"
MAX_DEPTH, MAX_DIRS, MAX_CT, MAX_JSON = 6, 3000, 200, 1 << 20

# systemd: docker-<id>.scope / cri-containerd-<id>.scope / libpod-<id>.scope ; cgroupfs: docker/<id>, kubepods/.../<id>
_SCOPE = re.compile(r"^(docker|cri-containerd|libpod|crio)-([0-9a-f]{64})\.scope$")
_BARE = re.compile(r"^[0-9a-f]{64}$")
_KLOG = re.compile(r"oom-kill:.*task_memcg=([^,\s]+)")
_KIND = {"cri-containerd": "containerd", "libpod": "podman", "crio": "cri-o"}


def _read(path, limit=65536):
    try:
        with open(path, "rb") as f:
            return f.read(limit).decode("utf-8", "replace")
    except (IOError, OSError):
        return None


def _num(path):
    try:
        return int(_read(path))
    except (TypeError, ValueError):
        return None


def find(root=CG_ROOT):
    """-> {id: (type, cgroup directory)}. Empty if not pure cgroup v2."""
    out, seen = {}, 0
    if not os.path.exists(os.path.join(root, "cgroup.controllers")):
        return out
    base = root.rstrip("/").count("/")
    for d, subs, _ in os.walk(root):
        seen += 1
        if seen > MAX_DIRS or len(out) >= MAX_CT:
            break
        if d.count("/") - base >= MAX_DEPTH:
            del subs[:]
        for n in list(subs):
            m = _SCOPE.match(n)
            parent = os.path.basename(d)
            if m:
                kind, cid = _KIND.get(m.group(1), m.group(1)), m.group(2)
            elif _BARE.match(n) and (parent == "docker" or "kubepods" in d):
                kind, cid = ("docker" if parent == "docker" else "k8s"), n
            else:
                continue
            out[cid] = (kind, os.path.join(d, n))
            subs.remove(n)
    return out


def sample(path):
    ev = parse_keyed(_read(path + "/memory.events"))
    cpu = parse_keyed(_read(path + "/cpu.stat"))
    return {"oom": ev.get("oom_kill"), "mem": _num(path + "/memory.current"),
            "max": _num(path + "/memory.max"), "usec": cpu.get("usage_usec")}


def docker_info(cid, base=DOCKER_DIR):
    """Name + State from config.v2.json (needs root). None if unreadable."""
    try:
        d = json.loads(_read("%s/%s/config.v2.json" % (base, cid), MAX_JSON))
        st = d.get("State") or {}
        return {"name": one_line(str(d.get("Name") or "").lstrip("/"), 40), "running": bool(st.get("Running")),
                "oom": bool(st.get("OOMKilled")), "code": st.get("ExitCode"), "fin": str(st.get("FinishedAt") or ""),
                "restarts": d.get("RestartCount")}
    except (TypeError, ValueError, AttributeError):
        return None


def name_of(cid, info=None):
    return (info or {}).get("name") or cid[:12]


def runtime_status(scan, sock="/run/docker.sock"):
    comms = set(p.get("comm") for p in scan.values())
    return {"docker": "dockerd" in comms, "containerd": "containerd" in comms,
            "socket": os.path.exists(sock)}


class Watcher(object):
    def __init__(self, cfg, state, root=CG_ROOT, docker_dir=DOCKER_DIR):
        self.path, self.st = secwatch.events_path(cfg), state
        self.root, self.docker = root, docker_dir

    def poll(self, now, scan, klog=()):
        """now = epoch seconds; klog = [(ts_ms, line)] of the system log. -> [(key, severity, text)] to send."""
        st, rows, send = self.st, [], []
        known = st.setdefault("ct", {})            # id -> {kind, name, oom, fin, gone, klog}
        first = not st.get("init")
        st["init"] = True

        def add(sev, code, cid, text, alert=True):
            rows.append((now, sev, code, text))
            if alert:
                send.append(("ct:%s:%s:%d" % (code, cid[:12], now), sev,
                             "%s %s\n%s" % ("\U0001F6A8" if sev == "critical" else "\u26A0\uFE0F", code, text)))

        live = find(self.root)
        killed = {}                                # id -> latest kernel oom-kill line
        for ts, line in klog:
            m = _KLOG.search(line)
            if m and "kernel" in line:
                for cid in set(known) | set(live):
                    if cid in m.group(1):
                        killed[cid] = max(ts, killed.get(cid, 0))
        ids = set(live) | set(known)
        try:                                       # containers that start and die between two cycles
            ids |= set(n for n in os.listdir(self.docker) if _BARE.match(n))      # also at baseline: old OOMs are not reported
        except OSError:
            pass
        for cid in sorted(ids):
            old = known.get(cid)
            info = docker_info(cid, self.docker)
            kind, path = live.get(cid) or ((old or {}).get("kind", "docker"), None)
            s = sample(path) if path else None
            cur = dict(old or {"kind": kind, "oom": 0, "fin": "", "klog": 0, "gone": False})
            cur["name"] = name_of(cid, info) if info else cur.get("name") or cid[:12]
            label = "%s (%s)" % (cur["name"], kind)
            why = []
            count = (s or {}).get("oom")
            if count is not None:
                if old is not None or not first:
                    if count > cur["oom"]:
                        why.append("memory.events oom_kill +%d" % (count - cur["oom"]))
                cur["oom"] = count
            elif not path:
                cur["oom"] = 0                     # new cgroup starts from zero
            ts = killed.get(cid, 0)
            if ts > cur["klog"]:
                cur["klog"] = ts
                if not first:
                    why.append("log kernel oom-kill")
            fin = info["fin"] if info and not info["running"] and not info["fin"].startswith("0001") else ""
            ended = bool(fin) and fin != cur["fin"]
            if ended:
                cur["fin"] = fin
                if info["oom"] and not first:
                    why.append("Docker OOMKilled, code %s" % info["code"])
            # one OOM can show up from several sources in different cycles: report once per 2 minutes
            if why and now - cur.get("alerted", 0) >= 120:
                cur["alerted"] = now
                add("critical", "CONTAINER_OOM", cid, "%s kena OOM: %s" % (label, "; ".join(why)))
            stopped = ended or (old is not None and not old["gone"] and not path and not (info and info["running"]))
            if stopped and not first and not why and now - cur.get("alerted", 0) >= 120:
                code = ", code %s" % info["code"] if info and info["code"] is not None else ""
                note = "no OOM evidence" if info or klog else "cause unknown (no Docker status/kernel log)"
                add("info", "CONTAINER_STOPPED", cid, "%s stopped%s; %s" % (label, code, note), alert=False)
            cur["gone"] = not path and not (info and info["running"])
            if not path and not info:
                if old is not None and old["gone"]:
                    del known[cid]                 # already removed: forget it
                    continue
            known[cid] = cur
        run = runtime_status(scan)
        for name in ("docker", "containerd"):
            old = st.get(name)
            if old is True and not run[name]:
                add("warning", "RUNTIME_DOWN", name, "%s is down" % name)
            elif old is False and run[name]:
                add("info", "RUNTIME_UP", name, "%s is up again" % name, alert=False)
            st[name] = run[name]
        if rows:
            secwatch.record(self.path, rows)
        return send


def top(root=CG_ROOT, docker_dir=DOCKER_DIR, wait=1.0):
    """Samples twice -> list of running containers sorted by RAM."""
    live = find(root)
    a = dict((c, sample(p)) for c, (_, p) in live.items())
    if live:
        time.sleep(wait)
    out = []
    for cid, (kind, path) in live.items():
        b = sample(path)
        cpu = None
        if None not in (b["usec"], a[cid]["usec"]) and wait > 0:
            cpu = round((b["usec"] - a[cid]["usec"]) / (wait * 10000.0), 1)
        out.append({"id": cid[:12], "name": name_of(cid, docker_info(cid, docker_dir)), "kind": kind,
                    "mem": b["mem"], "max": b["max"], "cpu": cpu, "oom": b["oom"]})
    return sorted(out, key=lambda r: r["mem"] or 0, reverse=True)


def render(rows, run, v2=True):
    """Tampilan `umon ct`."""
    L = ["docker: %s · containerd: %s · docker socket: %s" % tuple(
        "yes" if run[k] else "no" for k in ("docker", "containerd", "socket"))]
    if not v2:
        L.append("cgroup v2 unavailable: per-container figures cannot be read")
    elif not rows:
        L.append("no running containers visible")
    mb = lambda n: "-" if n is None else "%d" % (n // 1048576)
    for r in rows[:15]:
        L.append("%-20s %6s/%s MB  CPU %s%%  OOM %s" % (r["name"][:20], mb(r["mem"]), mb(r["max"]) if r["max"] else "~",
                                                      "-" if r["cpu"] is None else r["cpu"], "-" if r["oom"] is None else r["oom"]))
    return "\n".join(L)
