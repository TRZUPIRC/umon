"""Prometheus text for /metrics. Only called when enabled: reads the daemon snapshot + a few /proc files (no process scan)."""
import json, os, shutil, time

from . import VERSION, lean

CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"


def _esc(v):
    return str(v).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


class _Out(object):
    def __init__(self):
        self.lines = []

    def add(self, name, kind, help_, samples):
        """samples = [(label_dict, value)]; None values are skipped, empty families are not written."""
        rows = []
        for labels, value in samples:
            if value is None:
                continue
            lab = ",".join('%s="%s"' % (k, _esc(v)) for k, v in labels.items())
            num = int(value) if isinstance(value, (bool, int)) else round(float(value), 3)
            rows.append("umon_%s%s %s" % (name, "{%s}" % lab if lab else "", num))
        if rows:
            self.lines += ["# HELP umon_%s %s" % (name, help_), "# TYPE umon_%s %s" % (name, kind)] + rows

    def one(self, name, kind, help_, value):
        self.add(name, kind, help_, [({}, value)])


def _host(out, disk_path, proc):
    try:
        with open(proc + "/meminfo") as f:
            m = dict((l.split(":")[0], int(l.split()[1]) * 1024) for l in f if len(l.split()) > 1)
        out.one("memory_total_bytes", "gauge", "RAM total.", m.get("MemTotal"))
        out.one("memory_available_bytes", "gauge", "Available RAM (MemAvailable).", m.get("MemAvailable", m.get("MemFree", 0) + m.get("Buffers", 0) + m.get("Cached", 0)))
        out.one("swap_total_bytes", "gauge", "Swap total.", m.get("SwapTotal"))
        out.one("swap_free_bytes", "gauge", "Free swap.", m.get("SwapFree"))
    except (OSError, ValueError, IndexError):
        pass
    try:
        with open(proc + "/stat") as f:
            v = [int(x) for x in f.readline().split()[1:9]]
        hz = float(os.sysconf("SC_CLK_TCK"))
        out.add("cpu_seconds_total", "counter", "CPU seconds of all cores.",
                [({"mode": "busy"}, (sum(v) - v[3] - v[4]) / hz), ({"mode": "idle"}, (v[3] + v[4]) / hz)])
    except (OSError, ValueError, IndexError):
        pass
    out.one("cpu_count", "gauge", "Number of cores.", os.cpu_count())
    try:
        for n, v in zip((1, 5, 15), os.getloadavg()):
            out.one("load%d" % n, "gauge", "%d-minute load average." % n, v)
    except OSError:
        pass
    try:
        with open(proc + "/uptime") as f:
            out.one("uptime_seconds", "gauge", "Uptime server.", float(f.read().split()[0]))
    except (OSError, ValueError, IndexError):
        pass
    try:                                       # same interfaces as trends: bridges/veth would count twice
        with open(proc + "/net/dev") as f:
            rows = [l.split(":", 1) for l in f.readlines()[2:]]
        vals = [r[1].split() for r in rows if not r[0].strip().startswith(("lo", "docker", "veth", "br-", "virbr"))]
        out.one("network_receive_bytes_total", "counter", "Bytes received.", sum(int(x[0]) for x in vals))
        out.one("network_transmit_bytes_total", "counter", "Bytes sent.", sum(int(x[8]) for x in vals))
    except (OSError, ValueError, IndexError):
        pass
    for p in (disk_path, "/"):
        try:
            du = shutil.disk_usage(p)
        except OSError:
            continue
        out.add("disk_total_bytes", "gauge", "Kapasitas disk.", [({"path": p}, du.total)])
        out.add("disk_free_bytes", "gauge", "Free disk space.", [({"path": p}, du.free)])
        break


def _snapshot(out, snap, now):
    """Stale/missing snapshot: service figures are deliberately omitted so an old 'up' cannot mislead."""
    checked = snap.get("checkedAt")
    col = snap.get("collector") or {}
    age = None if checked is None else max(0.0, now - checked / 1000.0)
    fresh = age is not None and age <= (col.get("staleAfterSeconds") or 120)
    out.one("snapshot_age_seconds", "gauge", "Umur snapshot daemon.", age)
    out.one("snapshot_stale", "gauge", "1 if the snapshot is missing or stale (daemon dead/stuck).", not fresh)
    if not fresh:
        return
    out.one("collector_healthy", "gauge", "1 if the collector is healthy.", bool(col.get("healthy")))
    out.one("collector_errors_24h", "gauge", "Collector errors in 24 hours.", col.get("errorsLast24h"))
    mb = col.get("selfMemoryMb")
    out.one("collector_resident_memory_bytes", "gauge", "RSS daemon umon.", None if mb is None else int(mb * 1048576))
    out.one("crash_records", "gauge", "Number of events in the ledger.", snap.get("crashesTotal"))
    procs = [p for p in snap.get("processes") or [] if p.get("name")]
    for name, key, kind, help_, mult in (
            ("service_up", "running", "gauge", "1 if the service is running.", 1),
            ("service_restarts_total", "restartCountTotal", "counter", "Restarts since monitoring began.", 1),
            ("service_restarts_24h", "restartCount24h", "gauge", "Restarts in 24 hours.", 1),
            ("service_uptime_seconds", "uptimeSeconds", "gauge", "Service process uptime.", 1),
            ("service_resident_memory_bytes", "memoryRssMb", "gauge", "Service process RSS.", 1048576)):
        out.add(name, kind, help_, [({"name": p["name"]}, None if p.get(key) is None else
                                     (int(p[key] * mult) if mult != 1 else p[key])) for p in procs])
    count = {}
    for w in snap.get("warnings") or []:
        k = (str(w.get("code")), str(w.get("level")))
        count[k] = count.get(k, 0) + 1
    out.add("warnings", "gauge", "Active warnings per code.",
            [({"code": c, "level": l}, n) for (c, l), n in sorted(count.items())])


def render(data_dir, cfg=None, now=None, proc="/proc"):
    cfg = lean.read_cfg_best_effort() if cfg is None else cfg
    paths = cfg.get("paths") or {}
    snap_path = paths.get("snapshot") or os.path.join(paths.get("base") or data_dir, "snapshot.json")
    try:
        with open(snap_path, encoding="utf-8") as f:
            snap = json.load(f)
    except (OSError, ValueError):
        snap = {}
    out = _Out()
    out.add("build_info", "gauge", "Umon version.", [({"version": VERSION}, 1)])
    _snapshot(out, snap if isinstance(snap, dict) else {}, time.time() if now is None else now)
    _host(out, paths.get("disk_path") or "/", proc)
    return "\n".join(out.lines) + "\n"
