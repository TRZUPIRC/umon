"""Collector state that survives restarts (restart counts, failcnt baseline, warning 'since')."""

from . import util

DAY_MS = 86400000


class State(object):
    def __init__(self, path):
        self.path = path
        self.d = util.read_json(path, {}) or {}
        self.d.setdefault("procs", {})
        self.d.setdefault("bc", {})
        self.d.setdefault("warn_since", {})
        self.d.setdefault("errors", [])
        self.dirty = False

    # ---- per process ----
    def proc(self, name):
        p = self.d["procs"].setdefault(name, {
            "last_pid": None, "last_start_ms": None, "restarts": [], "restart_total": 0,
            "last_exit": None, "down_since": None, "port_fail_streak": 0, "fd_hist": []})
        return p

    def note_start(self, name, pid, start_ms, now_ms):
        """Call each time the process is seen alive. Returns True if this is a new start."""
        p = self.proc(name)
        new = p["last_start_ms"] is not None and abs(p["last_start_ms"] - start_ms) > 2000
        if new:
            p["restarts"].append(start_ms)
            p["restart_total"] += 1
        if p["last_pid"] != pid or p["last_start_ms"] != start_ms:
            p["last_pid"], p["last_start_ms"] = pid, start_ms
            self.dirty = True
        p["down_since"] = None
        return new

    def restarts_24h(self, name, now_ms):
        p = self.proc(name)
        p["restarts"] = [t for t in p["restarts"] if t >= now_ms - DAY_MS]
        return len(p["restarts"])

    def sample_fds(self, name, now_ms, fds):
        """Samples the fd count every >=10 minutes for leak detection (at most 36 samples)."""
        h = self.proc(name)["fd_hist"]
        if fds is None:
            return
        if not h or now_ms - h[-1][0] >= 600000:
            h.append([now_ms, fds])
            del h[:-36]
            self.dirty = True

    def sample_rss(self, name, now_ms, rss):
        """Samples RSS every >=60 s (at most 30) for the memory trend before a process dies."""
        if rss is None:
            return
        h = self.proc(name).setdefault("rss_hist", [])
        if not h or now_ms - h[-1][0] >= 60000:
            h.append([now_ms, round(rss, 1)])
            del h[:-30]
            self.dirty = True

    # ---- beancounter ----
    def bc_update(self, now_ms, bc, resources):
        for r in resources:
            if r not in bc:
                continue
            h = self.d["bc"].setdefault(r, [])
            cur = bc[r]["failcnt"]
            if not h or h[-1][1] != cur:
                h.append([now_ms, cur])
                self.dirty = True
            h[:] = [x for x in h if x[0] >= now_ms - 2 * DAY_MS] or h[-1:]

    def bc_delta(self, r, since_ms):
        """failcnt increase since since_ms. Baseline = last sample before since_ms, or the first sample."""
        h = self.d["bc"].get(r)
        if not h:
            return 0
        base = h[0][1]
        for ts, v in h:
            if ts <= since_ms:
                base = v
        return max(0, h[-1][1] - base)

    # ---- warnings: 'since' stays fixed while the condition lasts ----
    def warn_since(self, key, present, now_ms):
        ws = self.d["warn_since"]
        if present:
            if key not in ws:
                ws[key] = now_ms
                self.dirty = True
            return ws[key]
        if key in ws:
            del ws[key]
            self.dirty = True
        return None

    # ---- collector errors ----
    def note_error(self, now_ms):
        self.d["errors"].append(now_ms)
        self.d["errors"] = [t for t in self.d["errors"] if t >= now_ms - DAY_MS][-500:]
        self.dirty = True

    def errors_24h(self, now_ms):
        return len([t for t in self.d["errors"] if t >= now_ms - DAY_MS])

    def save(self, force=False):
        if self.dirty or force:
            util.atomic_write(self.path, util.dumps_compact(self.d), 0o640, sync=False)
            self.dirty = False
