"""Persistent crash ledger (JSON Lines, append + fsync).

One line = one version of a record; the last line for the same id wins.
The id is computed ONCE when the record is created, so it is stable across collector/VPS restarts.
"""
import json

try:                                   # CPython built-in sha1: does not load OpenSSL (hashlib costs +3 MB RSS)
    from _sha1 import sha1 as _sha1
except ImportError:                    # pragma: no cover
    from hashlib import sha1 as _sha1
import os

from . import util

# Bigger = more specific; kind may only move up in rank when extra evidence is attached.
KIND_RANK = {
    "unknown": 0, "external_restart": 1, "exit_nonzero": 2, "killed_signal": 3, "start_failed": 4,
    "config_error": 5, "hang_watchdog": 6, "abort": 7, "segfault": 8, "oom_killed": 9,
    "resource_limit": 10, "python_traceback": 11,
}
SEV_RANK = {"warning": 0, "error": 1, "critical": 2}
FIELDS = ("kind", "severity", "message", "traceback", "exitCode", "signal", "module",
          "source", "sources", "logExcerpt", "rootCauseHint", "cgroup")
PUBLIC = ("id", "process", "occurredAt", "message", "traceback", "kind", "severity", "exitCode",
          "signal", "module", "recovered", "recoveredAt", "downtimeSeconds", "restartAttempt",
          "source", "sources", "logExcerpt", "rootCauseHint", "cgroup")
MATCH_WINDOW_MS = 15000


def make_id(process, dead_pid, exit_at_ms):
    key = "%s|%s|%d" % (process, dead_pid or 0, int(exit_at_ms) // 1000)
    return _sha1(key.encode("utf-8")).hexdigest()[:16]


class Ledger(object):
    def __init__(self, path, max_lines=500, hold_seconds=20, loop_gap_seconds=600,
                 include_external=True):
        self.path = path
        self.max_lines = max_lines
        self.hold_ms = hold_seconds * 1000
        self.loop_gap_ms = loop_gap_seconds * 1000
        self.include_external = include_external
        self.recs = {}
        self.lines = 0
        self.bad_lines = 0
        self.shed_state = None          # path shed.state.json (filled by the collector)
        self._load()

    # ---------- storage ----------
    def _load(self):
        try:
            f = open(self.path, "rb")
        except (IOError, OSError):
            return
        with f:
            for raw in f:
                self.lines += 1
                try:
                    r = json.loads(raw.decode("utf-8"))
                    self.recs[r["id"]] = r
                except (ValueError, KeyError):
                    self.bad_lines += 1   # truncated line (e.g. power loss) is ignored
        if self.lines > self.max_lines * 2 or self.bad_lines:
            self.compact()

    def _append(self, rec):
        line = (json.dumps(rec, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o640)
        try:
            os.write(fd, line)
            os.fsync(fd)
        finally:
            os.close(fd)
        self.lines += 1
        if self.lines > self.max_lines * 2:
            self.compact()

    def compact(self):
        keep = sorted(self.recs.values(), key=lambda r: r["occurredAt"], reverse=True)[: self.max_lines]
        self.recs = dict((r["id"], r) for r in keep)
        data = b"".join((json.dumps(r, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
                        for r in sorted(keep, key=lambda r: r["occurredAt"]))
        util.atomic_write(self.path, data, 0o640)
        self.lines = len(keep)
        self.bad_lines = 0

    def _shed_stopped(self, process, t_ms):
        """True if shed stopped this process around the time it died."""
        if not self.shed_state:
            return False
        try:
            with open(self.shed_state) as f:
                ts = float(json.load(f)["stopped"][process])
        except (IOError, OSError, ValueError, KeyError, TypeError):
            return False
        return -5 <= t_ms / 1000.0 - ts <= 60

    # ---------- writing ----------
    def find_near(self, process, t_ms, dead_pid=None):
        best = None
        for r in self.recs.values():
            if r["process"] != process:
                continue
            d = abs(r["occurredAt"] - t_ms)
            rp = r.get("_pid")
            if dead_pid and rp and rp != dead_pid:
                continue        # different dead pid = another crash (e.g. crash loop), do not merge
            if d <= MATCH_WINDOW_MS and (best is None or d < best[0]):
                best = (d, r)
        return best[1] if best else None

    def open_event(self, process, dead_pid, exit_at_ms, now_ms, **fields):
        """Creates a new record, or attaches evidence to an existing one. -> (rec, created)."""
        existing = self.recs.get(make_id(process, dead_pid, exit_at_ms)) or \
            self.find_near(process, exit_at_ms, dead_pid)
        if existing:
            self.attach(existing["id"], **fields)
            return self.recs[existing["id"]], False
        if self._shed_stopped(process, exit_at_ms):
            fields.update(kind="external_restart", severity="warning", source="shed", sources=["shed"],
                          message="%s stopped by UMON (shed)" % process,
                          rootCauseHint="Deliberately stopped by UMON Shed to relieve resource pressure.")
        rec = {
            "id": make_id(process, dead_pid, exit_at_ms), "process": process,
            "occurredAt": int(exit_at_ms), "message": "", "traceback": None,
            "kind": "unknown", "severity": None, "exitCode": None, "signal": None,
            "module": None, "recovered": False, "recoveredAt": None, "downtimeSeconds": None,
            "restartAttempt": self._attempt(process, exit_at_ms), "source": None, "sources": [],
            "logExcerpt": None, "rootCauseHint": None, "cgroup": None, "_created": int(now_ms), "_pid": dead_pid or None,
        }
        self._merge(rec, fields)
        rec["severity"] = rec["severity"] or "error"
        self.recs[rec["id"]] = rec
        self._append(rec)
        return rec, True

    def attach(self, rec_id, **fields):
        rec = self.recs.get(rec_id)
        if rec and self._merge(rec, fields):
            self._append(rec)
        return rec

    def force(self, rec_id, **fields):
        """Force-sets public fields (e.g. updated message/hint, series count `_count`)."""
        rec = self.recs.get(rec_id)
        if not rec:
            return None
        changed = False
        for k, v in fields.items():
            if k in ("id", "process", "occurredAt"):
                continue
            if rec.get(k) != v:
                rec[k] = v
                changed = True
        if changed:
            self._append(rec)
        return rec

    def between(self, process, t0_ms, t1_ms, pid=None):
        """Records of that process with occurredAt in [t0, t1]; if pid is given, drop those with a clearly different pid."""
        return [r for r in self.recs.values()
                if r["process"] == process and t0_ms <= r["occurredAt"] <= t1_ms
                and not (pid and r.get("_pid") and r["_pid"] != pid)]

    def open_series(self, process, kind, t_ms):
        """Newest unrecovered record of `kind` still within the series gap (loop_gap)."""
        c = [r for r in self.recs.values()
             if r["process"] == process and r["kind"] == kind and not r["recovered"]
             and 0 <= t_ms - r.get("_last", r["occurredAt"]) <= self.loop_gap_ms]
        return max(c, key=lambda r: r.get("_last", r["occurredAt"])) if c else None

    def _attempt(self, process, t_ms):
        prev = [r for r in self.recs.values()
                if r["process"] == process and r["kind"] != "external_restart"
                and r["occurredAt"] < t_ms and t_ms - r["occurredAt"] <= self.loop_gap_ms]
        if not prev:
            return 1
        return max(prev, key=lambda r: r["occurredAt"])["restartAttempt"] + 1

    @staticmethod
    def _merge(rec, f):
        """Merges evidence. kind/message/hint change only if kind moves up in rank; the rest are filled if empty."""
        changed = False
        if "shed" in rec["sources"]:    # cause already certain: later evidence must not change it
            f = dict((k, v) for k, v in f.items() if k not in ("kind", "severity", "message", "rootCauseHint"))
        new_kind = f.get("kind")
        upgraded = bool(new_kind) and KIND_RANK.get(new_kind, 0) > KIND_RANK.get(rec["kind"], 0) \
            or (rec["kind"] == "unknown" and bool(new_kind) and rec["message"] == "")
        if upgraded:
            rec["kind"] = new_kind
            changed = True
        for k in ("message", "rootCauseHint"):
            v = f.get(k)
            if v and (not rec.get(k) or upgraded) and rec.get(k) != v:
                rec[k] = v
                changed = True
        for k in ("traceback", "logExcerpt", "exitCode", "signal", "module", "cgroup"):
            v = f.get(k)
            if v is not None and (rec.get(k) is None or (k == "traceback" and upgraded)) and rec.get(k) != v:
                rec[k] = v
                changed = True
        sev = f.get("severity")
        if sev and (rec["severity"] is None or SEV_RANK.get(sev, 0) > SEV_RANK.get(rec["severity"], 0)):
            rec["severity"] = sev
            changed = True
        src = f.get("source")
        srcs = list(f.get("sources") or []) + ([src] if src else [])
        for s in srcs:
            if s not in rec["sources"]:
                rec["sources"].append(s)
                changed = True
        if src and rec["source"] is None:
            rec["source"] = src
            changed = True
        return changed

    def mark_recovered(self, process, recovered_at_ms):
        """Marks unrecovered records of that process that occurred before recovered_at_ms."""
        n = 0
        for r in self.recs.values():
            if r["process"] == process and not r["recovered"] and r["occurredAt"] <= recovered_at_ms:
                r["recovered"] = True
                r["recoveredAt"] = int(recovered_at_ms)
                r["downtimeSeconds"] = max(0, int((recovered_at_ms - r["occurredAt"]) / 1000))
                self._append(r)
                n += 1
        return n

    # ---------- reading ----------
    def _eligible(self, r, now_ms):
        if r["_created"] + self.hold_ms > now_ms:
            return False      # still held: supporting evidence has not had time to attach
        return self.include_external or r["kind"] != "external_restart"

    def visible(self, now_ms, limit=50):
        """-> (public list, newest first; total that qualify)."""
        rows = sorted((r for r in self.recs.values() if self._eligible(r, now_ms)),
                      key=lambda r: (r["occurredAt"], r["id"]), reverse=True)
        return [dict((k, r.get(k)) for k in PUBLIC) for r in rows[:limit]], len(rows)

    def recent_count(self, process, since_ms, now_ms):
        return sum(1 for r in self.recs.values()
                   if r["process"] == process and r["kind"] != "external_restart"
                   and r["occurredAt"] >= since_ms and self._eligible(r, now_ms))
