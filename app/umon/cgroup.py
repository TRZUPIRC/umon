"""UMON v2.4.5 per-unit cgroup v2 evidence for the "why did it die" diagnosis.

Core problem: when a systemd unit dies, systemd REMOVES its cgroup, so the unit's `memory.events` is lost with it.
So evidence must be taken WHILE the unit is alive (a sample every cycle), then compared with what remains after death:
the parent cgroup (e.g. /system.slice) stays alive and its `memory.events` is hierarchical (counts events in all
descendants). A parent `oom_kill` delta since the unit's last sample = the kernel OOM killer just killed something below it;
a zero delta = strong evidence that it was NOT the kernel OOM killer.

Files read (all optional; missing ones are skipped, which is normal if a controller is not enabled for the unit):
  memory.events (high, max, oom, oom_kill), memory.current, memory.peak, memory.max, memory.high, memory.pressure,
  cpu.stat (usage_usec, nr_throttled, throttled_usec, nr_periods), cpu.max, pids.current, pids.max, pids.events.

PURE cgroup v2 only (/sys/fs/cgroup/cgroup.controllers exists). Hybrid/v1/OpenVZ -> not available, recorded as a
blind spot, not an error. This module only READS and never raises to the caller.
Standard library only; Python 3.6.
"""
import logging
import os
import re

log = logging.getLogger("umon.cgroup")

ROOT = "/sys/fs/cgroup"
PROC = "/proc"

NEAR_LIMIT_PCT = 90.0        # usage >= this share of memory.max counts as "at the limit"
SOME_LIMIT_PCT = 70.0        # lower threshold when a parent OOM kill matches in time
PSI_SOME_PCT = 25.0          # memory.pressure some avg10 (%) considered high
PSI_FULL_PCT = 10.0
THROTTLE_PCT = 20.0          # % of periods throttled (nr_throttled / nr_periods) considered significant
PIDS_NEAR_PCT = 90.0
STALE_S = 300                # a last sample older than this before the event is not used as evidence
ANC_WINDOW_S = 300           # maximum parent counter delta window that may be linked to a death
RECENT_MS = 300000           # "recent" window for max/high/throttle deltas
HIST_EVERY_MS = 60000        # spacing of stored mini samples (trend)
HIST_KEEP = 8
INC_KEEP = 2                 # incarnations (one unit lifetime) kept per process
ANC_LEVELS = 2               # how many parents above the unit are read (the root has no memory.events)

_PSI_RX = re.compile(r"^(some|full)\s+avg10=([\d.]+)\s+avg60=([\d.]+)\s+avg300=([\d.]+)\s+total=(\d+)", re.M)


# ---------------------------------------------------------------- parsers (pure, easy to test)
def parse_keyed(text):
    """'key N' per line -> {key: int}. Lines that are not a numeric pair are ignored."""
    out = {}
    for line in (text or "").splitlines():
        p = line.split()
        if len(p) == 2:
            try:
                out[p[0]] = int(p[1])
            except ValueError:
                pass
    return out


def parse_limit(text):
    """'max' -> (True, None) unlimited; '1234' -> (True, 1234); otherwise (False, None)."""
    t = (text or "").strip()
    if t == "max":
        return True, None
    try:
        return True, int(t)
    except ValueError:
        return False, None


def parse_pressure(text):
    """memory.pressure -> {'some10','some60','some_us','full10','full60','full_us'} (missing ones are skipped)."""
    out = {}
    for m in _PSI_RX.finditer(text or ""):
        k = m.group(1)
        out[k + "10"] = float(m.group(2))
        out[k + "60"] = float(m.group(3))
        out[k + "_us"] = int(m.group(5))
    return out


def parse_cpu_max(text):
    """'max 100000' -> (None, 100000); '50000 100000' -> (50000, 100000); failure -> None."""
    p = (text or "").split()
    if len(p) != 2:
        return None
    try:
        return (None if p[0] == "max" else int(p[0])), int(p[1])
    except ValueError:
        return None


def mb(n):
    return None if n is None else n / 1048576.0


def fmt_bytes(n):
    if n is None:
        return "?"
    m = n / 1048576.0
    return "%.1f GB" % (m / 1024.0) if m >= 1024 else "%.0f MB" % m


# ---------------------------------------------------------------- cgroupfs readers
class Reader(object):
    def __init__(self, root=ROOT, proc=PROC):
        self.root, self.proc = root, proc
        self._avail = None

    def available(self):
        """Pure cgroup v2 mounted at the root (hybrid puts v2 in the 'unified' subdir and does not count)."""
        if self._avail is None:
            self._avail = os.path.isfile(os.path.join(self.root, "cgroup.controllers"))
        return self._avail

    def _read(self, d, name):
        try:
            with open(os.path.join(d, name), "r") as f:
                return f.read()
        except (IOError, OSError, UnicodeDecodeError):
            return None        # missing / controller off / cgroup already removed (ENODEV)

    def unit_relpath(self, pid, unit):
        """cgroup path of the unit (e.g. '/system.slice/nginx.service') from /proc/<pid>/cgroup, or None.

        Deliberately returns ONLY the cgroup of the configured unit: without a unit name, the process cgroup may be a
        session scope shared by many processes, so its counters cannot be linked to one process."""
        if not unit:
            return None
        unit = unit if "." in unit else unit + ".service"
        raw = None
        try:
            with open(os.path.join(self.proc, str(int(pid)), "cgroup"), "r") as f:
                for line in f:
                    if line.startswith("0::"):
                        raw = line[3:].strip()
                        break
        except (IOError, OSError, ValueError):
            return None
        if raw is None:
            return None
        if raw.endswith(" (deleted)"):
            raw = raw[:-10]
        parts = [x for x in raw.split("/") if x]
        if any(x in (".", "..") for x in parts) or unit not in parts:
            return None
        return "/" + "/".join(parts[:parts.index(unit) + 1])

    def _dir(self, rel):
        return os.path.join(self.root, rel.lstrip("/"))

    def read(self, rel, now_ms, ancestors=True):
        """One compact sample for cgroup `rel`, or None if not a single controller file is readable."""
        d = self._dir(rel)
        try:
            ino = os.stat(d).st_ino
        except OSError:
            return None
        s = {"at": int(now_ms), "ino": ino, "path": rel}
        got = False
        mem, ev = {}, {}
        t = self._read(d, "memory.events")
        if t is not None:
            k = parse_keyed(t)
            ev = dict((a, k[b]) for a, b in (("high", "high"), ("max", "max"), ("oom", "oom"),
                                             ("oom_kill", "oom_kill")) if b in k)
            got = got or bool(ev)
        for key, fname in (("cur", "memory.current"), ("peak", "memory.peak")):
            t = self._read(d, fname)
            if t is not None:
                try:
                    mem[key] = int(t.strip())
                except ValueError:
                    pass
        for key, fname in (("max", "memory.max"), ("high", "memory.high")):
            t = self._read(d, fname)
            if t is not None:
                ok, v = parse_limit(t)
                if ok:
                    mem[key] = v           # None = unlimited; absent key = unreadable
        got = got or bool(mem)
        if ev:
            s["ev"] = ev
        if mem:
            s["mem"] = mem
        t = self._read(d, "memory.pressure")
        if t is not None:
            p = parse_pressure(t)
            if p:
                s["psi"] = p
        t = self._read(d, "cpu.stat")
        if t is not None:
            k = parse_keyed(t)
            cpu = dict((a, k[b]) for a, b in (("us", "usage_usec"), ("per", "nr_periods"), ("thr", "nr_throttled"),
                                              ("thr_us", "throttled_usec")) if b in k)
            m = parse_cpu_max(self._read(d, "cpu.max"))
            if m:
                cpu["quota"], cpu["period"] = m
            if cpu:
                s["cpu"] = cpu
                got = True
        pids = {}
        for key, fname in (("cur", "pids.current"),):
            t = self._read(d, fname)
            if t is not None:
                try:
                    pids[key] = int(t.strip())
                except ValueError:
                    pass
        t = self._read(d, "pids.max")
        if t is not None:
            ok, v = parse_limit(t)
            if ok:
                pids["max"] = v
        t = self._read(d, "pids.events")
        if t is not None:
            k = parse_keyed(t)
            if "max" in k:
                pids["evmax"] = k["max"]
        if pids:
            s["pids"] = pids
            got = True
        if not got:
            return None
        if ancestors:
            s["anc"] = self.read_ancestors(rel)
        return s

    def read_ancestors(self, rel):
        """Nearest parent first (without the root): [{'p','k': oom_kill,'m': event max,'mm': memory.max}]."""
        out = []
        parts = [x for x in rel.split("/") if x][:-1]
        while parts and len(out) < ANC_LEVELS:
            p = "/" + "/".join(parts)
            d = self._dir(p)
            t = self._read(d, "memory.events")
            if t is not None:
                k = parse_keyed(t)
                if "oom_kill" in k:
                    a = {"p": p, "k": k["oom_kill"], "m": k.get("max", 0)}
                    ok, v = parse_limit(self._read(d, "memory.max"))
                    if ok:
                        a["mm"] = v
                    out.append(a)
            parts.pop()
        return out


# ---------------------------------------------------------------- incarnation tracker + evidence
def _mini(s):
    """Very compact version of a sample for the trend history."""
    m = {"at": s["at"]}
    mem, ev = s.get("mem") or {}, s.get("ev") or {}
    if "cur" in mem:
        m["cur"] = mem["cur"]
    for k in ("max", "high", "oom", "oom_kill"):
        if k in ev:
            m["e_" + k] = ev[k]
    psi = s.get("psi") or {}
    if "some10" in psi:
        m["psi"] = psi["some10"]
    cpu = s.get("cpu") or {}
    for k in ("thr", "per"):
        if k in cpu:
            m["c_" + k] = cpu[k]
    if "evmax" in (s.get("pids") or {}):
        m["p_evmax"] = s["pids"]["evmax"]
    return m


def _counters(s):
    return (tuple(sorted((s.get("ev") or {}).items())), (s.get("pids") or {}).get("evmax"),
            (s.get("cpu") or {}).get("thr"))


class Tracker(object):
    """Keeps cgroup samples per process in `state` (survives collector restarts) and computes evidence."""

    def __init__(self, state, reader=None):
        self.state = state
        self.rd = reader or Reader()
        self.reasons = {}            # process name -> last reason for having no sample (for blind spots)
        self._warned = set()

    # ------------------------------------------------------------ sampling (called every cycle, process alive)
    def observe(self, pc, pid, start_ms, now_ms):
        """Take one sample. Never raises. -> sample or None."""
        name = pc["name"]
        try:
            if not self.rd.available():
                self.reasons[name] = "pure cgroup v2 not available (v1/hybrid host or old container)"
                return None
            unit = pc.get("unit")
            if not unit:
                self.reasons[name] = "process has no `unit` in the config (shared cgroup, cannot be linked)"
                return None
            rel = self.rd.unit_relpath(pid, unit)
            if rel is None:
                self.reasons[name] = "process is not in the cgroup of unit %s" % unit
                return None
            snap = self.rd.read(rel, now_ms)
            if snap is None:
                self.reasons[name] = "cgroup controllers not active/readable for %s" % rel
                return None
            self.reasons.pop(name, None)
            self._store(name, pid, start_ms, snap)
            return snap
        except Exception as exc:           # extra evidence must not disturb the monitoring cycle
            if name not in self._warned:
                self._warned.add(name)
                log.warning("cgroup sample %s failed: %s: %s", name, type(exc).__name__, exc)
            self.reasons[name] = "error reading cgroup: %s" % type(exc).__name__
            return None

    def _store(self, name, pid, start_ms, snap):
        cg = self.state.proc(name).setdefault("cg", {"inc": []})
        incs = cg["inc"]
        cur = incs[-1] if incs else None
        if cur is None or cur["ino"] != snap["ino"] or cur["pid"] != pid or abs(cur["start"] - start_ms) > 2000:
            cur = {"ino": snap["ino"], "pid": pid, "start": start_ms, "path": snap["path"],
                   "first": snap, "hist": [], "last": None}
            incs.append(cur)
            del incs[:-INC_KEEP]
            self.state.dirty = True
        prev = cur["last"]
        cur["last"] = snap
        due = not cur["hist"] or snap["at"] - cur["hist"][-1]["at"] >= HIST_EVERY_MS
        if due:
            cur["hist"].append(_mini(snap))
            del cur["hist"][:-HIST_KEEP]
        if due or prev is None or _counters(prev) != _counters(snap):
            self.state.dirty = True

    # ------------------------------------------------------------ evidence (called after a process dies / on hang)
    def evidence(self, name, t_ms, now_ms):
        """Compact evidence (dict of scalars) for an event at t_ms, or None if there is no meaningful sample.

        Contains the unit counter deltas (from its last live sample) and the deltas of the still-living PARENT counters
        (read right now) since that last sample."""
        try:
            return self._evidence(name, t_ms, now_ms)
        except Exception as exc:
            log.warning("cgroup evidence %s failed: %s: %s", name, type(exc).__name__, exc)
            return None

    def _pick(self, name, t_ms):
        incs = (self.state.proc(name).get("cg") or {}).get("inc") or []
        best = None
        for inc in incs:
            if inc.get("last") and inc["first"]["at"] <= t_ms + 3000:
                if best is None or inc["last"]["at"] > best["last"]["at"]:
                    best = inc
        return best

    def _evidence(self, name, t_ms, now_ms):
        inc = self._pick(name, t_ms)
        if inc is None:
            return None
        first, last = inc["first"], inc["last"]
        age = max(0.0, (t_ms - last["at"]) / 1000.0)
        ev = {"path": inc["path"], "age_s": int(age), "dur_s": int((last["at"] - first["at"]) / 1000)}
        if age > STALE_S:
            ev["stale"] = True
            return ev
        mem, lev = last.get("mem") or {}, last.get("ev") or {}
        fev = first.get("ev") or {}
        ev.update(mem_cur=mem.get("cur"), mem_peak=mem.get("peak"), mem_max=mem.get("max"), mem_high=mem.get("high"))
        if mem.get("max") and mem.get("cur") is not None:
            ev["mem_pct"] = round(mem["cur"] * 100.0 / mem["max"], 1)
        # delta since unit start (oom/oom_kill: unit lifetime) and the recent window (max/high/throttle)
        ref = self._ref(inc)
        rev = ref
        ev["win_s"] = int((last["at"] - ref["at"]) / 1000)
        ev["d_oom_kill"] = self._d(lev.get("oom_kill"), fev.get("oom_kill"))
        ev["d_oom"] = self._d(lev.get("oom"), fev.get("oom"))
        ev["d_max"] = self._d(lev.get("max"), self._mv(rev, "max"))
        ev["d_high"] = self._d(lev.get("high"), self._mv(rev, "high"))
        psi = last.get("psi") or {}
        ev["psi_some10"], ev["psi_full10"] = psi.get("some10"), psi.get("full10")
        cpu = last.get("cpu") or {}
        if cpu.get("quota"):
            ev["cpu_quota_pct"] = round(cpu["quota"] * 100.0 / (cpu.get("period") or 100000), 1)
        dthr, dper = self._d(cpu.get("thr"), self._mv(rev, "c_thr", "cpu", "thr")), \
            self._d(cpu.get("per"), self._mv(rev, "c_per", "cpu", "per"))
        ev["d_throttled"] = dthr
        if dthr is not None and dper:
            ev["throttle_pct"] = round(dthr * 100.0 / dper, 1)
        pids = last.get("pids") or {}
        ev.update(pids_cur=pids.get("cur"), pids_max=pids.get("max"))
        ev["d_pids_max"] = self._d(pids.get("evmax"), self._mv(rev, "p_evmax", "pids", "evmax"))
        # parents still alive: compare the current counters with those stored in the last sample
        ev["anc"], ev["anc_win_s"] = [], int(max(0, now_ms - last["at"]) / 1000)
        saved = dict((a["p"], a) for a in (last.get("anc") or []))
        for a in self.rd.read_ancestors(inc["path"]) if self.rd.available() else []:
            old = saved.get(a["p"])
            if old is None:
                continue
            ev["anc"].append({"path": a["p"], "d_oom_kill": self._d(a["k"], old["k"]),
                              "d_max": self._d(a["m"], old["m"]), "mem_max": a.get("mm")})
        return ev

    @staticmethod
    def _d(b, a):
        """Counter delta; None if one is missing or the counter went down (parent cgroup recreated)."""
        if b is None or a is None or b < a:
            return None
        return b - a

    @staticmethod
    def _ref(inc):
        """Reference sample of the recent window: the oldest within RECENT_MS before the last sample, otherwise the first sample."""
        t0 = inc["last"]["at"] - RECENT_MS
        for h in inc["hist"]:
            if h["at"] >= t0 and h["at"] < inc["last"]["at"]:
                return h
        return inc["first"]

    @staticmethod
    def _mv(ref, mini_key, section=None, key=None):
        """Counter value in the reference sample, in either the mini form ('e_max') or the full one (first)."""
        if "ino" in ref:                                                      # full sample (first)
            if section is None:
                return (ref.get("ev") or {}).get(mini_key)
            return (ref.get(section) or {}).get(key)
        return ref.get(("e_" + mini_key) if section is None else mini_key)

    def blind_spot(self, name):
        """Reason there is no cgroup evidence for this process (None if there is, or never tried)."""
        return self.reasons.get(name)
