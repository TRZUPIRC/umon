"""UMON shed: Hierarchical Graceful Degradation (step-by-step, priority-based load shedding).

Two tiers, one at a time, with a pause and a check in between:
  Tier 1  EXTERNAL services (app servers, proxies...) are stopped from the lowest priority up, 1 target per step.
  Tier 2  umon's INTERNAL modules are switched off step by step (ladder) until only the core is left: Flight Recorder.
Recovery: the reverse (internal modules first, then services from the most important), 1 step per calm window.

The decision machine (Engine) is PURE: time, sensors and actuators are injected -> all logic is testable without root.
Off by default (mode "off"); "dry_run" decides and records without touching anything; only "act" acts.
Standard library only; Python 3.6.
"""
import collections
import copy
import json
import logging
import mmap
import os
import signal
import socket
import struct
import subprocess
import threading
import time

from . import procfs, util

log = logging.getLogger("umon.shed")

# ------------------------------------------------------------------------------------------------ configuration
CLASS_RANK = {"low": 1, "medium": 2, "high": 3, "never": 99}
CLASS_ALIAS = {1: "low", 2: "medium", 3: "high", 9: "never"}
HARD_NEVER = frozenset(["sshd", "ssh", "systemd", "umon-col", "umon-ctl", "umon-helper", "umon"])
CORE_MODULE = "flight_recorder"

DEFAULTS = {
    "mode": "off",                       # off | dry_run | act
    "sensor": {
        "tick_seconds": 5, "tick_hot_seconds": 1,
        # All numbers are FIRST GUESSES for 1 vCPU / ~900 MB; calibrate from your own blackbox dumps.
        "warn": {"mem_some10": 20.0, "avail_mb": 120.0},
        "crit": {"mem_full10": 8.0, "mem_some10": 40.0, "mem_full_fast": 15.0, "avail_mb": 60.0,
                 "cpu_some10": 90.0, "load1": 4.0},
        "calm": {"mem_some10": 10.0, "mem_full10": 1.0, "avail_mb": 150.0, "cpu_some10": 60.0},
    },
    "pace": {
        "hold_seconds": 6, "cpu_hold_seconds": 30,   # critical must last this long before acting (anti-spike)
        "settle_seconds": 10,                        # after stopping 1 service: wait and assess first
        "settle_t2_seconds": 5,                      # same for 1 Tier 2 ladder step
        "stop_grace_seconds": 8,                     # systemctl stop gets this long before SIGKILL
        "max_actions_per_hour": 12,                  # anti-flapping guard for Tier 1 (Tier 2 is not destructive, so not limited)
    },
    "recover": {"mode": "auto", "calm_seconds": 90, "headroom": 1.5, "reserve_mb": 40,
                "relapse_window_seconds": 600, "max_calm_seconds": 1800},
    "tier1": {"default_class": "medium", "min_gain_mb": 20, "services": []},
    "tier2": {
        "last_gasp": True, "beacon_udp": "", "level_file": "",                 # empty = <paths.base>/shed.level
        "ladder": [
            {"modules": ["disk_scan", "trends", "evidence_verify", "alert_summary", "tls_checks", "pkg_updates"]},
            {"modules": ["web", "metrics", "containers", "security", "journal"]},
            {"modules": ["tg_bot", "guardian_probe", "guard_scan", "self_heal"]},
            {"modules": ["alerts", "heartbeat", "cloud"], "last_gasp": True},
        ],
    },
    "log": {"dir": "/dev/shm/umon", "ring_slots": 64},
}


class ShedConfigError(ValueError):
    pass


def _merge(base, over):
    out = dict(base)
    for k, v in (over or {}).items():
        out[k] = _merge(out[k], v) if isinstance(v, dict) and isinstance(out.get(k), dict) else v
    return out


def norm_class(v):
    c = CLASS_ALIAS.get(v, v)
    if isinstance(c, str):
        c = CLASS_ALIAS.get(c.strip().lower(), c.strip().lower())
    if c not in CLASS_RANK:
        raise ShedConfigError("unknown class: %r (use low|medium|high|never)" % (v,))
    return c


def load_cfg(raw):
    """Merge with the defaults, then validate. Fail closed: the caller must treat an error as mode 'off'."""
    c = _merge(copy.deepcopy(DEFAULTS), raw or {})
    if c["mode"] not in ("off", "dry_run", "act"):
        raise ShedConfigError("shed.mode must be off|dry_run|act")
    k, cr = c["sensor"]["calm"], c["sensor"]["crit"]
    if not (k["mem_some10"] < cr["mem_some10"] and k["mem_full10"] < cr["mem_full10"] and k["avail_mb"] > cr["avail_mb"]):
        raise ShedConfigError("the calm threshold must be looser than crit (hysteresis), or the engine flips back and forth")
    for key in ("hold_seconds", "settle_seconds", "settle_t2_seconds", "max_actions_per_hour"):
        if not isinstance(c["pace"][key], (int, float)) or c["pace"][key] <= 0:
            raise ShedConfigError("shed.pace.%s must be > 0" % key)
    if not c["tier2"]["ladder"]:
        raise ShedConfigError("shed.tier2.ladder must not be empty")
    for step in c["tier2"]["ladder"]:
        if CORE_MODULE in step.get("modules", ()):
            raise ShedConfigError("%s is the last core and must not be in the ladder" % CORE_MODULE)
    for s in c["tier1"]["services"]:
        if s.get("class") is not None:
            s["class"] = norm_class(s["class"])
    return c


# ------------------------------------------------------------------------------------------------ plan (priority)
class Target(object):
    """Process identity = the same rule as procfs.find_process (comm + match_exact + match_contains + exclude)."""

    def __init__(self, name, unit=None, cls="medium", recover="auto", comm=None, exact=(), contains=(), exclude=(), first=False):
        self.name, self.unit, self.cls, self.recover, self.comm = name, unit, cls, recover, comm
        self.exact, self.contains, self.exclude, self.first = list(exact or ()), list(contains or ()), list(exclude or ()), first

    @property
    def rank(self):
        return 0 if self.first else CLASS_RANK[self.cls]


def _hard_never(name, unit, comm=None):
    base = (unit or "").replace(".service", "").lower()
    if name.lower() in HARD_NEVER or base in HARD_NEVER or (comm or "").lower() in HARD_NEVER:
        return True
    try:                                              # umon's own units (the user may rename them)
        from . import units
        return (unit or "") in units.protected_units()
    except Exception:                                 # noqa: BLE001
        return False


def load_overrides(path):
    """The user's choices are stored SEPARATELY from the config so they are not overwritten; they always win over config and suggestions."""
    try:
        with open(path, encoding="utf-8") as f:
            o = json.load(f)
        return {"class": dict(o.get("class") or {}), "first": list(o.get("first") or []),
                "recover": dict(o.get("recover") or {})}
    except (OSError, ValueError, AttributeError):
        return {"class": {}, "first": [], "recover": {}}


def save_overrides(path, o):
    util.atomic_write(path, json.dumps(o, indent=1, sort_keys=True).encode("utf-8"), mode=0o644)


def build_plan(shed, processes, overrides=None):
    """processes = cfg['processes'] (identity: unit/match). Priority: override > shed.tier1.services > default_class."""
    ov = overrides or {"class": {}, "first": [], "recover": {}}
    svc = dict((s["name"], s) for s in shed["tier1"]["services"])
    ident = collections.OrderedDict()
    for p in processes or ():
        ident[p["name"]] = p
    for n, s in svc.items():
        ident.setdefault(n, s)
    out = []
    for name, p in ident.items():
        s = svc.get(name, {})
        cls = norm_class(ov["class"].get(name) or s.get("class") or shed["tier1"]["default_class"])
        unit = p.get("unit") or s.get("unit")
        comm = p.get("comm") or s.get("comm")
        if _hard_never(name, unit, comm):
            cls = "never"
        out.append(Target(name, unit, cls, ov["recover"].get(name) or s.get("recover") or "auto", comm,
                          p.get("match_exact") or s.get("match_exact"), p.get("match_contains") or s.get("match_contains"),
                          p.get("exclude_contains") or s.get("exclude_contains"), name in ov["first"] and cls != "never"))
    return out


class Probe(object):
    def __init__(self, running=False, rss_mb=0.0, pids=()):
        self.running, self.rss_mb, self.pids = running, rss_mb, list(pids)


def proc_probe(t, scan=None, cmdline=None, rss=None):
    """Processes matching the target (same rule as the umon monitor) -> Probe(running, total RSS, [(pid, starttime)]).
    Called only when choosing/stopping, not every tick. RSS is summed per process (shared pages are counted twice)."""
    if not t.comm:
        return Probe()
    scan = scan if scan is not None else procfs.scan()
    cmdline = cmdline or procfs.cmdline
    rss = rss or (lambda pid: procfs.status_mb(pid)[0])
    tot, pids = 0.0, []
    for pid, info in scan.items():
        if info["comm"] != t.comm:
            continue
        cl = cmdline(pid)
        if not cl or (t.exact and cl not in t.exact) or any(x not in cl for x in t.contains) \
                or any(x in cl for x in t.exclude):
            continue
        pids.append((pid, info["starttime"]))
        tot += rss(pid) or 0.0
    return Probe(bool(pids), tot, pids)


def pick_next(plan, probe, exclude, min_gain_mb):
    """Next candidate: lowest rank first; within the same rank the largest RSS (frees RAM fastest).
    Not running, 'never', or RSS < min_gain_mb are skipped (stopping them does not help, it only hurts)."""
    cand = []
    for t in plan:
        if t.rank >= CLASS_RANK["never"] or t.name in exclude:
            continue
        p = probe(t)
        if p.running and p.rss_mb >= min_gain_mb:
            cand.append((t.rank, -p.rss_mb, t.name, t, p))
    cand.sort(key=lambda c: c[:3])
    return (cand[0][3], cand[0][4]) if cand else (None, None)


def describe_plan(plan, probe=proc_probe, min_gain_mb=20):
    """For `umon shed plan`: the actual victim order, with reasons, so a wrong priority is visible at once."""
    rows = []
    for t in plan:
        p = probe(t)
        why = "never" if t.rank >= CLASS_RANK["never"] else ("not running" if not p.running else
              ("too small (<%d MB), skipped" % min_gain_mb if p.rss_mb < min_gain_mb else ""))
        rows.append((t.rank, -p.rss_mb, t, p, why))
    rows.sort(key=lambda r: r[:2] + (r[2].name,))
    lines, n = [], 0
    for _r, _m, t, p, why in rows:
        if why:
            lines.append("  -  %-10s [%s] %s" % (t.name, t.cls, why))
        else:
            n += 1
            lines.append("  %d. %-10s [%s%s] %4.0f MB  recovery:%s" % (n, t.name, "FIRST!" if t.first else t.cls, "", p.rss_mb, t.recover))
    return lines


# ------------------------------------------------------------------------------------------------ sensors
class Reading(object):
    FIELDS = ("mem_some10", "mem_full10", "mem_some_fast", "mem_full_fast", "cpu_some10", "avail_mb", "load1")

    def __init__(self, t, **kw):
        self.t = t
        for f in self.FIELDS:
            setattr(self, f, kw.get(f))

    @property
    def blind(self):
        return self.mem_some10 is None and self.avail_mb is None


class Sensor(object):
    """PSI (primary) + MemAvailable (fallback for OpenVZ/LXC without PSI). The 'fast' figure is computed from the
    total= counter delta, because the kernel's avg10 lags by seconds while on a 900 MB VPS OOM can arrive within seconds."""

    def __init__(self, root="/proc/pressure", meminfo="/proc/meminfo", clock=time.time):
        self.root, self.meminfo, self.clock, self._prev = root, meminfo, clock, {}

    def _psi(self, res):
        try:
            with open("%s/%s" % (self.root, res)) as f:
                txt = f.read(512)
        except OSError:
            return None
        out = {}
        for ln in txt.splitlines():
            parts = ln.split()
            if parts:
                out[parts[0]] = dict(p.split("=", 1) for p in parts[1:] if "=" in p)
        return out

    def _fast(self, key, now, total_us):
        prev = self._prev.get(key)
        if prev is None or now - prev[0] < 0.5:
            self._prev.setdefault(key, (now, total_us, None))
            return prev[2] if prev else None
        pct = max(0.0, min(100.0, (total_us - prev[1]) / ((now - prev[0]) * 1e6) * 100.0))
        self._prev[key] = (now, total_us, pct)
        return pct

    def sample(self):
        now = self.clock()
        r = Reading(now)
        m = self._psi("memory")
        if m:
            try:
                r.mem_some10 = float(m["some"]["avg10"])
                r.mem_full10 = float(m["full"]["avg10"])
                r.mem_some_fast = self._fast("ms", now, int(m["some"]["total"]))
                r.mem_full_fast = self._fast("mf", now, int(m["full"]["total"]))
            except (KeyError, ValueError):
                pass
        c = self._psi("cpu")
        if c:
            try:
                r.cpu_some10 = float(c["some"]["avg10"])
            except (KeyError, ValueError):
                pass
        try:
            from .util import mem_avail
            with open(self.meminfo) as f:
                _mi = dict((l.split(":")[0], int(l.split()[1])) for l in f if len(l.split()) > 1)
            if "MemTotal" in _mi:
                r.avail_mb = mem_avail(_mi) / 1024.0
        except (OSError, ValueError):
            pass
        try:
            r.load1 = os.getloadavg()[0]
        except OSError:
            pass
        return r


def _ge(v, lim):
    return v is not None and lim is not None and v >= lim


def _le(v, lim):
    return v is not None and lim is not None and v <= lim


def judge(r, s):
    """-> (ok|warn|crit, reason mem|cpu). A None value (no sensor) never triggers anything."""
    cr, wn = s["crit"], s["warn"]
    if (_ge(r.mem_full10, cr["mem_full10"]) or _ge(r.mem_some10, cr["mem_some10"])
            or _ge(r.mem_full_fast, cr["mem_full_fast"]) or _le(r.avail_mb, cr["avail_mb"])):
        return "crit", "mem"
    if _ge(r.cpu_some10, cr["cpu_some10"]) and _ge(r.load1, cr["load1"]):
        return "crit", "cpu"
    if _ge(r.mem_some10, wn["mem_some10"]) or _le(r.avail_mb, wn["avail_mb"]):
        return "warn", "mem"
    return "ok", ""


def is_calm(r, s):
    k = s["calm"]
    return not (_ge(r.mem_some10, k["mem_some10"]) or _ge(r.mem_full10, k["mem_full10"])
                or _ge(r.cpu_some10, k["cpu_some10"]) or (r.avail_mb is not None and r.avail_mb < k["avail_mb"]))


# ------------------------------------------------------------------------------------------------ ring buffer blackbox
KINDS = ["INTENT", "SHED_T1", "SHED_FAIL", "RESULT", "SHED_T2", "LAST_GASP", "CORE_ONLY", "RECOVER_T2", "RECOVER_T1",
         "RECOVER_WAIT", "MANUAL_PENDING", "RELAPSE", "HOLD", "ALL_CLEAR", "RATE_LIMIT", "SKIP"]
_HDR = struct.Struct("<8sQ48x")                    # 64 B: magic, last seq
_SLOT = struct.Struct("<QdBBHff16s76s8x")          # 128 B: seq, ts, kind, level, n_shed, a, b, name, detail
HDR_SIZE, SLOT_SIZE, MAGIC = 64, 128, b"UMSHED01"


class ShedRing(object):
    """Fixed mmap ring in /dev/shm (same pattern as the blackbox: survives a process restart, not a reboot).
    Single writer (engine). The slot is written first, the header seq last -> readers ignore a half-written slot."""

    def __init__(self, d="/dev/shm/umon", nslots=64):
        self.n, self.mm, self.seq, self.mem = nslots, None, 0, collections.deque(maxlen=nslots)
        size = HDR_SIZE + nslots * SLOT_SIZE
        try:
            from . import blackbox                      # our own 0700 directory, without following symlinks (same as the blackbox ring)
            dfd = blackbox.secure_dir_fd(d)
            try:
                fd = os.open("shed.ring", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dfd)
            finally:
                os.close(dfd)
            try:
                if os.fstat(fd).st_size != size:
                    os.ftruncate(fd, size)
                self.mm = mmap.mmap(fd, size)
            finally:
                os.close(fd)
            magic, seq = _HDR.unpack_from(self.mm, 0)
            if magic == MAGIC:
                self.seq = seq
            else:
                self.mm[:] = b"\0" * size
                _HDR.pack_into(self.mm, 0, MAGIC, 0)
        except (OSError, ValueError) as exc:
            log.warning("shed mmap ring cannot be used (%s); using a RAM ring", exc)
            self.mm = None

    def push(self, kind, level, n_shed, a, b, name, detail):
        self.seq += 1
        row = (self.seq, time.time(), KINDS.index(kind), level, n_shed, float(a), float(b),
               name.encode("utf-8", "replace")[:16], detail.encode("utf-8", "replace")[:76])
        if self.mm is None:
            self.mem.append(row)
            return
        _SLOT.pack_into(self.mm, HDR_SIZE + (self.seq % self.n) * SLOT_SIZE, *row)
        _HDR.pack_into(self.mm, 0, MAGIC, self.seq)

    def frames(self):
        rows = list(self.mem) if self.mm is None else \
            [_SLOT.unpack_from(self.mm, HDR_SIZE + i * SLOT_SIZE) for i in range(self.n)]
        rows = sorted(r for r in rows if r[0] > 0)
        return [{"seq": r[0], "ts": round(r[1], 1), "kind": KINDS[r[2]] if r[2] < len(KINDS) else "?", "level": r[3],
                 "n_shed": r[4], "a": round(r[5], 1), "b": round(r[6], 1), "name": r[7].rstrip(b"\0").decode("utf-8", "replace"),
                 "detail": r[8].rstrip(b"\0").decode("utf-8", "replace")} for r in rows]


class Sink(object):
    """Every decision -> blackbox ring + log + (optional) ledger/Telegram callback. last_gasp = final emergency message."""

    def __init__(self, ring, extra=None, gasp=None):
        self.ring, self.extra, self.gasp = ring, extra, gasp

    def emit(self, kind, level=0, n_shed=0, a=0.0, b=0.0, name="", detail=""):
        self.ring.push(kind, level, n_shed, a, b, name, detail)
        log.warning("shed %s %s L%d %s", kind, name, level, detail)
        if self.extra:
            try:
                self.extra(kind, name, detail)
            except Exception:                           # noqa: BLE001 - the recorder must not bring down the engine
                log.exception("shed callback failed")

    def last_gasp(self, text):
        if self.gasp:
            try:
                self.gasp(text)
            except Exception:                           # noqa: BLE001
                log.exception("emergency signal failed")


class Beacon(object):
    """Cheapest emergency signal: 1 UDP datagram to an external host (no TLS, almost no RAM). The IP is resolved once at start."""

    def __init__(self, addr):
        self.dst = None
        try:
            host, port = addr.rsplit(":", 1)
            self.dst = (socket.gethostbyname(host), int(port))
        except (ValueError, OSError):
            pass

    def __call__(self, text):
        if self.dst:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                s.sendto(json.dumps({"umon": "SHED", "msg": text[:180], "ts": int(time.time())}).encode(), self.dst)
            finally:
                s.close()


# ------------------------------------------------------------------------------------------------ actuator
def _run(args, timeout):
    try:
        return subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout,
                              env={"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LANG": "C.UTF-8"}).returncode
    except Exception:                                   # noqa: BLE001
        return 127


class Tier1Actuator(object):
    """Stop via `systemctl stop` (NOT a raw kill: Restart=always would start it again and undo the shed).
    If still alive after the grace period -> SIGKILL the pid confirmed identical by starttime (guards against pid reuse)."""

    def __init__(self, probe=proc_probe, run=_run, sleep=time.sleep, kill=os.kill, grace=8.0):
        self.probe, self.run, self.sleep, self.kill, self.grace = probe, run, sleep, kill, grace

    def _alive(self, t):
        return self.probe(t).running

    def stop(self, t):
        if t.unit:
            self.run(["systemctl", "--no-block", "stop", t.unit], 5)
        else:
            for pid, _st in self.probe(t).pids:
                self._sig(pid, signal.SIGTERM)
        waited = 0.0
        while waited < self.grace:
            if not self._alive(t):
                return True, "stopped cleanly"
            self.sleep(0.5)
            waited += 0.5
        for pid, st in self.probe(t).pids:
            self._sig(pid, signal.SIGKILL)
        self.sleep(1.0)
        return (not self._alive(t)), "SIGKILL after grace"

    def start(self, t):
        if not t.unit:
            return False, "no unit: start manually"
        return self.run(["systemctl", "--no-block", "start", t.unit], 5) == 0, "systemctl start"

    def _sig(self, pid, sig):
        try:
            self.kill(pid, sig)
        except OSError:
            pass


def trim_heap():
    """Return free heap to the OS (CPython rarely does it by itself). Imported lazily: ctypes is ~1 MB, only when shedding."""
    try:
        import ctypes
        import ctypes.util
        import gc
        gc.collect()
        ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6").malloc_trim(0)
    except Exception:                                   # noqa: BLE001
        pass


class Tier2Actuator(object):
    """Writes the degradation level to a small file in the data folder (read by other modules/processes through Gate). The
    Engine lives in the collector (root); non-root processes (bot, web) only need read access. The file is refreshed while
    level > 0 so Gate can treat it as stale if the collector dies (fail safe: modules return to normal)."""

    def __init__(self, ladder, path):
        self.ladder, self.path, self.level, self.why = ladder, path, 0, ""

    def off_modules(self, level):
        return [m for step in self.ladder[:level] for m in step["modules"]]

    def _write(self):
        body = json.dumps({"level": self.level, "off": self.off_modules(self.level), "ts": int(time.time()), "why": self.why[:60]})
        tmp = "%s.%d" % (self.path, os.getpid())
        with open(tmp, "w") as f:
            f.write(body)
        os.chmod(tmp, 0o644)
        os.replace(tmp, self.path)

    def apply(self, level, why=""):
        self.level, self.why = level, why
        self._write()
        if level > 0:
            trim_heap()
        return True, "level %d" % level

    def touch(self):
        """Refresh the timestamp without changing the level (heartbeat so Gate knows the engine is alive)."""
        self._write()


class Gate(object):
    """Module side: `if gate.off("web"): return`. Cached by mtime; an error or stale file (> max_age) -> level 0 (module keeps running)."""

    def __init__(self, path, max_age=120.0, clock=time.time):
        self.path, self.max_age, self.clock = path, max_age, clock
        self._m, self._off, self._level, self._ts = None, frozenset(), 0, 0.0

    def refresh(self):
        try:
            m = os.stat(self.path).st_mtime
            if m != self._m:
                with open(self.path) as f:
                    d = json.load(f)
                self._off, self._level, self._ts, self._m = frozenset(d.get("off") or ()), int(d.get("level") or 0), float(d.get("ts") or 0), m
        except (OSError, ValueError, TypeError):
            self._off, self._level, self._ts, self._m = frozenset(), 0, 0.0, None

    @property
    def level(self):
        self.refresh()
        return self._level if self.clock() - self._ts <= self.max_age else 0

    def off(self, module):
        self.refresh()
        return self.clock() - self._ts <= self.max_age and module in self._off


# ------------------------------------------------------------------------------------------------ decision engine
class Engine(object):
    """State machine: NORMAL -> WATCH -> SHED_T1 -> SHED_T2 -> CORE_ONLY, then RECOVER -> NORMAL.
    One `step(reading, now)` = at most one decision. Never sleeps, never raises to the caller."""

    def __init__(self, cfg, plan, t1, t2, sink, probe=proc_probe, clock=time.time):
        self.c, self.plan, self.t1, self.t2, self.sink, self.probe, self.clock = cfg, plan, t1, t2, sink, probe, clock
        self.mode = cfg["mode"]
        self.state = "NORMAL"
        self.stopped = {}                       # name -> epoch when stopped by shed (mode act), read by the ledger
        self.shed, self.manual = [], []         # stack of stopped services (last in = most important)
        self.t2_level = 0
        self.hold_since = self.hold_reason = self.calm_since = None
        self.settle_until = self.hold_until = 0.0
        self.pending = None
        self.calm_need = float(cfg["recover"]["calm_seconds"])
        self.last_recover = None
        self.sticky, self.useless, self.acts = set(), set(), collections.deque()
        self.gasped = self.core_noted = False

    # ---- user control
    def hold(self, seconds, now=None):
        """'Stop nothing' for N seconds (e.g. an admin is investigating)."""
        now = self.clock() if now is None else now
        self.hold_until = now + seconds
        self._e("HOLD", detail="held for %ds by admin" % seconds)

    def status(self):
        return {"mode": self.mode, "state": self.state, "t2_level": self.t2_level,
                "stopped": dict(self.stopped), "shed": [e["t"].name for e in self.shed], "manual": [e["t"].name for e in self.manual]}

    # ---- util
    def _e(self, kind, name="", a=0.0, b=0.0, detail=""):
        self.sink.emit(kind, self.t2_level, len(self.shed), a, b, name, ("[DRY] " if self.mode == "dry_run" else "") + detail)

    def _do(self, fn, *args):
        if self.mode == "dry_run":
            return True, "dry-run"
        try:
            return fn(*args)
        except Exception as exc:                        # noqa: BLE001
            log.exception("actuator failed")
            return False, "error %s" % exc.__class__.__name__

    def _rate_ok(self, now):
        while self.acts and now - self.acts[0] > 3600:
            self.acts.popleft()
        return len(self.acts) < self.c["pace"]["max_actions_per_hour"]

    # ---- main step
    def step(self, r, now=None):
        now = self.clock() if now is None else now
        if self.mode == "off" or r.blind:
            return                                      # blind/off: NEVER act
        sev, why = judge(r, self.c["sensor"])
        crit = sev == "crit"
        if crit:
            self.calm_since = None
            if self.hold_since is None:
                self.hold_since, self.hold_reason = now, why
        else:
            self.hold_since = None
            if is_calm(r, self.c["sensor"]):
                self.calm_since = self.calm_since or now
            else:
                self.calm_since = None
            if self.state == "NORMAL" and sev == "warn":
                self.state = "WATCH"
            elif self.state == "WATCH" and sev == "ok":
                self.state = "NORMAL"
        if now < self.hold_until or now < self.settle_until:
            return
        if self.pending:                                # assess the result of the previous action (RAM actually freed)
            if r.avail_mb is not None:
                freed = r.avail_mb - self.pending["avail0"]
                self._e("RESULT", self.pending["name"], freed, r.mem_some10 or 0.0, "freed %+.0f MB" % freed)
                if freed < self.c["tier1"]["min_gain_mb"] * 0.5:
                    self.useless.add(self.pending["name"])
            self.pending = None
        need = self.c["pace"]["cpu_hold_seconds"] if self.hold_reason == "cpu" else self.c["pace"]["hold_seconds"]
        if crit and now - self.hold_since >= need:
            self._relapse_check(now)
            self._escalate(r, now)
        elif (self.shed or self.t2_level or self.manual) and self.calm_since is not None \
                and now - self.calm_since >= self.calm_need:
            self._recover_one(r, now)

    def _relapse_check(self, now):
        lr = self.last_recover
        if lr and now - lr[0] <= self.c["recover"]["relapse_window_seconds"]:
            self.sticky.add(lr[1])
            self.calm_need = min(self.calm_need * 2, float(self.c["recover"]["max_calm_seconds"]))
            self._e("RELAPSE", lr[1], detail="relapsed <%ds after recovery: stays off until manual start" %
                    self.c["recover"]["relapse_window_seconds"])
        self.last_recover = None

    def _escalate(self, r, now):
        p = self.c["pace"]
        gone = set(e["t"].name for e in self.shed) | self.useless | set(e["t"].name for e in self.manual)
        tgt, pr = pick_next(self.plan, self.probe, gone, self.c["tier1"]["min_gain_mb"])
        if tgt is not None:
            if not self._rate_ok(now):
                self._e("RATE_LIMIT", tgt.name, detail="actions/hour limit reached; Tier 1 held")
                self.settle_until = now + p["settle_seconds"]
                return
            if self.mode == "act":               # written before the stop: a detector may see the death first
                self.stopped[tgt.name] = now
            self._e("INTENT", tgt.name, pr.rss_mb, r.avail_mb or 0.0,
                    "about to stop %s [%s] %.0fMB, cause %s" % (tgt.name, tgt.cls, pr.rss_mb, self.hold_reason))
            ok, how = self._do(self.t1.stop, tgt)
            if not ok:
                self.stopped.pop(tgt.name, None)
            self.acts.append(now)
            self.shed.append({"t": tgt, "rss": pr.rss_mb, "at": now})
            self.pending = {"name": tgt.name, "avail0": r.avail_mb if r.avail_mb is not None else 0.0}
            self._e("SHED_T1" if ok else "SHED_FAIL", tgt.name, pr.rss_mb, r.avail_mb or 0.0, how)
            self.state, self.settle_until = "SHED_T1", now + p["settle_seconds"]
            return
        ladder = self.t2.ladder
        if self.t2_level < len(ladder):
            lvl = self.t2_level + 1
            step = ladder[lvl - 1]
            if step.get("last_gasp") and self.c["tier2"]["last_gasp"] and not self.gasped:
                self.gasped = True
                text = "UMON SHED: critical pressure (%s), Tier 1 exhausted %s, entering core mode (Flight Recorder)" % (
                    self.hold_reason, [e["t"].name for e in self.shed])
                self._e("LAST_GASP", detail=text[:70])
                if self.mode != "dry_run":
                    self.sink.last_gasp(text)           # send BEFORE the network modules are switched off
            self._do(self.t2.apply, lvl, self.hold_reason)
            self.t2_level = lvl
            self._e("SHED_T2", "L%d" % lvl, detail="off: " + ",".join(step["modules"])[:60])
            self.state = "CORE_ONLY" if lvl == len(ladder) else "SHED_T2"
            self.settle_until = now + p["settle_t2_seconds"]
            return
        if not self.core_noted:
            self.core_noted = True
            self._e("CORE_ONLY", detail="everything off; only %s remains" % CORE_MODULE)

    def _recover_one(self, r, now):
        rc, p = self.c["recover"], self.c["pace"]
        if self.t2_level > 0:                           # restore observability first (cheap), then services
            lvl = self.t2_level - 1
            self._do(self.t2.apply, lvl, "recovery")
            self.t2_level = lvl
            self._e("RECOVER_T2", "L%d" % lvl, detail="module switched back on")
            self.core_noted = False
            self.state, self.calm_since, self.settle_until = "RECOVER", now, now + p["settle_t2_seconds"]
            return
        if self.shed:
            e = self.shed[-1]                           # last stopped = most important among the stopped ones
            t = e["t"]
            if rc["mode"] != "auto" or t.recover != "auto" or t.name in self.sticky:
                self.shed.pop()
                self.manual.append(e)
                self._e("MANUAL_PENDING", t.name, detail="stays off; start it yourself: systemctl start %s" % (t.unit or t.name))
                return
            need = e["rss"] * rc["headroom"] + rc["reserve_mb"]
            if r.avail_mb is not None and r.avail_mb < need:
                self._e("RECOVER_WAIT", t.name, r.avail_mb, need, "not enough RAM yet (need %.0f MB)" % need)
                self.calm_since = now
                return
            ok, how = self._do(self.t1.start, t)
            self.shed.pop()
            self.last_recover = (now, t.name)
            self._e("RECOVER_T1", t.name, r.avail_mb or 0.0, need, how if ok else "FAILED " + how)
            self.state, self.calm_since, self.settle_until = "RECOVER", now, now + p["settle_seconds"]
            return
        self.state, self.calm_need, self.gasped = "NORMAL", float(rc["calm_seconds"]), False
        self._e("ALL_CLEAR", detail="everything back to normal" if not self.manual else
                "normal; %d services waiting for manual start" % len(self.manual))
        self.manual, self.calm_since = [], None


# ------------------------------------------------------------------------------------------------ runner (thread in the collector)
NOTIFY_KINDS = ("SHED_T1", "SHED_FAIL", "SHED_T2", "CORE_ONLY", "RECOVER_T1", "MANUAL_PENDING", "RELAPSE", "RATE_LIMIT", "ALL_CLEAR")
HEARTBEAT_S = 30.0


def _atomic_json(path, obj):
    tmp = "%s.%d" % (path, os.getpid())
    with open(tmp, "w") as f:
        json.dump(obj, f)
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


class Runner(object):
    """Sensor -> Engine -> actuator, one thread, living in the collector (root, OOM-immune; non-root umon-ctl cannot run systemctl).
    Files in the data folder: shed.level (for Gate), shed.state.json (status for CLI/ledger), shed-overrides.json (user
    choices, reloaded on change), shed.hold (epoch until which 'stop nothing' applies)."""

    def __init__(self, cfg, notify=None, sensor=None, t1=None, probe=None, clock=time.time):
        sc = load_cfg(cfg.get("shed"))
        base = cfg["paths"]["base"]
        self.sc, self.clock, self.notify, self.stop, self.thread = sc, clock, notify, threading.Event(), None
        self.cfg_processes = cfg.get("processes") or []
        self.ov_path, self.hold_path = os.path.join(base, "shed-overrides.json"), os.path.join(base, "shed.hold")
        self.state_path = os.path.join(base, "shed.state.json")
        self.t2 = Tier2Actuator(sc["tier2"]["ladder"], sc["tier2"]["level_file"] or os.path.join(base, "shed.level"))
        self.beacon = Beacon(sc["tier2"]["beacon_udp"]) if sc["tier2"]["beacon_udp"] else None
        self.sink = Sink(ShedRing(sc["log"]["dir"], sc["log"]["ring_slots"]), extra=self._on_event, gasp=self._gasp)
        self.t1 = t1 or Tier1Actuator(grace=float(sc["pace"]["stop_grace_seconds"]))
        self.probe = probe or proc_probe
        self.plan = build_plan(sc, self.cfg_processes, load_overrides(self.ov_path))
        self.engine = Engine(sc, self.plan, self.t1, self.t2, self.sink, self.probe, clock)
        self.sensor = sensor or Sensor(clock=clock)
        self._mt = {"ov": self._mtime(self.ov_path), "hold": None}          # None: an existing hold is picked up after a restart
        self._beat = 0.0
        if sc["mode"] == "act":
            self.t2.apply(0, "start")                   # start clean: a level left by the previous process is removed
        self._publish()

    @staticmethod
    def _mtime(p):
        try:
            return os.stat(p).st_mtime
        except OSError:
            return None

    def active(self):
        """True while load is really being shed (mode act only); the collector uses it to enter slow mode."""
        return self.engine.mode == "act" and self.engine.state not in ("NORMAL", "WATCH")

    def _reload(self, now):
        m = self._mtime(self.ov_path)
        if m != self._mt["ov"]:
            self._mt["ov"] = m
            self.engine.plan = build_plan(self.sc, self.cfg_processes, load_overrides(self.ov_path))
            log.info("shed: user priority choices reloaded")
        m = self._mtime(self.hold_path)
        if m != self._mt["hold"]:
            self._mt["hold"] = m
            try:
                with open(self.hold_path) as f:
                    until = float(f.read().strip())
            except (OSError, ValueError):
                until = 0.0
            if until > now:
                self.engine.hold(until - now, now)
            else:
                self.engine.hold_until = 0.0            # released

    def _publish(self):
        st = self.engine.status()
        st["ts"] = int(self.clock())
        try:
            _atomic_json(self.state_path, st)
        except OSError as exc:
            log.warning("writing shed.state.json failed: %s", exc)

    def _on_event(self, kind, name, detail):
        self._publish()
        if self.notify and kind in NOTIFY_KINDS:
            try:
                self.notify("\U0001F6DF [UMON SHED] %s %s\n%s" % (kind, name, detail))
            except Exception:                           # noqa: BLE001
                log.exception("shed notification failed")

    def _gasp(self, text):
        if self.notify:
            self.notify("\U0001F198 " + text)
        if self.beacon:
            self.beacon(text)

    def tick(self, now=None):
        """One round. Returns the seconds to sleep until the next one (short when hot, long when calm)."""
        now = self.clock() if now is None else now
        self._reload(now)
        r = self.sensor.sample()
        self.engine.step(r, now)
        if self.engine.mode == "act" and self.engine.t2_level > 0 and now - self._beat >= HEARTBEAT_S:
            self._beat = now
            self.t2.touch()
        hot = judge(r, self.sc["sensor"])[0] != "ok" or self.engine.state not in ("NORMAL",)
        return self.sc["sensor"]["tick_hot_seconds" if hot else "tick_seconds"]

    def run(self):
        log.info("shed active (mode %s, %d services, ladder %d)", self.engine.mode, len(self.plan), len(self.t2.ladder))
        while not self.stop.is_set():
            try:
                wait = self.tick()
            except Exception:                           # noqa: BLE001 - the engine must not die silently, but must not bring down the collector
                log.exception("shed step failed")
                wait = 5.0
            self.stop.wait(wait)

    def close(self):
        self.stop.set()
        if self.engine.mode == "act":
            try:
                self.t2.apply(0, "stop")            # other modules are not stuck at the old level
            except OSError:
                pass


def start(cfg, notify=None):
    """-> Runner (thread already running) or None if off/error. Fail closed: broken config = shed off, the collector keeps running."""
    if ((cfg.get("shed") or {}).get("mode") or "off") == "off":
        return None
    try:
        r = Runner(cfg, notify)
    except (ShedConfigError, OSError) as exc:
        log.error("shed NOT enabled: %s", exc)
        return None
    r.thread = threading.Thread(target=r.run, name="umon-shed", daemon=True)
    r.thread.start()
    return r


# ------------------------------------------------------------------------------------------------ CLI demo
def _cli(argv):
    import sys
    cmd = argv[0] if argv else "help"
    cfgpath = argv[argv.index("--config") + 1] if "--config" in argv else None
    raw = json.load(open(cfgpath)) if cfgpath else {}
    if cmd == "plan":
        c = load_cfg(raw.get("shed"))
        plan = build_plan(c, raw.get("processes"), load_overrides(os.path.join(os.path.dirname(cfgpath or "."), "shed-overrides.json")))
        print("\n".join(describe_plan(plan, min_gain_mb=c["tier1"]["min_gain_mb"])) or "  (no services registered)")
        return 0
    print("usage: PYTHONPATH=app python3 -m umon.shed plan --config config/config.json   (test: python3 tests/test_shed.py)")
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(_cli(sys.argv[1:]))
