"""VPS guard: runs inside umon-ctl (root, nice -10, OOM-immune), NOT in the collector (nice 10, starves when the VPS is jammed).

Every `watch_seconds` it reads /proc/stat + load (cheap). When CPU >= hot_cpu_percent or 1-min load >= hot_load continuously for
`hold_seconds`, it sends a Telegram notice with: condition, CAUSE (CPU type, heaviest group, short processes spawned
and their parents) and a copy-ready /umon kill <name> command. Then reminders every `cooldown_seconds` and a 'calm' notice.
It also raises sshd priority (nice -10) so SSH stays responsive when jammed. Python 3.6, standard library.
"""
import logging
import os
import threading
import time

from . import procfs, sysinfo, vps

log = logging.getLogger("umon.guardian")
CALM_S = 30
SSH_EVERY_S = 60


def protect_ssh(scan=None, setprio=os.setpriority, getprio=os.getpriority, prio=-10):
    """Raises sshd process priority (master + sessions). -> number of processes changed. Fails silently if the OS refuses."""
    scan = scan if scan is not None else procfs.scan()
    n = 0
    for pid, info in scan.items():
        if info["comm"] != "sshd":
            continue
        try:
            if getprio(os.PRIO_PROCESS, pid) > prio:
                setprio(os.PRIO_PROCESS, pid, prio)
                n += 1
        except (OSError, AttributeError):
            pass
    return n


class Guardian(object):
    def __init__(self, cfg, send, kill_on_fn=None, clock=time.time, probe=None, take=None, protect=None, bc_read=None):
        self.cfg, self.v = cfg, cfg["vps"]
        self.g = self.v["guardian"]
        self.send = send
        self.kill_on_fn = kill_on_fn or (lambda: False)
        self.clock = clock
        self.labeler = vps.make_labeler(self.v, cfg["processes"])
        self.probe = probe or (lambda: vps.churn_probe(self.g["probe_seconds"], labeler=self.labeler))
        self.take = take or (lambda: vps.take_avg(self.v, 2))
        self.protect = protect or protect_ssh
        self.stop = threading.Event()
        self.prev = None            # (t, cpu_times)
        self.hot_since = None
        self.calm_since = None
        self.episode = None         # {start, last_alert, peak_cpu, peak_load, n_alerts}
        self.stall = 0
        self._ssh_t = 0.0
        self.bc_read = bc_read or self._bc_read_default
        self.bc_base = None         # (time, {resource: failcnt}) last reading; the difference is shown, not the total (T19)
        self._bc_mark()

    # ---- OpenVZ beancounters: only the failcnt DIFFERENCE since the last reading
    def _bc_read_default(self):
        bc, ok = sysinfo.beancounters(self.cfg["paths"]["bc_copy"])
        return bc if ok else {}

    def _bc_mark(self):
        try:
            bc = self.bc_read() or {}
            self.bc_base = (self.clock(), dict((r, b["failcnt"]) for r, b in bc.items()))
        except Exception:                                        # noqa: BLE001
            self.bc_base = None

    def _bc_lines(self):
        try:
            bc = self.bc_read() or {}
            if not bc or not self.bc_base:
                return []
            res = [r for r in self.cfg.get("bc_resources", ()) if r in bc]
            delta = dict((r, max(0, bc[r]["failcnt"] - self.bc_base[1].get(r, bc[r]["failcnt"]))) for r in res)
            lim = dict((r, (bc[r]["held"], bc[r]["limit"])) for r in res)
            lines = vps.bc_delta_lines(delta, max(1.0, self.clock() - self.bc_base[0]), lim)
            self.bc_base = (self.clock(), dict((r, b["failcnt"]) for r, b in bc.items()))
            return lines
        except Exception:                                        # noqa: BLE001
            log.exception("beancounter read failed")
            return []

    # ---- one step; called by run() or directly by tests
    def step(self, now, stat, load1):
        prev, self.prev = self.prev, (now, stat)
        if not prev:
            return None
        split = procfs.cpu_split(prev[1], stat)
        if split is None:
            return None
        dt = now - prev[0]
        if dt > max(3 * self.g["watch_seconds"], 20):
            self.stall = max(self.stall, int(dt))              # the guard itself stalled = VPS jammed
        busy = split["busy"]
        hot_c, hot_l = float(self.v["hot_cpu_percent"]), float(self.v.get("hot_load", 8.0))
        # T20: nice time = background work yielding to others, not a jam. Counted only if guardian.count_nice is true.
        eff = busy if self.g.get("count_nice") else max(0.0, busy - split.get("nice", 0.0))
        light = split.get("user", 0.0) < float(self.v.get("light_user_percent", 15)) and split.get("steal", 0.0) < 20
        hot = eff >= hot_c or (load1 >= hot_l and not light)
        ep = self.episode
        if ep:
            ep["peak_cpu"] = max(ep["peak_cpu"], busy)
            ep["peak_load"] = max(ep["peak_load"], load1)
        if hot:
            self.calm_since = None
            self.hot_since = self.hot_since or now
            held = now - self.hot_since
            if held >= self.g["hold_seconds"]:
                if not ep:
                    self.episode = {"start": self.hot_since, "last_alert": now, "peak_cpu": busy, "peak_load": load1, "n": 1}
                    return self._alert(held, busy, load1, "CPU %.0f%% · load %.1f" % (busy, load1))
                if now - ep["last_alert"] >= self.g["cooldown_seconds"]:
                    ep["last_alert"] = now
                    ep["n"] += 1
                    return self._alert(now - ep["start"], busy, load1, "STILL crowded (reminder %d)" % ep["n"], title="VPS STILL CROWDED")
            return None
        self.hot_since = None
        if ep:
            self.calm_since = self.calm_since or now
            if now - self.calm_since >= CALM_S:
                self.episode = None
                self.calm_since = None
                text = ("\u2705 VPS CALM %s\n[Crowded] %s \u00b7 peak CPU %.0f%% \u00b7 load %.1f%s" % (
                            time.strftime("%H:%M:%S"), vps.fmt_age(now - ep["start"]), ep["peak_cpu"], ep["peak_load"],
                            ("\n[Note] guard stalled %d s" % self.stall) if self.stall else ""))
                self.stall = 0
                self._deliver(text)
                return text
        return None

    def _alert(self, held, busy, load1, why, title="VPS CROWDED"):
        try:
            S = self.take()
            pr = None
            try:
                pr = self.probe()
            except Exception:                                    # noqa: BLE001
                log.exception("short-lived process watcher failed")
            note = ("guard stalled %d s (VPS is very crowded)" % self.stall) if self.stall else None
            text = vps.alert_compact(S, pr, self.labeler, self.v, bool(self.kill_on_fn()), int(held), why, note, title, self._bc_lines())
        except Exception as e:                                   # noqa: BLE001 - the simple notice must still be sent
            log.exception("building the crowded alert failed")
            text = "\U0001F6A8 VPS CROWDED %s\n[CPU] %.0f%% \u00b7 load %.1f\n[Note] could not build details (%s) \u00b7 try /umon why" % (
                time.strftime("%H:%M:%S"), busy, load1, e.__class__.__name__)
        self._deliver(text)
        return text

    def _deliver(self, text):
        try:
            self.send(text)
        except Exception:                                        # noqa: BLE001
            log.exception("crowded alert could not be sent")

    def run(self):
        log.info("VPS guard active (check %ss, hot %ss, reminder %ss, sshd %s)", self.g["watch_seconds"], self.g["hold_seconds"],
                 self.g["cooldown_seconds"], "protected" if self.g["protect_ssh"] else "not protected")
        while not self.stop.is_set():
            t = self.clock()
            try:
                if self.g["protect_ssh"] and t - self._ssh_t >= SSH_EVERY_S:
                    self._ssh_t = t
                    n = self.protect()
                    if n:
                        log.info("sshd priority raised (%d processes)", n)
                la = (sysinfo.loadavg() or [0.0])[0]
                st = procfs.cpu_times()
                if st:
                    self.step(t, st, la)
            except Exception:                                    # noqa: BLE001
                log.exception("guard step failed")
            self.stop.wait(self.g["watch_seconds"])


def start(cfg, send, kill_on_fn=None):
    """-> (Guardian, Thread) or (None, None) if disabled."""
    if not cfg["vps"]["guardian"]["enabled"]:
        return None, None
    g = Guardian(cfg, send, kill_on_fn)
    th = threading.Thread(target=g.run, name="umon-guardian", daemon=True)
    th.start()
    return g, th
