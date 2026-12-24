import sys as _s; from pathlib import Path as _p; _s.path.insert(0, str(_p(__file__).resolve().parents[2])); from umon_shield import protect_ssh_lifeline; protect_ssh_lifeline()
import sys as _s; from pathlib import Path as _P; _s.path.insert(0, str(_P(__file__).resolve().parents[2])); from umon_env import UMON_HOME
from . import guard, heal
"""Collector daemon: one cycle = read /proc, port health, hook events, logs, evidence -> atomic snapshot.

Run:  python3 -m umon.collector --config /etc/umon/config.json   (--once for one cycle)
Read-only towards monitored services; never kills or restarts processes.
"""
import logging
import os
import pwd
import re
import select
import signal
import sys
import threading
import time

from . import VERSION
from . import cfg as cfgmod
from . import blackbox, chain as chainmod, cgroup as cgroupmod, psi as psimod, crashpy, detect, health, heartbeat as hbmod, lean, logs, notify, ipblock, procfs, procwatch, redact, snapshot, state as statemod, sysinfo, util, vps
from .ledger import Ledger

log = logging.getLogger("umon")
DAY_MS = 86400000


class Collector(object):
    def __init__(self, cfg, journal_fn=None, props_fn=None):
        self.cfg = cfg
        redact.add_patterns(cfg["redact_extra_patterns"])
        p = cfg["paths"]
        for d in (p["base"], p["events_dir"]):
            if not os.path.isdir(d):
                os.makedirs(d, 0o755)
        self.state = statemod.State(p["state"])
        lg = cfg["ledger"]
        self.ledger = Ledger(p["ledger"], lg["max_lines"], lg["hold_seconds"], lg["loop_gap_seconds"],
                             lg["include_external_restarts"])
        self.ledger.shed_state = os.path.join(p["base"], "shed.state.json")
        L = cfg["logs"]
        self.system_tail = logs.LogTail(L["system_log"], L["ring_lines"], L["max_read_bytes"],
                                        line_filter=detect.classify.INTERESTING_RX.search) if L["system_log"] else None
        self.proc_tails = dict((pc["name"], []) for pc in cfg["processes"])
        self._tails_refreshed = 0
        self.blackbox = blackbox.FlightRecorder(maxlen=60, chain_dir=chainmod.secret_dir_for(p["base"]))
        self._bb_uid = self._run_user_uid()
        self._wake_r = self._wake_w = -1
        self._exec_sock = None
        self._blocker = ipblock.Blocker()
        self._last_psi_event = 0.0
        self.psi = psimod.PsiWatcher()
        self._wd_interval = self._watchdog_interval()
        self._wd_last = 0.0
        self._recover_blackbox()
        self.watcher = crashpy.Watcher(self.state, [pc["crash_py_glob"] for pc in cfg["processes"]])
        self.cgroup = cgroupmod.Tracker(self.state)
        self.det = detect.Detector(cfg, self.state, self.ledger, self.system_tail, self.proc_tails,
                                   self.watcher, journal_fn, props_fn, cgroup=self.cgroup)
        self.notifier = notify.Notifier(cfg, self.state)
        self.vps = vps.Tracker(self.state, cfg["vps"])
        self.stop = threading.Event()
        self.started_ms = util.now_ms()
        self.prev_cpu = {}
        self.tls_cache = {}
        self.cert_cache = {}
        self.last_cycle_ms = 0
        self.last_cycle_at = 0.0          # epoch of the end of the last successful cycle (ZQ-4: the heartbeat is only sent while this is fresh)
        self.degraded = False
        self.wait_prev, self.wait_since = None, {}   # cpu_wait alert: last /proc/stat reading, when each limit was first crossed
        self.shed = None                          # shed.Runner (thread) if shed.mode != off
        self.cycles = 0
        hb = cfg.get("heartbeat") or {}
        self.heartbeat = hbmod.Heartbeat(hb, self._cycle_fresh) if hb.get("enabled") and hb.get("url") else None
        self.checks = None
        if cfg["checks"]["enabled"]:
            from . import checks                  # lazy: only if service checks are enabled
            self.checks = checks.Runner(cfg["checks"], cfg["thresholds"]["cert_days"])
        self.boot_events = []
        if cfg["reboot"]["enabled"]:
            self._guard_boot()
        else:
            self.state.d.pop("boot", None)        # a stale marker must not raise an alarm when enabled again
        self.security = None
        if cfg["security"]["enabled"]:
            from . import secwatch                # lazy: only if security detection is enabled
            self.security = secwatch.Watcher(cfg, self.state.d.setdefault("security", {}))
        self.containers = None
        if cfg["containers"]["enabled"]:
            from . import containers              # lazy: only if container awareness is enabled
            self.containers = containers.Watcher(cfg, self.state.d.setdefault("containers", {}))

    def _guard_boot(self):
        """Called before the first cycle, while the old snapshot has not yet been overwritten."""
        try:
            from . import reboot, secwatch        # lazy: only if reboot detection is enabled
            rows = reboot.check(self.state.d.setdefault("boot", {}), self.cfg["paths"]["snapshot"])
            self.state.save(force=True)
            if rows:
                self.boot_events = [("reboot:%d" % t, s, "\U0001F6A8 %s\n%s" % (k, x)) for t, s, k, x in rows]
                secwatch.record(secwatch.events_path(self.cfg), rows)
        except Exception:
            log.exception("error in reboot detection")

    # ------------------------------------------------------------------ util
    def _cycle_fresh(self):
        """ZQ-4: True if the last cycle finished within the same staleness limit as the snapshot (3 x interval + 30 s)."""
        if not self.last_cycle_at:
            return False
        c = self.cfg
        interval = max(c["slow_interval_seconds"] if self.degraded else c["interval_seconds"], 1)
        return time.time() - self.last_cycle_at <= 3 * interval + 30

    def _guard(self, stage, now, fn, *a):
        try:
            return fn(*a)
        except Exception:
            log.exception("error in stage %s", stage)
            self.state.note_error(now)
            self.failed.add(stage)
            return None

    def _refresh_tails(self):
        """Per-process log tails (file or directory), refreshed every ±20 cycles."""
        if self.cycles - self._tails_refreshed < 20 and self._tails_refreshed:
            return
        self._tails_refreshed = self.cycles or 1
        L = self.cfg["logs"]
        for pc in self.cfg["processes"]:
            have = dict((t.path, t) for t in self.proc_tails[pc["name"]])
            want = logs.expand_paths(pc["log_paths"])
            self.proc_tails[pc["name"]] = [have.get(f) or logs.LogTail(f, L["ring_lines"], L["max_read_bytes"])
                                           for f in want]

    def _health(self, pc, ps, now, running):
        if not pc["port"]:
            return None
        ok, ms = health.tcp_check("127.0.0.1", pc["port"], 2.0)
        if running:
            if ok:
                ps["port_fail_streak"], ps["fail_since"] = 0, None
            else:
                ps["port_fail_streak"] = ps.get("port_fail_streak", 0) + 1
                ps["fail_since"] = ps.get("fail_since") or now
            self.state.dirty = True
        tls_ok = None
        if ok and pc["tls"]:
            c = self.tls_cache.get(pc["name"])
            if not c or now - c[0] >= self.cfg["tls_check_every_seconds"] * 1000:
                c = (now, health.tls_check("127.0.0.1", pc["port"], 3.0)[0])
                self.tls_cache[pc["name"]] = c
            tls_ok = c[1]
        return {"portOpen": ok, "port": pc["port"], "tlsOk": tls_ok, "responseMs": ms, "checkedAt": now}

    # ------------------------------------------------------------------ cycle
    # ------------------------------------------------------------------ blackbox / watchdog / PSI
    def _run_user_uid(self):
        """uid owning blackbox dumps (run_user) so the non-root CLI can read them; None if not root or unknown."""
        name = self.cfg.get("run_user") or ""
        if os.geteuid() != 0 or not name:
            return None
        try:
            return pwd.getpwnam(name).pw_uid
        except KeyError:
            log.warning("run_user %r not found; blackbox dumps stay owned by root", name)
            return None

    def _recover_blackbox(self):
        rec = self.blackbox.start()
        log.info("blackbox ring: backend %s", self.blackbox.backend)
        if not rec:
            return
        frames, clean = rec
        if clean or not frames:
            return
        try:
            path = self.blackbox.freeze(self.cfg["paths"]["base"], trigger="COLLECTOR_RESTART", force=True,
                                        owner_uid=self._bb_uid, frames=frames)
            log.warning("the previous collector died uncleanly; %d frames frozen to %s", len(frames), path)
        except OSError as exc:
            log.error("failed to freeze the ring left over from the restart: %s", exc)

    @staticmethod
    def _watchdog_interval():
        raw = os.environ.get("WATCHDOG_USEC", "")
        try:
            usec = int(raw)
        except ValueError:
            return None
        return max(1.0, usec / 3e6) if usec > 0 else None

    def _sd_notify(self, msg):
        addr = os.environ.get("NOTIFY_SOCKET")
        if not addr:
            return
        if addr.startswith("@"):
            addr = "\0" + addr[1:]
        try:
            import socket as _sock
            with _sock.socket(_sock.AF_UNIX, _sock.SOCK_DGRAM | _sock.SOCK_CLOEXEC) as sk:
                sk.settimeout(0.5)
                sk.sendto(msg.encode("ascii"), addr)
        except OSError as exc:
            log.warning("sd_notify %s failed: %s", msg.split("\n")[0], exc)

    def _watchdog_tick(self, force=False):
        if self._wd_interval is None:
            return
        now = time.monotonic()
        if force or now - self._wd_last >= self._wd_interval:
            self._wd_last = now
            self._sd_notify("WATCHDOG=1")

    def _sample_blackbox(self, psi_event=False):
        """One blackbox sample: load, RAM, the 5 largest RSS processes. Errors are logged (never silently swallowed)."""
        try:
            l1 = os.getloadavg()[0]
            mi = {}
            with open("/proc/meminfo", "r", encoding="utf-8") as mf:
                for ln in mf:
                    k, _sep, v = ln.partition(":")
                    if k in ("MemTotal", "MemAvailable", "MemFree", "Buffers", "Cached"):
                        mi[k] = int(v.split()[0])
            mtot = max(1, mi.get("MemTotal", 1))
            mpct = max(0.0, min(100.0, (1.0 - util.mem_avail(mi) / mtot) * 100.0))
            rows = []
            for pid, inf in procfs.scan().items():
                rss = procfs.status_mb(pid)[0]
                if rss:
                    rows.append({"pid": pid, "comm": inf.get("comm", "?"), "rss_mb": round(rss, 1)})
            rows.sort(key=lambda r: -r["rss_mb"])
            anom, why = self.blackbox.record(l1, mpct, top_procs=rows[:5], psi_event=psi_event)
            if anom:
                self.blackbox.freeze(self.cfg["paths"]["base"], trigger=why, owner_uid=self._bb_uid)
        except (OSError, ValueError, KeyError) as exc:
            log.warning("blackbox sample failed: %s", exc)

    def _on_psi_event(self, name):
        now = time.monotonic()
        if now - self._last_psi_event < 15.0:
            return
        self._last_psi_event = now
        log.warning("PSI trigger %s: stall crossed the threshold", name)
        self._sample_blackbox(psi_event=True)
        try:
            self.blackbox.freeze(self.cfg["paths"]["base"], trigger="PSI_EVENT %s" % name, owner_uid=self._bb_uid)
        except OSError as exc:
            log.error("failed to freeze the blackbox (PSI): %s", exc)

    def _trends(self):
        if not self.cfg["trends"]["enabled"]:
            return
        from . import trends
        if getattr(self, "sampler", None) is None:
            self.sampler = trends.Sampler()
        p = self.cfg["paths"]
        trends.record(os.path.join(p["base"], trends.NAME), self.sampler.sample(p["disk_path"]), time.time())

    def _admin_watch(self):
        sender = self.notifier.direct
        if not sender:
            return
        from . import webguard                  # after the check: it loads OpenSSL (+3 MB RSS)
        if getattr(self, "admin_watch", None) is None:
            self.admin_watch = webguard.AdminWatch()
        self.admin_watch.poll(sender.put, self.cfg.get("node_name", ""))

    def cycle(self, now_ms=None):
        t0 = time.time()
        now = now_ms or util.now_ms()
        cfg, st, ledger, det = self.cfg, self.state, self.ledger, self.det
        self.failed = set()
        self.cycles += 1

        system, bc_ok = {}, False
        r = self._guard("beancounters", now, sysinfo.system_block, cfg, st, now)
        if r:
            system, bc_ok = r
        det.note_mem(now, system.get("memory"))
        self._guard("log", now, det.ingest_system_log, now)
        self._guard("log", now, self._refresh_tails)
        for tails in self.proc_tails.values():
            for t in tails:
                self._guard("log", now, t.poll)
        self._guard("hook", now, det.ingest_hook_events, now)

        entries = []
        scan = self._guard("proc", now, procfs.scan) or {}
        self.vps.expect_s = self.cfg["slow_interval_seconds"] if self.degraded else self.cfg["interval_seconds"]
        self._guard("vps", now, self.vps.tick, scan, now, system.get("memory"), system.get("loadAvg"))
        for pc in cfg["processes"]:
            name, ps = pc["name"], st.proc(pc["name"])
            live = self._guard("proc", now, self._observe, pc, ps, scan, now)
            entries.append(snapshot.process_entry(pc, ps, live, st.restarts_24h(name, now), cfg["thresholds"], now))

        self._guard("crashPy", now, det.poll_dumps, now)
        self._guard("journal", now, det.finalize, now)

        if system:
            system["oomKillsLast24h"] = det.oom_count_24h(now)
            notes = list(system.get("kernelNotes") or [])
            if self.system_tail:
                notes += [redact.one_line(redact.redact(ln), 200) for ts, ln in self.system_tail.ring
                          if now - ts <= DAY_MS and detect.classify.OOM_RX.search(ln)][-3:]
            system["kernelNotes"] = notes[-5:]
        mem = system.get("memory") or {}
        la = system.get("loadAvg") or [0]
        self.degraded = bool((mem.get("availableMb") is not None and mem["availableMb"] < cfg["slow_if_mem_available_mb"])
                             or la[0] > cfg["slow_if_load1"]
                             or (self.shed is not None and self.shed.active()))     # shed is reducing load -> the collector switches to slow mode
        sources = {"hook": os.access(cfg["paths"]["events_dir"], os.R_OK) and "hook" not in self.failed,
                   "proc": "proc" not in self.failed,
                   "log": ("log" not in self.failed) and (self.system_tail is None or self.system_tail.ok is not False),
                   "journal": detect.journal.available() and det.journal_ok is not False and "journal" not in self.failed,
                   "crashPy": self.watcher.ok and "crashPy" not in self.failed,
                   "beancounters": bc_ok}
        thr = cfg["thresholds"]
        recent = dict((pc["name"], ledger.recent_count(pc["name"], now - thr["crash_loop_window_seconds"] * 1000, now))
                      for pc in cfg["processes"])
        extra = self._extra_warnings(now, sources)
        col = snapshot.collector_block(cfg, self.started_ms, self.last_cycle_ms, st.errors_24h(now),
                                       self.degraded, sources, procfs.self_rss_mb())
        if self.heartbeat:
            col["heartbeat"] = self.heartbeat.status()
        snap, data = snapshot.build(cfg, st, ledger, now, entries, system or None, col, recent, extra)
        snapshot.write(cfg["paths"]["snapshot"], data)
        from . import statuspage
        self._guard("statuspage", now, statuspage.update, cfg, snap, list(ledger.recs.values()), now)
        events, self.boot_events = self.boot_events, []
        if self.security:
            events = events + (self._guard("security", now, self.security.poll, now / 1000.0) or [])
            st.dirty = True
        if self.containers:
            klog = list(self.system_tail.ring) if self.system_tail else []
            events = events + (self._guard("containers", now, self.containers.poll, now / 1000.0, scan, klog) or [])
            st.dirty = True
        self._guard("notify", now, self.notifier.process, snap, now, events)
        self._guard("daily", now, self._daily, now, snap)
        self._guard("adminWatch", now, self._admin_watch)
        self._guard("trends", now, self._trends)
        st.save()
        self.last_cycle_ms = int((time.time() - t0) * 1000)
        self.last_cycle_at = time.time()
        self._sample_blackbox()
        self._watchdog_tick(force=True)
        return snap

    def _observe(self, pc, ps, scan, now):
        """One process: return a 'live' dict (or None) and update state/ledger."""
        name = pc["name"]
        pid = procfs.find_process(scan, pc)
        det = self.det
        if pid is None:
            if ps["last_pid"] is not None and ps["down_since"] is None:
                ps["down_since"] = now
                self.state.dirty = True
            self.prev_cpu.pop(name, None)
            det.observe_gone(pc, ps, now)
            if ps.get("hung_rec"):
                ps["hung_rec"] = None
            return None
        info = scan[pid]
        start_ms = procfs.start_ms(info["starttime"], now)
        was_down, prev_seen, old_pid = ps["down_since"] is not None, ps.get("last_seen"), ps["last_pid"]
        new = self.state.note_start(name, pid, start_ms, now)
        if new and not was_down:
            det.observe_restart_gap(pc, old_pid, prev_seen, start_ms, now)
        self.ledger.mark_recovered(name, start_ms)
        ps["last_seen"], ps["unit_state"], ps["down_logged"] = now, None, False
        rss, hwm = procfs.status_mb(pid)
        prev = self.prev_cpu.get(name)
        cpu = procfs.cpu_percent((prev[1], prev[2]) if prev and prev[0] == pid else None, info["ticks"], now / 1000.0)
        self.prev_cpu[name] = (pid, info["ticks"], now / 1000.0)
        fds = procfs.count_fds(pid)
        self.state.sample_fds(name, now, fds)
        h = self._health(pc, ps, now, True)
        thr = self.cfg["thresholds"]
        if h and ps["port_fail_streak"] >= thr["hung_after_cycles"] and not ps.get("hung_rec"):
            rec = det.record_hang(pc, pid, ps.get("fail_since") or now, now)
            ps["hung_rec"] = rec["id"]
        elif h and h["portOpen"] and ps.get("hung_rec"):
            self.ledger.mark_recovered(name, now)
            ps["hung_rec"] = None
        ps["vitals"] = {"at": now, "rss": rss, "peak": hwm, "fds": fds, "threads": info["threads"], "cpu": cpu}
        self.state.sample_rss(name, now, rss)
        self.cgroup.observe(pc, pid, start_ms, now)     # cgroup v2 evidence (never raises)
        return {"pid": pid, "start_ms": start_ms, "memoryRssMb": round(rss, 1) if rss is not None else None,
                "memoryPeakMb": round(hwm, 1) if hwm is not None else None, "cpuPercentAvg": cpu,
                "threads": info["threads"], "openFds": fds, "children": procfs.children_count(scan, pid),
                "health": h}

    def _cpu_wait(self, now):
        """-> [(code, label, percent, limit, sustained)] for steal and IO wait, averaged per cycle. Held in memory only."""
        cw = self.cfg["cpu_wait"]
        cur = procfs.cpu_times()
        split = procfs.cpu_split(self.wait_prev, cur)
        self.wait_prev = cur
        if not split:
            return []
        out = []
        for code, key, label in (("STEAL_HIGH", "steal", "CPU steal time"), ("IOWAIT_HIGH", "iowait", "IO wait")):
            limit = cw[key + "_percent"]
            if split[key] < limit:
                self.wait_since.pop(code, None)
                out.append((code, label, split[key], limit, False))
            else:
                since = self.wait_since.setdefault(code, now)
                out.append((code, label, split[key], limit, now - since >= cw["minutes"] * 60000))
        return out

    def _extra_warnings(self, now, sources):
        out, st, thr = [], self.state, self.cfg["thresholds"]

        def add(level, code, msg, present, key=None, own=False):
            since = st.warn_since(key or code, present, now)
            if present:
                out.append({"level": level, "code": code, "message": msg, "since": since})
                if own:                                   # own identity: dedup/recovery per target
                    out[-1]["key"] = key

        down = sorted(k for k in ("hook", "proc", "log", "beancounters") if not sources[k])
        add("warning", "SOURCE_DOWN", "data source unreadable: %s" % ", ".join(down), bool(down))
        add("warning", "LEDGER_FULL", "ledger full (%d records); the oldest will be dropped" % len(self.ledger.recs),
            len(self.ledger.recs) >= self.cfg["ledger"]["max_lines"])
        gd_on = self.cfg["telegram"]["commands"]["enabled"] and self.cfg["vps"]["guardian"]["enabled"]   # the umon-ctl guardian is faster; avoid duplicate notifications
        if self.cfg["vps"]["hot_alert"] and not gd_on:
            add("critical", "VPS_HOT", self.vps.hot_message(), self.vps.sustained())
        for pc in self.cfg["processes"]:
            if not pc["cert_file"]:
                continue
            c = self.cert_cache.get(pc["name"])
            if not c or now - c[0] >= 6 * 3600000:
                c = (now, sysinfo.cert_days_left(pc["cert_file"]))
                self.cert_cache[pc["name"]] = c
            days = c[1]
            add("critical" if days is not None and days < 3 else "warning", "TLS_CERT_EXPIRING",
                "%s: the certificate expires in %s days" % (pc["name"], days),
                days is not None and days < thr["cert_days"], "TLS_CERT_EXPIRING:" + pc["name"])
        if self.checks:
            cs = st.d.setdefault("checks", {})
            if self.checks.poll(cs, now / 1000.0):
                st.dirty = True
            for level, code, msg, present, ident in self.checks.warnings(cs):
                add(level, code, msg, present, ident, own=True)
        if self.cfg["clock"]["enabled"]:
            synced = sysinfo.clock_synced()
            if synced is not None:                     # hold 10 minutes: right after boot NTP may not have synced yet
                since = st.warn_since("CLOCK_RAW", not synced, now)
                add("warning", "CLOCK_UNSYNC", "server clock not synchronized (NTP); times in logs and evidence may be off",
                    not synced and now - since >= 600000)
        if self.cfg["cpu_wait"]["enabled"]:
            for code, label, pct, limit, sustained in self._cpu_wait(now):
                add("warning", code, "%s %.0f%% (limit %d%%) for %d+ minutes"
                    % (label, pct, limit, self.cfg["cpu_wait"]["minutes"]), sustained)
        fc = self.cfg["disk_forecast"]
        disk = sysinfo.disk_free(self.cfg["paths"]["disk_path"]) if fc["enabled"] else None
        if disk:
            from . import forecast
            fs = st.d.setdefault("disk_forecast", {})
            if forecast.update(fs, now, disk):
                st.dirty = True
            left = forecast.days_left(fs, disk["freeMb"])
            # once raised, it clears only above 125% of the limit, so it does not flap around the boundary
            fs["active"] = left is not None and left <= fc["days"] * (1.25 if fs.get("active") else 1.0)
            add("warning", "DISK_FORECAST", "disk predicted full in about %.1f days (%s%% used, %d MB free)"
                % (left or 0.0, disk["usedPercent"], disk["freeMb"]), fs["active"])
        ml = self.cfg["mem_leak"]
        if ml["enabled"]:
            from . import memleak
            for pc in self.cfg["processes"]:
                name = pc["name"]
                ps = st.proc(name)
                v, ms = ps.get("vitals") or {}, st.d.setdefault("mem_leak", {}).setdefault(name, {})
                found = None
                if v.get("at") == now and v.get("rss"):      # running in this cycle
                    if memleak.update(ms, now, ps.get("last_pid"), v["rss"], ml["hours"]):
                        st.dirty = True
                    found = memleak.growth(ms, ml["hours"], ml["min_growth_mb"], ml["min_growth_percent"])
                add("warning", "MEM_LEAK", "%s: memory keeps rising (%d -> %d MB in %d hours)"
                    % ((name,) + (found or (0, 0)) + (ml["hours"],)), found is not None, "MEM_LEAK:" + name, own=True)
        hours = self.cfg["evidence"]["verify_hours"]
        if hours:
            from . import evidence
            base = self.cfg["paths"]["base"]
            status, msg = evidence.scheduled(st.d.setdefault("chain_check", {}), hours, base, chainmod.secret_dir_for(base), now)
            st.dirty = True
            add("critical", "BB_CHAIN_BROKEN", "evidence chain INVALID: %s" % msg, status == "FAIL", "BB_CHAIN_FAIL")
            add("warning", "BB_CHAIN_UNSURE", "evidence chain not yet proven (%s) %s" % (status, msg),
                status in ("WARN", "ERROR", "NOKEY"), "BB_CHAIN_WARN")
        return out

    def _daily(self, now, snap):
        """VPS status every 24 hours (telegram.daily.at, local time). The first message is sent as soon as the feature is first enabled."""
        dc = self.cfg["telegram"]["daily"]
        if not (self.notifier.enabled and self.notifier.sender and dc["enabled"]):
            return
        d = self.state.d.setdefault("daily", {})
        lt = time.localtime(now / 1000.0)
        today = time.strftime("%Y-%m-%d", lt)
        if d.get("last") == today:
            return
        hh, mm = dc["at"].split(":")
        if d.get("last") and (lt.tm_hour, lt.tm_min) < (int(hh), int(mm)):
            return
        v = self.cfg["vps"]
        S = vps.take_avg(v, 3)
        failed = vps.failed_units(self.cfg["systemctl_timeout_seconds"], v["ignore_units"])
        disk = sysinfo.disk_free(self.cfg["paths"]["disk_path"])
        try:                                         # v1.24.6: daily report = the /umon status view + 24-hour history (one box)
            from . import status as statusmod         # lazy: large view module, only for the daily report
            data = list(statusmod.inputs(self.cfg))
            data[0] = self.vps.d                     # peaks/hot samples still in memory (not necessarily saved yet)
            text = statusmod.compose(self.cfg, S, vps.make_labeler(v, self.cfg["processes"]), failed, disk, now, tuple(data), daily=True)
        except Exception:                            # noqa: BLE001 - the report must still be sent
            log.exception("status-style daily report failed; using the old text")
            proc_lines = ["%s: %s" % (p.get("displayName") or p.get("name"), "pid %s" % p.get("pid") if p.get("running") else "DOWN")
                   for p in snap.get("processes") or []]
            text = vps.daily_text(S, self.vps.d, v, proc_lines, failed, disk, now)
        d["last"] = today
        self.vps.reset_day(now)
        self.state.dirty = True
        self.notifier.sender.put(text)

    # ------------------------------------------------------------------ fast check
    def needs_cycle(self, now=None):
        """Cheap (one /proc scan): True if a PID changed / a process vanished / some evidence is due.

        Used between cycles so a restart shorter than the interval is still caught with an accurate time.
        """
        now = now or util.now_ms()
        try:
            scan = procfs.scan()
            for pc in self.cfg["processes"]:
                ps = self.state.proc(pc["name"])
                pid = procfs.find_process(scan, pc)
                if pid is None:
                    if ps["last_pid"] is not None and ps["down_since"] is None:
                        return True
                    if ps["down_since"] is not None and not ps.get("down_logged") \
                            and now - ps["down_since"] >= detect.GONE_WAIT_MS:
                        return True
                elif pid != ps["last_pid"]:
                    return True
            return self.det.finalize_due(now)
        except Exception:
            log.exception("fast check failed")
            return False

    def _wait_next(self, seconds):
        """Wait until the next cycle; stop earlier if stop is requested or needs_cycle()."""
        fast = self.cfg["fast_check_seconds"]
        deadline = time.time() + max(1.0, seconds)
        try:
            gcfg = self.cfg.get("guard") or {}
            if gcfg.get("enabled", True):
                from . import cloud                   # lazy: cloud connector only if used
                cloud.push_tick(self.cfg)
                if gcfg.get("self_heal", False):
                    heal.run_self_heal(self.cfg, sender=self.notifier.direct, webhook_url=gcfg.get("webhook_url", ""), node=self.cfg.get("node_name", ""))
                guard.enforce_and_alert(**self._guard_args())
        except Exception:
            log.exception("guard scan failed")
        poller = select.poll()
        if self._wake_r >= 0:
            poller.register(self._wake_r, select.POLLIN)
        self.psi.register(poller)
        if self._exec_sock is not None:
            poller.register(self._exec_sock, select.POLLIN)
        next_fast = time.monotonic() + (fast or 0)
        while not self.stop.is_set():
            left = deadline - time.time()
            if left <= 0:
                return
            self._watchdog_tick()
            self.psi.rearm_due()
            tmo = left
            for cap in (float(fast) if fast else None, self._wd_interval, self.psi.next_rearm_in()):
                if cap is not None:
                    tmo = min(tmo, max(0.05, cap))
            try:
                events = poller.poll(int(tmo * 1000))
            except InterruptedError:
                continue
            for fd, ev in events:
                if fd == self._wake_r:
                    self._drain_wake()
                    continue
                if self._exec_sock is not None and fd == self._exec_sock.fileno():
                    self._on_exec_events()
                    continue
                name = self.psi.handle(fd, ev)
                if name:
                    self._on_psi_event(name)
            if self.stop.is_set():
                return
            if fast and time.monotonic() >= next_fast:
                next_fast = time.monotonic() + fast
                self._poll_blocker()
                if self.needs_cycle():
                    return

    def _guard_args(self):
        gcfg = self.cfg.get("guard") or {}
        return dict(freeze=bool(gcfg.get("auto_freeze") or gcfg.get("auto_kill")), sender=self.notifier.direct,
                    webhook_url=gcfg.get("webhook_url", ""),
                    node=self.cfg.get("node_name", ""))

    def _on_exec_events(self):
        pids, lost = procwatch.drain(self._exec_sock)
        try:
            for pid, born in pids:
                if pid == os.getpid():
                    continue
                for a in guard.check_exec(pid, **self._guard_args()):
                    if a.get("frozen"):
                        self._record_latency((a["frozenAt"] - born) * 1000.0)
            if lost:
                guard.enforce_and_alert(**self._guard_args())
        except Exception:
            log.exception("exec event check failed")

    def _record_latency(self, ms):
        """Keep the last 100 measured exec-to-freeze times for the status page."""
        if not 0 <= ms < 600000:
            return
        path = os.path.join(self.cfg["paths"]["base"], "guard_latency.json")
        data = (util.read_json(path, {}) or {}).get("ms", [])[-99:] + [round(ms, 1)]
        util.atomic_write(path, util.dumps_compact({"ms": data}), 0o644, sync=False)
        log.info("exec to freeze: %.1f ms", ms)

    def _poll_blocker(self):
        try:
            sender = self.notifier.direct
            for ip in self._blocker.poll(sender.put if sender else None):
                log.warning("blocked %s", ip)
        except Exception:
            log.exception("ip blocker failed")

    def _shed_send(self, text):
        sender = self.notifier.direct
        if sender:
            sender.put(text)

    def _drain_wake(self):
        try:
            while os.read(self._wake_r, 256):
                pass
        except BlockingIOError:
            pass
        except OSError as exc:
            log.warning("reading wakeup fd failed: %s", exc)

    # ------------------------------------------------------------------ loop
    def run(self):
        for s in (signal.SIGTERM, signal.SIGINT):
            signal.signal(s, lambda *_: self.stop.set())
        self._setup_wakeup()
        if (self.cfg.get("guard") or {}).get("enabled", True):
            self._exec_sock = procwatch.open_socket()
        log.info("exec detection: %s", "kernel events (instant)" if self._exec_sock else "periodic scan only")
        armed = self.psi.arm()
        log.info("PSI trigger active: %s", ", ".join(armed) if armed else "none (periodic sampling only)")
        if (self.cfg.get("shed") or {}).get("mode", "off") != "off":
            from . import shed as shedmod                         # lazy: only if shed is enabled
            self.shed = shedmod.start(self.cfg, self._shed_send)
        self._sd_notify("READY=1")
        log.info("umon %s started; interval %ss, fast check %ss", VERSION, self.cfg["interval_seconds"],
                 self.cfg["fast_check_seconds"])
        if self.heartbeat:
            self.heartbeat.start()
        while not self.stop.is_set():
            t0 = time.time()
            try:
                self.cycle()
            except Exception:
                log.exception("cycle failed completely")
                self.state.note_error(util.now_ms())
            from . import cli_web                  # no systemd web unit: keep the web server alive from here
            self._guard("web", util.now_ms(), cli_web.ensure_web, self.cfg)
            interval = self.cfg["slow_interval_seconds"] if self.degraded else self.cfg["interval_seconds"]
            self._wait_next(interval - (time.time() - t0))
        self._sd_notify("STOPPING=1")
        if self.shed:
            self.shed.close()
        if self.heartbeat:
            self.heartbeat.close()
        if self.notifier.sender:
            self.notifier.sender.drain(5)
        if self.notifier.hook:
            self.notifier.hook.drain(5)
        if "boot" in self.state.d:
            self.state.d["boot"]["clean"] = True      # SIGTERM (including an ordinary reboot/shutdown)
        self.state.save(force=True)
        self.psi.close()
        self.blackbox.close(clean=True)         # normal stop path only; crash/SIGKILL/watchdog -> the ring is considered unclean
        self._teardown_wakeup()
        log.info("umon stopped")

    def _setup_wakeup(self):
        """poll() wake-up pipe: signals (SIGTERM/SIGINT) write here so poll() wakes at once."""
        try:
            self._wake_r, self._wake_w = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
            try:
                signal.set_wakeup_fd(self._wake_w, warn_on_full_buffer=False)
            except TypeError:                                   # Python < 3.7
                signal.set_wakeup_fd(self._wake_w)
        except (OSError, ValueError) as exc:
            log.warning("wakeup fd not available (%s); stopping may be delayed up to %ss", exc, self.cfg["fast_check_seconds"] or "interval")
            self._wake_r = self._wake_w = -1

    def _teardown_wakeup(self):
        if self._wake_r < 0:
            return
        try:
            signal.set_wakeup_fd(-1)
        except (OSError, ValueError) as exc:
            log.warning("releasing wakeup fd failed: %s", exc)
        for fd in (self._wake_r, self._wake_w):
            try:
                os.close(fd)
            except OSError as exc:
                log.warning("closing wakeup fd failed: %s", exc)
        self._wake_r = self._wake_w = -1


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    path, once, check, tgtest = str(UMON_HOME / "config" / "config.json"), False, False, False
    while argv:
        a = argv.pop(0)
        if a == "--config" and argv:
            path = argv.pop(0)
        elif a == "--once":
            once = True
        elif a == "--check-config":
            check = True
        elif a == "--test-telegram":
            tgtest = True
    logging.basicConfig(stream=sys.stderr, level=logging.INFO, format="%(levelname)s %(message)s")
    try:
        cfg = cfgmod.load(path)
        lean.apply_lean(cfg)
    except cfgmod.ConfigError as e:
        sys.stderr.write("invalid config: %s\n" % e)
        return 2
    if check:
        print("config OK: %d processes" % len(cfg["processes"]))
        return 0
    if tgtest:
        ok, info = notify.send_test(cfg)
        print("telegram: %s (%s)" % ("SENT" if ok else "FAILED", info))
        return 0 if ok else 1
    c = Collector(cfg)
    if once:
        snap = c.cycle()
        print("cycle done: %d processes, %d crashes shown, %d warnings" % (
            len(snap["processes"]), len(snap["crashes"]), len(snap["warnings"])))
        return 0
    c.run()
    return 0


if __name__ == "__main__":
    sys.exit(main())
