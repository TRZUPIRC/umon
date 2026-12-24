"""Crash record creation + evidence correlation (hook, /proc, log, journal, Python dump, beancounter).

Principle: ledger.open_event creates a record once (stable id); other evidence is only ATTACHED.
"""
import collections
import os
import time

from . import classify, events, hook, journal
from .redact import one_line, redact, truncate_middle

GONE_WAIT_MS = 8000          # wait briefly for the hook before deciding 'only /proc saw it'
EVIDENCE_LEAD_MS = 4000      # late evidence is collected towards the end of the hold period
WINDOW_MS = 15000


class Detector(object):
    def __init__(self, cfg, state, ledger, system_tail, proc_tails, crashpy_watcher,
                 journal_fn=None, props_fn=None, cgroup=None):
        self.cfg, self.state, self.ledger = cfg, state, ledger
        self.system_tail = system_tail            # system log LogTail (already filtered) or None
        self.proc_tails = proc_tails              # {name: [LogTail]} (provided by the collector)
        self.watcher = crashpy_watcher
        self.cg = cgroup                          # cgroup.Tracker (cgroup v2 evidence) or None
        self.pcfg = dict((p["name"], p) for p in cfg["processes"])
        self.th = cfg["thresholds"]
        self.journal_fn = journal_fn or (lambda unit, t: journal.query(
            unit, t, cfg["journal"]["window_seconds"], cfg["journal"]["timeout_seconds"]))
        self.props_fn = props_fn or (lambda unit: hook.collect_props(unit, cfg["systemctl_timeout_seconds"]))
        self.mem = collections.deque(maxlen=20)   # (ms, availableMb)
        self.pending_dumps = []
        self.final_done = set()
        self.journal_ok = None
        self.journal_on = bool(cfg["journal"]["enabled"])

    # ------------------------------------------------------------------ evidence helpers
    def note_mem(self, now_ms, memory):
        if memory and memory.get("availableMb") is not None:
            self.mem.append((now_ms, memory["availableMb"]))

    def _mem_at(self, t_ms):
        best = None
        for ts, v in self.mem:
            if best is None or abs(ts - t_ms) < abs(best[0] - t_ms):
                best = (ts, v)
        return best[1] if best and abs(best[0] - t_ms) <= 120000 else None

    def _bc_rose(self, t_ms):
        return [r for r in self.cfg["bc_resources"] if self.state.bc_delta(r, t_ms - 60000) > 0]

    def oom_times(self):
        return self.state.d.setdefault("oom_log", [])

    def _oom_near(self, t_ms):
        return any(abs(t - t_ms) <= 30000 for t in self.oom_times())

    def ingest_system_log(self, now_ms):
        """Read new system log lines; record OOM times (kept 24 hours, part of the state)."""
        if not self.system_tail:
            return
        for ts, line in self.system_tail.poll():
            if classify.OOM_RX.search(line):
                self.oom_times().append(ts)
                self.state.dirty = True
        keep = [t for t in self.oom_times() if t >= now_ms - 86400000][-200:]
        if keep != self.oom_times():
            self.state.d["oom_log"] = keep
            self.state.dirty = True

    def oom_count_24h(self, now_ms):
        if not self.system_tail or not self.system_tail.ok:
            return None
        return len([t for t in self.oom_times() if t >= now_ms - 86400000])

    # ------------------------------------------------------------------ cgroup v2 evidence
    def _cg_eval(self, name, t_ms, now_ms):
        """-> (evidence|None, verdict). The verdict is empty if the cgroup module is not installed / there is no sample."""
        ev = self.cg.evidence(name, t_ms, now_ms) if self.cg else None
        return ev, classify.cgroup_verdict(ev)

    @staticmethod
    def _cg_text(v, kind):
        """cgroup evidence sentences for rootCauseHint. Negative evidence ('not a kernel OOM') is only relevant
        for deaths without a clear cause (unknown/killed_signal); pids/CPU/pressure notes are always included."""
        out = []
        if v["level"] or (v["neg"] and kind in ("unknown", "killed_signal")):
            out += v["lines"]
        out += v["notes"]
        return " ".join(out)

    @staticmethod
    def _cg_summary(ev, v):
        """Structured summary for the ledger record (field `cgroup`), without None values."""
        if not ev or ev.get("stale"):
            return None
        near = (ev.get("anc") or [None])[0] or {}
        raw = {"path": ev.get("path"), "ageS": ev.get("age_s"), "level": v["level"], "scope": v["scope"],
               "memMaxMb": round(ev["mem_max"] / 1048576.0) if ev.get("mem_max") else None,
               "memPct": ev.get("mem_pct"), "oomKill": ev.get("d_oom_kill"), "maxEvents": ev.get("d_max"),
               "ancPath": near.get("path"), "ancOomKill": near.get("d_oom_kill"), "ancWinS": ev.get("anc_win_s"),
               "psiSome10": ev.get("psi_some10"), "throttlePct": ev.get("throttle_pct"),
               "pidsMax": ev.get("pids_max"), "pidsCur": ev.get("pids_cur")}
        return dict((k, x) for k, x in raw.items() if x is not None)

    # ------------------------------------------------------------------ exit recording
    def _note_last_exit(self, name, exit_at, cls):
        ps = self.state.proc(name)
        if ps["last_exit"] is None or exit_at >= ps["last_exit"].get("at", 0):
            ps["last_exit"] = {"at": exit_at, "code": cls.get("exitCode"), "signal": cls.get("signal"),
                               "reason": one_line(cls.get("message"), 120)}
            self.state.dirty = True

    def record_exit(self, pc, pid, exit_at, now_ms, code, status, result, run_s, source, extra_hint=None):
        name = pc["name"]
        exit_at = min(int(exit_at), now_ms)
        ev, cgv = self._cg_eval(name, exit_at, now_ms)
        cls = classify.classify_exit(name, code, status, result, run_s, self._bc_rose(exit_at),
                                     self._mem_at(exit_at), self._oom_near(exit_at),
                                     self.th["low_mem_mb"], cg=cgv)
        cgt = self._cg_text(cgv, cls["kind"])
        hint = ((cls["hint"] or "") + (" " + extra_hint if extra_hint else "") + (" " + cgt if cgt else "")).strip() or None
        if cls["kind"] == "start_failed":
            rec = self.ledger.open_series(name, "start_failed", exit_at)
            if rec:
                n = rec.get("_count", 1) + 1
                self.ledger.force(rec["id"], _count=n, _last=exit_at,
                                  message=one_line("%s failed to start %d times in a row" % (name, n), 200))
                self._note_last_exit(name, exit_at, cls)
                return rec
        fields = dict(kind=cls["kind"], severity=cls["severity"], message=cls["message"], signal=cls["signal"],
                      exitCode=cls["exitCode"], rootCauseHint=hint, source=source, sources=[source],
                      cgroup=self._cg_summary(ev, cgv))
        if ev and not ev.get("stale") and (cgv["level"] or cgv["notes"]):
            fields["sources"] = [source, "cgroup"]
        rec, new = self.ledger.open_event(name, pid, exit_at, now_ms, **fields)
        if new and cls["kind"] == "start_failed":
            self.ledger.force(rec["id"], _count=1, _last=exit_at)
        self._note_last_exit(name, exit_at, cls)
        return rec

    def ingest_hook_events(self, now_ms):
        n = 0
        for path, ev in events.pending(self.cfg["paths"]["events_dir"]):
            pc = self.pcfg.get(ev["process"])
            if pc is not None:
                run_s = None
                if ev["start_at_ms"] and ev["exit_at_ms"] >= ev["start_at_ms"]:
                    run_s = (ev["exit_at_ms"] - ev["start_at_ms"]) / 1000.0
                self.record_exit(pc, ev["pid"], ev["exit_at_ms"], now_ms, ev["code"], ev["status"],
                                 ev["result"], run_s, "hook")
                n += 1
            events.remove(path)
        return n

    # ------------------------------------------------------------------ process gone / restarted without hook
    def observe_gone(self, pc, ps, now_ms):
        """Called every cycle while the process is not found. Fills unit_state and, if needed, a record."""
        name = pc["name"]
        props = self.props_fn(pc["unit"]) if pc["unit"] else None
        active = (props or {}).get("ActiveState")
        ps["unit_state"] = active if active in ("failed", "inactive") else None
        down = ps["down_since"]
        if down is None or ps.get("down_logged") or now_ms - down < GONE_WAIT_MS:
            return
        ps["down_logged"] = True
        self.state.dirty = True
        last_seen = ps.get("last_seen") or down
        if self.ledger.between(name, last_seen - WINDOW_MS, now_ms, ps.get("last_pid")):
            return                                   # the hook has already recorded it
        if props and active in ("failed", "inactive"):
            ev = hook.event_from_props(name, pc["unit"], props, now_ms)
            if ev["exit_time_known"] and ev["exit_at_ms"] >= last_seen - WINDOW_MS and (ev["code"] or ev["result"]):
                run_s = (ev["exit_at_ms"] - ev["start_at_ms"]) / 1000.0 if ev["start_at_ms"] else None
                self.record_exit(pc, ev["pid"], ev["exit_at_ms"], now_ms, ev["code"], ev["status"],
                                 ev["result"], run_s, "proc",
                                 "Recorded from the systemd unit status (the hook did not record it).")
                return
        rec, _ = self.ledger.open_event(
            name, ps.get("last_pid"), down, now_ms, kind="unknown", severity="error", source="proc",
            sources=["proc"], message="%s stopped (cause not recorded)" % name,
            rootCauseHint=("Seen only from /proc: the event time is an estimate (+-1 cycle) and "
                           "the exit signal is unknown because the ExecStopPost hook did not record it. "
                           + self._vitals_hint(name, down) + self._cg_unknown(name, down, now_ms)).strip())
        self._note_last_exit(name, down, {"message": rec["message"]})

    def _vitals_hint(self, name, t_ms):
        """Sentence on the last state of the process before it vanished (RSS, fd, threads, memory trend, system memory)."""
        ps = self.state.proc(name)
        v = ps.get("vitals")
        if not v or v.get("rss") is None:
            return ""
        s = "Last seen %s: RSS %.0f MB" % (time.strftime("%H:%M:%S", time.localtime(v["at"] / 1000.0)), v["rss"])
        if v.get("peak") is not None:
            s += " (peak %.0f MB)" % v["peak"]
        if v.get("fds") is not None:
            s += ", %d fd" % v["fds"]
        if v.get("threads") is not None:
            s += ", %d thread" % v["threads"]
        s += "."
        h = ps.get("rss_hist") or []
        if len(h) >= 3 and h[-1][1] - h[0][1] >= 20 and h[-1][1] >= h[0][1] * 1.25:
            s += " RSS rose %.0f -> %.0f MB in %d min (possible memory leak)." % (
                h[0][1], h[-1][1], max(1, (h[-1][0] - h[0][0]) // 60000))
        mem = self._mem_at(t_ms)
        if mem is not None:
            s += " System free memory %d MB." % mem
        return s

    def _cg_unknown(self, name, t_ms, now_ms):
        """cgroup evidence sentences (with a leading space) for an 'unknown' record made without a hook; '' if none."""
        ev, v = self._cg_eval(name, t_ms, now_ms)
        t = self._cg_text(v, "unknown")
        return (" " + t) if (t and ev and not ev.get("stale")) else ""

    def observe_restart_gap(self, pc, old_pid, prev_seen, start_ms, now_ms):
        """The process is alive again with a new start although it was never seen dead (restart < 1 cycle)."""
        name = pc["name"]
        if not prev_seen or self.ledger.between(name, prev_seen - WINDOW_MS, start_ms + 2000, old_pid):
            return
        exit_at = min(max(prev_seen, start_ms - 1000), start_ms)
        self.ledger.open_event(
            name, old_pid, exit_at, now_ms, kind="unknown", severity="error", source="proc",
            sources=["proc"], message="%s restarted (cause not recorded)" % name,
            rootCauseHint=("The process was replaced by a new instance between two cycles; the ExecStopPost hook did not record "
                           "its exit signal, so the cause is unknown. " + self._vitals_hint(name, exit_at)
                           + self._cg_unknown(name, exit_at, now_ms)).strip())

    def record_hang(self, pc, pid, since_ms, now_ms):
        rec, _ = self.ledger.open_event(
            pc["name"], pid, since_ms, now_ms, kind="hang_watchdog", severity="error", source="watchdog",
            sources=["watchdog"], message="%s is running but port %s does not respond" % (pc["name"], pc["port"]),
            rootCauseHint=("The process is in /proc but TCP connections to the IRC port failed repeatedly; "
                           "it may be hung or out of file descriptors (not confirmed)."
                           + self._cg_unknown(pc["name"], now_ms, now_ms)))
        return rec

    # ------------------------------------------------------------------ Python dumps
    def poll_dumps(self, now_ms):
        for d in self.watcher.poll():
            d["first_seen"] = now_ms
            self.pending_dumps.append(d)
        keep = []
        for d in self.pending_dumps:
            if not self._attach_dump(d):
                if now_ms - d["first_seen"] <= self.cfg["crashpy_pending_seconds"] * 1000:
                    keep.append(d)
        self.pending_dumps = keep

    def _owner_hint(self, text):
        """The process whose datadir path appears in the dump text; None if not unique."""
        hit = []
        for name, pc in self.pcfg.items():
            dirs = [s.split("=", 1)[1] for s in pc["match_contains"] if s.startswith("--datadir=")]
            if pc["cert_file"]:
                dirs.append(os.path.dirname(pc["cert_file"]))
            if any(d and d in text for d in dirs):
                hit.append(name)
        return hit[0] if len(hit) == 1 else None

    def _attach_dump(self, d):
        cands = [r for r in self.ledger.recs.values() if abs(r["occurredAt"] - d["mtime_ms"]) <= WINDOW_MS]
        if not cands:
            return False
        owner = self._owner_hint(d["text"])
        if owner:
            own = [r for r in cands if r["process"] == owner]
            cands = own or cands
        rec = min(cands, key=lambda r: abs(r["occurredAt"] - d["mtime_ms"]))
        tb = truncate_middle(redact(d["text"]), 8192)
        fields = dict(traceback=tb, source="log", sources=["log"])
        notes = []
        if d["has_traceback"]:
            if rec["kind"] in ("unknown", "exit_nonzero", "start_failed", "config_error"):
                fields["kind"] = "python_traceback"
                fields["message"] = one_line("%s exited: %s" % (rec["process"], redact(d["exc"] or "Python traceback")), 200)
                fields["rootCauseHint"] = "A Python traceback was recorded just before the process exited."
            if d["module"]:
                fields["module"] = d["module"]
            notes.append("A Python traceback around the event%s." % (": " + redact(d["exc"]) if d["exc"] else ""))
        elif d["native"]:
            notes.append("A faulthandler dump was recorded%s%s." % (
                " (%s)" % d["signal"] if d["signal"] else "",
                "; signal-receiving thread in %s (not necessarily the trigger)" % d["frame"] if d["frame"] else ""))
        self.ledger.attach(rec["id"], **fields)
        self._extend_hint(rec["id"], " ".join(notes))
        return True

    def _extend_hint(self, rec_id, sentence):
        rec = self.ledger.recs.get(rec_id)
        sentence = redact(sentence or "").strip()
        if rec and sentence and sentence not in (rec.get("rootCauseHint") or ""):
            self.ledger.force(rec_id, rootCauseHint=((rec.get("rootCauseHint") or "") + " " + sentence).strip()[:800])

    # ------------------------------------------------------------------ late evidence (log, journal, beancounter)
    def _due(self, now_ms):
        hold = self.ledger.hold_ms
        return [r for r in list(self.ledger.recs.values())
                if r["id"] not in self.final_done and r["_created"] >= now_ms - (hold + 180000)
                and now_ms >= r["_created"] + max(0, hold - EVIDENCE_LEAD_MS)]

    def finalize_due(self, now_ms):
        """There is a record whose late evidence is due (used by the fast check)."""
        return bool(self._due(now_ms))

    def finalize(self, now_ms):
        for r in self._due(now_ms):
            self.final_done.add(r["id"])
            self._final_evidence(r, now_ms)

    def _blind_spots(self, pc, journal_state, has_exit_line):
        """List of missing/unreadable evidence sources, so 'unknown' can be explained and fixed."""
        gaps = []
        try:
            props = self.props_fn(pc["unit"]) if pc and pc["unit"] else None
        except Exception:
            props = None
        esp = (props or {}).get("ExecStopPost")
        if esp is not None and "umon.hook" not in esp:
            gaps.append("ExecStopPost hook not active yet (restart %s once)" % pc["unit"])
        if self.journal_on:
            if journal_state is False:
                gaps.append("journal unreadable (needs the systemd-journal group)")
            elif journal_state and not has_exit_line:
                gaps.append("journal has no unit exit line")
        if self.system_tail is None or self.system_tail.ok is False:
            gaps.append("system log unreadable (OOM not visible)")
        why = self.cg.blind_spot(pc["name"]) if self.cg and pc else None
        if why:
            gaps.append("no cgroup evidence: " + why)
        return gaps

    def _window_lines(self, name, t_ms, pid):
        out = []
        tails = list(self.proc_tails.get(name, []))
        if self.system_tail:
            tails.append(self.system_tail)
        for tail in tails:
            for ts, line in tail.ring:
                if t_ms - WINDOW_MS <= ts <= t_ms + WINDOW_MS:
                    out.append((ts, line))
        return sorted(out)

    def _excerpt(self, name, t_ms):
        n = self.cfg["logs"]["excerpt_lines"]
        rows = []
        tails = list(self.proc_tails.get(name, []))
        if self.system_tail:
            tails.append(self.system_tail)
        for tail in tails:
            rows.extend((ts, ln) for ts, ln in tail.ring if t_ms - 600000 <= ts <= t_ms + 3000)
        rows.sort()
        if not rows:
            return None
        return "\n".join(redact(ln) for _, ln in rows[-n:])

    def _final_evidence(self, rec, now_ms):
        name, t = rec["process"], rec["occurredAt"]
        pc = self.pcfg.get(name)
        fields, notes = {}, []
        lines = [ln for _, ln in self._window_lines(name, t, None)]
        jrows, jok = [], None
        if self.journal_on and pc and pc["unit"] and rec["kind"] != "hang_watchdog":
            ok, jl = self.journal_fn(pc["unit"], t)
            self.journal_ok = jok = ok
            if ok and jl:
                jrows = [(ts, m) for ts, m in jl if ts is None or abs(ts - t) <= 2 * WINDOW_MS]
                if jrows:
                    lines.extend(m for _, m in jrows)
                    fields["sources"] = ["journal"]
        kind, hint, _ln = classify.text_hints(lines)
        sd = None
        if not kind and rec["kind"] == "unknown" and jrows:
            sd = classify.parse_systemd_exit(jrows, t)
        if sd:     # systemd exit lines in the journal recover the signal/code the hook did not record
            cls = classify.classify_exit(name, sd[0], sd[1], None, None, self._bc_rose(t), self._mem_at(t),
                                         self._oom_near(t), self.th["low_mem_mb"])
            if cls["kind"] != "unknown":
                extra = "Recovered from the systemd journal." + (
                    " There are %d exit lines in the time window; the closest one is used." % sd[2] if sd[2] > 1 else "")
                fields.update(kind=cls["kind"], message=cls["message"], severity=cls["severity"],
                              signal=cls["signal"], exitCode=cls["exitCode"],
                              rootCauseHint=((cls["hint"] or "") + " " + extra + " " + self._vitals_hint(name, t)).strip())
                fields["sources"] = sorted(set(fields.get("sources", []) + ["journal"]))
            else:
                sd = None
        if kind:
            if rec["kind"] in ("unknown", "exit_nonzero", "killed_signal", "start_failed", "config_error"):
                fields["kind"] = kind
            fields["sources"] = sorted(set(fields.get("sources", []) + ["log"]))
            notes.append(hint)
        exc = self._excerpt(name, t)
        if exc:
            fields["logExcerpt"] = exc
        ev, cgv = self._cg_eval(name, t, now_ms)
        if not sd and rec["signal"] == "SIGKILL":     # kernel evidence can raise killed_signal -> oom/resource_limit
            cls = classify.classify_exit(name, 2, 9, None, None, self._bc_rose(t), self._mem_at(t),
                                         self._oom_near(t) or kind == "oom_killed", self.th["low_mem_mb"], cg=cgv)
            if cls["kind"] in ("oom_killed", "resource_limit"):
                fields.update(kind=cls["kind"], message=cls["message"], severity=cls["severity"],
                              rootCauseHint=cls["hint"])
                fields["sources"] = sorted(set(fields.get("sources", []) + ["kernel"]))
        elif (not sd and rec["kind"] == "unknown" and not rec["signal"] and not kind and cgv["level"] == "strong"):
            # no hook/journal, but the oom_kill counter of the UNIT itself rose: the kernel OOM killer only sends SIGKILL
            cls = classify.classify_exit(name, 2, 9, None, None, None, self._mem_at(t), False, self.th["low_mem_mb"], cg=cgv)
            if cls["kind"] == "oom_killed":
                fields.update(kind=cls["kind"], message=cls["message"], severity=cls["severity"],
                              rootCauseHint=cls["hint"])
        eff_kind = fields.get("kind", rec["kind"])
        cgt = self._cg_text(cgv, eff_kind)
        if cgt and ev and not ev.get("stale"):
            notes.append(cgt)
            fields["sources"] = sorted(set(fields.get("sources", []) + ["cgroup"]))
        if ev and not ev.get("stale"):
            fields["cgroup"] = self._cg_summary(ev, cgv)
        if rec["kind"] == "unknown" and not kind and not sd:
            gaps = self._blind_spots(pc, jok, bool(jrows) and classify.parse_systemd_exit(jrows, t) is not None)
            if gaps:
                notes.append("Missing evidence: " + "; ".join(gaps) + ".")
        if fields:
            self.ledger.attach(rec["id"], **fields)
        self._extend_hint(rec["id"], " ".join(notes))
