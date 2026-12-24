"""`umon why <service>` command (T17): why a service stopped + top processes before the event.

Only READS existing data (ledger + blackbox dumps); no new process/daemon/file. Does not invent:
if the ledger has no cause or no blackbox dump covers the event time, that is what gets written.
"""
import json
import time

from . import cfg as cfgmod
from .cli_cfg import load_cfg
from .cli_tz import _fmt_ts

WINDOW_BEFORE_S = 300      # blackbox frames counted as "before the event"
WINDOW_AFTER_S = 30        # clock tolerance: frames slightly after the event time still count
W = 38


from .cli_i18n import say
from .i18n import WHY_HEAD, WHY_TAIL, hint, lines, phrase


def find_events(records, name):
    """Ledger records whose process contains `name` (case-insensitive), newest first."""
    q = (name or "").strip().lower()
    rows = [r for r in records if q and q in str(r.get("process") or "").lower()]
    rows.sort(key=lambda r: r["occurredAt"], reverse=True)
    return rows


def frames_before(dumps, t_s):
    """Blackbox frames (ts within [t-300, t+30]) from all dumps, no duplicates, time ascending.
    -> (frames, related_dump_names). Unreadable dumps or dumps without frames are skipped."""
    seen, out, names = set(), [], []
    for d in dumps:
        doc = d.get("doc")
        if not isinstance(doc, dict) or not isinstance(doc.get("frames"), list):
            continue
        used = False
        for fr in doc["frames"]:
            try:
                ts = float(fr["ts"])
            except (KeyError, TypeError, ValueError):
                continue
            if t_s - WINDOW_BEFORE_S <= ts <= t_s + WINDOW_AFTER_S and ts not in seen:
                seen.add(ts)
                out.append(fr)
                used = True
        if used:
            names.append(d["name"])
    out.sort(key=lambda f: float(f["ts"]))
    return out, names


def analyse(rec, frames, name):
    """Summarize blackbox evidence for one event -> dict (empty if no frames)."""
    if not frames:
        return {}
    t_s = rec["occurredAt"] / 1000.0
    pre = [f for f in frames if float(f["ts"]) <= t_s + 5] or frames
    last = pre[-1]
    q = (name or "").lower()
    own = []                                        # RSS of the service's own processes in each frame
    for f in pre:
        for t in f.get("top") or []:
            if q and q in str(t.get("comm") or "").lower():
                own.append((float(f["ts"]), float(t.get("rss_mb") or 0.0)))
                break
    res = {
        "frames": len(pre),
        "from": float(pre[0]["ts"]), "to": float(last["ts"]),
        "gap_s": round(t_s - float(last["ts"]), 1),
        "peak_mem_pct": max(float(f.get("mem_pct") or 0.0) for f in pre),
        "peak_load1": max(float(f.get("load1") or 0.0) for f in pre),
        "peak_psi_mem": max(float((f.get("psi") or {}).get("memory") or 0.0) for f in pre),
        "anomaly": any(bool(f.get("anomaly")) for f in pre),
        "top_last": [{"pid": t.get("pid"), "comm": t.get("comm"), "rss_mb": t.get("rss_mb")}
                     for t in (last.get("top") or [])[:3]],
    }
    if len(own) >= 2:
        res["own_rss"] = {"first_mb": own[0][1], "last_mb": own[-1][1], "samples": len(own)}
    return res


def _lines_of(x):
    if not x:
        return []
    if isinstance(x, str):
        return [ln for ln in x.splitlines() if ln.strip()]
    if isinstance(x, (list, tuple)):
        return [str(ln) for ln in x if str(ln).strip()]
    return [str(x)]


def _clip(s, n=W):
    s = str(s)
    return s if len(s) <= n else s[: n - 1] + "…"


def _wrap(prefix, text, indent="  "):
    import textwrap
    return textwrap.wrap(str(text), width=W, initial_indent=prefix, subsequent_indent=indent) or [prefix.rstrip()]


def build(conf, name, nth=1):
    """Collect all material (without printing). -> dict; 'error' if there is no event."""
    from . import chain, history as hist
    base = ((conf.get("paths") or {}).get("base"))
    rows = find_events(hist.load_ledger(conf["paths"]["ledger"]), name)
    out = {"service": name, "total": len(rows)}
    if not rows:
        return dict(out, error="none")
    nth = max(1, min(int(nth), len(rows)))
    rec = rows[nth - 1]
    out["index"] = nth
    out["event"] = {k: rec.get(k) for k in ("id", "process", "occurredAt", "kind", "severity", "message", "exitCode",
                                            "signal", "module", "recovered", "recoveredAt", "downtimeSeconds",
                                            "restartAttempt", "sources", "rootCauseHint", "cgroup")}
    out["event"]["log"] = _lines_of(rec.get("logExcerpt"))[-3:]
    out["event"]["unknown"] = (rec.get("kind") or "unknown") == "unknown"
    out["blackbox"] = {"status": "unavailable", "evidence": {}}
    if base:
        try:
            dumps = chain.read_dumps(base)
            out["blackbox"]["unreadable"] = sum(1 for d in dumps if d.get("err"))
            frames, names = frames_before(dumps, rec["occurredAt"] / 1000.0)
            out["blackbox"]["dumps"] = names
            out["blackbox"]["evidence"] = analyse(rec, frames, name)
            if frames:
                rep = chain.verify(base, chain.secret_dir_for(base))
                out["blackbox"]["status"] = "present"
                out["blackbox"]["chain"] = rep["status"]
        except OSError as exc:
            out["blackbox"]["status"] = "unreadable (%s)" % (exc.strerror or exc.__class__.__name__)
    return out


def render(res, lang="en"):
    ev = res["event"]
    t = ev["occurredAt"] / 1000.0
    ago = max(0, int(time.time() - t))
    ago_s = "%dd" % (ago // 86400) if ago >= 86400 else "%dj" % (ago // 3600) if ago >= 3600 else "%dm" % (ago // 60)
    L = ["=" * W, _clip("WHY %s" % ev["process"]), "=" * W]
    L.append("Event   : %s (%s ago)" % (_fmt_ts(t, "%m-%d %H:%M:%S"), ago_s))
    if res["total"] > 1:
        L.append("Record  : %d of %d (-n N)" % (res["index"], res["total"]))
    sev = " (%s)" % ev["severity"] if ev.get("severity") else ""
    L.append(_clip("Cause   : %s%s" % (str(ev.get("kind") or "unknown").upper(), sev)))
    if ev.get("message"):
        L += _wrap("Message : ", phrase(lang, ev["message"]), " " * 10)
    if ev.get("unknown"):
        L.append("Cause not recorded. Without the hook")
        L.append("systemd, kill -9 and crash cannot")
        L.append("be told apart (use install.sh).")
    if ev.get("rootCauseHint"):
        L += _wrap("Likely  : ", hint(lang, ev["rootCauseHint"]), " " * 10)
    codes = []
    if ev.get("exitCode") is not None:
        codes.append("exit=%s" % ev["exitCode"])
    if ev.get("signal") is not None:
        codes.append("signal=%s" % ev["signal"])
    if codes:
        L.append("Code    : " + " ".join(codes))
    if ev.get("recovered"):
        dt = ev.get("downtimeSeconds")
        L.append("Restored: yes%s" % (", down %ds" % dt if dt is not None else ""))
    else:
        L.append("Restored: not recorded")
    if ev.get("sources"):
        L += _wrap("Sources : ", ", ".join(map(str, ev["sources"])), " " * 10)
    if ev.get("log"):
        L.append("Last log:")
        for ln in ev["log"]:
            L.append("  " + _clip(ln, W - 2))
    head, L = lines(lang, "\n".join(L), WHY_HEAD), ["-" * W]
    done = lambda: head + "\n" + lines(lang, "\n".join(L), WHY_TAIL)
    bb = res["blackbox"]
    e = bb.get("evidence") or {}
    if not e:
        L.append("Blackbox: no frames in the")
        L.append("  %d s before the event." % WINDOW_BEFORE_S if bb["status"] == "unavailable" else
                 "  that window (%s)." % bb["status"])
        L.append("  Dumps are only made on anomalies")
        L.append("  or unclean restarts.")
        if bb.get("unreadable"):
            L.append("  %d unreadable dumps: sudo umon why" % bb["unreadable"])
        return done()
    L.append("Blackbox before the event:")
    L.append("  %d frames %s-%s" % (e["frames"], _fmt_ts(e["from"], "%H:%M:%S"), _fmt_ts(e["to"], "%H:%M:%S")))
    L.append("  last frame %ss before death" % ("%g" % e["gap_s"]))
    L.append("  peak: RAM %.0f%% load %.2f" % (e["peak_mem_pct"], e["peak_load1"]))
    if e["peak_psi_mem"]:
        L.append("  peak memory PSI %.1f" % e["peak_psi_mem"])
    if e["anomaly"]:
        L.append("  some frames marked ANOMALY")
    if e["top_last"]:
        L.append("Top processes (last frame):")
        for i, t_ in enumerate(e["top_last"], 1):
            L.append(_clip("  %d %s #%s %.0fMB" % (i, t_.get("comm"), t_.get("pid"), float(t_.get("rss_mb") or 0))))
    o = e.get("own_rss")
    if o:
        d = o["last_mb"] - o["first_mb"]
        trend = "up" if d > 5 else "down" if d < -5 else "stable"
        L.append(_clip("%s: %.0f->%.0fMB (%s)" % (ev["process"], o["first_mb"], o["last_mb"], trend)))
    ch = bb.get("chain")
    if ch == "OK":
        L.append("Chain  : OK (evidence intact)")
    elif ch in ("FAIL", "WARN"):
        L.append("!! Chain %s: evidence doubtful" % ch)
        L.append("   run: umon bb verify")
    elif ch:
        L.append("Chain  : %s (unproven)" % ch)
    return done()


def cmd_why(args=None):
    args = list(args or [])
    nth = 1
    if "-n" in args:
        i = args.index("-n")
        try:
            nth = int(args[i + 1])
            del args[i:i + 2]
        except (IndexError, ValueError):
            say("Usage: umon why <service> [-n N] [--json]")
            return 1
    pos = [a for a in args if not a.startswith("-")]
    name = " ".join(pos).strip()
    try:
        conf = cfgmod.deep_merge(cfgmod.DEFAULTS, load_cfg())
    except Exception:                                   # noqa: BLE001 - broken config: use defaults
        conf = cfgmod.DEFAULTS
    if not name:
        from . import history as hist
        seen = {}
        for r in hist.load_ledger(conf["paths"]["ledger"]):
            seen[r["process"]] = seen.get(r["process"], 0) + 1
        say("Usage: umon why <service> [-n N] [--json]")
        if seen:
            say("Services in ledger: " + ", ".join("%s(%d)" % kv for kv in sorted(seen.items(), key=lambda kv: -kv[1])[:8]))
        return 1
    res = build(conf, name, nth)
    if "--json" in args:
        say(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if "error" not in res else 1
    if "error" in res:
        say("No '%s' events in the ledger." % _clip(name, 20))
        say("Check the name: umon history <word>")
        return 1
    print(render(res, conf.get("language", "en")))
    return 0
