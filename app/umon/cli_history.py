"""`umon history` command."""
import time

from . import cfg as cfgmod
from .cli_cfg import load_cfg
from .cli_events import _read_6h_history, _read_events
from .cli_tz import _fmt_ts, _resolve_tz
from .cli_bb import _bb_chain_report
from .i18n import RECENT, lines, phrase


def _security_events(hours):
    """Security events (T8) in the last N hours; [] if none or config unreadable."""
    import time
    from umon import cfg as cfgmod, secwatch
    try:
        conf = cfgmod.deep_merge(cfgmod.DEFAULTS, load_cfg())
        since = time.time() - hours * 3600
        return [e for e in secwatch.read_events(secwatch.events_path(conf)) if e["t"] >= since]
    except Exception:                                   # noqa: BLE001 - history must still show
        return []


def _ledger_events(hours, query=""):
    """Ledger events (service stopped + classified cause) of the last N hours as history rows; [] on failure."""
    from . import history as hist
    try:
        conf = cfgmod.deep_merge(cfgmod.DEFAULTS, load_cfg())
        since = time.time() - hours * 3600
        q = (query or "").strip().lower()
        rows = []
        for r in hist.load_ledger(conf["paths"]["ledger"]):
            ts = r["occurredAt"] / 1000.0
            if ts < since:
                continue
            row = {"ts": ts, "type": str(r.get("kind") or "unknown").upper(), "pid": None,
                   "comm": r.get("process") or "", "detail": r.get("message") or ""}
            if q and q not in ("%s %s %s %s" % (row["type"], row["comm"], row["detail"], r.get("rootCauseHint") or "")).lower():
                continue
            rows.append(row)
        return rows
    except Exception:                                   # noqa: BLE001 - history must still show
        return []


def cmd_history(args=None):
    import json, sys, time
    from . import guard, procfs

    args = args or []
    pos = [a for a in args if not a.startswith("-")]
    query = " ".join(pos).strip()
    hours = 24 if ("--all" in args or "--24h" in args) else 6

    procs = procfs.scan()
    alerts = guard.scan_intrusions(procs)
    if alerts:
        try:
            from . import exporter
            for a in alerts:
                exporter.record_event(a["type"], f"Active detection: {a.get('reason', a['type'])}", pid=a["pid"], comm=a.get("comm", ""), cooldown_sec=300)
        except Exception:
            pass

    events = _read_events(hours=hours, query=query) + _ledger_events(hours, query)
    events.sort(key=lambda x: float(x.get("ts", 0)), reverse=True)
    samples = _read_6h_history()
    now = time.time()

    bb_warn = None
    try:
        from . import chain as _chain
        _rep = _bb_chain_report()
        if _rep["status"] == "FAIL":
            bb_warn = "HMAC chain INVALID"
    except Exception:
        _rep = None

    if "--json" in args:
        print(json.dumps({"window_hours": hours, "query": query or None, "samples_count": len(samples), "events": events,
                          "security": _security_events(hours),
                          "blackbox_chain": (_rep or {}).get("status")}, indent=2))
        return

    if "--tsv" in args:
        tab = chr(9)
        for ev in events:
            t_str = _fmt_ts(ev.get("ts", now), "%H:%M:%S")
            print(f"{t_str}{tab}{ev.get('type','')}{tab}{ev.get('pid',0)}{tab}{ev.get('comm','')}{tab}{ev.get('detail','')}")
        return

    lang = load_cfg().get("language", "en")
    _, _tz_abbr, _ = _resolve_tz()
    title = f"HISTORY {hours}H ({_tz_abbr})" + (f" [{query[:10]}]" if query else "")
    out = ["=" * 38, title, "=" * 38]

    if samples:
        max_c = max(float(r.get("cpu", 0)) for r in samples)
        max_m = max(float(r.get("mem", 0)) for r in samples)
        avg_c = sum(float(r.get("cpu", 0)) for r in samples) / len(samples)
        avg_m = sum(float(r.get("mem", 0)) for r in samples) / len(samples)
        out.append(f"Samples: {len(samples)} points (last {hours}h)")
        out.append(f"CPU    : avg {avg_c:.1f}% | peak {max_c:.1f}%")
        out.append(f"RAM    : avg {avg_m:.1f}% | peak {max_m:.1f}%")
        out.append("-" * 38)

    sec = [] if query else _security_events(hours)
    if sec:
        out.append("Security & containers:")
        for e in reversed(sec[-8:]):
            out.append(f"[{_fmt_ts(e['t'], '%H:%M')}] {e['code']}"[:38])
            out.append(f"  {e['text'][:36]}")
        out.append("-" * 38)

    if not events:
        if query:
            out.append(f"• No matching records '{query[:18]}'")
        elif not sec:
            out.append("• No alerts/incidents recorded")
            out.append(f"  in the last {hours} hours.")
        if bb_warn:
            out.append("!! Blackbox: " + bb_warn); out.append("   run: umon bb verify")
        print(lines(lang, chr(10).join(out), RECENT))
        return

    # category summary when there are many events (> 5)
    if len(events) > 5 and not query:
        by_t = {}
        for ev in events:
            tp = ev.get("type", "INFO")
            by_t[tp] = by_t.get(tp, 0) + 1
        grp_str = ", ".join(f"{k}:{v}x" for k, v in sorted(by_t.items(), key=lambda x: -x[1])[:4])
        out.append(f"Summary: {grp_str[:29]}")
        out.append("-" * 38)

    for ev in events[:12]:
        t_hm = _fmt_ts(ev.get("ts", now), "%H:%M")
        tp = ev.get("type", "EVENT")[:10]
        pid_s = f"#{ev['pid']}" if ev.get("pid") else ""
        det = phrase(lang, ev.get("detail") or ev.get("comm") or "")
        line1 = f"[{t_hm}] {tp} {pid_s}".strip()
        out.append(line1[:38])
        if det:
            out.append(f"  {det[:36]}")

    if len(events) > 12:
        out.append("-" * 38)
        out.append(f"+{len(events)-12} more events (use --all)")

    if bb_warn:
        out.append("-" * 38)
        out.append("!! Blackbox: " + bb_warn)
        out.append("   run: umon bb verify")
    print(lines(lang, chr(10).join(out), RECENT))
