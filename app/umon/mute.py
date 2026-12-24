"""Maintenance pause (T18): notifications stay silent for a set time. Off by default (no file = no pause).

The `data/mute.json` file is written by the CLI (`umon mute`) and checked by the daemon every cycle with os.path.exists; this module is only
loaded while the file exists or a pause has just ended. Fail closed: a corrupt, expired, or longer-than-limit file
= no pause (alerts keep working). Only delivery is held back; ledger, history, and blackbox keep recording as usual.
"""
import json
import os
import re
import time

from . import redact, util

NAME = "mute.json"
MAX_MIN = 1440                  # 24-hour limit: a forgotten pause must not silence the server for days
KEEP = 50
_DUR = re.compile(r"^(?:(\d{1,4})h)?(?:(\d{1,4})m?)?$")


from .cli_i18n import say


def parse_duration(s):
    """'30', '30m', '2h', '1h30', '1h30m' -> minutes (1..MAX_MIN) or None."""
    m = _DUR.match((s or "").strip().lower())
    if not m or not (m.group(1) or m.group(2)):
        return None
    n = int(m.group(1) or 0) * 60 + int(m.group(2) or 0)
    return n if 1 <= n <= MAX_MIN else None


def _num(x):
    return isinstance(x, (int, float)) and not isinstance(x, bool)


def read(p, now):
    """The pause record still in effect, or None (anything odd = None)."""
    try:
        with open(p, "rb") as f:
            r = json.loads(f.read(4096).decode("utf-8"))
        if not (isinstance(r, dict) and _num(r.get("since")) and _num(r.get("until"))
                and isinstance(r.get("critical"), bool)):
            return None
        if not (now < r["until"] <= r["since"] + MAX_MIN * 60 + 60 and r["since"] <= now + 60):
            return None
        return {"since": int(r["since"]), "until": int(r["until"]), "critical": r["critical"],
                "reason": str(r.get("reason") or "")[:80], "by": str(r.get("by") or "")[:32]}
    except (OSError, ValueError):
        return None


def start(p, minutes, reason="", critical=False, now=None, by=""):
    now = int(now or time.time())
    rec = {"since": now, "until": now + minutes * 60, "critical": bool(critical),
           "reason": re.sub(r"\s+", " ", redact.redact(reason or "")).strip()[:80], "by": by[:32]}
    util.atomic_write(p, (json.dumps(rec) + "\n").encode("utf-8"), mode=0o644)
    return rec


def stop(p):
    try:
        os.unlink(p)
        return True
    except FileNotFoundError:
        return False


def _hm(ts):
    return time.strftime("%d/%m %H:%M", time.localtime(ts))


def _left(sec):
    m = max(0, int(sec) // 60)
    return "%dh %dm" % (m // 60, m % 60) if m >= 60 else "%dm" % m


def describe(rec, now):
    return "ACTIVE until %s (%s left)%s \u00b7 critical %s%s" % (
        _hm(rec["until"]), _left(rec["until"] - now), " · " + rec["reason"] if rec["reason"] else "",
        "still gets through" if rec["critical"] else "also held", " · by " + rec["by"] if rec["by"] else "")


def apply(st, p, items, now):
    """st: state dict owned by the notifier; items: [(key, level, text)]. -> list of what may be sent.
    Returns the same `items` object if nothing changes."""
    rec = read(p, now)
    if rec is None:
        if not st.get("on"):
            return items
        held, n = st.get("held") or [], st.get("n", 0)
        st.clear()
        if not n:
            return [("mute-end", "warning", "\U0001F527 Maintenance pause over. No notifications were held.")] + items
        sev = max((h[1] for h in held), key=lambda s: ("info", "warning", "error", "critical").index(s))
        lines = ["- " + h[2].split("\n")[0][:100] for h in held[:15]]
        if n > 15:
            lines.append("(+%d more; see umon history)" % (n - 15))
        return [("mute-end", sev, "\U0001F527 Maintenance pause over. Held %d:\n%s" % (n, "\n".join(lines)))] + items
    out = []
    if st.get("on") != rec["since"]:
        again = bool(st.get("on"))
        st["on"] = rec["since"]
        st.setdefault("held", [])
        st.setdefault("n", 0)
        out.append(("mute-start", "warning", "\U0001F527 Maintenance pause %s until %s%s%s. Notifications %s; events are still recorded." % (
            "updated" if again else "active", _hm(rec["until"]), " \u00b7 " + rec["reason"] if rec["reason"] else "",
            " \u00b7 by " + rec["by"] if rec["by"] else "", "non-critical are held" if rec["critical"] else "are all held")))
    for it in items:
        if rec["critical"] and it[1] == "critical":
            out.append(it)
        else:
            st["held"].append(list(it))
            st["n"] += 1
    del st["held"][:-KEEP]
    return out


def cli(args, base, now=None):
    """umon mute <duration> [--critical] [reason...] | off | status. -> exit code."""
    now = int(now or time.time())
    p = os.path.join(base, NAME)
    sub = (args[0].lower() if args else "status")
    if sub in ("status", "st"):
        rec = read(p, now)
        say("Maintenance pause: " + (describe(rec, now) if rec else "not active"))
        return 0
    if sub in ("off", "stop", "end"):
        say("[OK] Maintenance pause stopped. The daemon sends the summary of held notifications on the next cycle."
              if stop(p) else "No maintenance pause is active.")
        return 0
    minutes = parse_duration(sub)
    if minutes is None:
        say("Usage: umon mute <duration: 30m|2h|1h30m, max 24h> [--critical] [reason]\n       umon mute off | status")
        return 2
    rest = [a for a in args[1:] if a != "--critical"]
    crit = len(rest) != len(args) - 1
    by = os.environ.get("SUDO_USER") or os.environ.get("USER") or str(os.getuid())
    try:
        os.makedirs(base, exist_ok=True)
        rec = start(p, minutes, " ".join(rest), crit, now, by)
    except OSError as e:
        say("[FAIL] cannot write the pause (%s); run with sudo." % type(e).__name__)
        return 1
    say("[OK] Maintenance pause %s" % describe(read(p, now) or dict(rec, by=by), now))
    say("     The daemon starts holding notifications on the next cycle (max 30 s); a summary is sent when the pause ends.")
    return 0
