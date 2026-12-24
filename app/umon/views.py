"""Uniform view for all Telegram commands (v1.15.3, T22-7): same style as /umon status.

Monospace box (<pre>, one tap on COPY CODE copies all): title framed with ====, sections with ----, aligned 'Label  value' lines,
long text wrapped with hanging indent. Ready-to-copy kill commands go BELOW the box as <code> (tap = copy one command),
and follow-up commands (/umon ...) stay plain text outside the box so they are tappable.

Two paths:
- restyle(old text): turns '[Label] value' / icon titles / old lists into box lines (used by /umon why, vps, procs,
  history, and guardian notices);
- pid_view / limits_view / help_view: custom (table) layouts for /umon pid, limits, help.
Standard library only; Python 3.6.
"""
import html
import re
import textwrap

BAR_W = 38                 # box line width (same as /umon status)
W = 36                     # text wrap width (an emoji may be 2 columns wide)
CMDS = ("status", "why", "pid")      # three main commands; vps/limits/history/procs/report still work as aliases, not advertised
_LBL = re.compile(r"^\[([^\]\n]{1,24})\]\s*(.*)$")
_CMD = re.compile(r"\s*➜\s*(/umon kill [^\s·]+(?: force)?)")
_LIST = re.compile(r"^(\d+[.)]|[•\-–])\s+")
_SHORT = {"Short-lived procs": "Short-lived", "CPU spawner": "Spawner", "CPU traced": "Traced", "Load 1/5/15 min": "Load",
          "Process count": "Procs", "Open files": "Files", "Health": "Health"}

from .i18n import tr, why as why_text


def bar():
    return "=" * BAR_W


def rule():
    return "-" * BAR_W


def tail_for(cur=None):
    """Follow-up command line (plain tappable text outside the box): always the three main commands. `cur` kept for compatibility."""
    return "➡️ " + " · ".join("/umon " + c for c in CMDS)


def wrap(text, first="", rest="", w=W):
    r = textwrap.wrap(text, w, initial_indent=first, subsequent_indent=rest, break_long_words=False, break_on_hyphens=False)
    return r or [first.rstrip()]


def _label(x):
    """Short label for the key column (<= 12 chars). Long labels with spaces use the first word; a single long word (e.g. alice/my-app)
    is kept whole and rendered inline (no column)."""
    x = _SHORT.get(x, x)
    return x if len(x) <= 12 or " " not in x else x.split(" ")[0][:12]


def _is_head(line):
    if not line or line[0] in "[ •-–" or line[0].isdigit():
        return False
    core = re.sub(r"^[^\w\[]+", "", line)
    first = core.split(" ")[0]
    return len(first) >= 3 and first.isupper() and ": " not in core[:40] and len(core) <= 60


def _bullets_for_health(label, value, kw):
    """'[Health] 🔴 BERAT — a; b; c' -> status line + one bullet per reason (same as /umon status)."""
    head, _, why = value.partition(" — ")
    out = wrap(head, "%-*s " % (kw, label), " " * (kw + 1))
    for r in [x.strip() for x in why.split(";") if x.strip()]:
        out += wrap(r, " " * (kw + 1) + "• ", " " * (kw + 3))
    return out


def restyle(text, title=True):
    """Old text -> (box lines, [kill commands]). The first line becomes a framed title when title=True."""
    cmds = []
    raw = []
    for l in (text or "").split("\n"):
        found = _CMD.findall(l)
        cmds += found
        l2 = _CMD.sub("", l).rstrip()
        if found and not l2.strip():
            continue                                  # line that only holds '➜ /umon kill N'
        raw.append(l2)
    labels = [_label(m.group(1)) for m in (_LBL.match(l) for l in raw) if m]
    short = [x for x in labels if len(x) <= 12]
    kw = max(len(x) for x in short) if short else 0
    out, first = [], True
    for l in raw:
        if not l.strip():
            if out and out[-1] != "":
                out.append("")
            continue
        if first and title:
            first = False
            if not _LBL.match(l):
                out += [bar()] + wrap(l, "", "") + [bar()]
                out.append("")
                continue
        first = False
        m = _LBL.match(l)
        if m:
            lab, val = _label(m.group(1)), m.group(2)
            if m.group(1) == "Health" and " — " in val:
                out += _bullets_for_health(lab, val, kw)
            elif len(lab) > 12:                       # long label: inline, hanging continuation
                out += wrap("%s %s" % (lab, val), "", "  ")
            else:
                out += wrap(val, "%-*s " % (kw, lab), " " * (kw + 1))
        elif l.startswith("  "):
            ind = (kw + 3) if kw else 3
            out += wrap(l.strip(), " " * ind, " " * ind)
        elif _is_head(l):
            if out and out[-1] != "":
                out.append("")
            core = re.sub(r"^[^\w\[]+", "", l)
            out += wrap(core, "", "") + [rule()]
        else:
            lm = _LIST.match(l)
            out += wrap(l, "", " " * (len(lm.group(0)) if lm else 2))
    while out and out[-1] == "":
        out.pop()
    seen, uniq = set(), []
    for c in cmds:
        if c not in seen:
            seen.add(c)
            uniq.append(c)
    return out, uniq


def pack(lines, cmds=(), tail="", limit=3800):
    """-> (html, plain text). One <pre> + optional copyable <code> commands + follow-up command line."""
    cmds = list(cmds)[:8]
    lines = list(lines)
    while True:
        body = "\n".join(lines).rstrip()
        h = "<pre>%s</pre>" % html.escape(body, quote=False)
        plain = body
        if cmds:
            h += "\n\nTap to copy:\n" + "\n".join("<code>%s</code>" % html.escape(c, quote=False) for c in cmds)
            plain += "\n\nCopy, then send:\n" + "\n".join(cmds)
        if tail:
            h += "\n\n" + html.escape(tail, quote=False)
            plain += "\n\n" + tail
        if len(h) <= limit or len(lines) <= 6:
            return h, plain[:4000]
        lines = lines[:-5] + ["… (truncated)"]


def view_text(text, cur=None):
    """Old text -> (html, plain) in box style."""
    lines, cmds = restyle(text)
    return pack(lines, cmds, tail_for(cur))


# ------------------------------------------------------------------------------------------------ /umon pid
def pid_view(S, kill_on=True, extra=(), labeler=None, limit=8, scan=None, lang="en"):
    from . import procfs, status, vps
    scan = scan if scan is not None else procfs.scan()
    cap, tot = S["cpuCap"] or 1.0, S["ramTotalMb"] or 1.0
    rows = []
    for p in S["procs"]:
        if p["kernel"]:
            continue
        rows.append(((p["cpu"] * 100.0 / cap + p["rssMb"] * 100.0 / tot) / 2.0, p))
    rows.sort(key=lambda r: (-r[0], -r[1]["rssMb"]))
    rows = rows[:limit]
    L = [bar(), tr(lang, "KILL · %d heaviest processes") % len(rows), bar(), "",
         tr(lang, "Server  CPU %.0f%% · RAM %.0f%% · kill %s") % (S["cpuPct"], S["ramPct"], tr(lang, "on" if kill_on else "OFF"))]
    if not kill_on:
        L += wrap(tr(lang, "send /umon kill on to enable (no SSH)"), "        ", "        ")
    L += ["", tr(lang, "#  PID     CPU%   RAM PROCESS"), rule()]
    pid_cmds = []
    for i, (_score, p) in enumerate(rows, 1):
        why = vps.protected_reason(p["pid"], scan, extra)
        L.append(("%-2d %-7d %5.1f %5s %s%s" % (i, p["pid"], p["cpu"] * 100.0 / cap, vps._mb(p["rssMb"]), status.proc_name(p)[:13], " 🔒" if why else "")).rstrip())
        if not why:
            pid_cmds.append("/umon kill %d" % p["pid"])
    if not rows:
        L.append(tr(lang, "no processes."))
    cmds = []
    if labeler:
        kl = vps.kill_lines(S, labeler, True, 4, extra)
        pl, cmds = restyle(tr(lang, "PER PROJECT (no pid, stops all its processes)") + "\n" + why_text(lang, "\n".join(kl)), title=False)
        L += [""] + pl
    L += [""] + wrap(tr(lang, "🔒 protected · force = SIGKILL · Restart= units come back: kill svc:<name>.service"), "", "  ")
    return pack(L, cmds + pid_cmds[:5], tail_for("pid"))


# ------------------------------------------------------------------------------------------------ /umon limits
def limits_view(S, v, d=None, disk=None, bc=None, bc_rose=None, lang="en"):
    from . import vps
    hot_c, hot_m = float(v.get("hot_cpu_percent", 85)), float(v.get("hot_mem_percent", 90))
    hot_l, warn_f = float(v.get("hot_load", 8.0)), float(v.get("warn_fork", 20))

    def lamp(x, yel, red):
        return "🔴" if x >= red else ("🟡" if x >= yel else "🟢")
    la = S.get("load") or [0.0, 0.0, 0.0]
    cs = S.get("cpuStat")
    rows = [(lamp(S["cpuPct"], hot_c * .7, hot_c), "CPU %", "%.0f" % S["cpuPct"], "%.0f" % (hot_c * .7), "%.0f" % hot_c)]
    if cs:
        sy = cs["system"] + cs["irq"] + cs["softirq"]
        rows.append((lamp(sy if S["cpuPct"] >= 50 else 0, 30, 60), "System CPU %", "%.0f" % sy, "30", "60"))
    rows.append((lamp(la[0], hot_l * .7, hot_l), "Load 1 min", "%.1f" % la[0], "%.1f" % (hot_l * .7), "%.1f" % hot_l))
    rows.append((lamp(la[2], hot_l * .7, hot_l), "Load 15 min", "%.1f" % la[2], "%.1f" % (hot_l * .7), "%.1f" % hot_l))
    rows.append((lamp(S["ramPct"], hot_m * .7, hot_m), "RAM %", "%.0f" % S["ramPct"], "%.0f" % (hot_m * .7), "%.0f" % hot_m))
    sw, swt = S.get("swapUsedMb") or 0, S.get("swapTotalMb") or 0
    if swt:
        rows.append((lamp(sw * 100.0 / swt, 25, 60), "Swap %", "%.0f" % (sw * 100.0 / swt), "25", "60"))
    if S.get("fork") is not None:
        rows.append((lamp(S["fork"], warn_f, warn_f * 3), "Forks /s", "%.1f" % S["fork"], "%.0f" % warn_f, "%.0f" % (warn_f * 3)))
    if disk:
        rows.append((lamp(disk["usedPercent"], 80, 90), "Disk %", "%s" % disk["usedPercent"], "80", "90"))
    rows.append(("🟡" if S["zombies"] else "🟢", "Zombie", "%d" % S["zombies"], "1", "-"))
    notes = []
    for r, lab in (("numproc", "Procs"), ("numfile", "Files")):
        b = (bc or {}).get(r)
        if b and b.get("limit"):
            rows.append((lamp(b["held"] * 100.0 / b["limit"], 70, 90), "No. " + lab.lower() if r == "numproc" else "Open files", "%d" % b["held"], "%d" % (b["limit"] * .7), "%d" % (b["limit"] * .9)))
            rose = (bc_rose or {}).get(r)
            notes.append("%s %s" % (lab.lower(), ("🔴 +%d" % rose) if rose else tr(lang, "not rising")))
    L = [bar(), tr(lang, "LIMITS · current value vs limit"), bar(), "", tr(lang, "🟢 safe · 🟡 caution · 🔴 reduce load"), ""]
    L += ["   %-12s %5s %6s %5s" % ("", tr(lang, "NOW"), tr(lang, "YELLOW"), tr(lang, "RED")), rule()]
    for lp, name, now, yel, red in rows:
        L.append("%s %s%s %5s %6s %5s" % (lp, name[:12], " " * max(0, 12 - len(name[:12])), now, yel, red))
    L.append("")
    L += wrap(tr(lang, "CPU = kernel figure, same as top/panel. High system CPU = too many forks/network/IO, not heavy code. High 15-min load = long stall."), "", "")
    if notes:
        L += wrap(tr(lang, "failcnt 24 h: ") + " · ".join(notes), "", "  ")
    ac = vps.acc_lines(d, v)
    if ac:
        al, _ = restyle("\n".join(ac), title=False)
        L += [""] + al
    L += ["", tr(lang, "ADD / REMOVE BOTS"), rule()]
    L += wrap(tr(lang, "Add only if average CPU < %.0f%%, never ≥ %.0f%% since the last report, average RAM < %.0f%%. Add a little, wait 15 min, check /umon status.") % (hot_c * .6, hot_c, hot_m * .6), "• ", "  ")
    L += wrap(tr(lang, "Remove if CPU ≥ %.0f%% stays long, 15-min load ≥ %.1f, or RAM is yellow/red.") % (hot_c * .7, hot_l * .7), "• ", "  ")
    L += wrap(tr(lang, "'units' in the panel are only a relative weight; the real quota = 100% in the panel."), "• ", "  ")
    L += wrap(tr(lang, "Large untraced CPU = many short-lived processes; see /umon why."), "• ", "  ")
    return pack(L, (), tail_for("limits"))


# ------------------------------------------------------------------------------------------------ /umon help
def help_view(version, kill_on, reload_on, lang="en"):
    """T28-15: ordered by frequency of use over SSH: view -> control -> rare -> settings. One item per line (<= 38)."""
    on = lambda b: tr(lang, "on" if b else "OFF")
    L = [bar(), tr(lang, "HELP umon %s") % version, bar(), "", tr(lang, "OFTEN USED"), rule(),
         tr(lang, "status         state + 1 h history"),
         tr(lang, "status <name>  one service detail"),
         tr(lang, "why            why busy + kill"),
         tr(lang, "pid            heaviest + kill copy"),
         "", tr(lang, "CONTROL"), rule(),
         tr(lang, "restart <name> e.g. app1"),
         tr(lang, "kill <name|pid> [force] · %s") % on(kill_on),
         tr(lang, "start|stop <name>"),
         tr(lang, "kill on|off    toggle kill"),
         "", tr(lang, "MORE"), rule(),
         tr(lang, "history        crash history"),
         tr(lang, "report         full diagnosis (.txt)"),
         tr(lang, "media [n]      media files + free disk"),
         "vps · limits · procs",
         tr(lang, "whoami         your Telegram id"),
         "", tr(lang, "SETTINGS (SSH, root)"), rule(),
         "kill    /umon kill on",
         "config  /opt/umon/config/config.json",
         tr(lang, "check   sudo umon doctor")]
    return pack(L, (), "")
