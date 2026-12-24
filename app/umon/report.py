import sys as _s; from pathlib import Path as _P; _s.path.insert(0, str(_P(__file__).resolve().parents[2])); from umon_env import UMON_HOME
"""Full diagnosis report (/umon report) -> one UTF-8 text, sent to Telegram as a .txt file.

Read-only, standard library, Python 3.6. umon-ctl runs it as a child process that drops to run_user (like history),
so user-owned files (Python dumps, ledger) are never read as root. All output is redacted.

Usage:  python3 -m umon.report [--config /etc/umon/config.json] [--max-bytes N] [history query ...]
The query picks the records to detail (same query language as /umon history); empty = 3 newest records.
"""
import glob
import os
import re
import socket
import subprocess
import sys
import time

from . import VERSION, cfg as cfgmod, crashpy, history, procfs, redact, units, util

MAX_BYTES = 300000
DETAIL_N = 3
DUMP_FILES = 2
DUMP_TAIL = 16384
UNIT_LOG_LINES = 40
CMD_TIMEOUT_S = 4
_ENV = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LANG": "C.UTF-8"}
_KERNEL_RX = re.compile(r"segfault|out of memory|killed process|oom-killer|beancounter|failcnt", re.I)


def _run(cmd, timeout=CMD_TIMEOUT_S, limit=40000):
    """Run a command; return its output (tail) or a short note if it cannot."""
    try:
        r = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           timeout=timeout, env=_ENV)
    except OSError:
        return "(unavailable: %s)" % cmd[0]
    except subprocess.TimeoutExpired:
        return "(exceeded %d s: %s)" % (timeout, cmd[0])
    return r.stdout.decode("utf-8", "replace")[-limit:].strip() or "(empty)"


def _tail_file(path, nbytes):
    try:
        with open(path, "rb") as f:
            f.seek(0, 2)
            size = f.tell()
            f.seek(max(0, size - nbytes))
            return size, f.read(nbytes).decode("utf-8", "replace")
    except (IOError, OSError) as e:
        return 0, "(unreadable: %s)" % e.__class__.__name__


def _ts(ms):
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ms / 1000.0))


def _dump_block(pc):
    pat = pc.get("crash_py_glob")
    if not pat:
        return "Python dump: crash_py_glob is not set for this process"
    files = []
    for p in glob.glob(pat):
        try:
            files.append((os.stat(p).st_mtime, p))
        except OSError:
            continue
    if not files:
        return "Python dump: no file matches %s" % pat
    out = []
    for mt, p in sorted(files, reverse=True)[:DUMP_FILES]:
        size, text = _tail_file(p, DUMP_TAIL)
        a = crashpy.analyze(text)
        out.append("-- %s  (%s, %d byte)  asli=%s sinyal=%s frame=%s" % (
            os.path.basename(p), _ts(mt * 1000), size, a.get("native"), a.get("signal"), a.get("frame")))
        out.append(text.rstrip())
    return "\n".join(out)


def _unit_block(pc):
    unit = pc.get("unit")
    if not unit:
        return "systemd unit not set"
    show = _run(["systemctl", "show", unit, "-p", "MainPID", "-p", "ActiveEnterTimestamp", "-p", "Restart",
                 "-p", "ExecStopPost"])
    hook = "ACTIVE" if "umon.hook" in show else "NOT YET (restart the monitored unit once)"
    lines = ["\n".join(l[:240] for l in show.splitlines()), "umon ExecStopPost hook: %s" % hook,
             "-- journal %s (last %d lines)" % (unit, UNIT_LOG_LINES),
             _run(["journalctl", "-u", unit, "-n", str(UNIT_LOG_LINES), "--no-pager", "-o", "short-iso"], timeout=6)]
    return "\n".join(lines)


def _kernel_block():
    txt = _run(["journalctl", "-k", "--no-pager", "-n", "500", "-o", "short-iso"], timeout=6, limit=200000)
    if txt.startswith("("):
        return txt
    hits = [l for l in txt.splitlines() if _KERNEL_RX.search(l)]
    return "\n".join(hits[-15:]) or "(no segfault/OOM/beancounter lines in the last 500 kernel lines)"


def build(conf, query="", now_ms=None, max_bytes=MAX_BYTES):
    now = now_ms or util.now_ms()
    names = dict((p["name"], p.get("display_name") or p["name"]) for p in conf.get("processes") or [])
    S = []
    S.append(("umon", "version %s · python %s · host %s · %s local" % (
        VERSION, sys.version.split()[0], socket.gethostname(), _ts(now))))
    snap = util.read_json(conf["paths"]["snapshot"], None)
    S.append(("current status", "\n".join(history._live(snap, names)) or "no snapshot yet"))
    S.append(("history summary", history.answer(conf, query, now_ms=now, limit=10)))

    recs = history.load_ledger(conf["paths"]["ledger"])
    q = history.parse_query(query, now, names)
    res = history.search(recs, q, now, names, conf["ledger"]["loop_gap_seconds"])
    top = sorted(res["matched"], key=lambda r: r["occurredAt"], reverse=True)[:DETAIL_N]
    det = []
    for r in top:
        det.append(history.answer(conf, "id:" + r["id"], now_ms=now))
        for k in ("traceback", "logExcerpt"):
            if r.get(k):
                det.append("%s:\n%s" % (k, redact.truncate_middle(str(r[k]), 6000)))
        det.append("-" * 40)
    S.append(("detail of %d records" % len(top), "\n".join(det) or "(no matching records)"))

    scan = procfs.scan()
    for p in conf.get("processes") or []:
        pc = cfgmod.deep_merge(cfgmod.PROC_DEFAULTS, p)
        pid = procfs.find_process(scan, pc)
        S.append(("process %s" % (pc.get("display_name") or pc["name"]),
                  "pid /proc: %s\n%s\n%s" % (pid or "NO MATCH (not monitored)", _unit_block(pc), _dump_block(pc))))
    S.append(("kernel (segfault/OOM)", _kernel_block()))
    S.append(("system", "%s\n%s" % (_run(["uptime"]), _run(["free", "-m"]))))
    tg = conf.get("telegram") or {}
    cm = tg.get("commands") or {}
    S.append(("umon itself", "telegram: enabled=%s min_severity=%s advice=%s · commands=%s upgrade=%s allowed_ids=%d\n"
                              "-- journal %s\n%s\n-- journal %s\n%s" % (
        tg.get("enabled"), tg.get("min_severity"), tg.get("advice"), cm.get("enabled"),
        (cm.get("upgrade") or {}).get("enabled"), len(cm.get("allowed_user_ids") or []),
        units.col(), _run(["journalctl", "-u", units.col(), "-n", "15", "--no-pager", "-o", "short-iso"], timeout=6),
        units.ctl(), _run(["journalctl", "-u", units.ctl(), "-n", "15", "--no-pager", "-o", "short-iso"], timeout=6))))
    text = "\n\n".join("===== %s =====\n%s" % (t, b) for t, b in S) + "\n"
    return redact.truncate_middle(redact.redact(text), max_bytes)


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    path, words, max_bytes = str(UMON_HOME / "config" / "config.json"), [], MAX_BYTES
    while argv:
        a = argv.pop(0)
        if a == "--config" and argv:
            path = argv.pop(0)
        elif a == "--max-bytes" and argv:
            max_bytes = max(2000, min(int(argv.pop(0)), 2000000))
        else:
            words.append(a)
    try:
        conf = history.load_config(path)
    except cfgmod.ConfigError as e:
        sys.stderr.write("%s\n" % e)
        return 2
    out = build(conf, " ".join(words), max_bytes=max_bytes)
    sys.stdout.buffer.write(out.encode("utf-8"))
    sys.stdout.buffer.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
