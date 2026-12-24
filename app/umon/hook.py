import sys as _s; from pathlib import Path as _P; _s.path.insert(0, str(_P(__file__).resolve().parents[2])); from umon_env import UMON_HOME
"""ExecStopPost hook (run as root by systemd). Only RECORDS, never changes services.

Usage:  python3 -m umon.hook --config /opt/umon/config/config.json myservice
Does not use $SERVICE_RESULT/$EXIT_CODE (only since systemd 232); uses `systemctl show` (present in 219).
Always exits 0 so the unit's stop/restart sequence is not disturbed.
"""
import os
import re
import subprocess
import sys
import time

from . import cfg as cfgmod
from . import util

PROPS = ("ExecMainPID", "ExecMainCode", "ExecMainStatus", "ExecMainExitTimestamp",
         "ExecMainStartTimestamp", "Result", "ActiveState", "SubState", "ExecStopPost")
_TS_RX = re.compile(r"(\d{4})-(\d\d)-(\d\d)\s+(\d\d):(\d\d):(\d\d)")


def parse_systemd_ts(s):
    """'Thu 2026-11-05 22:10:00 WIB' -> epoch ms (local zone; zone abbreviation ignored) or None."""
    if not s:
        return None
    m = _TS_RX.search(s)
    if not m:
        return None
    y, mo, d, h, mi, sec = [int(x) for x in m.groups()]
    if y < 2000:
        return None
    try:
        return int(time.mktime((y, mo, d, h, mi, sec, 0, 0, -1)) * 1000)
    except (OverflowError, ValueError):
        return None


def parse_show(text):
    out = {}
    for line in (text or "").splitlines():
        k, sep, v = line.partition("=")
        if sep:
            out[k.strip()] = v.strip()
    return out


def collect_props(unit, timeout=5):
    """`systemctl show` -> dict, or None on failure (never raises)."""
    cmd = ["systemctl", "show", unit]
    for p in PROPS:
        cmd += ["-p", p]
    try:
        r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           timeout=timeout, universal_newlines=True)
    except (OSError, subprocess.SubprocessError):
        return None
    if r.returncode != 0:
        return None
    return parse_show(r.stdout)


def _int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def event_from_props(name, unit, props, now_ms):
    exit_at = parse_systemd_ts(props.get("ExecMainExitTimestamp"))
    start_at = parse_systemd_ts(props.get("ExecMainStartTimestamp"))
    code = _int(props.get("ExecMainCode"))
    pid = _int(props.get("ExecMainPID"))
    return {
        "v": 1, "process": name, "unit": unit, "pid": pid or None,
        "exit_at_ms": min(exit_at, now_ms) if exit_at else now_ms,
        "exit_time_known": bool(exit_at),
        "start_at_ms": start_at, "code": code or None, "status": _int(props.get("ExecMainStatus")),
        "result": props.get("Result") or None, "hook_at_ms": now_ms,
    }


def write_event(events_dir, ev):
    if not os.path.isdir(events_dir):
        os.makedirs(events_dir, 0o755)
    fname = "%d-%s.json" % (ev["hook_at_ms"], ev["process"])
    util.atomic_write(os.path.join(events_dir, fname), util.dumps_compact(ev), 0o644)
    return fname


def copy_beancounters(dest):
    """Root may read /proc/user_beancounters; copy it so the non-root collector can read it."""
    try:
        with open("/proc/user_beancounters", "rb") as f:
            data = f.read()
    except (IOError, OSError):
        return False
    if not data:
        return False
    try:
        util.atomic_write(dest, data, 0o644, sync=False)
        return True
    except OSError:
        return False


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    cfg_path, name = str(UMON_HOME / "config" / "config.json"), None
    while argv:
        a = argv.pop(0)
        if a == "--config" and argv:
            cfg_path = argv.pop(0)
        else:
            name = a
    try:
        conf = cfgmod.load(cfg_path)
        pc = next((p for p in conf["processes"] if p["name"] == name), None)
        if pc is None:
            sys.stderr.write("umon hook: process %r is not in the config\n" % name)
            return 0
        now = util.now_ms()
        props = collect_props(pc["unit"] or (name + ".service"), conf["systemctl_timeout_seconds"]) or {}
        ev = event_from_props(name, pc["unit"], props, now)
        write_event(conf["paths"]["events_dir"], ev)
        copy_beancounters(conf["paths"]["bc_copy"])
    except Exception as e:     # the hook must not make stop/restart of the unit fail
        sys.stderr.write("umon hook error: %s: %s\n" % (type(e).__name__, e))
    return 0


if __name__ == "__main__":
    sys.exit(main())
