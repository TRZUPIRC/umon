"""Reads event files written by the root hook in events_dir. Strict validation; corrupt files are discarded."""
import json
import os
import re

_NAME_RX = re.compile(r"^\d+-[A-Za-z0-9._-]+\.json$")
MAX_PER_CYCLE = 50


def _int_or_none(v, lo, hi):
    if v is None:
        return None
    if isinstance(v, bool) or not isinstance(v, int) or not (lo <= v <= hi):
        raise ValueError("number out of range")
    return v


def validate(ev):
    """-> clean event or raises ValueError."""
    if not isinstance(ev, dict) or not isinstance(ev.get("process"), str):
        raise ValueError("not an event object")
    out = {"process": ev["process"], "unit": ev.get("unit") if isinstance(ev.get("unit"), str) else None,
           "pid": _int_or_none(ev.get("pid"), 1, 1 << 30),
           "exit_at_ms": _int_or_none(ev.get("exit_at_ms"), 1, 1 << 53),
           "start_at_ms": _int_or_none(ev.get("start_at_ms"), 1, 1 << 53),
           "code": _int_or_none(ev.get("code"), 0, 3), "status": _int_or_none(ev.get("status"), 0, 255),
           "result": ev.get("result") if isinstance(ev.get("result"), str) else None,
           "exit_time_known": bool(ev.get("exit_time_known", True))}
    if out["exit_at_ms"] is None:
        raise ValueError("exit_at_ms is empty")
    return out


def pending(events_dir):
    """-> [(path, event)] sorted by name. Invalid files are deleted (or ignored if they cannot be)."""
    try:
        names = sorted(n for n in os.listdir(events_dir) if _NAME_RX.match(n))
    except OSError:
        return []
    out = []
    for n in names[:MAX_PER_CYCLE]:
        path = os.path.join(events_dir, n)
        try:
            with open(path, "rb") as f:
                raw = f.read(65536)
            out.append((path, validate(json.loads(raw.decode("utf-8")))))
        except (IOError, OSError):
            continue
        except (ValueError, UnicodeDecodeError):
            remove(path)
    return out


def remove(path):
    try:
        os.unlink(path)
        return True
    except OSError:
        return False
