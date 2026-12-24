"""Python 3.6 (CentOS 7) and ASCII locale compatibility. Loaded from the package __init__, so it covers every entry point.
Python >= 3.7 with a UTF-8 locale: nothing is changed."""
import builtins
import io
import locale
import os
import subprocess
import sys

_FORCE = os.environ.get("UMON_COMPAT_FORCE") == "1"      # testing only
_OLD = sys.version_info < (3, 7) or _FORCE


def _utf8(name):
    return (name or "").lower().replace("-", "").replace("_", "") == "utf8"


def _fix_stdio():
    """ASCII stdout/stderr (LANG=C) makes print('·') fail: force UTF-8, unrepresentable characters become '?'."""
    for name in ("stdout", "stderr"):
        s = getattr(sys, name, None)
        if s is None or _utf8(getattr(s, "encoding", None)):
            continue
        try:
            s.reconfigure(encoding="utf-8", errors="replace")
        except AttributeError:                            # Python 3.6: no reconfigure yet
            buf = getattr(s, "buffer", None)
            if buf is not None:
                setattr(sys, name, io.TextIOWrapper(buf, encoding="utf-8", errors="replace", line_buffering=True))
        except Exception:
            pass


def _fix_subprocess():
    """subprocess.run/check_output(capture_output=, text=) only exist since 3.7."""
    run0, out0 = subprocess.run, subprocess.check_output

    def kw_(kw):
        if kw.pop("capture_output", False):
            kw.setdefault("stdout", subprocess.PIPE)
            kw.setdefault("stderr", subprocess.PIPE)
        if "text" in kw:
            if kw.pop("text"):
                kw["universal_newlines"] = True
                kw.setdefault("encoding", "utf-8")
                kw.setdefault("errors", "replace")
        return kw

    subprocess.run = lambda *a, **kw: run0(*a, **kw_(kw))
    subprocess.check_output = lambda *a, **kw: out0(*a, **kw_(kw))


def _fix_open():
    """Text open() without encoding= uses the locale (ASCII) -> fails on UTF-8 files: default to UTF-8."""
    open0 = builtins.open

    def open_(file, mode="r", buffering=-1, encoding=None, errors=None, *a, **kw):
        if encoding is None and "b" not in mode:
            encoding = "utf-8"
        return open0(file, mode, buffering, encoding, errors, *a, **kw)

    builtins.open = open_
    io.open = open_


_fix_stdio()
if _OLD:
    _fix_subprocess()
    if not _utf8(locale.getpreferredencoding(False)) or _FORCE:
        _fix_open()
