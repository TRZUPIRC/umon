"""Watches Python dump files (crash_py_*.log): faulthandler 'Fatal Python error' or 'Traceback'."""
import glob
import os
import re

_FRAME_RX = re.compile(r'^\s*File "([^"]+)", line (\d+)(?: in (\S+))?', re.M)
_NATIVE = {"Segmentation fault": "SIGSEGV", "Aborted": "SIGABRT", "Bus error": "SIGBUS",
           "Illegal instruction": "SIGILL", "Floating point exception": "SIGFPE"}
_STD_PREFIXES = ("/usr/lib", "/usr/local/lib/python", "<frozen", "<string>")
TAIL_BYTES = 32768


def _is_stdlib(path):
    return path.startswith(_STD_PREFIXES) or "/site-packages/" in path or "/dist-packages/" in path


def analyze(text):
    """-> dict(native:bool, signal, has_traceback, module, frame, exc, text).

    module is only filled from a normal Python Traceback ('most recent call last' order): last non-stdlib frame.
    A faulthandler dump holds all threads (including the always-present long-poll thread), so it is not used
    to guess the module; the frame of the signal-receiving thread is only reported in `frame`.
    """
    out = {"native": False, "signal": None, "has_traceback": False, "module": None,
           "frame": None, "exc": None, "text": text[-8192:]}
    i, j = text.rfind("Fatal Python error:"), text.rfind("Traceback (most recent call last):")
    if i >= 0 and i >= j:
        block = text[i:]
        out["native"], out["text"] = True, block[:8192]
        first = block.split("\n", 1)[0]
        for k, sig in _NATIVE.items():
            if k.lower() in first.lower():
                out["signal"] = sig
        m = re.search(r"Current thread[^\n]*\n((?:[ \t]+File [^\n]*\n?)+)", block)
        if m:
            fm = _FRAME_RX.search(m.group(1))
            if fm:
                out["frame"] = "%s:%s in %s" % (os.path.basename(fm.group(1)), fm.group(2), fm.group(3) or "?")
    elif j >= 0:
        block = text[j:]
        out["has_traceback"], out["text"] = True, block[:8192]
        frames = _FRAME_RX.findall(block)
        for path, _line, _fn in reversed(frames):
            if not _is_stdlib(path):
                out["module"] = os.path.splitext(os.path.basename(path))[0]
                break
        lines = [ln for ln in block.splitlines() if ln.strip() and not ln.startswith((" ", "\t"))
                 and not ln.startswith("Traceback")]
        out["exc"] = lines[-1][:200] if lines else None
    return out


class Watcher(object):
    """Detects new/changed dump files. On first install: old files become the baseline (no events)."""

    def __init__(self, state, globs):
        self.state = state
        self.globs = sorted(set(g for g in globs if g))
        self.ok = True

    def _store(self):
        return self.state.d.setdefault("crashpy", {"init": False, "seen": {}})

    def poll(self):
        """-> [{path, mtime_ms, **analyze()}] for files new/changed since the last poll."""
        st = self._store()
        files = {}
        self.ok = not self.globs or any(os.path.isdir(os.path.dirname(g) or ".") for g in self.globs)
        for g in self.globs:
            for p in glob.glob(g):
                try:
                    s = os.stat(p)
                except OSError:
                    continue
                files[p] = [int(s.st_mtime), s.st_size]
        out = []
        for p, sig in files.items():
            if st["seen"].get(p) == sig:
                continue
            st["seen"][p] = sig
            self.state.dirty = True
            if not st["init"] or sig[1] == 0:
                continue
            try:
                with open(p, "rb") as f:
                    f.seek(max(0, sig[1] - TAIL_BYTES))
                    text = f.read(TAIL_BYTES).decode("utf-8", "replace")
            except (IOError, OSError):
                continue
            a = analyze(text)
            a["path"], a["mtime_ms"] = p, sig[0] * 1000
            out.append(a)
        for p in [p for p in st["seen"] if p not in files]:
            del st["seen"][p]
            self.state.dirty = True
        if not st["init"]:
            st["init"] = True
            self.state.dirty = True
        return out
