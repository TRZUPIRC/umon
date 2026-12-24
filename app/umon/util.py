"""Small shared functions: time, atomic file write, tolerant JSON reading."""
import importlib
import json
import os
import time


class _Lazy(object):
    """Heavy stdlib modules (ssl, urllib.request, ...) are only imported on first attribute access (saves resident RAM)."""
    __slots__ = ("_n", "_m")

    def __init__(self, name):
        self._n = name
        self._m = None

    def _mod(self):
        m = object.__getattribute__(self, "_m")
        if m is None:
            m = importlib.import_module(object.__getattribute__(self, "_n"))
            object.__setattr__(self, "_m", m)
        return m

    def __getattr__(self, attr):
        return getattr(object.__getattribute__(self, "_mod")(), attr)

    def __setattr__(self, attr, value):             # mock.patch.object(lazy, "fn", ...) patches the real module
        if attr in ("_n", "_m"):
            object.__setattr__(self, attr, value)
        else:
            setattr(object.__getattribute__(self, "_mod")(), attr, value)

    def __delattr__(self, attr):
        delattr(object.__getattribute__(self, "_mod")(), attr)


def lazy(name):
    return _Lazy(name)


def now_ms():
    return int(time.time() * 1000)


def atomic_write(path, data, mode=0o644, sync=True):
    """Writes to a temporary file in the same directory, then renames.

    Readers never see a half-written file. sync=False is used for
    snapshots (may be lost on power failure, no need to fsync every cycle).
    """
    d = os.path.dirname(path) or "."
    tmp = os.path.join(d, ".%s.tmp%d" % (os.path.basename(path), os.getpid()))
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), mode)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            if sync:
                os.fsync(f.fileno())
        os.rename(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    if sync:
        try:
            dfd = os.open(d, os.O_RDONLY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
        except OSError:
            pass


def read_json(path, default=None):
    try:
        with open(path, "rb") as f:
            return json.loads(f.read().decode("utf-8"))
    except (IOError, OSError, ValueError):
        return default


def dumps_compact(obj):
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


# ---- sudo rights: ONE gate, no prompt, cached per process ----
_SUDO_CACHE = {}


def in_sudo_group():
    """True if this process's user is in the sudo/wheel/admin group. Only reads /etc/group: does not run sudo."""
    if "grp" in _SUDO_CACHE:
        return _SUDO_CACHE["grp"]
    ok = False
    try:
        import grp
        names = {grp.getgrgid(g).gr_name for g in os.getgroups()}
        ok = bool(names & {"sudo", "wheel", "admin"})
    except Exception:
        pass
    _SUDO_CACHE["grp"] = ok
    return ok


def sudo_nopass():
    """True if root or passwordless sudo is available. Not a sudo group member -> False WITHOUT calling sudo
    (no prompt, no 'incident will be reported' log line). Result cached: one probe per process."""
    if "np" in _SUDO_CACHE:
        return _SUDO_CACHE["np"]
    ok = False
    if os.geteuid() == 0:
        ok = True
    elif in_sudo_group():
        try:
            import subprocess
            ok = subprocess.run(["sudo", "-n", "true"], stdin=subprocess.DEVNULL, capture_output=True,
                                timeout=2).returncode == 0
        except Exception:
            ok = False
    _SUDO_CACHE["np"] = ok
    return ok


def mem_avail(m):
    """Available RAM from a /proc/meminfo dict (any unit). Kernels < 3.14 (CentOS 6) lack MemAvailable:
    use MemFree+Buffers+Cached, not 0 or MemFree alone (cache counted as used = RAM looks 100%)."""
    a = m.get("MemAvailable")
    if a is None:
        a = m.get("MemFree", 0) + m.get("Buffers", 0) + m.get("Cached", 0)
    return a
