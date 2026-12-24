"""FreeBSD: serves a Linux-style /proc from sysctl + ps, so other umon modules need no changes.
No root and no linprocfs needed. What is unavailable (fd, cwd, active connections, cgroup, pressure) stays absent."""
import builtins
import ctypes
import io
import os
import stat
import subprocess
import threading
import time

_open, _listdir, _stat, _readlink = io.open, os.listdir, os.stat, os.readlink
_HZ = os.sysconf("SC_CLK_TCK")
_ENV = dict(os.environ, LC_ALL="C")
_lock = threading.RLock()
_cache = {}
_FILES = ("uptime", "loadavg", "meminfo", "stat", "cpuinfo", "sys/kernel/random/boot_id", "net/tcp", "net/tcp6")
_STATES = {"R": "R", "S": "S", "I": "S", "D": "D", "L": "D", "W": "S", "T": "T", "Z": "Z"}


def _cached(key, ttl, fn):
    with _lock:
        hit = _cache.get(key)
        if hit and time.monotonic() - hit[0] < ttl:
            return hit[1]
        val = fn()
        _cache[key] = (time.monotonic(), val)
        return val


def _run(args):
    try:
        return subprocess.check_output(args, env=_ENV, stderr=subprocess.DEVNULL, timeout=10).decode("utf-8", "replace")
    except (OSError, subprocess.SubprocessError):
        return ""


def _sysctls():
    names = ["kern.boottime", "vm.loadavg", "kern.cp_time", "kern.lastpid", "hw.ncpu", "hw.model", "hw.physmem",
             "vm.stats.vm.v_page_size", "vm.stats.vm.v_free_count", "vm.stats.vm.v_inactive_count",
             "vm.stats.vm.v_laundry_count"]
    out = {}
    for line in _run(["/sbin/sysctl"] + names).splitlines():
        k, _, v = line.partition(": ")
        out[k] = v.strip()
    return out


def _sc():
    return _cached("sysctl", 1.0, _sysctls)


def _num(key):
    try:
        return int(_sc().get(key, "0"))
    except ValueError:
        return 0


def _boot():
    try:
        return int(_sc()["kern.boottime"].split("sec = ")[1].split(",")[0])
    except (KeyError, IndexError, ValueError):
        raise OSError("kern.boottime unreadable")


def _swap():
    total = free = 0
    for line in _run(["/usr/sbin/swapinfo", "-k"]).splitlines()[1:]:
        p = line.split()
        if len(p) >= 4 and p[0] != "Total":
            total += int(p[1])
            free += int(p[3])
    return total, free


def _listening():
    """{'net/tcp': {port: pid}, 'net/tcp6': {port: pid}} from sockstat (listening TCP ports only)."""
    out = {"net/tcp": {}, "net/tcp6": {}}
    for line in _run(["/usr/bin/sockstat", "-46l"]).splitlines()[1:]:
        p = line.split()
        if len(p) < 7 or not p[-3].startswith("tcp"):
            continue
        port = p[-2].rsplit(":", 1)[-1]
        if port.isdigit():
            pid = int(p[-5]) if p[-5].isdigit() else 0
            if "4" in p[-3]:          # tcp4, tcp46
                out["net/tcp"][int(port)] = pid
            if "6" in p[-3][3:]:      # tcp6, tcp46
                out["net/tcp6"][int(port)] = pid
    return out


def _cputime(text):
    """'[[hh:]mm:]ss.xx' -> seconds."""
    sec = 0.0
    for part in text.split(":"):
        sec = sec * 60 + float(part)
    return sec


def _ps():
    cols = ["pid", "ppid", "uid", "state", "rss", "vsz", "nlwp", "time", "lstart", "command"]
    args = ["/bin/ps", "-axww"]
    for c in cols:
        args += ["-o", c + "="]
    comms = {}
    for line in _run(["/bin/ps", "-axww", "-o", "pid=", "-o", "ucomm="]).splitlines():
        p = line.split(None, 1)
        if len(p) == 2:
            comms[int(p[0])] = p[1].strip()
    boot, out = _boot(), {}
    for line in _run(args).splitlines():
        p = line.split(None, 13)   # lstart = 5 kata
        if len(p) < 14:
            continue
        try:
            pid = int(p[0])
            if pid not in comms:   # umon's own ps process
                continue
            start = time.mktime(time.strptime(" ".join(p[8:13]), "%a %b %d %H:%M:%S %Y"))
            out[pid] = {"ppid": int(p[1]), "uid": int(p[2]), "state": _STATES.get(p[3][0], "S"),
                        "rss": int(p[4]), "vsz": int(p[5]), "nlwp": int(p[6]), "ticks": int(_cputime(p[7]) * _HZ),
                        "start": int(max(start - boot, 0) * _HZ), "cmd": p[13], "comm": comms[pid]}
        except ValueError:
            continue
    return out


def _procs():
    return _cached("ps", 1.0, _ps)


def _mhz():
    for name in ("dev.cpu.0.freq", "hw.clockrate"):   # VMs often lack dev.cpu.0.freq
        out = _run(["/sbin/sysctl", "-n", name]).strip()
        if out.isdigit() and int(out) > 0:
            return int(out)
    return 0


def _exe(pid):
    """Binary path via sysctl kern.proc.pathname.<pid> (no root needed for own processes)."""
    libc = ctypes.CDLL(None, use_errno=True)
    mib = (ctypes.c_int * 4)(1, 14, 12, pid)          # CTL_KERN, KERN_PROC, KERN_PROC_PATHNAME
    buf, size = ctypes.create_string_buffer(1024), ctypes.c_size_t(1024)
    if libc.sysctl(mib, 4, buf, ctypes.byref(size), None, 0) == 0 and buf.value:
        return os.fsdecode(buf.value)
    # Shell hosts often deny this sysctl (unprivileged_proc_debug=0): use argv[0] if it is an absolute path.
    # Note: a process can forge argv[0], so this is a hint, not proof.
    p = _procs().get(pid)
    argv0 = p["cmd"].split(" ")[0] if p else ""
    if argv0.startswith("/") and os.path.isfile(argv0):
        return argv0
    raise FileNotFoundError(2, "binary path unavailable", "/proc/%d/exe" % pid)


def _real_exe(path):
    """'/proc/<pid>/exe' -> real binary path; other paths -> None."""
    p = path.split("/")
    if len(p) == 4 and p[1] == "proc" and p[3] == "exe" and (p[2].isdigit() or p[2] == "self"):
        return _exe(os.getpid() if p[2] == "self" else int(p[2]))
    return None


def readlink_(path, *a, **kw):
    return _real_exe(_fspath(path)) or _readlink(path, *a, **kw)


def _render(name):
    if name.startswith("net/"):
        ports = sorted(_cached("sockstat", 5.0, _listening)[name].items())
        zero = "0" * (32 if name.endswith("6") else 8)
        # 10 columns like Linux; the inode column holds the owner PID (FreeBSD has no /proc/<pid>/fd)
        return "  sl  local_address rem_address   st\n" + "".join(
            "%4d: %s:%04X %s:0000 0A 00000000:00000000 00:00000000 00000000 0 0 %d\n" % (i, zero, port, zero, pid)
            for i, (port, pid) in enumerate(ports))
    if name == "uptime":
        return "%.2f 0.00\n" % (time.time() - _boot())
    if name == "loadavg":
        load = _sc().get("vm.loadavg", "{ 0 0 0 }").strip("{} ").split()
        run = sum(1 for p in _procs().values() if p["state"] == "R")
        return "%s %d/%d %d\n" % (" ".join(load[:3]), run, len(_procs()), _num("kern.lastpid"))
    if name == "meminfo":
        kb = _num("vm.stats.vm.v_page_size") // 1024
        free = _num("vm.stats.vm.v_free_count") * kb
        idle = (_num("vm.stats.vm.v_inactive_count") + _num("vm.stats.vm.v_laundry_count")) * kb
        st, sf = _cached("swap", 10.0, _swap)
        rows = (("MemTotal", _num("hw.physmem") // 1024), ("MemFree", free), ("MemAvailable", free + idle),
                ("Buffers", 0), ("Cached", idle), ("SwapTotal", st), ("SwapFree", sf))
        return "".join("%s: %d kB\n" % r for r in rows)
    if name == "stat":
        t = [int(x) for x in _sc().get("kern.cp_time", "0 0 0 0 0").split()]
        return "cpu  %d %d %d %d 0 %d 0 0\nbtime %d\n" % (t[0], t[1], t[2], t[4], t[3], _boot())
    if name == "cpuinfo":
        mhz = _cached("mhz", 60.0, _mhz)
        return "".join("processor\t: %d\nmodel name\t: %s\ncpu MHz\t: %d\n\n" % (i, _sc().get("hw.model", "?"), mhz)
                       for i in range(_num("hw.ncpu") or 1))
    return "freebsd-%d\n" % _boot()   # boot_id


def _content(path):
    """Virtual file content (str), None if not a handled /proc path."""
    if not path.startswith("/proc/"):
        return None
    rel = path[6:]
    if rel in _FILES:
        return _render(rel)
    head, _, leaf = rel.partition("/")
    if head == "self":
        head = str(os.getpid())
    if not head.isdigit() or leaf not in ("stat", "statm", "status", "cmdline", "comm"):
        return None
    pid = int(head)
    p = _procs().get(pid)
    if p is None:
        raise FileNotFoundError(2, "no such process", path)
    if leaf == "cmdline":
        return "\0".join(p["cmd"].split(" ")) + "\0"
    if leaf == "comm":
        return p["comm"] + "\n"
    if leaf == "statm":
        page = os.sysconf("SC_PAGE_SIZE")
        return "%d %d 0 0 0 0 0\n" % (p["vsz"] * 1024 // page, p["rss"] * 1024 // page)
    if leaf == "status":
        return ("Name:\t%s\nState:\t%s\nPid:\t%d\nPPid:\t%d\nUid:\t%d\t%d\t%d\t%d\nVmSize:\t%d kB\n"
                "VmHWM:\t%d kB\nVmRSS:\t%d kB\nVmSwap:\t0 kB\nThreads:\t%d\n") % (
                    p["comm"], p["state"], pid, p["ppid"], p["uid"], p["uid"], p["uid"], p["uid"],
                    p["vsz"], p["rss"], p["rss"], p["nlwp"])
    f = ["0"] * 50             # f[0] = 3rd field of /proc/<pid>/stat
    f[0], f[1] = p["state"], str(p["ppid"])
    f[11], f[17], f[19] = str(p["ticks"]), str(p["nlwp"]), str(p["start"])
    f[20], f[21] = str(p["vsz"] * 1024), str(p["rss"] * 1024 // os.sysconf("SC_PAGE_SIZE"))
    return "%d (%s) %s\n" % (pid, p["comm"], " ".join(f))


def _fspath(path):
    if isinstance(path, int):
        return ""
    try:
        s = os.fspath(path)
    except TypeError:
        return ""
    return s if isinstance(s, str) else ""


def open_(file, mode="r", *a, **kw):
    s = _fspath(file)
    if s.startswith("/proc/") and not set(mode) & set("wax+"):
        file = _real_exe(s) or file
        text = _content(s)
        if text is not None:
            return io.BytesIO(text.encode("utf-8")) if "b" in mode else io.StringIO(text)
    return _open(file, mode, *a, **kw)


def listdir_(path="."):
    if _fspath(path).rstrip("/") == "/proc":
        with _lock:
            _cache.pop("ps", None)   # process list is always fresh; later per-PID reads reuse this result
        return [str(pid) for pid in _procs()] + ["uptime", "loadavg", "meminfo", "stat", "cpuinfo"]
    return _listdir(path)


def stat_(path, *a, **kw):
    s = _fspath(path)
    if s.startswith("/proc/"):
        real = _real_exe(s)
        if real:
            return _stat(real, *a, **kw)
        rel = s[6:].rstrip("/")
        if rel.isdigit():
            p = _procs().get(int(rel))
            if p is None:
                raise FileNotFoundError(2, "no such process", s)
            return os.stat_result((stat.S_IFDIR | 0o555, 0, 0, 1, p["uid"], 0, 0, 0, 0, 0))
        if _content(s) is not None:
            return os.stat_result((stat.S_IFREG | 0o444, 0, 0, 1, 0, 0, 0, 0, 0, 0))
    return _stat(path, *a, **kw)


def install():
    io.open = builtins.open = open_
    os.listdir, os.stat, os.readlink = listdir_, stat_, readlink_
