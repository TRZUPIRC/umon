"""Journal queries only when there is an event (not every cycle). Compatible with journalctl from systemd 219."""
import json
import os
import subprocess
import time


def _which(name):
    """Replacement for shutil.which (shutil pulls in bz2/lzma, +1 MB RSS)."""
    for d in (os.environ.get("PATH") or os.defpath).split(os.pathsep):
        p = os.path.join(d or ".", name)
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return True
    return False


def _fmt(t_ms):
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t_ms / 1000.0))


def parse_json_lines(text):
    """`journalctl -o json` output -> [(ts_ms, message)]."""
    out = []
    for line in (text or "").splitlines():
        try:
            d = json.loads(line)
        except ValueError:
            continue
        msg = d.get("MESSAGE")
        if isinstance(msg, list):      # journald stores binary messages as a list of bytes
            try:
                msg = bytes(msg).decode("utf-8", "replace")
            except (TypeError, ValueError):
                continue
        if not isinstance(msg, str):
            continue
        try:
            ts = int(d.get("__REALTIME_TIMESTAMP")) // 1000
        except (TypeError, ValueError):
            ts = None
        out.append((ts, msg[:500]))
    return out


def available():
    return _which("journalctl")


def query(unit, t_ms, window_s=30, timeout=5):
    """-> (ok, [(ts_ms, message)]). ok=False if journalctl is missing/fails (not merely empty)."""
    if not unit or not available():
        return False, []
    cmd = ["journalctl", "-u", unit, "--no-pager", "-q", "-o", "json", "-n", "120",
           "--since", _fmt(t_ms - window_s * 1000), "--until", _fmt(t_ms + window_s * 1000)]
    try:
        r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           timeout=timeout, universal_newlines=True)
    except (OSError, subprocess.SubprocessError):
        return False, []
    if r.returncode != 0:
        return False, []
    return True, parse_json_lines(r.stdout)


class SshTail(object):
    """New sshd lines from journald, same interface as logs.LogTail. First call = start at the end (no history).

    Only `_UID=0` entries with `_COMM` sshd: a normal user's `logger -t sshd` cannot forge logins.
    Uses `--cursor` (inclusive) then drops the cursor entry itself, because `--after-cursor` in old systemd
    skips one entry if the cursor entry does not pass the filter. ok=False if the system journal is unreadable.
    """
    MATCH = ("_UID=0", "_COMM=sshd", "_COMM=sshd-session", "_COMM=sshd-auth")

    def __init__(self, max_lines=2000, timeout=8):
        self.cursor = None
        self.max_lines, self.timeout = max_lines, timeout
        self.ok = None

    def _run(self, args):
        """-> the last entries (dict), at most max_lines, or None on failure. Streamed to keep RAM bounded."""
        import collections
        import threading
        try:
            p = subprocess.Popen(["journalctl", "--no-pager", "-q", "-o", "json"] + args,
                                 stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        except OSError:
            return None
        timer = threading.Timer(self.timeout, p.kill)
        timer.start()
        try:
            with p.stdout:
                tail = collections.deque(p.stdout, self.max_lines)
            rc = p.wait()
        finally:
            timer.cancel()
        if rc != 0:
            return None
        out = []
        for line in tail:
            try:
                out.append(json.loads(line.decode("utf-8", "replace")))
            except ValueError:
                continue
        return out

    def poll(self):
        """-> list of new (ts_ms, syslog-style line)."""
        start = self.cursor
        rows = self._run(["--cursor=" + start] + list(self.MATCH) if start else ["-n", "1", "_UID=0"])
        if rows is None:
            self.ok, self.cursor = False, None      # cursor corrupt/gone: start again from the end
            return []
        if not start:
            self.cursor = rows[-1].get("__CURSOR") if rows else None
            self.ok = self.cursor is not None       # not a single root entry = no permission
            return []
        self.ok = True
        out = []
        for d in rows:
            cur, msg = d.get("__CURSOR"), d.get("MESSAGE")
            if not cur or cur == start:
                continue
            self.cursor = cur
            if isinstance(msg, list):
                try:
                    msg = bytes(msg).decode("utf-8", "replace")
                except (TypeError, ValueError):
                    continue
            if not isinstance(msg, str):
                continue
            try:
                ts = int(d.get("__REALTIME_TIMESTAMP")) // 1000
            except (TypeError, ValueError):
                ts = int(time.time() * 1000)
            pid = str(d.get("_PID") or "0")
            out.append((ts, "%s journal sshd[%s]: %s"
                        % (time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(ts / 1000.0)), pid, msg[:500])))
        return out
