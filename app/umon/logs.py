"""Offset-based log reader (survives rotation/truncation) + syslog timestamp parser."""
import calendar
import collections
import glob
import os
import re
import time

from . import util

_MON = dict((m, i + 1) for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()))
_RX_ISO = re.compile(r"^(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d):(\d\d)(?:\.\d+)?(Z|[+-]\d\d:?\d\d)?")
_RX_TRAD = re.compile(r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d\d):(\d\d):(\d\d)\b")
MAX_LINE = 500


def parse_ts(line, now_ms):
    """Leading timestamp of a syslog line (classic or ISO format) -> epoch ms, or None."""
    try:
        m = _RX_ISO.match(line)
        if m:
            y, mo, d, h, mi, s = [int(x) for x in m.groups()[:6]]
            tz = m.group(7)
            if tz is None:
                return int(time.mktime((y, mo, d, h, mi, s, 0, 0, -1)) * 1000)
            off = 0
            if tz != "Z":
                sign = 1 if tz[0] == "+" else -1
                digits = tz[1:].replace(":", "")
                off = sign * (int(digits[:2]) * 3600 + int(digits[2:4]) * 60)
            return int((calendar.timegm((y, mo, d, h, mi, s)) - off) * 1000)
        m = _RX_TRAD.match(line)
        if m and m.group(1) in _MON:
            mon, day, h, mi, s = _MON[m.group(1)], int(m.group(2)), int(m.group(3)), int(m.group(4)), int(m.group(5))
            year = time.localtime(now_ms / 1000.0).tm_year
            t = time.mktime((year, mon, day, h, mi, s, 0, 0, -1)) * 1000
            if t > now_ms + 86400000:          # end-of-December log read in January
                t = time.mktime((year - 1, mon, day, h, mi, s, 0, 0, -1)) * 1000
            return int(t)
    except (ValueError, OverflowError):
        pass
    return None


class LogTail(object):
    """Reads lines new since the last call. First call = start at end of file (no history)."""

    def __init__(self, path, ring_lines=200, max_read=262144, line_filter=None, now_fn=util.now_ms):
        self.path = path
        self.ring = collections.deque(maxlen=ring_lines)   # (ts_ms, teks)
        self.max_read = max_read
        self.line_filter = line_filter
        self.now_fn = now_fn
        self.ino = None
        self.pos = 0
        self.buf = b""
        self.ok = None

    def poll(self):
        """-> list of new (ts_ms, text) lines passing the filter. Sets self.ok."""
        try:
            f = open(self.path, "rb")
        except (IOError, OSError):
            self.ok = False
            return []
        with f:
            st = os.fstat(f.fileno())
            self.ok = True
            if self.ino is None:
                self.ino, self.pos = st.st_ino, st.st_size
                return []
            if st.st_ino != self.ino:           # rotated: read the new file from the start
                self.ino, self.pos, self.buf = st.st_ino, 0, b""
            elif st.st_size < self.pos:         # truncated
                self.pos, self.buf = 0, b""
            if st.st_size <= self.pos:
                return []
            start = self.pos
            if st.st_size - start > self.max_read:   # big burst: take only the tail
                start, self.buf = st.st_size - self.max_read, b""
            f.seek(start)
            data = f.read(st.st_size - start)
        self.pos = start + len(data)
        parts = (self.buf + data).split(b"\n")
        self.buf = parts.pop()
        if len(self.buf) > 65536:
            parts.append(self.buf)
            self.buf = b""
        now = self.now_fn()
        out = []
        for raw in parts:
            line = raw.decode("utf-8", "replace").rstrip("\r")[:MAX_LINE]
            if not line.strip() or (self.line_filter and not self.line_filter(line)):
                continue
            item = (parse_ts(line, now) or now, line)
            self.ring.append(item)
            out.append(item)
        return out


def expand_paths(paths, max_files=5, max_age_s=2 * 86400):
    """File -> itself; directory -> *.log (one or two levels) most recently changed, at most max_files."""
    files = []
    for p in paths or []:
        if os.path.isdir(p):
            cand = glob.glob(os.path.join(p, "*.log")) + glob.glob(os.path.join(p, "*", "*.log"))
            now = time.time()
            fresh = []
            for c in cand:
                try:
                    mt = os.stat(c).st_mtime
                except OSError:
                    continue
                if now - mt <= max_age_s:
                    fresh.append((mt, c))
            files.extend(c for _, c in sorted(fresh, reverse=True)[:max_files])
        else:
            files.append(p)
    return files
