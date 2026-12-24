"""Disk size per `/umon status` row (ZG-3f, v1.29.0).

Unlike CPU/RAM (measured per process), disk is measured PER APP FOLDER: row `app1` = everything in /home/<user>/.app1,
row `my-app` = the whole app folder (data included), etc. Sizes are computed by walking with os.scandir (hardlinks once, symlinks not followed), WITHOUT fork.

Each row's folder is chosen in this order:
  1. config `vps.status.disk_paths` {row_name: [folder, ...]} (row names are case-insensitive; fnmatch patterns allowed) -- always wins.
  2. automatically from the processes making up the row: `--datadir X`, process cwd (/proc/<pid>/cwd, needs root/owner), then /home/<account>/<folder> paths on the command line.
     Hidden folders (.app1) count. Only the first component under /home/<account>/ is used (same as project grouping).
  Rows without a folder (sshd, systemd, kernel) show '-'. Not yet computed shows '?'.

Important rule (ZG-3e lesson: a full disk makes saving fail): the MAIN cache lives in memory; the backup file (`disk.json` in the state folder)
only keeps a restart from starting at zero, a failed write is silently ignored. Sizing runs in a BACKGROUND THREAD that yields (brief sleep every few hundred entries), and never
holds back a Telegram reply: replies use the last known figures (possibly stale), then refresh on their own every `disk_ttl_seconds`.
Standard library only; Python 3.6.
"""
import fnmatch
import os
import re
import threading
import time

from . import util

MIN_DEPTH = 2             # a configured folder needs at least two components (/home/x); "/" or "/home" rejected
_PROJ = re.compile(r"^(/home/[^/\s]+/[^/\s]+)(?:/|$)")
_DATADIR = re.compile(r"--datadir(?:=|\s+)(\S+)")


def _real(path):
    try:
        return os.path.realpath(path)
    except (OSError, ValueError):
        return path


def project_dir(path):
    """Path -> project folder /home/<account>/<folder> (hidden allowed) or None."""
    m = _PROJ.match(path or "")
    return m.group(1) if m else None


def proc_dirs(p, readlink=os.readlink):
    """Project folders used by one process: --datadir, then cwd, then command-line paths. -> list (by priority, no duplicates)."""
    args = p.get("args") or ""
    cands = [m for m in _DATADIR.findall(args)]
    if not p.get("kernel"):
        try:
            cands.append(readlink("/proc/%d/cwd" % p["pid"]))
        except (OSError, KeyError, ValueError):
            pass
    cands += [t.split("=", 1)[-1] for t in args.split()]
    out = []
    for c in cands:
        d = project_dir(c)
        if d and d not in out:
            out.append(d)
    return out


def _clean(paths):
    """Drops folders that are missing / too shallow, and those inside another folder in the list (so nothing is counted twice)."""
    ok = []
    for p in paths:
        if not isinstance(p, str) or not p.startswith("/"):
            continue
        r = _real(p).rstrip("/") or "/"
        if len([x for x in r.split("/") if x]) < MIN_DEPTH or not os.path.isdir(r) or r in ok:
            continue
        ok.append(r)
    return sorted(x for x in ok if not any(x != y and x.startswith(y + "/") for y in ok))


def row_paths(name, procs, st=None, readlink=os.readlink):
    """Row `name` with member processes `procs` -> list of folders (already cleaned)."""
    conf = (st or {}).get("disk_paths") or {}
    low = (name or "").lower()
    for k, v in conf.items():
        if str(k).lower() == low or fnmatch.fnmatchcase(low, str(k).lower()):
            return _clean(v if isinstance(v, list) else [v])
    found = []
    for p in procs:
        for d in proc_dirs(p, readlink):
            if d not in found:
                found.append(d)
    return _clean(found)


def walk_mb(path, pause=0.004, every=400):
    """Folder size in MB (used blocks, like `du`; hardlinks once, symlinks not followed). Pure Python, WITHOUT fork:
    umon-ctl deliberately must not fork (it survives a full process limit). Yields: brief sleep every `every` entries so other services are not starved.
    Unreadable subfolders are skipped (partial figure). Unreadable top folder -> None."""
    try:
        st0 = os.lstat(path)
    except OSError:
        return None
    seen, total, n, stack = set(), 0, 0, [path]
    total += getattr(st0, "st_blocks", 0) * 512 or st0.st_size
    while stack:
        d = stack.pop()
        try:
            it = os.scandir(d)
        except OSError:
            if d == path:
                return None
            continue
        with it:
            for e in it:
                n += 1
                if n % every == 0:
                    time.sleep(pause)
                try:
                    if e.is_symlink():
                        continue
                    st = e.stat(follow_symlinks=False)
                    if e.is_dir(follow_symlinks=False):
                        stack.append(e.path)
                    elif st.st_nlink > 1:
                        key = (st.st_dev, st.st_ino)
                        if key in seen:
                            continue
                        seen.add(key)
                except OSError:
                    continue
                total += getattr(st, "st_blocks", 0) * 512 or st.st_size
    return total / 1048576.0


def children(root):
    """Direct subfolders of `root` (not symlinks) -> list of paths, sorted by name. Files directly in root are excluded."""
    try:
        with os.scandir(root) as it:
            return sorted(e.path for e in it if e.is_dir(follow_symlinks=False))
    except OSError:
        return []


class Sizer(object):
    """Folder size cache: memory first, optional backup file, refresh in a background thread."""

    def __init__(self, cache_path=None, ttl=900, measure=walk_mb):
        self.cache_path, self.ttl, self.measure = cache_path, max(60, int(ttl)), measure
        self.mem = {}                       # path -> [MB, measured at]
        self.lock = threading.Lock()
        self.busy = False
        self._loaded = False

    def _load(self):
        if self._loaded:
            return
        self._loaded = True
        d = util.read_json(self.cache_path, {}) if self.cache_path else {}
        for k, v in (d or {}).items():
            if isinstance(v, list) and len(v) == 2 and isinstance(v[0], (int, float)) and isinstance(v[1], (int, float)):
                self.mem.setdefault(k, [float(v[0]), float(v[1])])

    def _save(self):
        if not self.cache_path:
            return
        try:                                # full disk / permissions: stay silent, memory stays correct (ZG-3e)
            util.atomic_write(self.cache_path, util.dumps_compact(self.mem), sync=False)
        except Exception:                   # noqa: BLE001
            pass

    def _refresh(self, paths):
        for p in paths:
            try:
                mb = self.measure(p)
            except Exception:               # noqa: BLE001 - one bad folder must not stop the others
                mb = None
            if mb is not None:
                with self.lock:
                    self.mem[p] = [mb, time.time()]
        self._save()

    def get(self, paths, wait=False, now=None):
        """-> {path: MB | None}. None = never measured. Empty/stale ones are scheduled (background thread, or inline if wait=True)."""
        now = now or time.time()
        with self.lock:
            self._load()
            stale = [p for p in paths if p not in self.mem or now - self.mem[p][1] >= self.ttl]
            out = dict((p, self.mem[p][0] if p in self.mem else None) for p in paths)
        if stale:
            if wait:
                self._refresh(stale)
                with self.lock:
                    out = dict((p, self.mem[p][0] if p in self.mem else None) for p in paths)
            else:
                with self.lock:
                    go = not self.busy
                    self.busy = self.busy or go
                if go:
                    def run():
                        try:
                            self._refresh(stale)
                        finally:
                            self.busy = False
                    threading.Thread(target=run, name="umon-diskuse", daemon=True).start()
        return out


_SIZERS = {}


def sizer(cache_path, ttl):
    """One Sizer per cache file for the whole process (the memory cache must be shared between requests)."""
    s = _SIZERS.get(cache_path)
    if s is None:
        s = _SIZERS[cache_path] = Sizer(cache_path, ttl)
    s.ttl = max(60, int(ttl))
    return s


def attach(M, S, st, cache_path=None, wait=False, fs_used_mb=None, sz=None):
    """Fills M["blocks"][..]["clusters"][..][..]["dsk"] and block["dsk"] (MB).
    dsk: number = measured; None = row without folder; False = not yet computed.
    Project block = union of unique folders (no double count if two rows share one). OTHERS = rest of used disk (fs_used_mb - projects): OS, logs, etc."""
    st = st or {}
    if st.get("disk", True) is False:
        return M
    sz = sz or sizer(cache_path, st.get("disk_ttl_seconds", 900))
    by_pid = dict((p["pid"], p) for p in (S.get("procs") or []))
    want, per = [], {}
    for b in M["blocks"]:
        for g in b["clusters"]:
            for r in g:
                ps = [by_pid[x] for x in r.get("pids") or () if x in by_pid]
                per[id(r)] = row_paths(r["name"], ps, st) if ps else []
                want += per[id(r)]
    root = st.get("top_root") or "/home"
    ntop = max(0, int(st.get("top_folders", 5)))
    kids = children(root) if ntop else []
    got = sz.get(sorted(set(want) | set(kids)), wait=wait)
    if ntop:
        have = sorted(((os.path.basename(k), got[k]) for k in kids if got.get(k) is not None), key=lambda x: (-x[1], x[0]))
        M["top"] = {"root": root, "n": ntop, "items": have[:ntop], "pending": any(got.get(k) is None for k in kids)}
    from . import statusmodel
    for b in M["blocks"]:
        oth = b["name"] == statusmodel.DEFAULT_OTHERS
        union = []
        for g in b["clusters"]:
            for r in g:
                ds = per.get(id(r)) or []
                if not ds:
                    r["dsk"] = None
                    continue
                vals = [got.get(d) for d in ds]
                r["dsk"] = False if any(v is None for v in vals) else sum(vals)
                for d in ds:
                    if d not in union:
                        union.append(d)
        union = _clean(union)                # drop ones nested across rows
        vals = [got.get(d) for d in union]
        b["dsk"] = None if not union else (False if any(v is None for v in vals) else sum(vals))
        if not oth:
            M["_proj_dsk"] = b["dsk"]
    for b in M["blocks"]:                    # OTHERS = rest of used disk outside project folders
        if b["name"] == statusmodel.DEFAULT_OTHERS and fs_used_mb is not None:
            pj = M.get("_proj_dsk")
            b["dsk"] = False if pj is False else max(0.0, fs_used_mb - (pj or 0.0))
    return M
