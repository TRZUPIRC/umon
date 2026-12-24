"""UMON v2.4.5 Blackbox Flight Recorder.

Fixed-size mmap-based binary ring at /dev/shm/umon/ring.bin (O(1) per sample, zero JSON allocation per cycle).
Survives SIGKILL/OOM of the collector because MAP_SHARED mmap pages stay in the kernel page cache; does not survive a
host reboot (tmpfs) -> for that there are blackbox-<epoch>.json dumps on disk (anomaly / unclean restart).

File layout (little-endian):
  header (64 B)  : magic "UMBB" | fmt_ver H | nslots H | slot_size I | created_ts d | crc32(static) I
                   | write_seq Q (offset 24, hint only) | state B (offset 32: 0=running, 1=stopped cleanly)
  slot (176 B)   : seq Q | crc32(body) I | body_len I | body(160 B)
  body           : ts d | load1 f | mem_pct f | ewma_load f | ewma_mem f | psi_cpu f | psi_mem f | psi_io f
                   | flags H | ntop B | pad x | 5 x (pid I | rss_mb f | comm 16s)
A slot is valid if seq != 0 and crc32(body) matches. Writer: seq=0 (invalidate) -> write body -> write (seq,crc,len).
Recovery does not trust the header hint; it scans all slots and orders them by seq.
"""
import errno
import fcntl
import json
import logging
import mmap
import os
import stat
import struct
import time
import zlib
from collections import deque

from . import chain as chainmod

log = logging.getLogger("umon.blackbox")

MAGIC = b"UMBB"
FMT_VER = 1
TOP_N = 5
_STATIC = struct.Struct("<4sHHId")          # magic, ver, nslots, slot_size, created_ts
_HDR_CRC = struct.Struct("<I")
_HDR_SEQ = struct.Struct("<Q")
_HDR_STATE = struct.Struct("<B")
_SLOT_HDR = struct.Struct("<QII")
_BODY = struct.Struct("<d7fHBx")
_TOP = struct.Struct("<If16s")
HEADER_SIZE = 64
BODY_SIZE = _BODY.size + TOP_N * _TOP.size  # 40 + 120 = 160
SLOT_SIZE = _SLOT_HDR.size + BODY_SIZE      # 176
OFF_CRC, OFF_SEQ, OFF_STATE = _STATIC.size, 24, 32
FLAG_ANOMALY, FLAG_PSI_EVENT = 1, 2
KEEP_DUMPS = 20
FREEZE_DEBOUNCE_S = 60.0
WARMUP_SAMPLES = 10
DEFAULT_SHM_DIR = "/dev/shm/umon"


def read_psi():
    """Read the avg10 of the 'some' line in /proc/pressure/{cpu,memory,io} (kernel 4.20+). Never raises; a missing source = absent key."""
    out = {}
    for res in ("cpu", "memory", "io"):
        try:
            fd = os.open("/proc/pressure/" + res, os.O_RDONLY | os.O_CLOEXEC)
        except OSError:
            continue                                  # PSI missing/refused: normal in old containers
        try:
            raw = os.read(fd, 512).decode("ascii", "replace")
        except OSError as exc:
            log.debug("reading PSI %s failed: %s", res, exc)
            continue
        finally:
            os.close(fd)
        for line in raw.splitlines():
            if line.startswith("some "):
                kv = dict(part.split("=", 1) for part in line.split()[1:] if "=" in part)
                try:
                    out[res] = float(kv.get("avg10", 0.0))
                except ValueError:
                    pass
                break
    return out


def _encode_comm(comm):
    return str(comm or "?").encode("utf-8", "replace")[:16]


def _decode_slot_body(body):
    vals = _BODY.unpack_from(body, 0)
    ts, load1, mem, ewl, ewm, pcpu, pmem, pio, flags, ntop = vals
    psi = {}
    for key, v in (("cpu", pcpu), ("memory", pmem), ("io", pio)):
        if v >= 0.0:
            psi[key] = round(v, 2)
    top = []
    for i in range(min(ntop, TOP_N)):
        pid, rss, comm = _TOP.unpack_from(body, _BODY.size + i * _TOP.size)
        top.append({"pid": pid, "comm": comm.split(b"\0", 1)[0].decode("utf-8", "replace"), "rss_mb": round(rss, 1)})
    return {"ts": round(ts, 2), "load1": round(load1, 2), "mem_pct": round(mem, 1), "ewma_load": round(ewl, 2),
            "ewma_mem": round(ewm, 1), "psi": psi, "top": top,
            "anomaly": bool(flags & FLAG_ANOMALY), "psi_event": bool(flags & FLAG_PSI_EVENT)}


def secure_dir_fd(path, uid=None):
    """Open (or create) directory `path` owned by `uid` with mode 0700 without following symlinks; return the directory fd.
    Refuses (OSError) if it exists but belongs to someone else, is not a directory, or is accessible to group/other."""
    uid = os.geteuid() if uid is None else uid
    try:
        os.mkdir(path, 0o700)
    except OSError as exc:
        if exc.errno != errno.EEXIST:
            raise
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != uid:
            raise OSError(errno.EPERM, "directory %s is not owned by uid %d" % (path, uid))
        if st.st_mode & 0o077:
            raise OSError(errno.EPERM, "directory %s mode %o is too loose" % (path, st.st_mode & 0o777))
    except BaseException:
        os.close(fd)
        raise
    return fd


class ListRing:
    """Fallback in process RAM if /dev/shm cannot be used (does not survive SIGKILL)."""
    persistent = False

    def __init__(self, nslots):
        self._d = deque(maxlen=nslots)

    def push(self, ts, load1, mem, ewl, ewm, psi, top, flags):
        self._d.append({"ts": round(ts, 2), "load1": round(load1, 2), "mem_pct": round(mem, 1),
                        "ewma_load": round(ewl, 2), "ewma_mem": round(ewm, 1), "psi": dict(psi),
                        "top": [dict(t) for t in top[:TOP_N]],
                        "anomaly": bool(flags & FLAG_ANOMALY), "psi_event": bool(flags & FLAG_PSI_EVENT)})

    def frames(self):
        return list(self._d)

    def close(self, clean):
        self._d.clear()


class MmapRing:
    persistent = True

    def __init__(self, shm_dir=DEFAULT_SHM_DIR, nslots=60):
        self.shm_dir, self.nslots = shm_dir, nslots
        self.size = HEADER_SIZE + nslots * SLOT_SIZE
        self._fd = -1
        self._mm = None
        self._seq = 0
        self.recovered = None         # (frames, clean) from the previous process, or None

    # ---- opening ----------------------------------------------------------------------------------------------
    def open(self):
        dfd = secure_dir_fd(self.shm_dir)
        try:
            fd, existed = self._open_file(dfd)
        finally:
            os.close(dfd)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)      # single writer; released automatically when the fd is closed/the process dies
            except OSError as exc:
                raise OSError(exc.errno, "ring in use by another collector (flock)")
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
                raise OSError(errno.EPERM, "ring.bin is not a regular file of ours with mode 0600")
            if existed and st.st_size == self.size:
                mm = mmap.mmap(fd, self.size, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE)
                self.recovered = self._scan(mm)
            else:
                os.ftruncate(fd, 0)
                os.ftruncate(fd, self.size)
                mm = mmap.mmap(fd, self.size, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE)
            self._mm, self._fd = mm, fd
            self._init_header()
        except BaseException:
            os.close(fd)
            raise
        return self.recovered

    def _open_file(self, dfd):
        flags = os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC
        try:
            return os.open("ring.bin", flags, dir_fd=dfd), True
        except FileNotFoundError:
            pass
        return os.open("ring.bin", flags | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=dfd), False

    def _init_header(self):
        mm = self._mm
        mm[:HEADER_SIZE] = b"\0" * HEADER_SIZE
        mm[HEADER_SIZE:] = b"\0" * (self.size - HEADER_SIZE)
        static = _STATIC.pack(MAGIC, FMT_VER, self.nslots, SLOT_SIZE, time.time())
        mm[0:_STATIC.size] = static
        _HDR_CRC.pack_into(mm, OFF_CRC, zlib.crc32(static) & 0xFFFFFFFF)
        _HDR_SEQ.pack_into(mm, OFF_SEQ, 0)
        _HDR_STATE.pack_into(mm, OFF_STATE, 0)
        self._seq = 0

    def _scan(self, mm):
        """Validate the header, then read all valid slots. Returns (frames, clean) or None if the header is invalid."""
        try:
            magic, ver, nslots, slot_size, _created = _STATIC.unpack_from(mm, 0)
            (crc,) = _HDR_CRC.unpack_from(mm, OFF_CRC)
            if magic != MAGIC or ver != FMT_VER or nslots != self.nslots or slot_size != SLOT_SIZE:
                return None
            if crc != (zlib.crc32(bytes(mm[0:_STATIC.size])) & 0xFFFFFFFF):
                return None
            (state,) = _HDR_STATE.unpack_from(mm, OFF_STATE)
        except struct.error:
            return None
        return self._read_slots(mm), state == 1

    @staticmethod
    def _slot_off(i):
        return HEADER_SIZE + i * SLOT_SIZE

    def _read_slots(self, mm):
        found = []
        for i in range(self.nslots):
            off = self._slot_off(i)
            seq, crc, blen = _SLOT_HDR.unpack_from(mm, off)
            if seq == 0 or blen != BODY_SIZE:
                continue
            body = bytes(mm[off + _SLOT_HDR.size: off + _SLOT_HDR.size + BODY_SIZE])
            if (zlib.crc32(body) & 0xFFFFFFFF) != crc:
                continue                                    # slot torn by death in the middle of a write
            found.append((seq, body))
        found.sort(key=lambda t: t[0])
        return [_decode_slot_body(b) for _s, b in found]

    # ---- write / read -----------------------------------------------------------------------------------------
    def push(self, ts, load1, mem, ewl, ewm, psi, top, flags):
        mm = self._mm
        self._seq += 1
        seq = self._seq
        off = self._slot_off((seq - 1) % self.nslots)
        body_off = off + _SLOT_HDR.size
        _SLOT_HDR.pack_into(mm, off, 0, 0, 0)                # invalidate the old slot first
        n = min(len(top), TOP_N)
        _BODY.pack_into(mm, body_off, ts, load1, mem, ewl, ewm, psi.get("cpu", -1.0), psi.get("memory", -1.0),
                        psi.get("io", -1.0), flags & 0xFFFF, n)
        for i in range(TOP_N):
            if i < n:
                t = top[i]
                _TOP.pack_into(mm, body_off + _BODY.size + i * _TOP.size, int(t.get("pid") or 0) & 0xFFFFFFFF,
                               float(t.get("rss_mb") or 0.0), _encode_comm(t.get("comm")))
            else:
                _TOP.pack_into(mm, body_off + _BODY.size + i * _TOP.size, 0, 0.0, b"")
        crc = zlib.crc32(mm[body_off: body_off + BODY_SIZE]) & 0xFFFFFFFF
        _SLOT_HDR.pack_into(mm, off, seq, crc, BODY_SIZE)    # final commit
        _HDR_SEQ.pack_into(mm, OFF_SEQ, seq)

    def frames(self):
        return self._read_slots(self._mm)

    def close(self, clean):
        mm, fd = self._mm, self._fd
        self._mm, self._fd = None, -1
        if mm is not None:
            if clean:
                _HDR_STATE.pack_into(mm, OFF_STATE, 1)
            try:
                mm.flush()
            except (OSError, ValueError) as exc:
                log.warning("ring flush failed: %s", exc)
            mm.close()
        if fd >= 0:
            os.close(fd)


class FlightRecorder:
    def __init__(self, maxlen=60, alpha=0.15, shm_dir=None, chain_dir=None):
        self.maxlen, self.alpha = maxlen, alpha
        self.chain_dir = chain_dir          # secret/ for the HMAC chain (chain.py); None = unchained dumps
        self.shm_dir = shm_dir or os.environ.get("UMON_SHM_DIR") or DEFAULT_SHM_DIR
        self.ewma_load = None
        self.ewma_mem_pct = None
        self.samples = 0
        self._last_dump = 0.0
        self._store = ListRing(maxlen)
        self.backend = "memory"

    def start(self):
        """Open the mmap ring. Returns (frames, clean) from the previous process if present with a valid header, otherwise None."""
        ring = MmapRing(self.shm_dir, self.maxlen)
        try:
            rec = ring.open()
        except OSError as exc:
            log.warning("mmap ring %s cannot be used (%s); using a RAM ring (does not survive SIGKILL)", self.shm_dir, exc)
            return None
        self._store, self.backend = ring, "mmap"
        return rec

    def record(self, load1, mem_used_pct, top_procs=None, psi=None, psi_event=False):
        """Record one sample. Returns (anomaly: bool, reason: str). The EWMA baseline is compared BEFORE this sample
        is included, and anomalous samples only shift the baseline with a small weight so a long spike does not
        become the 'new normal'."""
        now = time.time()
        psi = read_psi() if psi is None else psi
        load1, mem = float(load1), float(mem_used_pct)
        base_l, base_m = self.ewma_load, self.ewma_mem_pct
        reasons = []
        if base_l is not None and self.samples >= WARMUP_SAMPLES:
            if load1 > max(1.5, base_l * 2.2):
                reasons.append("load spike %.2f vs baseline %.2f" % (load1, base_l))
            if mem > 92.0 and mem > base_m + 12.0:
                reasons.append("RAM spike %.1f%% vs baseline %.1f%%" % (mem, base_m))
        if psi.get("memory", 0.0) >= 25.0 or psi.get("io", 0.0) >= 40.0:
            reasons.append("PSI stall mem=%s io=%s" % (psi.get("memory", 0), psi.get("io", 0)))
        anomaly = bool(reasons)
        if base_l is None:
            self.ewma_load, self.ewma_mem_pct = load1, mem
        else:
            a = self.alpha * (0.25 if anomaly else 1.0)
            self.ewma_load = a * load1 + (1.0 - a) * base_l
            self.ewma_mem_pct = a * mem + (1.0 - a) * base_m
        self.samples += 1
        flags = (FLAG_ANOMALY if anomaly else 0) | (FLAG_PSI_EVENT if psi_event else 0)
        used_l = base_l if base_l is not None else load1
        used_m = base_m if base_m is not None else mem
        try:
            self._store.push(now, load1, mem, used_l, used_m, psi, list(top_procs or []), flags)
        except (OSError, ValueError, struct.error) as exc:
            log.error("writing ring %s failed (%s); switching to a RAM ring", self.backend, exc)
            old, self._store, self.backend = self._store, ListRing(self.maxlen), "memory"
            try:
                old.close(False)
            except (OSError, ValueError) as exc2:
                log.warning("closing the old ring failed: %s", exc2)
            self._store.push(now, load1, mem, used_l, used_m, psi, list(top_procs or []), flags)
        return anomaly, "; ".join(reasons)

    def frames(self):
        return self._store.frames()

    def close(self, clean=True):
        self._store.close(clean)

    # ---- freezing to disk -------------------------------------------------------------------------------------
    def freeze(self, data_dir, trigger="ANOMALY", force=False, owner_uid=None, frames=None):
        """Write a blackbox-<epoch>.json dump atomically (O_EXCL|O_NOFOLLOW, 0600, fsync, rename). Returns the path
        or None if held back by debounce. `force=True` skips the debounce (unclean restart)."""
        now = time.time()
        if not force and now - self._last_dump < FREEZE_DEBOUNCE_S:
            return None
        self._last_dump = now
        frames = self.frames() if frames is None else frames
        payload = {
            "schema": 2,
            "trigger": trigger,
            "frozen_at": time.strftime("%Y-%m-%d %H:%M:%S %Z", time.localtime(now)),
            "frozen_epoch": int(now),
            "backend": self.backend,
            "baseline": {"load1": round(self.ewma_load or 0.0, 2), "mem_pct": round(self.ewma_mem_pct or 0.0, 1)},
            "frames": frames,
        }
        commit = None
        if self.chain_dir:
            try:
                link, commit = chainmod.seal(self.chain_dir, data_dir, payload)
                payload["chain"] = link
            except (OSError, ValueError, TypeError) as exc:      # the evidence is still saved; verification will flag it
                log.error("HMAC chaining of the dump failed (%s): dump written WITHOUT a signature", exc)
                payload["chain_error"] = "%s: %s" % (exc.__class__.__name__, getattr(exc, "strerror", None) or exc)
        data = json.dumps(payload, indent=1).encode("utf-8")
        path = _atomic_dump(data_dir, int(now), data, owner_uid)
        if commit is not None:
            try:
                commit()
            except OSError as exc:
                log.error("writing chain.head failed (%s); the chain tip is recomputed from the dumps", exc)
        return path


def _atomic_dump(data_dir, epoch, data, owner_uid):
    os.makedirs(data_dir, mode=0o750, exist_ok=True)
    dfd = os.open(data_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        newest = max((int(n[9:-5]) for n in os.listdir(dfd) if n.startswith("blackbox-") and n.endswith(".json") and n[9:-5].isdigit()),
                     default=0)
        if newest >= epoch:                                  # a new name is always > all existing ones, so rotation does not
            epoch = newest + 1                               # delete the NEWEST dump (the epoch of a freshly deleted old one being reused)
        while True:                                          # name collision within the same second -> shift the epoch
            name = "blackbox-%d.json" % epoch
            try:
                os.stat(name, dir_fd=dfd, follow_symlinks=False)
                epoch += 1
            except FileNotFoundError:
                break
        tmp = ".blackbox-%d-%d.tmp" % (epoch, os.getpid())
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dfd)
        try:
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]
            if owner_uid is not None and os.geteuid() == 0:
                os.fchown(fd, owner_uid, -1)
            os.fsync(fd)
        except BaseException:
            os.close(fd)
            try:
                os.unlink(tmp, dir_fd=dfd)
            except OSError as exc:
                log.warning("deleting %s failed: %s", tmp, exc)
            raise
        os.close(fd)
        os.rename(tmp, name, src_dir_fd=dfd, dst_dir_fd=dfd)
        os.fsync(dfd)
        _rotate(dfd)
        return os.path.join(data_dir, name)
    finally:
        os.close(dfd)


def _rotate(dfd):
    names = []
    for n in os.listdir(dfd):
        if n.startswith("blackbox-") and n.endswith(".json") and n[9:-5].isdigit():
            names.append((int(n[9:-5]), n))
    names.sort()
    for _e, n in names[:-KEEP_DUMPS]:
        try:
            os.unlink(n, dir_fd=dfd)
        except OSError as exc:
            log.warning("rotation: deleting %s failed: %s", n, exc)
