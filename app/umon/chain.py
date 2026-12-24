"""UMON v2.4.5 HMAC-SHA256 chain across blackbox-<epoch>.json dumps (Stage D).

Goal: incident evidence in data/ (owned by run_user, so an attacker with run_user rights can modify it) cannot be
changed, inserted into, or deleted without being noticed. The key exists ONLY in secret/ (0700, owned by the writer, never
written to data/ or config/).

Each dump carries a `chain` block:
  {"v":1, "kid":<key id>, "seq":N, "prev":<mac of dump seq N-1 | 64x'0'>, "mac":HMAC(key, tag|seq|prev|payload)}
`payload` = the whole dump without the `chain` key, canonicalized (sort_keys, no spaces, ASCII).

secret/chain.head = {seq, mac} of the last valid dump (protected by its own HMAC). It closes the gap the chain alone
cannot: deletion of the NEWEST dump (tail) -- the chain looks intact, but the head is further ahead.

Detected (verification with the key): content changed, dumps deleted in the middle/tail, dumps inserted/duplicated,
unsigned dumps after the chain began, key lost/replaced, forged head.
NOT detected: an attacker who can read secret/ (root); deletion of the OLDEST dump (the 20-file rotation does delete
them, so that is legitimate); and while the collector is not running at all, no new dump can be proven missing.
Without the key (non-root CLI) only structural checks (seq/prev order) are possible -> status NOKEY.
"""
import errno

# CPython built-in SHA-256 + a small RFC 2104 HMAC: hashlib/hmac would load OpenSSL (+3 MB RSS) into the
# daemon, which signs a dump whenever the blackbox writes one. Output is identical to hashlib/hmac.
try:
    from _sha2 import sha256 as _sha256             # Python 3.12+
except ImportError:
    try:
        from _sha256 import sha256 as _sha256
    except ImportError:                             # pragma: no cover
        from hashlib import sha256 as _sha256
from _operator import _compare_digest


class hashlib:
    sha256 = staticmethod(_sha256)


class hmac:
    compare_digest = staticmethod(_compare_digest)

    @staticmethod
    def new(key, msg, digestmod=_sha256):           # SHA-256 only (64-byte block)
        if len(key) > 64:
            key = _sha256(key).digest()
        key = key.ljust(64, b"\0")
        inner = _sha256(bytes(b ^ 0x36 for b in key) + msg).digest()
        return _sha256(bytes(b ^ 0x5c for b in key) + inner)
import json
import logging
import os
import stat

log = logging.getLogger("umon.chain")

ZERO = "0" * 64
TAG_DUMP = b"umon-bb-chain-v1\0"
TAG_HEAD = b"umon-bb-head-v1\0"
TAG_KID = b"umon-kid-v1"
KEY_NAME, HEAD_NAME = "chain.key", "chain.head"
KEY_LEN = 32
MAX_DUMP_BYTES = 1 << 20
NAME_EPOCH_SLACK = 120
_DIRFLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_HEX = frozenset("0123456789abcdef")


def secret_dir_for(data_dir):
    """secret/ is a sibling of data/ (override: UMON_SECRET_DIR)."""
    return os.environ.get("UMON_SECRET_DIR") or os.path.join(os.path.dirname(os.path.abspath(data_dir)), "secret")


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def key_id(key):
    return hmac.new(key, TAG_KID, hashlib.sha256).hexdigest()[:12]


def dump_mac(key, seq, prev, payload):
    msg = TAG_DUMP + ("%d\n%s\n" % (seq, prev)).encode("ascii") + canonical(payload)
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


def _head_mac(key, body):
    return hmac.new(key, TAG_HEAD + canonical(body), hashlib.sha256).hexdigest()


def _is_hex64(s):
    return isinstance(s, str) and len(s) == 64 and set(s) <= _HEX


def valid_link(ch):
    return (isinstance(ch, dict) and ch.get("v") == 1 and isinstance(ch.get("seq"), int) and not isinstance(ch.get("seq"), bool)
            and ch["seq"] >= 1 and _is_hex64(ch.get("prev")) and _is_hex64(ch.get("mac")) and isinstance(ch.get("kid"), str))


def _is_dump_name(n):
    return n.startswith("blackbox-") and n.endswith(".json") and n[9:-5].isdigit()


# ---- secret directory & key ------------------------------------------------------------------------------------
def _open_secret(path, create):
    if create:
        from .blackbox import secure_dir_fd         # lazy import: blackbox imports this module
        return secure_dir_fd(path)
    fd = os.open(path, _DIRFLAGS)                    # verification never creates a directory
    try:
        st = os.fstat(fd)
        if st.st_uid != os.geteuid() or st.st_mode & 0o077:
            raise OSError(errno.EPERM, "secret/ is not ours or its mode is too loose")
    except BaseException:
        os.close(fd)
        raise
    return fd


def _fsync_dir(dfd):
    try:
        os.fsync(dfd)
    except OSError as exc:
        log.warning("fsync of secret/ failed: %s", exc)


def _load_key(dfd, create):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        fd = os.open(KEY_NAME, flags, dir_fd=dfd)
    except FileNotFoundError:
        if not create:
            raise
        key = os.urandom(KEY_LEN)
        fd = os.open(KEY_NAME, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dfd)
        try:
            view = memoryview(key)
            while view:
                view = view[os.write(fd, view):]
            os.fsync(fd)
        finally:
            os.close(fd)
        _fsync_dir(dfd)
        log.warning("new blackbox chain key created (%s)", KEY_NAME)
        return key
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077 or st.st_size != KEY_LEN:
            raise OSError(errno.EPERM, "%s is not a regular file of ours, 0600, %d bytes" % (KEY_NAME, KEY_LEN))
        key = os.read(fd, KEY_LEN + 1)
    finally:
        os.close(fd)
    if len(key) != KEY_LEN:
        raise OSError(errno.EIO, "%s is corrupt" % KEY_NAME)
    return key


def load_key_readonly(secret_dir):
    """(key|None, reason). reason: ok | denied (needs rights) | missing | bad:<text>."""
    try:
        dfd = _open_secret(secret_dir, create=False)
    except FileNotFoundError:
        return None, "missing"
    except PermissionError:
        return None, "denied"
    except OSError as exc:
        return None, "bad:%s" % exc.strerror
    try:
        return _load_key(dfd, create=False), "ok"
    except FileNotFoundError:
        return None, "missing"
    except PermissionError:
        return None, "denied"
    except OSError as exc:
        return None, "bad:%s" % (exc.strerror or exc)
    finally:
        os.close(dfd)


# ---- head ------------------------------------------------------------------------------------------------------
def _read_head(dfd, key):
    """('ok', {kid,seq,mac}) | ('missing', None) | ('bad', None)."""
    try:
        fd = os.open(HEAD_NAME, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dfd)
    except FileNotFoundError:
        return "missing", None
    except OSError:
        return "bad", None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > 4096:
            return "bad", None
        raw = os.read(fd, 4097)
    finally:
        os.close(fd)
    try:
        doc = json.loads(raw.decode("utf-8"))
        body = {"v": doc["v"], "kid": doc["kid"], "seq": doc["seq"], "mac": doc["mac"]}
        ok = (body["v"] == 1 and isinstance(body["seq"], int) and _is_hex64(body["mac"]) and isinstance(body["kid"], str)
              and isinstance(doc.get("hmac"), str) and hmac.compare_digest(doc["hmac"], _head_mac(key, body)))
    except (ValueError, KeyError, TypeError, UnicodeDecodeError):
        return "bad", None
    return ("ok", body) if ok else ("bad", None)


def _write_head(dfd, key, kid, seq, mac):
    body = {"v": 1, "kid": kid, "seq": seq, "mac": mac}
    doc = dict(body, hmac=_head_mac(key, body))
    tmp = ".%s.tmp" % HEAD_NAME
    try:
        os.unlink(tmp, dir_fd=dfd)                   # left over from a previous crash
    except FileNotFoundError:
        pass
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dfd)
    try:
        view = memoryview(json.dumps(doc).encode("ascii"))
        while view:
            view = view[os.write(fd, view):]
        os.fsync(fd)
    finally:
        os.close(fd)
    os.rename(tmp, HEAD_NAME, src_dir_fd=dfd, dst_dir_fd=dfd)
    _fsync_dir(dfd)


# ---- reading dumps (safe for root) -----------------------------------------------------------------------------
def read_dumps(data_dir):
    """List of {name, epoch, doc, err} ordered by name epoch. Does not follow symlinks, regular files only, <=1 MiB
    (data/ is owned by run_user; trust nothing there). FileNotFoundError on data_dir -> []."""
    try:
        dfd = os.open(data_dir, _DIRFLAGS)
    except FileNotFoundError:
        return []
    out = []
    try:
        for n in sorted((n for n in os.listdir(dfd) if _is_dump_name(n)), key=lambda x: int(x[9:-5])):
            ent = {"name": n, "epoch": int(n[9:-5]), "doc": None, "err": None}
            try:
                fd = os.open(n, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dfd)
            except OSError as exc:
                ent["err"] = "cannot be opened (%s)" % (exc.strerror or exc.__class__.__name__)
                out.append(ent)
                continue
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    ent["err"] = "not a regular file"
                elif st.st_size > MAX_DUMP_BYTES:
                    ent["err"] = "too large (%d B)" % st.st_size
                else:
                    raw = os.read(fd, MAX_DUMP_BYTES + 1)
                    try:
                        doc = json.loads(raw.decode("utf-8"))
                        if isinstance(doc, dict):
                            ent["doc"] = doc
                        else:
                            ent["err"] = "not a JSON object"
                    except (ValueError, UnicodeDecodeError):
                        ent["err"] = "corrupt JSON"
            finally:
                os.close(fd)
            out.append(ent)
    finally:
        os.close(dfd)
    return out


def _payload(doc):
    return {k: v for k, v in doc.items() if k != "chain"}


# ---- signing (collector) ---------------------------------------------------------------------------------------
def _tip(dfd, key, kid, data_dir):
    """(seq, mac) of the chain tip: whichever is further ahead, the valid head or the newest valid dump (closes the crash window
    between the dump rename and the head write)."""
    best = (0, ZERO)
    state, head = _read_head(dfd, key)
    if state == "ok" and head["kid"] == kid:
        best = (head["seq"], head["mac"])
    elif state == "bad":
        log.error("chain.head corrupt/forged; chain tip computed from the dumps")
    try:
        for ent in read_dumps(data_dir):
            ch = (ent["doc"] or {}).get("chain")
            if not valid_link(ch) or ch["kid"] != kid or ch["seq"] <= best[0]:
                continue
            if hmac.compare_digest(ch["mac"], dump_mac(key, ch["seq"], ch["prev"], _payload(ent["doc"]))):
                best = (ch["seq"], ch["mac"])
    except OSError as exc:
        log.warning("scanning dumps for the chain tip failed: %s", exc)
    return best


def seal(secret_dir, data_dir, payload):
    """Compute the `chain` block for `payload` (which has no `chain` yet). Returns (link, commit). Call commit()
    AFTER the dump has been written; the head only advances for dumps that really exist. OSError if the key/directory is faulty."""
    dfd = _open_secret(secret_dir, create=True)
    try:
        key = _load_key(dfd, create=True)
        kid = key_id(key)
        seq, prev = _tip(dfd, key, kid, data_dir)
        seq += 1
        link = {"v": 1, "kid": kid, "seq": seq, "prev": prev, "mac": dump_mac(key, seq, prev, payload)}
    finally:
        os.close(dfd)

    def commit():
        fd = _open_secret(secret_dir, create=True)
        try:
            _write_head(fd, key, kid, seq, link["mac"])
        finally:
            os.close(fd)
    return link, commit


# ---- verification (CLI/doctor/history) -------------------------------------------------------------------------
def verify(data_dir, secret_dir):
    """Check the chain. Returns a dict:
      status : NONE (no dumps yet) | LEGACY (only old unchained dumps) | OK | WARN | FAIL | NOKEY (no key:
               structure intact but HMAC not proven)
      items  : [(level FAIL|WARN|INFO, text)], files/chained/legacy : counts, tip : newest seq seen."""
    rep = {"status": "NONE", "items": [], "files": 0, "chained": 0, "legacy": 0, "tip": None, "keyed": False}
    items = rep["items"]

    def add(level, msg):
        items.append((level, msg))
    try:
        dumps = read_dumps(data_dir)
    except OSError as exc:
        add("WARN", "data/ unreadable: %s" % (exc.strerror or exc.__class__.__name__))
        rep["status"] = "WARN"
        return rep
    rep["files"] = len(dumps)
    key, why = load_key_readonly(secret_dir)
    if not dumps:
        if key is not None:                      # data/ is empty but the head records dumps: all were deleted
            try:
                dfd = _open_secret(secret_dir, create=False)
            except OSError:
                return rep
            try:
                state, head = _read_head(dfd, key)
            finally:
                os.close(dfd)
            if state == "ok" and head["kid"] == key_id(key) and head["seq"] >= 1:
                add("FAIL", "all dumps are gone (head records seq %d)" % head["seq"])
                rep["status"] = "FAIL"
            elif state == "bad":
                add("FAIL", "chain.head corrupt/forged")
                rep["status"] = "FAIL"
        return rep
    kid = key_id(key) if key else None
    rep["keyed"] = key is not None

    chained, legacy = [], []
    for d in dumps:
        if d["err"]:
            add("FAIL", "%s: %s" % (d["name"], d["err"]))
            continue
        ch = d["doc"].get("chain")
        if ch is None:
            legacy.append(d)
        elif not valid_link(ch):
            add("FAIL", "%s: malformed chain block" % d["name"])
        else:
            d["ch"] = ch
            chained.append(d)
    rep["chained"], rep["legacy"] = len(chained), len(legacy)

    if chained and key is None:
        if why == "denied":
            add("INFO", "key unreadable (needs root): only the structure was checked")
        elif why == "missing":
            add("FAIL", "chain key (secret/%s) is missing although chained dumps exist" % KEY_NAME)
        else:
            add("FAIL", "invalid chain key (%s)" % why[4:] if why.startswith("bad:") else "invalid chain key")

    cur, other = [], []
    for d in chained:
        if key is not None and d["ch"]["kid"] != kid:
            other.append(d)
            continue
        if key is not None:
            good = hmac.compare_digest(d["ch"]["mac"], dump_mac(key, d["ch"]["seq"], d["ch"]["prev"], _payload(d["doc"])))
            if not good:
                add("FAIL", "%s: MAC mismatch (content/chain changed)" % d["name"])
            fe = d["doc"].get("frozen_epoch")
            if good and isinstance(fe, int) and abs(fe - d["epoch"]) > NAME_EPOCH_SLACK:
                add("WARN", "%s: file name does not match frozen_epoch (renamed?)" % d["name"])
        cur.append(d)
    if other:
        add("WARN", "%d dumps signed with another key (key replaced): cannot be verified" % len(other))

    cur.sort(key=lambda d: (d["ch"]["seq"], d["epoch"]))
    for a, b in zip(cur, cur[1:]):
        sa, sb = a["ch"]["seq"], b["ch"]["seq"]
        if sb == sa:
            add("FAIL", "duplicate seq %d: %s and %s" % (sa, a["name"], b["name"]))
        elif sb != sa + 1:
            add("FAIL", "chain broken: seq %d -> %d (%d dumps missing/inserted between %s and %s)" % (sa, sb, sb - sa - 1, a["name"], b["name"]))
        elif b["ch"]["prev"] != a["ch"]["mac"]:
            add("FAIL", "%s: prev does not link to %s" % (b["name"], a["name"]))
    if cur:
        first = cur[0]
        if first["ch"]["seq"] == 1 and first["ch"]["prev"] != ZERO:
            add("FAIL", "%s: seq 1 but prev is not zero" % first["name"])
        rep["tip"] = cur[-1]["ch"]["seq"]

    allc = cur + other
    if allc:
        start = min(d["epoch"] for d in allc)
        late = [d for d in legacy if d["epoch"] > start]
        for d in late:
            extra = d["doc"].get("chain_error")
            add("FAIL", "%s: unsigned after the chain began%s" % (d["name"], " (chain_error: %s)" % str(extra)[:80] if extra else ""))
        old = len(legacy) - len(late)
        if old:
            add("INFO", "%d old unsigned dumps (from before the chain)" % old)
    elif legacy:
        add("INFO", "%d old unchained dumps (before v2.4.5)" % len(legacy))

    if key is not None and cur:
        _check_head(secret_dir, key, kid, cur, add)

    levels = [lv for lv, _m in items]
    if "FAIL" in levels:
        rep["status"] = "FAIL"
    elif "WARN" in levels:
        rep["status"] = "WARN"
    elif not chained:
        rep["status"] = "LEGACY"
    elif key is None:
        rep["status"] = "NOKEY"
    else:
        rep["status"] = "OK"
    return rep


def _check_head(secret_dir, key, kid, cur, add):
    try:
        dfd = _open_secret(secret_dir, create=False)
    except OSError as exc:
        add("WARN", "secret/ cannot be opened to check the head: %s" % (exc.strerror or exc))
        return
    try:
        state, head = _read_head(dfd, key)
    finally:
        os.close(dfd)
    if state == "missing":
        add("WARN", "chain.head is missing: deletion of the newest dump cannot be ruled out")
        return
    if state == "bad":
        add("FAIL", "chain.head corrupt/forged")
        return
    if head["kid"] != kid:
        add("WARN", "chain.head uses another key")
        return
    newest = cur[-1]["ch"]
    if newest["seq"] < head["seq"]:
        add("FAIL", "%d newest dumps deleted (head seq %d, newest dump seq %d)" % (head["seq"] - newest["seq"], head["seq"], newest["seq"]))
    elif newest["seq"] == head["seq"]:
        if not hmac.compare_digest(newest["mac"], head["mac"]):
            add("FAIL", "newest dump (seq %d) is not the one recorded in the head (replaced)" % head["seq"])
    elif newest["seq"] == head["seq"] + 1:
        if newest["prev"] != head["mac"]:
            add("FAIL", "newest dump does not link to the head")
    else:
        add("WARN", "head is %d dumps behind (an earlier head write failed?)" % (newest["seq"] - head["seq"]))


def summary(rep):
    """One compact line for `umon bb`, doctor, history."""
    st = rep["status"]
    if st == "NONE":
        return "no dumps yet"
    if st == "LEGACY":
        return "%d old dumps, not chained yet" % rep["legacy"]
    base = "%d chained, tip seq %s" % (rep["chained"], rep["tip"])
    if st == "OK":
        return "INTACT (HMAC verified), %s" % base
    if st == "NOKEY":
        return "structure intact, HMAC not verified yet (needs root); %s" % base
    bad = sum(1 for lv, _m in rep["items"] if lv == "FAIL")
    warn = sum(1 for lv, _m in rep["items"] if lv == "WARN")
    return ("INVALID: %d problems" % bad if st == "FAIL" else "ATTENTION: %d notes" % warn) + "; " + base
