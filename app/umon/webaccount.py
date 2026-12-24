"""umon's own Web UI login account (not the SSH/system password). Passwords are stored as PBKDF2."""
import getpass
import hashlib
import hmac
import json
import os
import pwd
import re
import secrets
import socket
import threading
from pathlib import Path

FILE = "web_auth.json"
ROUNDS = 600000                      # PBKDF2 fallback when OpenSSL has no scrypt
SCRYPT = {"n": 16384, "r": 8, "p": 5}  # 16 MB per check
MIN_PASSWORD = 8
MAX_PASSWORD = 15                    # for new passwords only; verify() still accepts older, longer ones
_COMMON = frozenset(("password", "passw", "pass", "admin", "administrator", "root", "qwerty", "qwertyuiop",
                     "asdfghjkl", "welcome", "letmein", "monitor", "server", "umon", "changeme", "secret",
                     "iloveyou", "rahasia", "katasandi", "sayang", "bismillah", "indonesia"))
_HASH_LOCK = threading.Lock()        # one memory-hard check at a time: logins cannot exhaust a small server


from .cli_i18n import say, text

def load(folder):
    try:
        d = json.loads((Path(folder) / FILE).read_text(encoding="utf-8"))
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


PANEL_USER = "umon-panel"      # layer 2: the panel's own account on a system install (no sudo)


def sys_user(default):
    """Linux account the web panel runs as and that owns its state files."""
    try:
        from umon_env import UMON_HOME
        meta = json.loads((Path(str(UMON_HOME)) / "config" / "install_meta.json").read_text(encoding="utf-8"))
        if meta.get("mode") == "system-sudo" and pwd.getpwnam(PANEL_USER):
            return PANEL_USER
    except (ImportError, IOError, OSError, ValueError, KeyError):
        pass
    return default


def exists(folder):
    return bool(load(folder).get("hash"))


def _hash(pw, salt, rounds):
    return hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), bytes.fromhex(salt), rounds).hex()


def _record(pw):
    """-> the hash part of an account, with the strongest algorithm this Python offers."""
    salt = secrets.token_hex(16)
    if hasattr(hashlib, "scrypt"):
        d = dict(SCRYPT, alg="scrypt", salt=salt)
    else:
        d = {"alg": "pbkdf2", "rounds": ROUNDS, "salt": salt}
    d["hash"] = _derive(pw, d)
    return d


def _derive(pw, d):
    with _HASH_LOCK:
        if d.get("alg") == "scrypt":
            return hashlib.scrypt(pw.encode("utf-8"), salt=bytes.fromhex(d["salt"]),
                                  n=int(d["n"]), r=int(d["r"]), p=int(d["p"]), dklen=32).hex()
        return _hash(pw, d["salt"], int(d["rounds"]))


def _outdated(d):
    if hasattr(hashlib, "scrypt"):
        return d.get("alg") != "scrypt" or any(d.get(k) != v for k, v in SCRYPT.items())
    return d.get("alg") != "scrypt" and int(d.get("rounds", 0)) < ROUNDS


def weak(pw, user, minimum):
    """-> reason the new password is refused, or None."""
    if not minimum <= len(pw) <= MAX_PASSWORD:
        return "Password must be %d-%d characters." % (minimum, MAX_PASSWORD)
    core = re.sub(r"[\W\d_]+", "", pw.lower())
    banned = set(_COMMON)
    for w in (user, socket.gethostname().split(".")[0]):
        banned.add(re.sub(r"[\W\d_]+", "", w.lower()))
    if len(set(pw)) < 5 or core in banned or (core and any(core == w * (len(core) // len(w)) for w in banned if w)):
        return "Too easy to guess (common word, name or repetition). Try unrelated words or mix in other characters."
    return None


def save(folder, data, owner=None):
    """Write with 0600. `owner` is used when root installs for a normal user."""
    folder = Path(folder)
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = folder / (FILE + ".tmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    os.chmod(str(tmp), 0o600)
    os.replace(str(tmp), str(folder / FILE))
    if owner and os.geteuid() == 0:
        u = pwd.getpwnam(sys_user(owner))
        for p in (folder, folder / FILE):
            os.chown(str(p), u.pw_uid, u.pw_gid)


def create(folder, user, pw, owner=None):
    # a new secret cancels all old sessions
    save(folder, dict(_record(pw), user=user, secret=secrets.token_hex(32)), owner)


def verify(folder, user, pw):
    d = load(folder)
    if not d.get("hash") or not pw or len(pw) > 256:
        return False
    try:
        ok = hmac.compare_digest(_derive(pw, d), d["hash"])
    except (AttributeError, KeyError, TypeError, ValueError, MemoryError):
        return False
    ok = hmac.compare_digest(str(user).encode("utf-8"), d["user"].encode("utf-8")) and ok
    if ok and _outdated(d):          # upgrade the stored hash; the secret stays, so sessions survive
        try:
            save(folder, dict(_record(pw), user=d["user"], secret=d["secret"]))
        except (OSError, KeyError, ValueError, MemoryError):
            pass
    return ok


def prompt(folder, owner):
    """Create/change the account in the terminal. -> True if saved."""
    default = load(folder).get("user") or owner
    say("Use %d-%d characters. For extra safety, turn on 'umon web 2fa on'." % (MIN_PASSWORD, MAX_PASSWORD))
    try:
        while True:
            user = input(text("Umon username [%s]: " % default)).strip() or default
            if re.match(r"[A-Za-z0-9._-]{1,32}\Z", user):
                break
            say("Use 1-32 letters, digits, . _ -")
        while True:
            pw = getpass.getpass(text("Umon password (%d-%d): " % (MIN_PASSWORD, MAX_PASSWORD)))
            reason = weak(pw, user, MIN_PASSWORD)
            if reason:
                say(reason)
            elif pw != getpass.getpass(text("Repeat password: ")):
                say("Passwords do not match.")
            else:
                break
    except (EOFError, KeyboardInterrupt):
        say("\nCancelled.")
        return False
    create(folder, user, pw, owner)
    say("[OK] Umon account saved: %s" % user)
    return True
