"""Web UI admin feature lease: Terminal and File Manager (SFTP).

These two features are dangerous if always on, so:
  * OFF by default and hidden (endpoint 404, tab not rendered).
  * Can only be enabled from the CLI (`umon web term on`, `umon web files on`), by an interactive session,
    and only while the Web UI is running.
  * The state lives in tmpfs (`/run/umon-web`, user-local mode `$UMON_HOME/run`), not in the config:
    reboot = off.
  * Turns off automatically when: the enabling login session ends (logout/SSH drop), the time limit expires (default 30
    minutes, max 120), logout from the web, the "Turn off" button on the web, or `umon web off`.
  * After it is off it must be enabled manually again.

The lease is written by the CLI (root on a system install) and is ONLY READ by the web server (non-root user).
The web turns it off with an `admin_revoked` marker in its own web state directory: a lease with
`since` <= revocation time is considered void. Every read failure = off (fail closed).
"""
import json
import os
import stat
import time
from pathlib import Path

FEATURES = ("term", "files")
ALIASES = {"term": "term", "terminal": "term", "files": "files", "file": "files", "sftp": "files", "fm": "files"}
DEFAULT_MIN = 30
MAX_MIN = 120
LEASE_NAME = "web-admin.json"
REVOKE_NAME = "admin_revoked"
SYS_DIR = "/run/umon-web"
_SKIP_COMM = {"sudo", "su", "env", "doas", "sudoedit", "pkexec"}


# ----------------------------------------------------------------------------- locations

from .cli_i18n import say, text

def _home():
    return Path(os.environ.get("UMON_HOME", Path.home() / "umon"))


def run_dir():
    d = os.environ.get("UMON_ADMIN_DIR")
    if d:
        return Path(d)
    if str(_home()) == "/opt/umon":
        return Path(SYS_DIR)
    return _home() / "run"


def web_state_dir():
    d = os.environ.get("UMON_WEB_DIR")
    if d:
        return Path(d)
    return Path("/var/lib/umon-web") if str(_home()) == "/opt/umon" else _home() / "web-state"


def lease_path():
    return run_dir() / LEASE_NAME


def trusted_uid():
    """Trusted lease owner: root if under /run (system install); otherwise the same user."""
    return 0 if str(run_dir()).startswith("/run/") else os.geteuid()


def boot_id():
    try:
        return Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    except OSError:
        return ""


# ----------------------------------------------------------------------------- session owner

def _stat_fields(pid):
    try:
        raw = Path("/proc/%d/stat" % pid).read_text()
        return raw[raw.rindex(")") + 2:].split()
    except (OSError, ValueError):
        return None


def _starttime(pid):
    f = _stat_fields(pid)
    try:
        return int(f[19]) if f else 0
    except (IndexError, ValueError):
        return 0


def _ppid(pid):
    f = _stat_fields(pid)
    try:
        return int(f[1]) if f else 0
    except (IndexError, ValueError):
        return 0


def _cmdline(pid):
    try:
        return Path("/proc/%d/cmdline" % pid).read_bytes().replace(b"\0", b" ").decode("utf-8", "ignore")
    except OSError:
        return ""


def _comm(pid):
    try:
        return Path("/proc/%d/comm" % pid).read_text().strip()
    except OSError:
        return ""


def find_owner(start=None):
    """The session owner process = the nearest ancestor that is NOT part of the umon/sudo command, i.e. the interactive login
    shell. When the shell dies (logout, SSH drop -> SIGHUP) the lease ends. None if not found."""
    pid = _ppid(start if start is not None else os.getpid())
    for _ in range(32):
        if pid <= 1:
            return None
        if _comm(pid) not in _SKIP_COMM and "umon" not in _cmdline(pid):
            st = _starttime(pid)
            if not st:
                return None
            try:
                import pwd
                user = pwd.getpwuid(os.stat("/proc/%d" % pid).st_uid).pw_name
            except Exception:
                user = ""
            return {"pid": pid, "st": st, "user": user, "comm": _comm(pid)}
        pid = _ppid(pid)
    return None


def owner_alive(owner):
    try:
        pid, st = int(owner["pid"]), int(owner["st"])
    except (KeyError, TypeError, ValueError):
        return False
    return pid > 1 and _starttime(pid) == st


# ----------------------------------------------------------------------------- read (web & CLI)

def _read_lease():
    """Read the lease with ownership/permission checks. Returns (dict|None, reason)."""
    d = run_dir()
    try:
        ds = os.lstat(d)
    except OSError:
        return None, "none"
    if not stat.S_ISDIR(ds.st_mode) or ds.st_uid != trusted_uid() or ds.st_mode & 0o022:
        return None, "lease directory not trusted"
    try:
        fd = os.open(str(d / LEASE_NAME), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None, "none"
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != trusted_uid() or st.st_mode & 0o022 or st.st_size > 4096:
            return None, "lease file not trusted"
        data = json.loads(os.read(fd, 4096).decode("utf-8"))
    except (OSError, ValueError):
        return None, "lease corrupt"
    finally:
        os.close(fd)
    if not isinstance(data, dict) or data.get("v") != 1:
        return None, "lease corrupt"
    return data, ""


def revoked_at(state_dir=None):
    try:
        return float(((Path(state_dir) if state_dir else web_state_dir()) / REVOKE_NAME).read_text().strip())
    except (OSError, ValueError):
        return 0.0


def status(now=None, state_dir=None):
    """{'active': {feature: seconds_left}, 'reason': str, 'owner': dict|None}. Active only if ALL conditions are met."""
    now = time.time() if now is None else now
    data, why = _read_lease()
    if data is None:
        return {"active": {}, "reason": why, "owner": None}
    owner = data.get("owner") or {}
    if data.get("boot") != boot_id() or not data.get("boot"):
        return {"active": {}, "reason": "reboot", "owner": owner}
    try:
        since = float(data.get("since", 0))
    except (TypeError, ValueError):
        return {"active": {}, "reason": "lease corrupt", "owner": owner}
    if since <= revoked_at(state_dir):
        return {"active": {}, "reason": "revoked from the web (logout/Turn off button)", "owner": owner}
    if not owner_alive(owner):
        return {"active": {}, "reason": "the enabling session has logged out", "owner": owner}
    act = {}
    feats = data.get("features")
    for f in FEATURES:
        try:
            left = float((feats or {}).get(f, {}).get("exp", 0)) - now
        except (AttributeError, TypeError, ValueError):
            left = 0
        if left > 0:
            act[f] = int(left)
    return {"active": act, "reason": "" if act else "time expired", "owner": owner}


def is_active(feature, now=None, state_dir=None):
    return feature in status(now, state_dir)["active"]


# ----------------------------------------------------------------------------- write (CLI)

def _write(data):
    d = run_dir()
    d.mkdir(parents=True, exist_ok=True)
    os.chmod(d, 0o755 if trusted_uid() == 0 else 0o700)
    tmp = d / (LEASE_NAME + ".tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o644)
    try:
        os.write(fd, json.dumps(data, separators=(",", ":")).encode("utf-8"))
    finally:
        os.close(fd)
    os.chmod(tmp, 0o644 if trusted_uid() == 0 else 0o600)
    os.replace(str(tmp), str(d / LEASE_NAME))


def clamp_minutes(m):
    try:
        m = int(m)
    except (TypeError, ValueError):
        return DEFAULT_MIN
    return max(1, min(MAX_MIN, m))


def grant(features, minutes, owner, now=None, state_dir=None):
    """Enable features. Other still-valid features are kept. Returns the new status dict."""
    now = time.time() if now is None else now
    minutes = clamp_minutes(minutes)
    keep = {}
    cur = status(now, state_dir)
    data, _ = _read_lease()
    if data and cur["active"] and (data.get("owner") or {}).get("pid") == owner.get("pid"):
        for f, left in cur["active"].items():
            keep[f] = {"exp": now + left}
    for f in features:
        keep[f] = {"exp": now + minutes * 60}
    _write({"v": 1, "boot": boot_id(), "since": max(now, revoked_at(state_dir) + 0.001), "owner": owner, "features": keep})
    mark = run_dir() / "admin_granted.json"
    mark.write_text(json.dumps({"since": now, "features": sorted(keep)}))
    os.chmod(mark, 0o644)
    return status(now, state_dir)


def revoke(features=None, now=None, state_dir=None):
    """Disable the given features (None = all) and remove the lease if empty. Safe to call at any time."""
    now = time.time() if now is None else now
    cur = status(now, state_dir)
    data, _ = _read_lease()
    if not data:
        return
    left = {f: s for f, s in cur["active"].items() if features is not None and f not in features}
    try:
        if not left:
            os.unlink(str(lease_path()))
        else:
            data["features"] = {f: {"exp": now + s} for f, s in left.items()}
            _write(data)
    except OSError:
        pass


def web_revoke(state_dir=None, now=None):
    """Called by the web server (non-root): write a revocation marker in its own state directory."""
    p = (Path(state_dir) if state_dir else web_state_dir()) / REVOKE_NAME
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_name(p.name + ".tmp")
        tmp.write_text("%.6f" % (time.time() if now is None else now))
        os.replace(str(tmp), str(p))
    except OSError:
        pass


# ----------------------------------------------------------------------------- CLI

WARNING = """\
+------------------------------------------------------------------+
|  SECURITY WARNING  --  dangerous feature                         |
|  {what:<64}|
|  gives full control of the server via the web. Enable ONLY when  |
|  really needed, and CLOSE it again as soon as you are done:      |
|      umon web admin off     (or the "Turn off" button)           |
|  Auto off: this session logout, {mins:>3} min, web logout, web off.    |
+------------------------------------------------------------------+"""


WARNING_ID = """\
+------------------------------------------------------------------+
|  PERINGATAN KEAMANAN  --  fitur berbahaya                        |
|  {what:<64}|
|  memberi kendali penuh atas server lewat web. Aktifkan HANYA     |
|  jika perlu, dan TUTUP lagi segera setelah selesai:              |
|      umon web admin off     (atau tombol "Matikan")              |
|  Otomatis off: logout sesi ini, {mins:>3} mnt, logout web, web off.    |
+------------------------------------------------------------------+"""


def _fmt_left(sec):
    return "%dm%02ds" % (sec // 60, sec % 60)


def print_status():
    st = status()
    if st["active"]:
        own = st["owner"] or {}
        say("Admin web : ACTIVE  " + ", ".join("%s (%s left)" % ({"term": "TERMINAL", "files": "FILE/SFTP"}[f], _fmt_left(s))
                                                for f, s in sorted(st["active"].items())))
        say("            enabling session: %s (pid %s) | close: umon web admin off" % (own.get("user") or "?", own.get("pid")))
    else:
        say("Admin web : OFF (hidden)" + ("  [%s]" % st["reason"] if st["reason"] not in ("", "none") else ""))


def cli_web_admin(av, web_up, tg_ctx=False, tty=None, input_fn=input):
    """av = arguments after 'web', e.g. ['term','on','15'], ['files','off'], ['admin','status'].
    web_up: callable -> bool (the Web UI is running). Returns the exit code."""
    which = av[0].lower()
    action = (av[1].lower() if len(av) > 1 else "status")
    feats = FEATURES if which == "admin" else (ALIASES[which],)
    if action in ("status", "st"):
        print_status()
        return 0
    if action in ("off", "disable", "stop", "close"):
        revoke(None if which == "admin" else feats)
        say("[OK] Admin web OFF: " + ("terminal + file/SFTP" if which == "admin" else {"term": "terminal", "files": "file/SFTP"}[feats[0]]) + " closed")
        return 0
    if action not in ("on", "enable", "start"):
        say("Usage: umon web <term|files|admin> <on [minutes]|off|status>")
        return 1
    if tg_ctx:
        say("[FAIL] refused: this feature cannot be enabled from the bot")
        return 1
    if tty is None:
        tty = os.isatty(0)
    if not tty:
        say("[FAIL] an interactive session (TTY) is required; cannot be enabled from a script/cron")
        return 1
    if not web_up():
        say("[FAIL] the Web UI is not running yet. Start it first: umon web on")
        return 1
    owner = find_owner()
    if not owner:
        say("[FAIL] the enabling login session was not detected (an interactive login shell is required)")
        return 1
    mins = clamp_minutes(av[2]) if len(av) > 2 else DEFAULT_MIN
    what = "Enabling: " + (" + ".join({"term": "TERMINAL", "files": "FILE/SFTP"}[f] for f in feats))
    print((WARNING_ID if text("Cancelled.") != "Cancelled." else WARNING).format(what=what, mins=mins))
    try:
        ans = input_fn(text("Type YES to continue: ")).strip()
    except (EOFError, KeyboardInterrupt):
        ans = ""
    if ans != "YES":
        say("Cancelled. Nothing was enabled.")
        return 1
    st = grant(feats, mins, owner)
    if not st["active"]:
        say("[FAIL] could not write the lease")
        return 1
    say("[OK] ACTIVE: " + ", ".join("%s %s left" % ({"term": "terminal", "files": "file/SFTP"}[f], _fmt_left(s))
                                    for f, s in sorted(st["active"].items())))
    say("     Close when done: umon web admin off")
    return 0
