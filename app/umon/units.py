"""umon systemd unit names (collector / ctl). Defaults umon-col / umon-ctl, but the user may rename them (e.g. umontg / umondb).

Recognised from ExecStart in /etc/systemd/system/*.service (`umon.collector` / `umon.ctl`); if there are several, non-default names
take precedence. Used for messages (journalctl -u ...), reports, and the list of units protected from /umon restart|stop.
Standard library only; Python 3.6.
"""
import os

DEFAULT_COL, DEFAULT_CTL = "umon-col", "umon-ctl"
UNITDIR = "/etc/systemd/system"
EXTRA_DIRS = ("/usr/lib/systemd/system", "/lib/systemd/system")
_cache = {}


def _pick(default, names):
    best = ""
    for n in names:
        if not best or best == default:
            best = n
    return best or default


def detect(unitdir=UNITDIR, listdir=os.listdir, read=None):
    """-> (collector_unit, ctl_unit) without '.service'. Never raises."""
    def rd(path):
        try:
            with open(path, "r", errors="replace") as f:
                return f.read()
        except (IOError, OSError):
            return ""
    read = read or rd
    col, ctl = [], []
    dirs = [unitdir] + ([d for d in EXTRA_DIRS] if unitdir == UNITDIR else [])
    for d in dirs:
        try:
            files = sorted(x for x in listdir(d) if x.endswith(".service"))
        except OSError:
            continue
        for f in files:
            txt = read(os.path.join(d, f))
            name = f[:-8]
            if "umon.collector" in txt and name not in col:
                col.append(name)
            if "umon.ctl" in txt and name not in ctl:
                ctl.append(name)
    env = os.environ
    return (env.get("UMON_COL_UNIT") or _pick(DEFAULT_COL, col), env.get("UMON_CTL_UNIT") or _pick(DEFAULT_CTL, ctl))


def _get():
    if "v" not in _cache:
        _cache["v"] = detect()
    return _cache["v"]


def col():
    return _get()[0]


def ctl():
    return _get()[1]


def protected_units():
    """umon units that must not be restarted/stopped from Telegram (default names + detected names, with .service)."""
    return tuple(sorted(set(x + ".service" for x in (DEFAULT_COL, DEFAULT_CTL, col(), ctl()))))
