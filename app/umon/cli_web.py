"""Install detection, auto-sudo, and the Web UI process."""
import os
import subprocess
import sys
import time

from umon_env import UMON_HOME

from .cli_cfg import load_cfg
from .util import lazy

shutil = lazy("shutil")


_CFG_WRITE_TG_FREE = ("status", "help", "-h", "--help", "web", "test")


def _needs_root(args):
    """True if the command changes the config (only root may write /opt/umon/config)."""
    if not args:
        return False
    cmd = args[0].lstrip("/").lower()
    sub = args[1].lower() if len(args) > 1 else ""
    if cmd in ("bb", "blackbox"):
        return sub in ("export", "export-key")
    if cmd == "web":
        if sub.lower() in ("passwd", "sessions"):
            return True
        if sub.lower() == "tls":
            return len(args) > 2 and args[2] != "status"
        if sub.lower() in ("2fa", "allow", "metrics"):
            return (args[2].lower() if len(args) > 2 else "status") != "status"
        if sub.lower() in ("term", "terminal", "files", "file", "sftp", "fm", "admin"):
            return (args[2].lower() if len(args) > 2 else "status") not in ("status", "st")
        return sub in ("on", "enable", "start", "off", "disable", "stop", "setup")
    if cmd in ("tg", "telegram"):
        return bool(sub) and sub not in _CFG_WRITE_TG_FREE
    if cmd == "setup":
        return sub not in ("show", "info", "list", "status")
    if cmd == "upgrade":
        return True
    if cmd == "shed":
        return sub not in ("", "status", "st")
    if cmd == "mute":
        return sub not in ("", "status", "st")
    return False


def _system_install():
    """System install: code owned by root and not writable by us. Keeps auto-sudo from running user-controlled
    code (e.g. a fake UMON_HOME) as root."""
    app = UMON_HOME / "app"
    try:
        st = os.stat(app)
    except OSError:
        return False
    return st.st_uid == 0 and not os.access(app, os.W_OK)


_WEB_CTL_SUBS = ("on", "off", "enable", "disable", "start", "stop", "status")


def _web_pids():
    """PIDs of the REAL web server only (python -m umon.cli web [host] [port]).
    Skips wrappers such as 'sudo env ... umon.cli web on' and the control command itself."""
    out, me = [], os.getpid()
    try:
        names = os.listdir("/proc")
    except OSError:
        return out
    for n in names:
        if not n.isdigit() or int(n) == me:
            continue
        try:
            with open("/proc/%s/cmdline" % n, "rb") as f:
                av = f.read().decode("utf-8", "ignore").split("\0")
        except OSError:
            continue
        if not av or os.path.basename(av[0]) in ("sudo", "env", "su", "doas"):
            continue
        for i in range(len(av) - 2):
            if av[i] == "-m" and av[i + 1] == "umon.cli" and av[i + 2] == "web":
                nxt = av[i + 3] if len(av) > i + 3 else ""
                if nxt not in _WEB_CTL_SUBS:
                    out.append(int(n))
                break
    return out


def _web_up(host, port, timeout=0.5):
    """True only if something really accepts TCP connections on host:port."""
    import socket
    h = {"": "127.0.0.1", "0.0.0.0": "127.0.0.1", "::": "::1"}.get(host, host)
    try:
        socket.create_connection((h, int(port)), timeout=timeout).close()
        return True
    except OSError:
        return False


WEB_UNIT = "/etc/systemd/system/umonweb.service"


def ensure_web(cfg):
    """Collector side, only without the systemd unit: start the web server if it is not answering."""
    wc = cfg.get("web") or {}
    host, port = str(wc.get("host") or "127.0.0.1"), int(wc.get("port") or 8787)
    installed = (cfg.get("paths") or {}).get("base") == str(UMON_HOME / "data")
    if not installed or os.path.exists(WEB_UNIT) or _web_up(host, port) or _web_pids():
        return
    logp = UMON_HOME / "logs" / "web.log"
    logp.parent.mkdir(parents=True, exist_ok=True)
    with open(str(logp), "ab") as lf:        # do not wait: the collector must not slow down
        subprocess.Popen([sys.executable, "-m", "umon.cli", "web", host, str(port)],
                         stdout=lf, stderr=lf, start_new_session=True)


def _web_start(host, port, logp):
    """(Re)start the web server so it picks up the config. -> (up, pid_or_None). Waits up to ~5 s."""
    if os.path.exists(WEB_UNIT) and os.geteuid() == 0:
        subprocess.call(["systemctl", "restart", "umonweb.service"])
    else:
        for pid in _web_pids():
            try:
                os.kill(pid, 15)
            except OSError:
                pass
        for _ in range(30):
            if not _web_pids():
                break
            time.sleep(0.1)
        logp.parent.mkdir(parents=True, exist_ok=True)
        with open(str(logp), "ab") as lf:
            subprocess.Popen([sys.executable, "-m", "umon.cli", "web", host, str(port)],
                             stdout=lf, stderr=lf, start_new_session=True)
    for _ in range(50):
        time.sleep(0.1)
        if _web_up(host, port):
            break
    pids = _web_pids()
    return _web_up(host, port), (pids[0] if pids else None)


def _web_fail(host, port, logp):
    print("[FAIL] Web UI did not start on %s:%s" % (host, port))
    try:
        tail = open(logp, encoding="utf-8", errors="replace").read().strip().splitlines()[-6:]
    except OSError:
        tail = []
    for ln in tail:
        print("       " + ln[:120])
    print("       log: %s" % logp)
    sys.exit(1)


def _autosudo(args):
    """Config-changing command by non-root on a system install -> rerun via sudo (the password is still
    asked; file permissions are not loosened). No TTY/sudo: clear message, no hang. Does not return on exec."""
    if os.geteuid() == 0 or not _needs_root(args) or os.environ.get("UMON_AUTOSUDO") == "1" or os.environ.get("UMON_TG") == "1":
        return
    if not _system_install():
        return                                           # user-local mode: the config is our own, no root needed
    sudo = shutil.which("sudo")
    if not sudo or not sys.stdin.isatty():
        print("Config can only be changed by root: run 'sudo umon %s'." % " ".join(args))
        sys.exit(1)
    print("[umon] this command changes config -> running via sudo", file=sys.stderr)
    env = ["UMON_AUTOSUDO=1", "UMON_HOME=%s" % UMON_HOME, "PYTHONDONTWRITEBYTECODE=1",
           "PYTHONPATH=%s:%s" % (UMON_HOME / "app", UMON_HOME)]
    os.execv(sudo, [sudo, "env"] + env + [sys.executable, "-m", "umon.cli"] + list(args))
