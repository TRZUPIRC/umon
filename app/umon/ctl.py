import sys as _s; from pathlib import Path as _P; _s.path.insert(0, str(_P(__file__).resolve().parents[2])); from umon_env import UMON_HOME
"""umon-ctl: Telegram /umon commands (history, report, procs, vps, kill, status, whoami, upgrade). A service SEPARATE from the collector.

Runs as root to execute validated actions; history runs in a child process that drops privileges
to run_user. Inactive unless telegram.enabled and telegram.commands.enabled = true (see deploy/install.sh).
Exits with code 75 after a successful upgrade so systemd (Restart=on-failure) loads the new code.
"""
import logging
import os
import signal
import sys

from . import cfg as cfgmod
from . import guardian, tgcmd

log = logging.getLogger("umon.ctl")
EX_RESTART = 75


def boost():
    """Best-effort: high CPU priority + OOM-killer immunity, so /umon procs|kill still work when the VPS is at 100%.
    Done in Python (not Nice=/OOMScoreAdjust= in the unit) because OpenVZ may reject those values and systemd then refuses to start."""
    out = []
    try:
        os.setpriority(os.PRIO_PROCESS, 0, -10)
        out.append("nice -10")
    except (OSError, AttributeError) as e:
        out.append("cannot lower nice (%s)" % e.__class__.__name__)
    try:
        with open("/proc/self/oom_score_adj", "w") as f:
            f.write("-500")
        out.append("oom_score_adj -500")
    except (IOError, OSError) as e:
        out.append("cannot change oom_score_adj (%s)" % e.__class__.__name__)
    return out


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    path = str(UMON_HOME / "config" / "config.json")
    if "--config" in argv:
        path = argv[argv.index("--config") + 1]
    logging.basicConfig(stream=sys.stderr, level=logging.INFO, format="%(levelname)s %(message)s")
    try:
        conf = cfgmod.load(path)
    except cfgmod.ConfigError as e:
        log.error("invalid config: %s", e)
        return 2
    cm = conf["telegram"]["commands"]
    if not (conf["telegram"]["enabled"] and cm["enabled"]):
        log.info("telegram.commands.enabled = false; umon-ctl serves nothing")
        return 0
    log.info("priority: %s", ", ".join(boost()))
    up = None
    poller = tgcmd.CommandPoller(conf, config_path=path, upgrader=up)
    gd, _th = guardian.start(conf, poller.notify_text, lambda: bool(poller.kill_cfg.get("enabled")))
    for s in (signal.SIGTERM, signal.SIGINT):
        signal.signal(s, lambda *_: (poller.close(), gd.stop.set() if gd else None))
    log.info("umon-ctl started (upgrade %s, kill %s, allowed users: %s)", "ON" if up else "off",
             "ON" if cm["kill"]["enabled"] else "off", cm["allowed_user_ids"] or "EMPTY (locked until filled)")
    poller.run()
    if gd:
        gd.stop.set()
    return EX_RESTART if up and up.restart_requested else 0


if __name__ == "__main__":
    sys.exit(main())



def fit_tg_width(text, width=38):
    import textwrap
    out_lines = []
    for raw_line in (text or "").splitlines():
        if not raw_line.strip():
            out_lines.append("")
            continue
        stripped = raw_line.strip()
        if len(stripped) > width and set(stripped) <= {"-", "="}:
            out_lines.append(stripped[:width])
            continue
        if len(raw_line) <= width:
            out_lines.append(raw_line)
        else:
            out_lines.extend(
                textwrap.wrap(
                    raw_line,
                    width=width,
                    break_long_words=True,
                    break_on_hyphens=False,
                )
            )
    return "\n".join(out_lines)


def handle_command(text, cfg=None):
    import shlex, subprocess
    raw = (text or "").strip()
    if not raw:
        return ""
    try:
        tokens = shlex.split(raw)
    except ValueError:
        tokens = raw.split()

    cmd = tokens[0].split("@")[0].lstrip("/").lower()
    rest = tokens[1:]

    aliases = {
        "start": "help",
        "stat": "status", "history": "history", "hist": "history", "log": "history", "logs": "history",
        "info": "status",
        "setup": "init",
        "caps": "cap",
        "scan": "guard",
        "susp": "suspended",
        "quarantine": "q",
        "selftest": "doctor",
        "edge": "cloud",
    }
    cmd = aliases.get(cmd, cmd)

    if cmd in ("live", "top", "init", "setup"):
        return "[CLI ONLY] Run this in an SSH terminal."

    allowed = {"help", "status", "cap", "guard", "suspended", "q", "resume", "kill", "cloud", "doctor", "history", "hist", "log", "logs"}
    if cmd not in allowed:
        return None

    import os
    env = {**os.environ, "UMON_TG": "1"}
    r = subprocess.run(["umon", cmd, *rest], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15, env=env)
    out = (r.stdout or r.stderr or "").strip()
    return fit_tg_width(out, width=38)
