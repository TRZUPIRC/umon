import sys as _s; from pathlib import Path as _P; _s.path.insert(0, str(_P(__file__).resolve().parents[2])); from umon_env import UMON_HOME
import time
"""Load and validate the JSON config."""
import copy
import json
import os
import pwd
import re

from . import heartbeat


class ConfigError(Exception):
    pass


def _default_user():
    """The account that installed umon (SUDO_USER), else the current one; never root (fail closed)."""
    name = os.environ.get("SUDO_USER") or ""
    if not name:
        try:
            name = pwd.getpwuid(os.getuid()).pw_name
        except KeyError:
            name = ""
    return name if name and name != "root" else "nobody"


def _home_of(user):
    try:
        home = pwd.getpwnam(user).pw_dir
    except KeyError:
        return "/home"
    return home if home.startswith("/home/") else "/home"


DEFAULTS = {
    "heartbeat": None,                    # filled from heartbeat.DEFAULTS below (ZQ-4: outbound VPS ping; OFF by default)
    "language": "en",                     # "en" or "id" (public status page)
    "status_page": {"enabled": True,      # False: "/" and port 8788 show no status data
                    "show_names": True},  # False: services appear as "Service 1", "Service 2", ...
    "interval_seconds": 30,
    "slow_interval_seconds": 120,
    "run_user": _default_user(),          # monitored/collector user (the installer writes it); Telegram history drops to this user, the upgrade zip is searched in its home
    "fast_check_seconds": 2,              # 0 = disabled; check PIDs every N s between cycles, run a full cycle at once if they change
    "slow_if_mem_available_mb": 80,
    "slow_if_load1": 3.0,
    "paths": {
        "base": str(UMON_HOME / "data"),
        "snapshot": str(UMON_HOME / "data" / "snapshot.json"),
        "ledger": str(UMON_HOME / "data" / "ledger.jsonl"),
        "state": str(UMON_HOME / "data" / "state.json"),
        "events_dir": str(UMON_HOME / "data" / "events"),
        "bc_copy": str(UMON_HOME / "data" / "bc.txt"),
        "disk_path": None,               # None = home folder of run_user
    },
    "processes": [],

    "ledger": {
        "max_lines": 500,
        "hold_seconds": 20,
        "loop_gap_seconds": 600,
        "include_external_restarts": True,
    },
    "thresholds": {
        "low_mem_mb": 80,
        "disk_used_percent": 90,
        "crash_loop_count": 3,
        "crash_loop_window_seconds": 1800,
        "restarts_24h": 5,
        "numfile_percent": 70,
        "hung_after_cycles": 3,
        "restarting_grace_seconds": 30,
        "cert_days": 14,
    },
    "tls_check_every_seconds": 300,
    "logs": {
        "system_log": "/var/log/messages",   # null = disabled
        "ring_lines": 200,
        "max_read_bytes": 262144,
        "excerpt_lines": 20,
    },
    "journal": {"enabled": True, "timeout_seconds": 5, "window_seconds": 30},
    "systemctl_timeout_seconds": 5,
    "crashpy_pending_seconds": 90,
    "bc_resources": ["numfile", "numproc", "physpages", "kmemsize"],
    "redact_extra_patterns": [],
    "vps": {                              # whole-VPS view (processes of all accounts): /umon procs|vps|kill, daily report, VPS_HOT warning
        "cpu_cap_percent": None,          # CPU capacity (100 = 1 core); None = core count * 100. On OpenVZ set it to the container quota
        "sample_seconds": 1.0,            # real CPU measurement window for /umon procs (tick delta, not the process lifetime average)
        "hot_cpu_percent": 85,            # a sample is 'hot' when CPU >= this value (% of capacity) ...
        "hot_mem_percent": 90,            # ... or used RAM (without cache) >= this value
        "light_user_percent": 15,         # USER CPU below this value = high load/CPU from nice/system (fork, polling) -> at most ATTENTION, not HEAVY (T19)
        "count_nice": False,              # T20: true = nice time also counts as 'hot' (old behavior)
        "hot_load": 8.0,                  # 1-minute load average >= this value also counts as hot (a measure besides CPU%; this VPS stalls at load 8+)
        "warn_fork": 20,                  # new processes per second >= this value -> 'many forks' warning (first guess; tune from observation)
        "hot_cycles": 3,                  # this many consecutive hot cycles -> VPS_HOT notification (critical; always sent)
        "hot_alert": True,
        "status": {                       # /umon status view (T22)
            "cpu_ghz": None,              # total GHz quota of the VPS; None = MHz from /proc/cpuinfo x CPU capacity
            "history_minutes": 60,        # HISTORY window below the status block
            "group_by": "folder",         # folder = project = folder in /home/<account>/ ; label = name from config/service/script
            "folder_depth": 1,            # 1: /home/<user>/myapp/... -> MYAPP ; 2: -> MY-APP for folder myapp/run
            "group_by": "folder",         # folder = project = folder in /home/<account>/ ; label = name from config/service/script
            "folder_depth": 1,            # 1: /home/<user>/myapp/... -> MYAPP ; 2: -> MY-APP for folder myapp/run
            "hide": ["sshd"],             # projects (group names) hidden from /umon status (not your projects)
            "max_rows": 8,                # max process rows per project (the rest are summarized as '+N more')
            "helpers": [],                # extra program names that join their parent project (besides curl, ffmpeg, sh, ...)
            "layout": "new",              # T28-2: "new" = USED/IDLE + PROJECT/OTHERS blocks; "old" = account -> project -> process (v1.17)
            "project_name": None,      # T28-1: project block title in the new /umon status format (other blocks = OTHERS)
            "clusters": [["umon*"], ["cloudflared", "nginx"]],     # row groups of the project block (fnmatch name pattern or args:<part of command line>; fixed order; separated by a line)
            "other_clusters": [["sshd", "bash", "su", "sudo", "agetty", "getty*", "login"], ["systemd*", "rsyslog*", "crond", "dbus*", "udev*"], ["sendmail", "sm-*", "oidentd", "saslauthd"]],
            "decimals": 1,                # ZG-3f: GHz/GB decimal places in /umon status (0-2)
            "disk": True,                 # ZG-3f: Disk column (application folder size per row); false = column off
            "disk_ttl_seconds": 900,      # ZG-3f: folders are recalculated at most every N seconds (background du, lowest priority; min 60)
            "top_folders": 5,             # ZG-3f: TOP N largest folders in the data accounts (0 = no list)
            "top_root": None,             # ZG-3f: parent folder listed; None = home folder of run_user
            "disk_paths": {},             # ZG-3f: {row_name: [folder, ...]} when auto detection is wrong/empty, e.g. {"app1": ["/home/<user>/.app1"], "my-app": ["/home/<user>/myapp", "/home/<user>/data"]}
            "rename": {},                 # {row_name: new_name} to tidy row names (e.g. {"nginx": "proxy"})
            "hide_rows": [],              # row names not shown (totals still count them)
        },
        "labels": [],                     # manual project names: [{"match": "part of command line", "name": "my-app"}]; used by /umon kill <name>
        "guardian": {                     # fast guard in umon-ctl (root, high priority): immediate notification when the VPS is choked + the cause
            "enabled": True,
            "watch_seconds": 5,           # check /proc/stat + load every N seconds (cheap)
            "hold_seconds": 15,           # continuously hot for N seconds -> notification
            "cooldown_seconds": 600,      # repeat (reminder) at most every N seconds while still choked
            "probe_seconds": 3,           # duration of the short process sampling at notification time
            "count_nice": False,          # T20: true = guardian also counts nice CPU (old behavior)
            "protect_ssh": True,          # raise sshd priority (nice -10) so SSH stays responsive when choked
        },
        "ignore_units": [],               # failed units ignored in the daily report (besides the OpenVZ built-in units)
    },
    "trends": {"enabled": False},                 # CPU/RAM/disk/load/network rollup; file stays < 100 KB
    "evidence": {"verify_hours": 0},              # verify the blackbox chain every N hours; 0 = off
    "containers": {"enabled": False},             # per-container OOM evidence (off by default)
    "clock": {"enabled": False},                  # unsynchronized clock (NTP) alert
    "reboot": {"enabled": False},                 # unexpected reboot alert
    "disk_forecast": {"enabled": False, "days": 7},  # alert when the disk is predicted to fill within N days
    "mem_leak": {"enabled": False, "hours": 6, "min_growth_mb": 50, "min_growth_percent": 20},  # memory of a monitored process keeps rising
    "cpu_wait": {"enabled": False, "steal_percent": 20, "iowait_percent": 30, "minutes": 10},  # sustained steal / IO wait alert
    "security": {                                 # light security detection (off by default)
        "enabled": False,
        "auth_log": "",                           # empty = auth.log / secure; if neither exists, journald
        "fail_threshold": 10,                     # failed SSH logins within window_minutes
        "window_minutes": 10,
        "watch_files": ["/etc/passwd", "/etc/shadow", "/etc/group", "/etc/sudoers", "/etc/ssh/sshd_config",
                        "/root/.ssh/authorized_keys"],
    },
    "checks": {                                   # your own service checks (off by default)
        "enabled": False,
        "every_seconds": 120,
        "timeout_seconds": 5,
        "fail_after": 2,                          # consecutive failures before alerting
        "targets": [],                            # {name, type: port|tls, host, port} or {name, type: url, url, status?}; optional cert_days, verify; or {name, type: domain, domain, days?, expires?}; or {name, type: backup, path and/or unit, max_age_hours?, min_size_kb?}
        "inode_percent": 90,                      # 0 = off
        "inode_paths": ["/"],
        "security_updates": False,
    },
    "alerts": {                                   # alert engine (off by default)
        "enabled": False,
        "dedup_minutes": 30,                      # the same event still recurring = one message
        "stable_minutes": 5,                      # recovery notice held until stable for this long (anti-flapping)
        "repeat_hours": 6,                        # a storm that does not stop is reminded again
        "quiet": {"from": "", "to": ""},          # quiet hours HH:MM local; only critical gets through
        "webhook_url": "",                        # POST JSON; https (http loopback only)
        "discord_url": "",                        # Discord channel webhook URL
        "ntfy_url": "",                           # ntfy topic URL, e.g. https://ntfy.sh/<hard-to-guess-topic>
        "summary": "off",                         # off | daily | weekly (Monday)
        "summary_at": "07:05",
    },
    "telegram": {
        "enabled": False,
        "token_file": str(UMON_HOME / "config" / "tg-token"),   # holds only the bot token (mode 640 root:umon)
        "chat_id": None,                      # number (group: negative); set via: umon setup tg <TOKEN> <CHAT_ID>
        "thread_id": None,                    # topic id of a group with topics; null = General topic (= #Serv in the DM relay group)
        "min_severity": "error",              # critical | error | warning (external_restart = warning)
        "notify_warnings": True,              # system warnings (LOW_MEMORY, CRASH_LOOP, etc.)
        "notify_recovery": True,              # notify when a process recovers / a warning clears
        "advice": True,                       # include the "solution:" block (remediation steps) in crash/warning messages
        "daily": {"enabled": True, "at": "07:00"},   # VPS status every 24 hours (server local time); the first message is sent as soon as enabled
        "max_per_cycle": 5,
        # Telegram allows one getUpdates reader per token: give umon its own bot; only umon-ctl should read that token.
        "commands": {                         # /umon ... commands via getUpdates, served by umon-ctl (see tgcmd.py; needs a separate bot)
            "enabled": False,
            "allowed_user_ids": [],           # allowed Telegram ids (empty = locked, only /umon whoami is answered)
            "upgrade": {"enabled": False, "dir": None, "reload_dir": None, "filename": "umon.zip", "max_mb": 8, "confirm_ttl_seconds": 600,
                        "confirm": "hash"},   # "hash" (safe) | "yes" (type /umon upgrade yes; does NOT protect against a zip swapped by a run_user process)
            "kill": {"enabled": False,        # /umon kill <pid> | svc:<unit> (served by umon-ctl as root; allowed_user_ids REQUIRED); toggle with /umon kill on
                     "term_wait_seconds": 4,  # wait for SIGTERM before SIGKILL
                     "protect_extra": []},    # extra command line fragments that must not be killed (built in: init, systemd, sshd -D, umon)
        },
        "api_base": "https://api.telegram.org",
    },
}

PROC_DEFAULTS = {
    "comm": None,                  # exact process name; None = match by command line only (shed needs it set)
    "match_exact": [],
    "match_contains": [],
    "exclude_contains": [],
    "port": None,
    "tls": True,
    "unit": None,
    "display_name": None,
    "cert_file": None,
    "log_paths": [],
    "crash_py_glob": None,
}

DEFAULTS["heartbeat"] = dict(heartbeat.DEFAULTS)
DEFAULTS["shed"] = {"mode": "off"}        # Hierarchical Graceful Degradation (shed.py): off by default; other values are merged by shed.load_cfg
DEFAULTS["helper"] = {                    # umon-helper (Stage C): root actions for the non-root bot, SO_PEERCRED authorization
    "socket": "/run/umon/helper.sock",
    "allow_units": [],                    # EXTRA units that may be restart|start|stop (besides processes[].unit)
    "kill_system_procs": False,           # true = may kill root/uid<1000 processes (default: refuse)
    "idle_exit_seconds": 60,              # helper exits when idle (activated again by umon-helper.socket)
}


def deep_merge(base, over):
    out = copy.deepcopy(base)
    for k, v in (over or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = deep_merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


def _need(cond, msg):
    if not cond:
        raise ConfigError(msg)


def _int_in(v, lo, hi):
    return type(v) is int and lo <= v <= hi


def _validate_checks(ck):
    _need(isinstance(ck, dict) and isinstance(ck.get("enabled"), bool) and isinstance(ck.get("security_updates"), bool),
          "checks.enabled/security_updates must be true/false")
    for k, lo, hi in (("every_seconds", 30, 86400), ("timeout_seconds", 1, 30), ("fail_after", 1, 10), ("inode_percent", 0, 100)):
        _need(_int_in(ck.get(k), lo, hi), "checks.%s must be %d-%d" % (k, lo, hi))
    _need(isinstance(ck.get("inode_paths"), list) and all(isinstance(x, str) and x.startswith("/") for x in ck["inode_paths"]),
          "checks.inode_paths must be a list of absolute paths")
    _need(isinstance(ck.get("targets"), list) and len(ck["targets"]) <= 20, "checks.targets must be a list (max 20)")
    seen = set()
    for i, t in enumerate(ck["targets"]):
        _need(isinstance(t, dict) and isinstance(t.get("name"), str) and re.match(r"^[A-Za-z0-9._-]{1,32}$", t["name"]) is not None
              and t["name"] not in seen, "checks.targets[%d].name is required, unique, letters/digits/._- max 32" % i)
        n = t["name"]
        seen.add(n)
        _need(t.get("type") in ("port", "tls", "url", "domain", "backup"), "check %s: type must be port|tls|url|domain|backup" % n)
        if t["type"] == "backup":
            p, unit = t.get("path"), t.get("unit")
            _need(p is not None or unit is not None, "check %s: backup needs path and/or unit" % n)
            _need(p is None or (isinstance(p, str) and p.startswith("/") and not any(c in os.path.dirname(p) for c in "*?[")),
                  "check %s: path must be absolute; wildcards only in the file name" % n)
            _need(unit is None or (isinstance(unit, str) and re.match(r"^[A-Za-z0-9_@.][A-Za-z0-9_@.:-]{0,127}\Z", unit) is not None),
                  "check %s: invalid unit name" % n)
            _need("max_age_hours" not in t or _int_in(t["max_age_hours"], 1, 8760), "check %s: max_age_hours must be 1-8760" % n)
            _need("min_size_kb" not in t or _int_in(t["min_size_kb"], 0, 10**9), "check %s: min_size_kb must be 0 or more" % n)
            extra = {"path", "unit", "max_age_hours", "min_size_kb"}
        elif t["type"] == "domain":
            _need(isinstance(t.get("domain"), str)
                  and re.match(r"^(?=.{4,253}\Z)([A-Za-z0-9-]{1,63}\.)+[A-Za-z0-9-]{2,63}\Z", t["domain"]) is not None,
                  "check %s: domain must be a registered domain such as example.com" % n)
            _need("days" not in t or _int_in(t["days"], 1, 365), "check %s: days must be 1-365" % n)
            if "expires" in t:
                try:
                    good = re.match(r"^\d{4}-\d{2}-\d{2}\Z", t["expires"]) is not None and bool(time.strptime(t["expires"], "%Y-%m-%d"))
                except (TypeError, ValueError):
                    good = False
                _need(good, "check %s: expires must be YYYY-MM-DD" % n)
            extra = {"domain", "days", "expires"}
        elif t["type"] == "url":
            from urllib.parse import urlsplit
            try:
                u = urlsplit(str(t.get("url") or ""))
                u.port
                good = u.scheme in ("http", "https") and bool(u.hostname) and u.username is None and u.password is None \
                    and not any(ch.isspace() for ch in t["url"])
            except ValueError:
                good = False
            _need(good, "check %s: url must be http(s):// without user/password and without spaces" % n)
            extra = {"url", "status"}
            _need("status" not in t or _int_in(t["status"], 100, 599), "check %s: status must be 100-599" % n)
        else:
            _need(isinstance(t.get("host"), str) and re.match(r"^[A-Za-z0-9._:-]{1,253}$", t["host"]) is not None,
                  "check %s: host is required" % n)
            _need(_int_in(t.get("port"), 1, 65535), "check %s: port must be 1-65535" % n)
            extra = {"host", "port"}
        if t["type"] in ("tls", "url"):
            extra |= {"cert_days", "verify"}
            _need("cert_days" not in t or _int_in(t["cert_days"], 0, 365), "check %s: cert_days must be 0-365" % n)
            _need("verify" not in t or isinstance(t["verify"], bool), "check %s: verify must be true/false" % n)
        unknown = set(t) - extra - {"name", "type"}
        _need(not unknown, "check %s: unknown key: %s" % (n, ", ".join(sorted(unknown))))


def validate(cfg):
    _need(cfg.get("language") in ("en", "id"), "language must be \"en\" or \"id\"")
    sp = cfg.get("status_page")
    _need(isinstance(sp, dict) and all(isinstance(sp.get(k), bool) for k in ("enabled", "show_names")),
          "status_page.enabled and status_page.show_names must be true or false")
    _need(isinstance(cfg.get("interval_seconds"), int) and 5 <= cfg["interval_seconds"] <= 600,
          "interval_seconds must be an integer 5-600")
    _need(isinstance(cfg.get("fast_check_seconds"), int) and not isinstance(cfg["fast_check_seconds"], bool) and 0 <= cfg["fast_check_seconds"] <= 30,
          "fast_check_seconds must be an integer 0-30 (0 = disabled)")
    _need(cfg["slow_interval_seconds"] >= cfg["interval_seconds"],
          "slow_interval_seconds must not be smaller than interval_seconds")
    if not cfg["paths"].get("disk_path"):
        cfg["paths"]["disk_path"] = _home_of(str(cfg.get("run_user") or ""))
    for k, v in cfg["paths"].items():
        _need(isinstance(v, str) and v.startswith("/"), "paths.%s must be an absolute path" % k)
    _need(isinstance(cfg["processes"], list),
          "processes must be a list")
    names = set()
    procs = []
    for i, p in enumerate(cfg["processes"]):
        p = deep_merge(PROC_DEFAULTS, p)
        n = p.get("name")
        _need(isinstance(n, str) and re.match(r"^[A-Za-z0-9._-]{1,40}$", n or ""),
              "processes[%d].name is required, letters/digits/._- max 40" % i)
        _need(n not in names, "duplicate process name: %s" % n)
        names.add(n)
        _need(p["comm"] is None or (isinstance(p["comm"], str) and p["comm"]),
              "process %s: comm must be a process name or null" % n)
        _need(p["match_exact"] or p["match_contains"],
              "process %s: set match_exact or match_contains so the monitor knows which process" % n)
        _need(p["port"] is None or (isinstance(p["port"], int) and 1 <= p["port"] <= 65535),
              "process %s: port must be 1-65535 or null" % n)
        p["display_name"] = p["display_name"] or n
        procs.append(p)
    cfg["processes"] = procs
    lg = cfg["ledger"]
    _need(isinstance(lg["max_lines"], int) and lg["max_lines"] >= 50, "ledger.max_lines must be at least 50")
    _need(lg["hold_seconds"] >= 0, "ledger.hold_seconds must not be negative")
    tg = cfg["telegram"]
    _need(isinstance(tg["commands"], dict) and isinstance(tg["commands"].get("enabled"), bool), "telegram.commands.enabled must be true/false")
    _need(not tg["commands"]["enabled"] or tg["enabled"], "telegram.commands.enabled requires telegram.enabled=true")
    cm = tg["commands"]
    _need(isinstance(cm.get("allowed_user_ids"), list) and all(isinstance(x, int) and not isinstance(x, bool) for x in cm["allowed_user_ids"]),
          "telegram.commands.allowed_user_ids must be a list of numbers")
    up = cm.get("upgrade")
    _need(isinstance(up, dict) and isinstance(up.get("enabled"), bool), "telegram.commands.upgrade.enabled must be true/false")
    _need(not up["enabled"] or cm["enabled"], "upgrade.enabled requires telegram.commands.enabled=true")
    _need(not up["enabled"] or cm["allowed_user_ids"],
          "upgrade.enabled requires a non-empty allowed_user_ids (send /umon whoami to the bot to find your id)")
    _need(isinstance(up.get("filename"), str) and re.match(r"^[A-Za-z0-9._-]{1,64}\.zip$", up["filename"]) is not None,
          "upgrade.filename must be a plain .zip file name (no folder)")
    _need(up.get("dir") is None or (isinstance(up["dir"], str) and up["dir"].startswith("/")), "upgrade.dir must be an absolute path or null")
    _need(up.get("reload_dir") is None or (isinstance(up["reload_dir"], str) and up["reload_dir"].startswith("/")), "upgrade.reload_dir must be an absolute path or null (default: <home user>/umon)")
    if up.get("confirm") == "y" "a":    # value used by older configs
        up["confirm"] = "yes"
    _need(up.get("confirm") in ("hash", "yes"), "upgrade.confirm must be \"hash\" or \"yes\"")
    kl = cm.get("kill")
    _need(isinstance(kl, dict) and isinstance(kl.get("enabled"), bool), "telegram.commands.kill.enabled must be true/false")
    _need(not kl["enabled"] or cm["enabled"], "kill.enabled requires telegram.commands.enabled=true")
    _need(not kl["enabled"] or cm["allowed_user_ids"],
          "kill.enabled requires a non-empty allowed_user_ids (send /umon whoami to the bot to find your id)")
    _need(isinstance(kl.get("term_wait_seconds"), int) and not isinstance(kl["term_wait_seconds"], bool) and 1 <= kl["term_wait_seconds"] <= 30,
          "kill.term_wait_seconds must be 1-30")
    _need(isinstance(kl.get("protect_extra"), list) and all(isinstance(x, str) and x for x in kl["protect_extra"]),
          "kill.protect_extra must be a list of non-empty strings")
    dl = tg.get("daily")
    _need(isinstance(dl, dict) and isinstance(dl.get("enabled"), bool), "telegram.daily.enabled must be true/false")
    _need(isinstance(dl.get("at"), str) and re.match(r"^([01]\d|2[0-3]):[0-5]\d$", dl["at"]) is not None, "telegram.daily.at must be HH:MM (00:00-23:59)")
    vp = cfg["vps"]
    _need(vp["cpu_cap_percent"] is None or (isinstance(vp["cpu_cap_percent"], (int, float)) and not isinstance(vp["cpu_cap_percent"], bool) and 10 <= vp["cpu_cap_percent"] <= 6400),
          "vps.cpu_cap_percent must be 10-6400 or null")
    _need(isinstance(vp["sample_seconds"], (int, float)) and not isinstance(vp["sample_seconds"], bool) and 0.5 <= vp["sample_seconds"] <= 5,
          "vps.sample_seconds must be 0.5-5")
    for k in ("hot_cpu_percent", "hot_mem_percent"):
        _need(isinstance(vp[k], (int, float)) and not isinstance(vp[k], bool) and 20 <= vp[k] <= 100, "vps.%s must be 20-100" % k)
    for k, lo, hi in (("hot_load", 0.5, 1000), ("warn_fork", 1, 100000), ("light_user_percent", 0, 100)):
        _need(isinstance(vp[k], (int, float)) and not isinstance(vp[k], bool) and lo <= vp[k] <= hi, "vps.%s must be %s-%s" % (k, lo, hi))
    gd = vp["guardian"]
    _need(isinstance(gd, dict) and isinstance(gd.get("enabled"), bool) and isinstance(gd.get("protect_ssh"), bool), "vps.guardian.enabled/protect_ssh must be true/false")
    for k, lo, hi in (("watch_seconds", 1, 60), ("hold_seconds", 5, 600), ("cooldown_seconds", 60, 86400), ("probe_seconds", 1, 10)):
        _need(isinstance(gd.get(k), (int, float)) and not isinstance(gd.get(k), bool) and lo <= gd[k] <= hi, "vps.guardian.%s must be %s-%s" % (k, lo, hi))
    _need(isinstance(vp["labels"], list) and all(isinstance(x, dict) and isinstance(x.get("match"), str) and x["match"] and isinstance(x.get("name"), str) and x["name"] for x in vp["labels"]),
          "vps.labels must be a list of non-empty {match, name}")
    stt = vp["status"]
    _need(isinstance(stt, dict), "vps.status must be an object")
    _need(stt.get("cpu_ghz") is None or (isinstance(stt["cpu_ghz"], (int, float)) and not isinstance(stt["cpu_ghz"], bool) and 0.1 <= stt["cpu_ghz"] <= 200),
          "vps.status.cpu_ghz must be 0.1-200 or null")
    for k, lo, hi in (("history_minutes", 5, 1440), ("max_rows", 1, 30)):
        _need(isinstance(stt.get(k), int) and not isinstance(stt.get(k), bool) and lo <= stt[k] <= hi, "vps.status.%s must be an integer %d-%d" % (k, lo, hi))
    _need(stt.get("group_by") in ("folder", "label"), "vps.status.group_by must be folder or label")
    _need(isinstance(stt.get("folder_depth"), int) and not isinstance(stt.get("folder_depth"), bool) and 1 <= stt["folder_depth"] <= 4, "vps.status.folder_depth must be 1-4")
    _need(isinstance(stt.get("hide"), list) and all(isinstance(x, str) and x for x in stt["hide"]), "vps.status.hide must be a list of strings")
    _need(stt.get("layout") in ("new", "old"), "vps.status.layout must be new or old")
    if not stt.get("project_name"):
        stt["project_name"] = cfg.get("run_user") or "user"
    _need(isinstance(stt.get("project_name"), str) and re.match(r"^[A-Za-z0-9._-]{1,16}$", stt["project_name"]) is not None, "vps.status.project_name must be 1-16 letters/digits")
    for k in ("clusters", "other_clusters"):
        _need(isinstance(stt.get(k), list) and all(isinstance(g, list) and g and all(isinstance(x, str) and x for x in g) for g in stt[k]), "vps.status.%s must be a list of groups (lists of text patterns)" % k)
    _need(isinstance(stt.get("rename"), dict) and all(isinstance(a, str) and a and isinstance(b, str) and re.match(r"^[A-Za-z0-9._@-]{1,16}$", b) for a, b in stt["rename"].items()), "vps.status.rename must be an object name -> new name (1-16 letters/digits)")
    _need(isinstance(stt.get("decimals"), int) and not isinstance(stt.get("decimals"), bool) and 0 <= stt["decimals"] <= 2, "vps.status.decimals must be an integer 0-2")
    _need(isinstance(stt.get("disk"), bool), "vps.status.disk must be true/false")
    _need(isinstance(stt.get("disk_ttl_seconds"), int) and not isinstance(stt.get("disk_ttl_seconds"), bool) and 60 <= stt["disk_ttl_seconds"] <= 86400, "vps.status.disk_ttl_seconds must be 60-86400")
    _need(isinstance(stt.get("top_folders"), int) and not isinstance(stt.get("top_folders"), bool) and 0 <= stt["top_folders"] <= 10, "vps.status.top_folders must be 0-10")
    if not stt.get("top_root"):
        stt["top_root"] = _home_of(str(cfg.get("run_user") or ""))
    _need(isinstance(stt.get("top_root"), str) and stt["top_root"].startswith("/"), "vps.status.top_root must be an absolute path")
    _need(isinstance(stt.get("disk_paths"), dict) and all(isinstance(k, str) and k and isinstance(x, list) and all(isinstance(y, str) and y.startswith("/") for y in x) for k, x in stt["disk_paths"].items()),
          "vps.status.disk_paths must be an object row_name -> list of folders (absolute paths)")
    _need(isinstance(stt.get("hide_rows"), list) and all(isinstance(x, str) and x for x in stt["hide_rows"]), "vps.status.hide_rows must be a list of strings")
    _need(isinstance(stt.get("helpers"), list) and all(isinstance(x, str) and x for x in stt["helpers"]), "vps.status.helpers must be a list of strings")
    _need(isinstance(vp["hot_cycles"], int) and not isinstance(vp["hot_cycles"], bool) and 1 <= vp["hot_cycles"] <= 20, "vps.hot_cycles must be 1-20")
    _need(isinstance(vp["hot_alert"], bool), "vps.hot_alert must be true/false")
    _need(isinstance(vp["ignore_units"], list) and all(isinstance(x, str) for x in vp["ignore_units"]), "vps.ignore_units must be a list of strings")
    _need(isinstance(up.get("max_mb"), int) and 1 <= up["max_mb"] <= 32, "upgrade.max_mb must be 1-32")
    _need(isinstance(up.get("confirm_ttl_seconds"), int) and 60 <= up["confirm_ttl_seconds"] <= 3600, "upgrade.confirm_ttl_seconds must be 60-3600")
    _need(isinstance(cfg.get("run_user"), str) and re.match(r"^[a-z_][a-z0-9_-]{0,31}$", cfg["run_user"]) is not None,
          "run_user must be a valid Linux user name")
    _need(tg["min_severity"] in ("critical", "error", "warning"), "telegram.min_severity must be critical|error|warning")
    _need(isinstance(tg["max_per_cycle"], int) and 1 <= tg["max_per_cycle"] <= 20, "telegram.max_per_cycle 1-20")
    _need(tg["thread_id"] is None or (isinstance(tg["thread_id"], int) and not isinstance(tg["thread_id"], bool) and tg["thread_id"] > 0),
          "telegram.thread_id must be a positive integer or null")
    if tg["enabled"]:
        _need(tg["chat_id"] not in (None, ""), "telegram.chat_id is empty (run: sudo umon setup tg <TOKEN> <CHAT_ID>)")
        _need(isinstance(tg["token_file"], str) and tg["token_file"].startswith("/"), "telegram.token_file must be an absolute path")
    _need(isinstance(cfg["trends"], dict) and isinstance(cfg["trends"].get("enabled"), bool), "trends.enabled must be true/false")
    _validate_checks(cfg["checks"])
    ev = cfg["evidence"]
    _need(isinstance(ev, dict) and type(ev.get("verify_hours")) is int and 0 <= ev["verify_hours"] <= 168, "evidence.verify_hours must be 0-168")
    _need(isinstance(cfg["containers"], dict) and isinstance(cfg["containers"].get("enabled"), bool),
          "containers.enabled must be true/false")
    _need(isinstance(cfg["clock"], dict) and isinstance(cfg["clock"].get("enabled"), bool), "clock.enabled must be true/false")
    df = cfg["disk_forecast"]
    _need(isinstance(df, dict) and isinstance(df.get("enabled"), bool), "disk_forecast.enabled must be true/false")
    _need(type(df.get("days")) is int and 1 <= df["days"] <= 365, "disk_forecast.days must be 1-365")
    ml = cfg["mem_leak"]
    _need(isinstance(ml, dict) and isinstance(ml.get("enabled"), bool), "mem_leak.enabled must be true/false")
    for k, lo, hi in (("hours", 1, 168), ("min_growth_mb", 1, 100000), ("min_growth_percent", 1, 1000)):
        _need(type(ml.get(k)) is int and lo <= ml[k] <= hi, "mem_leak.%s must be %d-%d" % (k, lo, hi))
    cw = cfg["cpu_wait"]
    _need(isinstance(cw, dict) and isinstance(cw.get("enabled"), bool), "cpu_wait.enabled must be true/false")
    for k, hi in (("steal_percent", 100), ("iowait_percent", 100), ("minutes", 1440)):
        _need(type(cw.get(k)) is int and 1 <= cw[k] <= hi, "cpu_wait.%s must be 1-%d" % (k, hi))
    _need(isinstance(cfg["reboot"], dict) and isinstance(cfg["reboot"].get("enabled"), bool), "reboot.enabled must be true/false")
    sc = cfg["security"]
    _need(isinstance(sc, dict) and isinstance(sc.get("enabled"), bool), "security.enabled must be true/false")
    _need(isinstance(sc.get("auth_log"), str) and (not sc["auth_log"] or sc["auth_log"].startswith("/")),
          "security.auth_log must be an absolute path or empty")
    _need(_int_in(sc.get("fail_threshold"), 3, 1000), "security.fail_threshold must be 3-1000")
    _need(_int_in(sc.get("window_minutes"), 1, 1440), "security.window_minutes must be 1-1440")
    _need(isinstance(sc.get("watch_files"), list) and len(sc["watch_files"]) <= 30
          and all(isinstance(x, str) and x.startswith("/") for x in sc["watch_files"]),
          "security.watch_files must be a list of absolute paths (max 30)")
    al = cfg["alerts"]
    hhmm = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")
    _need(isinstance(al, dict) and isinstance(al.get("enabled"), bool), "alerts.enabled must be true/false")
    for k, lo, hi in (("dedup_minutes", 1, 1440), ("stable_minutes", 0, 120), ("repeat_hours", 1, 168)):
        _need(type(al.get(k)) is int and lo <= al[k] <= hi, "alerts.%s must be %d-%d" % (k, lo, hi))
    q = al.get("quiet")
    _need(isinstance(q, dict) and isinstance(q.get("from"), str) and isinstance(q.get("to"), str)
          and ((q["from"] == q["to"] == "") or (hhmm.match(q["from"]) and hhmm.match(q["to"]))), "alerts.quiet.from/to must be HH:MM (both) or empty")
    _need(al.get("summary") in ("off", "daily", "weekly"), "alerts.summary must be off|daily|weekly")
    _need(isinstance(al.get("summary_at"), str) and hhmm.match(al["summary_at"]) is not None, "alerts.summary_at must be HH:MM")
    for k in ("webhook_url", "discord_url", "ntfy_url"):
        if al.get(k):
            from .alerts import url_ok
            _need(url_ok(al[k]), "alerts.%s must be https (http loopback only)" % k)
    hb = cfg["heartbeat"]
    _need(isinstance(hb, dict) and isinstance(hb.get("enabled"), bool), "heartbeat.enabled must be true/false")
    _need(hb.get("url") is None or heartbeat.valid_url(hb["url"]), "heartbeat.url must be https://... without spaces (max 300 chars) or null")
    _need(not hb["enabled"] or hb.get("url"), "heartbeat.enabled requires heartbeat.url (set heartbeat.url in config.json)")
    _need(isinstance(hb.get("interval_seconds"), int) and not isinstance(hb["interval_seconds"], bool) and 60 <= hb["interval_seconds"] <= 3600,
          "heartbeat.interval_seconds must be an integer 60-3600")
    _need(isinstance(hb.get("timeout_seconds"), (int, float)) and not isinstance(hb["timeout_seconds"], bool) and 1 <= hb["timeout_seconds"] <= 30,
          "heartbeat.timeout_seconds must be 1-30")
    lg2 = cfg["logs"]
    _need(lg2["system_log"] is None or (isinstance(lg2["system_log"], str) and lg2["system_log"].startswith("/")),
          "logs.system_log must be an absolute path or null")
    _need(isinstance(lg2["ring_lines"], int) and 20 <= lg2["ring_lines"] <= 5000, "logs.ring_lines 20-5000")
    hp = cfg["helper"]
    _need(isinstance(hp["socket"], str) and hp["socket"].startswith("/run/"), "helper.socket must be an absolute path under /run/")
    _need(isinstance(hp["allow_units"], list) and all(isinstance(x, str) and x.endswith(".service") for x in hp["allow_units"]),
          "helper.allow_units must be a list of unit names ending in .service")
    _need(isinstance(hp["kill_system_procs"], bool), "helper.kill_system_procs must be true/false")
    _need(isinstance(hp["idle_exit_seconds"], int) and 0 <= hp["idle_exit_seconds"] <= 3600, "helper.idle_exit_seconds 0-3600")
    for rx in cfg["redact_extra_patterns"]:
        try:
            re.compile(rx)
        except re.error as e:
            raise ConfigError("redact_extra_patterns is invalid (%s): %s" % (rx, e))
    sh = cfg["shed"]
    _need(isinstance(sh, dict) and sh.get("mode", "off") in ("off", "dry_run", "act"), "shed.mode must be off|dry_run|act")
    if sh.get("mode", "off") != "off" or len(sh) > 1:          # module loaded only when used
        from . import shed as shedmod
        try:
            sc = shedmod.load_cfg(sh)
        except shedmod.ShedConfigError as e:
            raise ConfigError("shed: %s" % e)
        if sc["mode"] != "off":
            known = set(p["name"] for p in cfg["processes"])
            for s_ in sc["tier1"]["services"]:
                _need(s_.get("name") in known or s_.get("comm"),
                      "shed.tier1.services: %r is not in processes[] and has no comm (the monitor does not know which process)" % s_.get("name"))
    return cfg


def load(path):
    try:
        with open(path, "rb") as f:
            raw = json.loads(f.read().decode("utf-8"))
    except IOError as e:
        raise ConfigError("cannot read config %s: %s" % (path, e))
    except ValueError as e:
        raise ConfigError("config %s is not valid JSON: %s" % (path, e))
    return validate(deep_merge(DEFAULTS, raw))
