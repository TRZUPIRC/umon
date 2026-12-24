"""Handling advice (remedies) attached to Telegram messages. Text only; nothing is executed.

Principle: real steps plus copy-ready commands, honest about uncertainty (same as a "guess"), and short
(Telegram is limited to 3500 characters; advice goes BEFORE the traceback so it is not cut off).
"""


from .i18n import tr


def _fmt(lines, **kw):
    return [("- " + ln.format(**kw)) for ln in lines]


_STATUS = "Check: sudo systemctl status {unit} ; log: sudo journalctl -u {unit} --since '-10min' --no-pager | tail -40"
_DUMP = "If it repeats: collect a core dump (ulimit -c unlimited) and get a backtrace; consider updating the software"

# kind -> (what happened, remedies)
_GENERIC = {
    "killed_signal": ("was killed by a signal", [_STATUS, "Check RAM and the kernel log: free -m ; sudo journalctl -k --since '-15min' | tail -20"]),
    "oom_killed": ("was killed because memory ran out", ["See the biggest users: ps aux --sort=-rss | head -8 ; free -m", "Lower the service's memory use, or add swap/RAM"]),
    "resource_limit": ("hit a container limit", ["Check the failcnt column: cat /proc/user_beancounters", "Reduce processes/open files or ask the provider for a higher limit"]),
    "segfault": ("crashed with a segmentation fault", [_STATUS, _DUMP]),
    "abort": ("aborted itself", [_STATUS, _DUMP]),
    "python_traceback": ("failed with a Python error", ["Fix the line named in the traceback", "sudo systemctl restart {unit}"]),
    "start_failed": ("failed to start", [_STATUS, "Check for a port conflict: ss -ltnp ; check the config and file permissions"]),
    "config_error": ("has a config or port problem", [_STATUS, "Check for a port conflict: ss -ltnp ; fix the config, then restart {unit}"]),
    "hang_watchdog": ("is alive but stuck", ["sudo systemctl restart {unit}", "Look for network or disk calls without a timeout"]),
    "exit_nonzero": ("exited with an error code", [_STATUS]),
    "external_restart": ("was stopped from outside (not a crash)", ["If it was not you: last -x | head"]),
    "unknown": ("stopped and no cause was recorded", [_STATUS]),
}


_WARN = {
    "DISK_FORECAST": ["Find what is growing: du -xh / --max-depth=3 | sort -h | tail ; check logs (journalctl --disk-usage) and backups"],
    "STEAL_HIGH": ["The host is taking CPU time from this VPS: confirm with vmstat 5 (column st), then ask your provider or move the VPS"],
    "IOWAIT_HIGH": ["Processes are waiting on disk: see vmstat 5 (column wa) and iotop -o; also check for heavy swapping (free -m)"],
    "PROCESS_DOWN": ["Check: sudo systemctl status {unit} ; if it is down: sudo systemctl restart {unit}"],
    "PROCESS_HUNG": ["Port not responding: sudo systemctl restart {unit}; check fds (ls /proc/PID/fd | wc -l) and calls without a timeout"],
    "CRASH_LOOP": ["Repeated crashes: first sudo systemctl stop {unit}, read the cause of the last crash, fix it, then start again"],
    "RESTARTS_HIGH": ["Restarting too often: see sudo journalctl -u {unit} --since '-24h' | grep -iE 'exited|killed'"],
    "LOW_MEMORY": ["Low RAM: ps aux --sort=-rss | head -8 ; stop or shrink what you do not need, consider swap"],
    "DISK_FULL": ["Disk full: du -xh /home --max-depth=2 | sort -h | tail ; remove old logs and archives"],
    "NUMFILE_HIGH": ["Open files near the limit: ls /proc/PID/fd | wc -l ; look for an fd leak (unclosed connections/logs)"],
    "NUMFILE_FAILCNT": ["Container file limit reached: cat /proc/user_beancounters ; reduce open fds or ask for a higher limit"],
    "MEM_LEAK": ["memory is not being released: check recent changes or plugins; restart the service in a quiet hour as a stopgap"],
    "FD_LEAK": ["fds keep rising: suspect code opening connections/files without closing them; schedule restarts as a stopgap"],
    "CHECK_FAILED": ["Check the service and its network, then test again: umon check"],
    "CHECK_DOMAIN": ["Renew the domain at your registrar and turn on auto-renew"],
    "CHECK_BACKUP": ["Check the backup job's log, free disk space and schedule, then run it once by hand"],
    "CHECK_CERT": ["Renew that service's certificate (e.g. certbot renew), then reload the service"],
    "INODE_FULL": ["Inodes running low: du --inodes -x / | sort -n | tail ; delete piles of small files (cache/sessions/queues)"],
    "SEC_UPDATES": ["Install security updates (Ubuntu/Debian: sudo apt-get update && sudo apt-get upgrade)"],
    "TLS_CERT_EXPIRING": ["Renew the certificate: issue a new one (e.g. certbot renew), then reload the service"],
    "SOURCE_DOWN": ["One of umon's data sources is unreadable: sudo umon doctor"],
    "VPS_HOT": ["Send /umon procs to see all processes (real CPU per account/service); stop the resource hog: /umon kill <pid> (if kill is enabled)",
                "Over SSH if you can still log in: sudo umon status ; kill -9 <pid> ; if the unit comes back: sudo systemctl stop <unit>"],
}

def for_warning(code, unit=None, lang="en"):
    lines = _WARN.get(code)
    return _fmt([tr(lang, x) for x in lines], unit=unit or "<unit>") if lines else []


def narrative(c, unit=None, lang="en"):
    """Short explanation of one crash with ordered fixes. c = crash record."""
    unit = unit or "<unit>"
    what, lines = _GENERIC.get(c.get("kind") or "unknown") or _GENERIC["unknown"]
    fix = "  ".join("%d) %s" % (i, tr(lang, f).format(unit=unit)) for i, f in enumerate(lines, 1))
    return "\n".join(("\U0001F9ED %s %s." % (unit, tr(lang, what)), "\U0001F527 " + fix))
