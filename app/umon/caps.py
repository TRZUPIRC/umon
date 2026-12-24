"""Detects the shell's privilege class & an on/off feature matrix in umon status style."""
import os
import shutil
import subprocess


def detect_env():
    euid = os.geteuid()
    is_root = (euid == 0)
    from .util import in_sudo_group, sudo_nopass
    has_sudo = sudo_nopass() or in_sudo_group()
    sysd_root = False
    try:
        r = subprocess.run(["systemctl", "is-active", "umondb"], capture_output=True, text=True, timeout=2)
        sysd_root = (r.stdout.strip() == "active")
    except Exception:
        pass
    has_user_sysd = False
    try:
        r = subprocess.run(["systemctl", "--user", "is-system-running"], capture_output=True, text=True, timeout=2)
        has_user_sysd = r.stdout.strip() in ("running", "degraded")
    except Exception:
        pass
    hidepid = False
    try:
        pids = [int(p) for p in os.listdir("/proc") if p.isdigit()]
        hidepid = not any(os.stat(f"/proc/{p}").st_uid == 0 for p in pids[:15] if os.path.exists(f"/proc/{p}"))
    except Exception:
        pass
    if is_root or sysd_root:
        pclass, label = "KERNEL SENTINEL", "Root / Sudo Full"
    elif has_sudo:
        pclass, label = "KERNEL SENTINEL", "Sudo Ready"
    elif has_user_sysd:
        pclass, label = "DAEMON GUARDIAN", "User Space + Systemd"
    else:
        pclass, label = "USER SANDBOX", "Restricted Shell / Non-Sudo"
    return {
        "uid": euid,
        "euid": euid,
        "is_root": is_root or sysd_root,
        "has_sudo": has_sudo,
        "sysd_root": sysd_root,
        "has_user_sysd": has_user_sysd,
        "usr_systemd": has_user_sysd,
        "has_cron": bool(shutil.which("crontab")),
        "hidepid": hidepid,
        "proc_all": not hidepid,
        "pclass": pclass,
        "label": label,
    }


def build_groups(env):
    root_ok = env["is_root"] or env["has_sudo"]
    proc_ok = env["proc_all"]
    bg_ok = root_ok or env["usr_systemd"] or env["has_cron"]

    return [
        ("TELEMETRY & CLI", [
            ("CPU/RAM/Disk monitor", True, "core"),
            ("Cause forensics & history", True, "core"),
            ("Auto-discover apps", True, "core"),
            ("Telegram bot & alerts", True, "optional"),
            ("Discord/Ntfy webhook", True, "optional"),
        ]),
        ("INTRUSION GUARD", [
            ("Scan /tmp & (deleted)", True, "account" if not proc_ok else "full"),
            ("Auto-kill SIGKILL", True, "account" if not proc_ok else "full"),
            ("Reverse shell detection", True, "account" if not proc_ok else "full"),
            ("Local port healthcheck", True, "core"),
            ("Audit other users' processes", proc_ok, "blocked by hidepid/root"),
        ]),
        ("SYSTEM & EMERGENCY", [
            ("Automatic background daemon", bg_ok, "systemd/nohup"),
            ("Nice -10 priority", root_ok, "needs root"),
            ("OOM immunity (-500/-900)", root_ok, "needs root"),
            ("SSH anti-kill protection", root_ok, "needs root"),
            ("System service control", root_ok, "needs root"),
        ]),
    ]


def render_caps(env=None):
    env = env or detect_env()
    groups = build_groups(env)
    total = sum(len(items) for _, items in groups)
    active = sum(1 for _, items in groups for _, ok, _ in items if ok)
    pct = int(round((active / total) * 100)) if total else 0

    lines = [
        f"CLASS   : {env['pclass']} ({env['label']})",
        f"FEATURES: {active}/{total} on ({pct}%) · uid={env['uid']}",
        "--------------------------------------",
    ]
    for gname, items in groups:
        on_cnt = sum(1 for _, ok, _ in items if ok)
        lines.append(f"[ {gname:<22} {on_cnt}/{len(items)} ]")
        for fname, ok, note in items:
            mark = "ON " if ok else "OFF"
            tail = f" ({note})" if (not ok or note in ("account", "full")) else ""
            lines.append(f"  {mark} {fname}{tail}")
    if active < total:
        lines.append("--------------------------------------")
        lines.append("Info: OFF features are locked by root/OS limits.")
    return "\n".join(lines)


if __name__ == "__main__":
    print(render_caps())
