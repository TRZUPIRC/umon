import grp, json, os, pwd, shutil, socket, sys
from pathlib import Path

def _resolve_home():
    env_h = os.environ.get("UMON_HOME")
    if env_h and Path(env_h).exists():
        return Path(env_h)
    pkg_h = Path(__file__).resolve().parents[2]
    if (pkg_h / "config").exists():
        return pkg_h
    sudo_u = os.environ.get("SUDO_USER")
    if sudo_u:
        cand = Path("/home") / sudo_u / "umon"
        if cand.exists():
            return cand
    return Path.home() / "umon"

UMON_HOME = _resolve_home()

def _jload(path, default):
    if path.exists():
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            pass
    return default

def _scan_procs():
    procs, total = [], 0
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        total += 1
        try:
            uid = os.stat(f"/proc/{name}").st_uid
            with open(f"/proc/{name}/cmdline", "rb") as f:
                cmd = f.read().replace(b"\x00", b" ").decode("utf-8", "ignore").strip()
                if cmd:
                    procs.append((uid, cmd))
        except Exception:
            pass
    return total, procs

def _can_read_dmesg():
    if os.geteuid() == 0 or os.access("/dev/kmsg", os.R_OK):
        return True
    try:
        return Path("/proc/sys/kernel/dmesg_restrict").read_text().strip() == "0"
    except Exception:
        return False

def _has_nopass_sudo():
    from .util import sudo_nopass
    return sudo_nopass()

def collect_capabilities():
    euid, uid, gid = os.geteuid(), os.getuid(), os.getgid()
    is_root = euid == 0
    try:
        pw = pwd.getpwuid(uid)
        user = pw.pw_name
        shell = os.path.basename(pw.pw_shell or "/bin/bash")
    except Exception:
        user, shell = str(uid), "bash"

    in_sudo = False
    try:
        for g in grp.getgrall():
            if g.gr_name in ("sudo", "wheel", "admin") and (user in g.gr_mem or g.gr_gid == gid):
                in_sudo = True
                break
    except Exception:
        pass

    nopass_sudo = _has_nopass_sudo()
    total_pids, procs = _scan_procs()
    snap = _jload(UMON_HOME / "data" / "snapshot.json", {})
    cfg = _jload(UMON_HOME / "config" / "config.json", {})
    q_data = _jload(UMON_HOME / "run" / "quarantine.json", {})
    meta = _jload(UMON_HOME / "config" / "install_meta.json", {})

    if not meta:
        global_bin = Path("/usr/local/bin/umon").exists()
        meta = {
            "mode": "system-sudo" if global_bin else "user-local",
            "installed_by": user,
            "daemon_owner": "root" if global_bin else user,
            "bin_path": "/usr/local/bin/umon" if global_bin else (shutil.which("umon") or "umon"),
            "installed_at": "-"
        }

    d_uids = [u for u, c in procs if "umon.cli daemon" in c or "umondb" in c]
    t_uids = [u for u, c in procs if "umontg" in c]
    w_uids = [u for u, c in procs if "umon.cli web" in c]

    daemon_on = bool(d_uids) or bool(snap.get("collector", {}).get("healthy"))
    daemon_owner = "root" if 0 in d_uids else (user if d_uids else meta.get("daemon_owner", "root"))
    tg_on = bool(t_uids) or bool(cfg.get("telegram", {}).get("enabled"))
    web_on = bool(w_uids)
    snap_ok = (UMON_HOME / "data" / "snapshot.json").exists()
    all_fd = os.access("/proc/1/fd", os.R_OK)
    dmesg_ok = _can_read_dmesg()
    q_cnt = len(q_data) if isinstance(q_data, (list, dict)) else 0
    root_hint = "need sudo" if (in_sudo and not is_root) else "need root"

    sections = [
        ("TELEMETRY & CORE", [
            ("CPU/RAM/Disk Metrics", "ok", "active"),
            ("Process List & Group", "ok", f"{total_pids} PID"),
            ("Port & Socket Scan", "ok" if all_fd else "lim", "all PIDs" if all_fd else "user only"),
            ("Collector Daemon", "ok" if daemon_on else "off", f"on ({daemon_owner})" if daemon_on else "off"),
            ("6H History Snapshot", "ok" if snap_ok else "off", "ready" if snap_ok else "empty"),
        ]),
        ("SHIELD & PROCESS CONTROL", [
            (f"User Control ({user[:10]})", "ok", "full"),
            ("Quarantine Shield (q)", "ok", f"armed ({q_cnt})"),
            ("Root Process Control", "ok" if (is_root or nopass_sudo) else "off", "full" if (is_root or nopass_sudo) else root_hint),
            ("Systemd Unit Restart", "ok" if (is_root or nopass_sudo) else "off", "full" if (is_root or nopass_sudo) else root_hint),
            ("Kernel Nice (-20)", "ok" if is_root else "lim", "full" if is_root else "limited"),
        ]),
        ("ADD-ONS & DIAGNOSTICS", [
            ("Web UI & Web-FTP", "ok" if web_on else "off", "online" if web_on else "off"),
            ("Web Terminal", "ok" if web_on else "off", f"{user[:10]}" if web_on else "off"),
            ("Telegram Bot (umontg)", "ok" if tg_on else "off", "online" if tg_on else "off"),
            ("Kernel Log (dmesg)", "ok" if dmesg_ok else "off", "readable" if dmesg_ok else "locked"),
        ]),
    ]

    ok_cnt = sum(1 for _, items in sections for _, st, _ in items if st == "ok")
    lim_cnt = sum(1 for _, items in sections for _, st, _ in items if st == "lim")
    off_cnt = sum(1 for _, items in sections for _, st, _ in items if st == "off")
    tot_cnt = ok_cnt + lim_cnt + off_cnt

    return {
        "host": socket.gethostname(),
        "user": user,
        "uid": uid,
        "gid": gid,
        "is_root": is_root,
        "in_sudo": in_sudo,
        "nopass_sudo": nopass_sudo,
        "shell": shell,
        "home": str(UMON_HOME),
        "install": meta,
        "summary": {"ok": ok_cnt, "limited": lim_cnt, "off": off_cnt, "total": tot_cnt},
        "sections": [{"title": t, "items": [{"name": n, "status": s, "detail": d} for n, s, d in it]} for t, it in sections],
    }

def run_cap(argv=None):
    argv = list(argv or [])
    if "--json" in argv:
        print(json.dumps(collect_capabilities(), indent=2))
        return 0

    use_color = sys.stdout.isatty() and "--no-color" not in argv and not os.environ.get("NO_COLOR")
    G = "\033[1;32m" if use_color else ""
    Y = "\033[1;33m" if use_color else ""
    R = "\033[1;31m" if use_color else ""
    C = "\033[1;36m" if use_color else ""
    D = "\033[2m" if use_color else ""
    Z = "\033[0m" if use_color else ""

    data = collect_capabilities()
    sm = data["summary"]
    ins = data["install"]
    inst_lbl = f"{C}{ins.get('mode', 'user-local').upper()}{Z} ({ins.get('installed_by', data['user'])})"
    mode_lbl = f"{G}ROOT{Z}" if data["is_root"] else f"{Y}USER{Z}"
    sudo_lbl = "root (uid 0)" if data["is_root"] else ("yes (nopass)" if data["nopass_sudo"] else ("sudo group" if data["in_sudo"] else "no"))

    W = 38
    print("=" * W)
    print(f"[{C}{data['host']}{Z}] UMON CAPABILITIES ({sm['ok']}/{sm['total']})")
    print(f"Install : {inst_lbl}")
    print(f"Session : {data['user']} ({data['uid']}) · {mode_lbl}")
    print(f"Sudo    : {sudo_lbl} · {data['shell']}")
    print("=" * W)

    for sec in data["sections"]:
        sec_ok = sum(1 for x in sec["items"] if x["status"] == "ok")
        sec_tot = len(sec["items"])
        hdr_cnt = f"[{sec_ok}/{sec_tot}]"
        pad = max(1, W - len(sec["title"]) - len(hdr_cnt))
        print(f"{sec['title']}{' ' * pad}{C}{hdr_cnt}{Z}")
        print("-" * W)
        for it in sec["items"]:
            st = it["status"]
            tag = f"{G}[OK]{Z}" if st == "ok" else (f"{Y}[~~]{Z}" if st == "lim" else f"{R}[--]{Z}")
            left = f"{tag} {it['name']}"
            raw_len = 5 + len(it["name"])
            gap = max(1, W - raw_len - len(it["detail"]))
            det = f"{G}{it['detail']}{Z}" if st == "ok" else (f"{Y}{it['detail']}{Z}" if st == "lim" else f"{D}{it['detail']}{Z}")
            print(f"{left}{' ' * gap}{det}")
        print()

    print("=" * W)
    print("ACCESS & ADD-ON SUMMARY")
    print("-" * W)
    print(f"• Active (Green) : {G}{sm['ok']}{Z}/{sm['total']} features")
    print(f"• Limited / Off  : {Y}{sm['limited']}{Z} lim · {R}{sm['off']}{Z} off/root")
    print(f"• Add-on Toggle  : {C}umon web{Z} | {C}tg on{Z}")
    if not data["is_root"]:
        _own = ins.get("daemon_owner", "root")
        try:
            import pwd
            _uid = pwd.getpwnam(_own).pw_uid
        except Exception:
            _uid = 0 if _own == "root" else "?"
        print(f"• Daemon owner   : {C}{_own}{Z} (UID {_uid})")
        if data["in_sudo"]:
            print(f"• Run {C}sudo umon cap{Z} for full ROOT.")
    else:
        print(f"• {G}FULL SENTINEL:{Z} UID 0 privileges.")
    print("=" * W)
    return 0

if __name__ == "__main__":
    raise SystemExit(run_cap(sys.argv[1:]))
