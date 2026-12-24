import base64, grp, hashlib, hmac, json, os, pwd, secrets, shutil, signal, socket, stat, subprocess, sys, threading, time

def _has_sudo_nopass():
    if PANEL_MODE:          # no sudo at all: root actions exist only if the helper socket does
        from .helper import DEFAULT_SOCKET
        return os.path.exists(DEFAULT_SOCKET)
    if os.geteuid() == 0:
        return True
    try:
        from .util import sudo_nopass
        if sudo_nopass():
            return True
    except Exception:
        pass
    try:
        meta_f = Path(os.environ.get("UMON_HOME", Path.home() / "umon")) / "config/install_meta.json"
        if meta_f.exists() and '"system-sudo"' in meta_f.read_text(encoding="utf-8"):
            return True
    except Exception:
        pass
    return False

def _pid_unit(pid):
    try:
        with open(f"/proc/{pid}/cgroup", encoding="utf-8", errors="ignore") as f:
            for ln in f:
                if ".service" in ln:
                    seg = ln.strip().split("/")[-1]
                    if seg.endswith(".service"):
                        return seg
    except Exception:
        pass
    return ""

from http.cookies import SimpleCookie
try:
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
except ImportError:
    from http.server import BaseHTTPRequestHandler, HTTPServer
    from socketserver import ThreadingMixIn
    class ThreadingHTTPServer(ThreadingMixIn, HTTPServer):
        daemon_threads = True
from pathlib import Path
from . import webaccount, webguard, webtls
from . import websession
from . import webi18n
from .i18n import tr
from urllib.parse import parse_qs, quote, unquote, urlparse
try:
    from umon import adminlease as _adm_lease
except Exception:          # fail closed: without the lease module, admin features never activate
    _adm_lease = None

from . import VERSION as UMON_VERSION
UMON_HOME = Path(os.environ.get("UMON_HOME", Path.home() / "umon"))
def _get_fs_root():
    try:
        u = _target_linux_user() if "_target_linux_user" in globals() else os.environ.get("SUDO_USER") or ""
        if u and u != "root":
            return Path(pwd.getpwnam(u).pw_dir).resolve()
    except Exception:
        pass
    return Path.home().resolve()
FS_ROOT = _get_fs_root()
WEB_VAR_DIR = Path(os.environ.get("UMON_WEB_DIR") or ("/var/lib/umon-web" if str(UMON_HOME) == "/opt/umon" else str(UMON_HOME / "web-state")))
AUTH_FILE = WEB_VAR_DIR / "web_auth.json"
PANEL_MODE = webaccount.sys_user("") == webaccount.PANEL_USER
if PANEL_MODE:          # the panel cannot read your home: terminal and file manager get their own folder
    FS_ROOT = WEB_VAR_DIR / "files"
LOCK_FILE = WEB_VAR_DIR / "web_lock.json"
SESSION_TTL = websession.IDLE
PAGE_MB = os.sysconf("SC_PAGE_SIZE") / 1048576
CLK_TCK = os.sysconf("SC_CLK_TCK")
MAX_UPLOAD = 64 * 1024 * 1024
MAX_BODY = 64 * 1024      # JSON requests; uploads have their own limit
SAFE_NAMES = {"systemd", "init", "sshd", "cloudflared", "dbus-daemon"}
SAFE_UNITS = {
    "systemd.service", "init.service", "sshd.service", "ssh.service",
    "cloudflared.service", "dbus.service", "dbus-daemon.service",
    "umondb.service", "umontg.service", "networking.service",
    "network-manager.service", "NetworkManager.service", "systemd-journald.service"
}
CC_MAP = {
    "ID": "Indonesia", "SG": "Singapore", "MY": "Malaysia", "US": "United States",
    "JP": "Japan", "KR": "South Korea", "AU": "Australia", "DE": "Germany",
    "NL": "Netherlands", "GB": "United Kingdom", "FR": "France", "IN": "India", "CN": "China",
    "HK": "Hong Kong", "TW": "Taiwan", "TH": "Thailand", "VN": "Vietnam",
    "PH": "Philippines", "RU": "Russia", "BR": "Brazil", "CA": "Canada", "T1": "Tor Network"
}
_PREV_CPU, _PREV_PROC, _UIDS, _DCACHE = None, {}, {}, (0, [])
_LIVE_LOCK = threading.Lock()
_LOGIN_LOCK = threading.Lock()
_LIVE_CACHE = [0.0, None]

def _target_linux_user():
    m = _jload(UMON_HOME / "config" / "install_meta.json", {})
    u = str(m.get("installed_by") or os.environ.get("SUDO_USER") or "").strip()
    if u and u != "root": return u
    try: return pwd.getpwuid(UMON_HOME.stat().st_uid).pw_name
    except Exception: return pwd.getpwuid(os.getuid()).pw_name

def _get_auth():
    d = dict(_get_auth_base())
    # the session key includes the TOTP key: toggling 2FA cancels old sessions
    d["secret"] += str((webguard.load(WEB_VAR_DIR) or {}).get("totp", ""))
    return d

def _get_auth_base():
    d = webaccount.load(AUTH_FILE.parent)
    if not d.get("secret"):     # no account yet: session key only, all logins are refused
        d = {"user": _target_linux_user(), "secret": secrets.token_hex(32)}
        webaccount.save(AUTH_FILE.parent, d)
    return d

def _trust_proxy():
    return os.environ.get("UMON_TRUST_PROXY") == "1"

def _trend_points(rng):
    from . import lean, trends
    if rng not in trends.RANGES:
        rng = "24h"
    base = (lean.read_cfg_best_effort().get("paths") or {}).get("base") or str(UMON_HOME / "data")
    return {"ok": True, "points": trends.read(os.path.join(base, trends.NAME), rng)}

def _make_pow_challenge(ip, sec):
    ts, rnd = int(time.time()), secrets.token_hex(8)
    sig = hmac.new(sec.encode(), f"{ip}|{ts}|{rnd}".encode(), hashlib.sha256).hexdigest()[:24]
    return f"{ts}.{rnd}.{sig}"

def _verify_pow(ch, nonce, ip, sec):
    try:
        ts_s, rnd, sig = str(ch).split(".", 2)
        if abs(time.time() - int(ts_s)) > 300: return False
        exp = hmac.new(sec.encode(), f"{ip}|{int(ts_s)}|{rnd}".encode(), hashlib.sha256).hexdigest()[:24]
        return hmac.compare_digest(sig, exp) and hashlib.sha256(f"{ch}:{nonce}".encode()).hexdigest().startswith("000")
    except Exception: return False

def _jload(path, default):
    if path.exists():
        try: return json.loads(path.read_text(encoding="utf-8"))
        except Exception: pass
    return default

def _jsave(path, data):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data), encoding="utf-8")
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)

def _client_info(headers, addr):
    peer = addr[0] if addr else ""
    trusted_proxy = (os.environ.get("UMON_TRUST_PROXY") == "1") and peer in ("127.0.0.1", "::1", "::ffff:127.0.0.1")
    ip = ""
    if trusted_proxy:
        # earlier entries and CF-Connecting-IP can be sent by the client itself
        ip = headers.get("X-Forwarded-For", "").split(",")[-1].strip()
    if not ip:
        ip = peer or "unknown"
    cc = headers.get("CF-IPCountry", "").strip().upper() if trusted_proxy else ""
    if not cc or cc == "XX":
        country = "Local / Direct" if ip.startswith(("127.", "10.", "192.168.")) else "Unknown"
        cc = "--"
    else:
        country = CC_MAP.get(cc, cc)
    return ip, cc, country

def _sign_session(user, secret, ip=None):
    return websession.create(WEB_VAR_DIR, secret, ip)

def _session_token(cookie_hdr):
    c = SimpleCookie()
    try: c.load(cookie_hdr or "")
    except Exception: return ""
    m = c.get("umon_sid")
    return m.value if m else ""

def _verify_session(cookie_hdr, auth, ip=None):
    tok = _session_token(cookie_hdr)
    return bool(tok) and websession.check(WEB_VAR_DIR, tok, auth["secret"], ip)

def _uname(uid):
    if uid not in _UIDS:
        try: _UIDS[uid] = pwd.getpwuid(uid).pw_name
        except Exception: _UIDS[uid] = str(uid)
    return _UIDS[uid]

def _os_specs():
    os_name, ghz = "Linux", ""
    try:
        with open("/etc/os-release") as f:
            for ln in f:
                if ln.startswith("PRETTY_NAME="):
                    os_name = ln.split("=", 1)[1].strip().strip('"').replace(" LTS", "")
                    break
    except Exception: pass
    try:
        with open("/proc/cpuinfo") as f:
            for ln in f:
                if ln.startswith("cpu MHz"):
                    mhz = float(ln.split(":", 1)[1].strip())
                    ghz = f"{mhz / 1000:.1f}GHz"
                    break
    except Exception: pass
    virt = "Dedicated / Bare-Metal"
    if Path("/proc/vz").exists() and not Path("/proc/bc").exists():
        virt = "OpenVZ"
    elif Path("/proc/bc").exists():
        virt = "OpenVZ / Virtuozzo"
    else:
        dmi = ""
        for df in ("/sys/class/dmi/id/product_name", "/sys/class/dmi/id/sys_vendor", "/sys/hypervisor/type"):
            try:
                if Path(df).exists(): dmi += " " + Path(df).read_text(errors="ignore").strip().lower()
            except Exception: pass
        if "kvm" in dmi or "qemu" in dmi: virt = "KVM / QEMU"
        elif "vmware" in dmi: virt = "VMware"
        elif "microsoft" in dmi or "hyper-v" in dmi: virt = "Hyper-V"
        elif "xen" in dmi: virt = "Xen"
        elif "lxc" in dmi or "docker" in dmi: virt = "Container (LXC)"
    net_mode = "Public IPv4"
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("1.1.1.1", 80))
        lip = s.getsockname()[0]
        s.close()
        if lip.startswith(("10.", "192.168.")) or (lip.startswith("172.") and 16 <= int(lip.split(".")[1]) <= 31) or lip.startswith("100."):
            net_mode = f"NAT ({lip})"
    except Exception:
        net_mode = "IPv6 / Local"
    virt_short = virt.split("/")[0].strip()
    return os_name, ghz, virt_short, {"virt": virt, "net": net_mode}

def _dir_mb(p):
    tot, stk = 0, [p]
    while stk:
        cur = stk.pop()
        try:
            with os.scandir(cur) as it:
                for e in it:
                    if e.is_symlink(): continue
                    if e.is_dir(follow_symlinks=False): stk.append(e.path)
                    else: tot += e.stat(follow_symlinks=False).st_size
        except Exception: pass
    return round(tot / 1048576, 1)

def _disk_top():
    global _DCACHE
    now = time.time()
    if now - _DCACHE[0] < 90 and _DCACHE[1]: return _DCACHE[1]
    out = []
    try:
        with os.scandir(FS_ROOT) as it:
            for e in it:
                if e.is_dir(follow_symlinks=False):
                    out.append({"name": e.name, "mb": _dir_mb(e.path)})
        out.sort(key=lambda x: x["mb"], reverse=True)
    except Exception: pass
    _DCACHE = (now, out[:30])
    return _DCACHE[1]

def _net_stats():
    rx = tx = 0
    ifaces = []
    try:
        with open("/proc/net/dev") as f:
            for ln in list(f)[2:]:
                if ":" not in ln: continue
                iface, rest = ln.split(":", 1)
                iface = iface.strip()
                if iface == "lo": continue
                v = rest.split()
                irx, itx = int(v[0]), int(v[8])
                rx += irx; tx += itx
                ifaces.append({"name": iface, "rx": round(irx / 1048576, 1), "tx": round(itx / 1048576, 1)})
    except Exception: pass
    ips = []
    try:
        for res in socket.getaddrinfo(socket.gethostname(), None):
            ip = res[4][0]
            if not ip.startswith(("127.", "::1")) and ip not in ips:
                ips.append(ip)
    except Exception: pass
    return round(rx / 1048576, 1), round(tx / 1048576, 1), ifaces, ips[:3]

def _listening_ports(proc_map):
    ino_owner = {}
    if sys.platform.startswith("freebsd"):      # bsdproc: inode = owner PID
        ino_owner = {str(pid): (pid, p["name"], p["user"]) for pid, p in proc_map.items()}
    for pid, pinfo in proc_map.items():
        fd_dir = f"/proc/{pid}/fd"
        try:
            for fd in os.listdir(fd_dir):
                try:
                    lnk = os.readlink(f"{fd_dir}/{fd}")
                    if lnk.startswith("socket:[") and lnk.endswith("]"):
                        ino_owner[lnk[8:-1]] = (pid, pinfo["name"], pinfo["user"])
                except Exception: pass
        except Exception: pass
    found = {}
    for fn in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(fn) as f:
                for ln in list(f)[1:]:
                    cols = ln.split()
                    if len(cols) >= 10 and cols[3] == "0A":
                        port = int(cols[1].split(":")[1], 16)
                        ino = cols[9]
                        if port not in found or found[port][0] == 0:
                            found[port] = ino_owner.get(ino, (0, "system / root", "root"))
        except Exception: pass
    return [{"port": pt, "pid": found[pt][0], "name": found[pt][1], "user": found[pt][2]} for pt in sorted(found)]

def _priv_info(cur_user, procs):
    uid, gid = os.getuid(), os.getgid()
    is_root = os.geteuid() == 0
    in_sudo = False
    try:
        for g in grp.getgrall():
            if g.gr_name in ("sudo", "wheel", "admin") and (cur_user in g.gr_mem or g.gr_gid == gid):
                in_sudo = True; break
    except Exception: pass
    try: shell = pwd.getpwuid(uid).pw_shell
    except Exception: shell = "/bin/bash"
    d_usr = next((p["user"] for p in procs if "umon.cli daemon" in p["cmd"]), "-")
    tg_usr = next((p["user"] for p in procs if "umontg" in p["cmd"]), "-")
    locks = _jload(LOCK_FILE, {})
    now = time.time()
    blocked = sum(1 for v in locks.values() if v.get("until", 0) > now)
    return {
        "user": cur_user, "uid": uid, "gid": gid, "is_root": is_root, "in_sudo": in_sudo,
        "home": str(FS_ROOT), "shell": shell, "daemon_user": d_usr, "tg_user": tg_usr,
        "blocked_ips": blocked
    }

def _get_cap():
    try:
        from umon.cap import collect_capabilities
        return collect_capabilities()
    except Exception:
        return {}

def _collect_live():
    global _PREV_CPU, _PREV_PROC
    with open("/proc/stat") as f:
        st = [int(x) for x in f.readline().split()[1:8]]
    idle, tot = st[3] + st[4], sum(st)
    if _PREV_CPU:
        di, dt = idle - _PREV_CPU[0], tot - _PREV_CPU[1]
        cpup = round(max(0.0, min(100.0, 100.0 * (1.0 - di / max(1, dt)))), 1)
    else:
        dt, cpup = 1, 0.0
    _PREV_CPU = (idle, tot)

    with open("/proc/meminfo") as f:
        mi = {k: int(v.split()[0]) / 1024 for k, v in (l.split(":", 1) for l in f)}
    from .util import mem_avail
    mt, ma = mi.get("MemTotal", 1), mem_avail(mi)
    sw_t, sw_f = mi.get("SwapTotal", 0), mi.get("SwapFree", 0)
    du = shutil.disk_usage(UMON_HOME if UMON_HOME.exists() else "/")
    rx_m, tx_m, ifaces, ips = _net_stats()
    os_name, ghz, virt_short, virt_det = _os_specs()
    with open("/proc/uptime") as f: up_f = float(f.read().split()[0])
    up_s = int(up_f)

    procs, proc_map, next_p = [], {}, {}
    for pid_s in os.listdir("/proc"):
        if not pid_s.isdigit(): continue
        pid = int(pid_s)
        try:
            with open(f"/proc/{pid}/stat") as f: raw_st = f.read()
            rp = raw_st.rfind(")")
            name = raw_st[raw_st.find("(")+1:rp]
            flds = raw_st[rp+2:].split()
            state, ppid = flds[0], int(flds[1])
            pticks = int(flds[11]) + int(flds[12])
            pup = max(0, int(up_f - (int(flds[19]) / CLK_TCK)))
            next_p[pid] = pticks
            pcpu = round(min(100.0, 100.0 * max(0, pticks - _PREV_PROC.get(pid, pticks)) / max(1, dt)), 1)
            with open(f"/proc/{pid}/statm") as f: rss = round(int(f.read().split()[1]) * PAGE_MB, 1)
            swp = 0.0
            with open(f"/proc/{pid}/status") as f:
                for ln in f:
                    if ln.startswith("VmSwap:"):
                        swp = round(int(ln.split()[1]) / 1024, 1); break
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                cmd = f.read().replace(b"\x00", b" ").decode("utf-8", "ignore").strip() or name
            kthread = pid == 2 or ppid == 2
            prot = pid <= 2 or kthread or pid == os.getpid() or name in SAFE_NAMES or "umon." in cmd
            item = {"pid": pid, "user": _uname(os.stat(f"/proc/{pid}").st_uid), "name": name,
                    "cmd": cmd[:140], "st": state, "cpu": pcpu, "rss": rss,
                    "mp": round(100 * rss / mt, 1), "swp": swp, "up": pup, "kt": kthread, "prot": prot, "unit": _pid_unit(pid)}
            procs.append(item)
            proc_map[pid] = item
        except Exception: pass
    _PREV_PROC = next_p

    cur_user = _uname(os.getuid())
    sf_path = UMON_HOME / "data" / "snapshot.json"
    snap = _jload(sf_path, {})
    q_data = _jload(UMON_HOME / "run" / "quarantine.json", {})
    q_cnt = len(q_data) if isinstance(q_data, (list, dict)) else sum(1 for p in procs if p["st"] == "T")
    cfg_data = _jload(UMON_HOME / "config" / "config.json", {})
    tg_on = bool(cfg_data.get("telegram", {}).get("enabled")) or any("umontg" in p["cmd"] for p in procs)
    d_act = bool(snap.get("collector", {}).get("healthy")) or any("umon.cli daemon" in p["cmd"] for p in procs)
    cyc_ms = snap.get("collector", {}).get("cycleMs", "-")

    return {
        "ver": UMON_VERSION, "host": socket.gethostname(), "user": cur_user, "arch": os.uname().machine,
        "os": os_name, "virt": virt_short, "virt_det": virt_det, "ghz": ghz, "kern": os.uname().release.split("-")[0], "up": up_s,
        "priv": _priv_info(cur_user, procs),
        "cap": _get_cap(),
        "meta": {"daemon": "active" if d_act else "off", "cycle": cyc_ms, "q": q_cnt, "cloud": "on" if tg_on else "off"},
        "ports": _listening_ports(proc_map),
        "cpu": {"pct": cpup, "c": os.cpu_count() or 1, "ld": [round(x, 2) for x in os.getloadavg()]},
        "mem": {"u": round(mt - ma, 1), "t": round(mt, 1), "c": round(mi.get("Cached", 0), 1), "p": round(100 * (mt - ma) / mt, 1)},
        "swp": {"u": round(sw_t - sw_f, 1), "t": round(sw_t, 1), "p": round(100 * (sw_t - sw_f) / sw_t, 1) if sw_t else 0},
        "dsk": {"u": round(du.used / 1073741824, 1), "t": round(du.total / 1073741824, 1), "p": round(100 * du.used / du.total, 1), "top": _disk_top()},
        "net": {"rx": rx_m, "tx": tx_m, "ifaces": ifaces, "ips": ips}, "procs": procs, "sudo_ok": _has_sudo_nopass(), "snap": snap
    }

def _admin():
    """Admin feature status (terminal/file). Fail closed: any error turns everything off."""
    try:
        return _adm_lease.status(state_dir=WEB_VAR_DIR)["active"]
    except Exception:
        return {}

def _adm_on(feature):
    return feature in _admin()

_NF = b'{"ok":false,"msg":"Not found"}'

def _live():
    now = time.monotonic()
    with _LIVE_LOCK:
        if _LIVE_CACHE[1] is not None and (now - _LIVE_CACHE[0]) < 1.2:
            return _LIVE_CACHE[1]
        data = _collect_live()
        _LIVE_CACHE[0] = time.monotonic()
        _LIVE_CACHE[1] = data
        return data

def _safe_path(rel):
    root = _get_fs_root()
    rel = (rel or "").strip()
    if rel.startswith("~/"): rel = rel[2:]
    elif rel == "~": rel = ""
    rel = rel.lstrip("/")
    target = (root / rel).resolve()
    if target != root and root not in target.parents:
        raise ValueError("Access outside the home directory is refused")
    return target

def _fs_list(rel):
    root = _get_fs_root()
    base = _safe_path(rel)
    if not base.is_dir():
        raise ValueError("Directory not found")
    items = []
    with os.scandir(base) as it:
        for e in it:
            try:
                st = e.stat(follow_symlinks=True)
                is_dir = stat.S_ISDIR(st.st_mode)
                items.append({
                    "name": e.name, "dir": is_dir, "size": 0 if is_dir else st.st_size,
                    "mtime": time.strftime("%d %b %H:%M", time.localtime(st.st_mtime)),
                    "mode": stat.filemode(st.st_mode)
                })
            except Exception: pass
    items.sort(key=lambda x: (not x["dir"], x["name"].lower()))
    cur_rel = "" if base == root else str(base.relative_to(root))
    return {"ok": True, "dir": cur_rel, "items": items}

def _fs_delete(rel, recursive=False):
    target = _safe_path(rel)
    if target == _get_fs_root():
        return {"ok": False, "msg": "The root directory cannot be deleted"}
    if not target.exists() and not target.is_symlink():
        return {"ok": False, "msg": "Item not found"}
    if target.is_symlink() or not target.is_dir():
        target.unlink()
    elif recursive:
        shutil.rmtree(target)
    else:
        target.rmdir()
    return {"ok": True, "msg": f"Deleted: {target.name}"}

def _fs_mkdir(rel_dir, name):
    clean = os.path.basename((name or "").strip())
    if not clean or clean in (".", ".."):
        return {"ok": False, "msg": "Invalid folder name"}
    target = _safe_path(f"{rel_dir}/{clean}")
    target.mkdir(parents=False, exist_ok=False)
    return {"ok": True, "msg": f"Folder '{clean}' created"}

def _fs_rename(rel_dir, old_name, new_name):
    old_n = os.path.basename(str(old_name).strip())
    new_n = os.path.basename(str(new_name).strip())
    if not old_n or not new_n or new_n in (".", ".."):
        return {"ok": False, "msg": "Invalid new name"}
    base = _safe_path(rel_dir)
    src_p = _safe_path(f"{rel_dir}/{old_n}" if rel_dir else old_n)
    dst_p = base / new_n
    if not src_p.exists():
        return {"ok": False, "msg": "Source item not found"}
    if dst_p.exists():
        return {"ok": False, "msg": "Destination name already exists"}
    src_p.rename(dst_p)
    return {"ok": True, "msg": f"Renamed to: {new_n}"}

def _act(data):
    act, pid = data.get("act"), int(data.get("pid") or 0)
    if act == "doctor":
        r = subprocess.run([sys.executable, "-m", "umon.cli", "doctor"], capture_output=True, text=True, timeout=10)
        return {"ok": True, "title": "UMON Doctor", "out": (r.stdout or r.stderr).strip()}
    if act == "cap":
        r = subprocess.run([sys.executable, "-m", "umon.cli", "cap"], capture_output=True, text=True, timeout=10)
        return {"ok": True, "title": "UMON Capabilities", "out": (r.stdout or r.stderr).strip()}
    if act in ("stop_svc", "restart_svc"):
        unit = str(data.get("unit") or "").strip()
        if not unit and pid > 2:
            unit = _pid_unit(pid)
        if not unit or not all(c.isalnum() or c in "._-@" for c in unit):
            return {"ok": False, "msg": "This service has no systemd unit"}
        if not unit.endswith(".service"):
            unit += ".service"
        if unit in SAFE_UNITS:
            return {"ok": False, "msg": f"System unit '{unit}' is protected"}
        sub = "stop" if act == "stop_svc" else "restart"
        if PANEL_MODE:
            from .helper import Client
            rc, out = Client(timeout=45).unit(sub, unit)
            return {"ok": rc == 0, "msg": f"{sub} {unit}: {'OK' if rc == 0 else out.strip()}"}
        cmd = ["systemctl", sub, unit] if os.geteuid() == 0 else ["sudo", "-n", "systemctl", sub, unit]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        return {"ok": r.returncode == 0, "msg": f"systemctl {sub} {unit}: {'OK' if r.returncode==0 else (r.stderr or r.stdout).strip()}"}
    if pid <= 2 or pid == os.getpid():
        return {"ok": False, "msg": "System PID is protected"}
    try:
        with open(f"/proc/{pid}/comm") as f: comm = f.read().strip()
        if comm in SAFE_NAMES: return {"ok": False, "msg": f"Process '{comm}' is protected"}
        if PANEL_MODE:
            if act != "kill":
                return {"ok": False, "msg": "Not available from the panel; run it from the CLI"}
            from .helper import Client
            done, lines = Client(timeout=45).kill([pid], force=True)
            return {"ok": done > 0, "msg": "; ".join(lines) or f"PID {pid} ({comm}) terminated"}
        def _sig_send(sig_num, sig_flag):
            try:
                os.kill(pid, sig_num)
            except PermissionError:
                r = subprocess.run(["sudo", "-n", "/bin/kill", sig_flag, str(pid)], capture_output=True, text=True, timeout=5)
                if r.returncode != 0:
                    raise PermissionError((r.stderr or "Permission denied (need sudo)").strip())
        if act == "kill": _sig_send(signal.SIGKILL, "-9"); return {"ok": True, "msg": f"PID {pid} ({comm}) terminated"}
        if act == "stop": _sig_send(signal.SIGSTOP, "-STOP"); return {"ok": True, "msg": f"PID {pid} ({comm}) paused (STOP)"}
        if act == "resume": _sig_send(signal.SIGCONT, "-CONT"); return {"ok": True, "msg": f"PID {pid} ({comm}) resumed"}
        if act == "quarantine":
            r = subprocess.run([sys.executable, "-m", "umon.cli", "q", str(pid)], capture_output=True, text=True, timeout=8)
            return {"ok": r.returncode == 0, "msg": (r.stdout or r.stderr or f"PID {pid} quarantined").strip()}
    except Exception as e:
        return {"ok": False, "msg": str(e)}
    return {"ok": False, "msg": "Unknown action"}

def _term(cmd):
    cmd = (cmd or "").strip()
    if not cmd: return {"ok": True, "out": "", "rc": 0}
    try:
        r = subprocess.run(["/bin/bash", "-lc", cmd], cwd=str(FS_ROOT), capture_output=True, text=True, timeout=8)
        out = (r.stdout + r.stderr)[-16000:]
        return {"ok": r.returncode == 0, "out": out or "(no output)", "rc": r.returncode}
    except subprocess.TimeoutExpired:
        return {"ok": False, "out": "[Timeout 8s: command stopped]", "rc": 124}
    except Exception as e:
        return {"ok": False, "out": str(e), "rc": 1}

def _lang():
    return _jload(UMON_HOME / "config" / "config.json", {}).get("language", "en")


def _render_login(ip, cc, country, auth=None):
    lang = _lang()
    t = lambda x: tr(lang, x)           # translations hold no quotes or markup, safe inside HTML and JS strings
    auth = auth or _get_auth()
    chal = _make_pow_challenge(ip, auth["secret"])
    otp = f'<input id="o" inputmode="numeric" maxlength="6" placeholder="{t("2FA code")}" autocomplete="one-time-code">' if "totp" in (webguard.load(WEB_VAR_DIR) or {}) else ""
    return f"""<!doctype html><html lang="{lang}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1">
<title>UMON · {t('Security Gate')}</title><style>
*{{box-sizing:border-box}}html,body{{position:fixed;inset:0;margin:0;height:100dvh;background:#060a0f;color:#d6deeb;font:12px/1.4 ui-monospace,monospace;display:flex;align-items:center;justify-content:center;padding:14px;overflow:hidden}}
.box{{position:relative;width:100%;max-width:350px;background:#0e1520;border:1px solid #26364d;border-radius:14px;padding:14px;box-shadow:0 22px 60px rgba(0,0,0,.88)}}
.topb{{display:flex;justify-content:space-between;align-items:center;margin-bottom:10px}}
.tag{{display:inline-flex;align-items:center;gap:6px;background:#132235;color:#58a6ff;border:1px solid #28466b;border-radius:20px;padding:3px 9px;font-size:10.5px;font-weight:700}}
.sbox{{background:#080d14;border:1px solid #1d2a3c;border-radius:9px;padding:8px 10px;margin-bottom:12px;font-size:11px}}
.srow{{display:flex;justify-content:space-between;padding:3.5px 0;border-bottom:1px dashed #18212f}}.srow:last-child{{border-bottom:0}}.srow span{{color:#7d8590}}.hi{{color:#79c0ff}}
label{{display:block;color:#8b949e;font-size:11px;margin:6px 0 5px}}
input{{width:100%;height:38px;background:#080c13;color:#d6deeb;border:1px solid #26354a;border-radius:8px;padding:0 11px;font:inherit;outline:none}}
input:focus{{border-color:#58a6ff}}.hp{{position:absolute;left:-9999px;opacity:0;height:0;width:0}}
.btn-auth{{width:100%;height:38px;margin-top:14px;background:linear-gradient(135deg,#1f6feb,#0f766e);color:#fff;border:1px solid #4c9aff;border-radius:9px;font:700 11.5px ui-monospace,monospace;letter-spacing:.7px;cursor:pointer}}
.btn-auth:disabled{{opacity:.65}}.err{{margin-top:8px;color:#ff7b72;font-size:11px;text-align:center;display:none}}.err:not(:empty){{display:block}}
</style></head><body>
<form class="box" onsubmit="go(event)">
  <div class="topb"><div class="tag">UMON v{UMON_VERSION}</div><span style="color:#3fb950;font-size:10.5px">POW SHIELD</span></div>
  <div class="sbox">
    <div class="srow"><span>Auth</span><b class="hi">UMON ACCOUNT</b></div>
    <div class="srow"><span>{t('Client IP')}</span><b>{ip} [{cc}]</b></div>
    <div class="srow"><span>{t('Defense')}</span><b style="color:#3fb950">PoW + 5x LOCKOUT</b></div>
  </div>
  <input id="hp" class="hp" name="website" tabindex="-1" autocomplete="off">
  <input id="u" placeholder="{t('Username')}" autocomplete="username" autocapitalize="none" autofocus required style="margin-bottom:8px">
  <div style="position:relative;display:flex;align-items:center">
    <input id="p" type="password" style="padding-right:36px" placeholder="{t('Password')}" autocomplete="current-password" required>
    <button type="button" onpointerdown="const i=document.getElementById('p');i.type='text';this.style.color='#58a6ff'" onpointerup="const i=document.getElementById('p');i.type='password';this.style.color='#7d8590'" onpointerleave="const i=document.getElementById('p');i.type='password';this.style.color='#7d8590'" onpointercancel="const i=document.getElementById('p');i.type='password';this.style.color='#7d8590'" style="position:absolute;right:8px;background:none;border:0;color:#7d8590;cursor:pointer;padding:4px;display:flex;touch-action:none" title="{t('Hold to peek')}">
      <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>
    </button>
  </div>
    {otp}
  <button id="b" class="btn-auth" type="submit"><span id="bt">{t('AUTHORIZE ACCESS')}</span></button>
  <div class="err" id="e"></div>
</form><script>
const CHAL="{chal}";
function sha256(m){{const K=[],H=[],r=(x,n)=>(x>>>n)|(x<<(32-n));for(let c=2,i=0;i<64;c++){{let p=true;for(let d=2;d*d<=c;d++)if(c%d===0){{p=false;break;}}if(p){{if(i<8)H[i]=(Math.sqrt(c)%1*4294967296)|0;K[i++]=(Math.cbrt(c)%1*4294967296)|0;}}}}const l=m.length,n=((l+72)>>6)<<6,b=new Uint8Array(n);b.set(m);b[l]=128;const v=new DataView(b.buffer);v.setUint32(n-4,l*8);const w=[];for(let o=0;o<n;o+=64){{for(let i=0;i<64;i++){{if(i<16)w[i]=v.getInt32(o+i*4);else{{const x=w[i-15],y=w[i-2];w[i]=(w[i-16]+(r(x,7)^r(x,18)^(x>>>3))+w[i-7]+(r(y,17)^r(y,19)^(y>>>10)))|0;}}}}let[a,c,d,e,f,g,h,j]=H;for(let i=0;i<64;i++){{const t=(j+(r(f,6)^r(f,11)^r(f,25))+((f&g)^(~f&h))+K[i]+w[i])|0,u=((r(a,2)^r(a,13)^r(a,22))+((a&c)^(a&d)^(c&d)))|0;j=h;h=g;g=f;f=(e+t)|0;e=d;d=c;c=a;a=(t+u)|0;}}[a,c,d,e,f,g,h,j].forEach((x,i)=>H[i]=(H[i]+x)|0);}}const out=new Uint8Array(32),q=new DataView(out.buffer);H.forEach((x,i)=>q.setInt32(i*4,x));return out;}}
async function solvePow(ch){{const enc=new TextEncoder(),sc=window.crypto&&crypto.subtle;for(let n=0;n<250000;n++){{const m=enc.encode(ch+':'+n),b=sc?new Uint8Array(await sc.digest('SHA-256',m)):sha256(m);if(b[0]===0&&(b[1]&0xf0)===0)return n;}}return 0;}}
async function go(ev){{
  ev.preventDefault();const b=document.getElementById('b'),bt=document.getElementById('bt'),e=document.getElementById('e');
  b.disabled=true;bt.textContent='{t('CHECKING...')}';e.textContent='';
  try{{const nonce=await solvePow(CHAL);const r=await fetch('/api/login',{{method:'POST',headers:{{'X-Umon':'1','Content-Type':'application/json'}},body:JSON.stringify({{otp:(document.getElementById('o')||{{}}).value||'',user:u.value,pass:p.value,chal:CHAL,nonce:nonce,hp:hp.value}})}});const d=await r.json();if(d.ok)location.reload();else{{e.textContent=d.msg||'{t('Access denied')}';if(d.reload)setTimeout(()=>location.reload(),1200);}}}}catch(x){{e.textContent='{t('Connection lost')}';}}
  b.disabled=false;bt.textContent='{t('AUTHORIZE ACCESS')}';
}}
</script></body></html>"""

HTML = r"""<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1">
<title>UMON · Kernel Sentinel</title><style>
*{box-sizing:border-box;-webkit-tap-highlight-color:transparent;scrollbar-width:thin;scrollbar-color:#2a3647 transparent}
*::-webkit-scrollbar{width:4px;height:4px}*::-webkit-scrollbar-thumb{background:#2a3647;border-radius:4px}
html,body{position:fixed;inset:0;margin:0;padding:0;width:100%;height:var(--app-h,100dvh);overflow:hidden;overscroll-behavior:none;background:#080c11;color:#d6deeb;font:clamp(11px,3vw,12.5px)/1.35 ui-monospace,monospace;font-variant-numeric:tabular-nums;display:flex;flex-direction:column}
.head{flex-shrink:0;background:#080c11;z-index:5}
.top{display:flex;justify-content:space-between;align-items:center;gap:6px;padding:6px 10px;background:#111722;border-bottom:1px solid #1f2a3a}
.top-l{display:flex;align-items:center;gap:6px;min-width:0;overflow:hidden;white-space:nowrap}
.dot{width:7px;height:7px;border-radius:50%;background:#3fb950;box-shadow:0 0 7px #3fb950;flex-shrink:0}
.dot.off{background:#f85149;box-shadow:none}
.subbar{display:flex;justify-content:space-between;align-items:center;gap:8px;padding:4px 10px;background:#0c1119;border-bottom:1px solid #182130;color:#7d8590;font-size:10.5px;white-space:nowrap;overflow:hidden}
.subbar span{overflow:hidden;text-overflow:ellipsis}
.head{width:100%}.frame{width:calc(100% - 20px);margin:0 10px 10px}.desk-wrap{display:none}@media(min-width:860px){.grid{gap:10px;padding:10px 10px 4px}.card{padding:10px 14px;border-radius:10px}.card .rw b{font-size:12.5px;letter-spacing:.4px}.card .rw span{font-size:14px}.card .bar{height:6px;margin-top:8px}.subbar{padding:5px 12px;font-size:11.5px}body{font-size:clamp(11.5px,0.85vw,13.5px)}.tabs,#plist,#pbar,#fbar,#tbox{display:none!important}.desk-wrap{display:grid;grid-template-columns:minmax(0,1.05fr) minmax(0,1.15fr) minmax(0,1fr);gap:10px;padding:10px;flex:1;min-height:0;overflow:hidden}.dcol{display:flex;flex-direction:column;min-width:0;min-height:0;background:#0b1018;border:1px solid #1e2a3b;border-radius:10px;overflow:hidden}.dscroll{flex:1;min-width:0;min-height:0;overflow-y:auto;padding:8px;display:flex;flex-direction:column;gap:8px}.dcol .sec{margin-bottom:0}.dcol .t5grid{grid-template-columns:1fr!important}.dcol .t5tabs{display:flex!important}.dcol .t5col{display:none!important}.dcol .t5col.d-on{display:block!important}.dsplit{display:flex;flex-direction:column;flex:1.05;min-width:0;min-height:0;border-bottom:1px solid #202b3c}.dsplit2{display:flex;flex-direction:column;flex:0.95;min-width:0;min-height:0}}.grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:6px;padding:6px 10px}
@media(min-width:640px){.grid{grid-template-columns:repeat(4,minmax(0,1fr))}}
.card{min-width:0;background:linear-gradient(180deg,#151d2a,#101620);border:1px solid #222f42;border-radius:8px;padding:6px 8px;cursor:pointer;box-shadow:inset 0 1px 0 rgba(255,255,255,.04);transition:transform .1s,border-color .15s}
.card:active{transform:scale(.98);border-color:#58a6ff}
.rw{display:flex;justify-content:space-between;align-items:baseline;gap:4px}
.rw b{font-size:11px;color:#8b949e;flex-shrink:0}
.rw span{white-space:nowrap;font-weight:700;font-size:10.5px;color:#e6edf3;overflow:hidden;text-overflow:ellipsis}
.bar{height:4px;background:#1b2432;border-radius:3px;overflow:hidden;margin-top:5px}
.bar i{display:block;height:100%;transition:width .3s}.g{background:#2ea043}.y{background:#d29922}.r{background:#f85149}
small{color:#7d8590;font-size:10.5px;display:block;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.tabs{display:flex;flex-shrink:0;background:#111722;border-top:1px solid #1f2a3a;padding:0 max(4px,env(safe-area-inset-right,0px)) env(safe-area-inset-bottom,0px) max(4px,env(safe-area-inset-left,0px))}
.tab{flex:1;min-width:0;height:52px;padding:0;flex-direction:column;gap:3px;border:0;border-radius:0;background:none;color:#7d8590;font-size:10px}
.tab:active{background:#182232}
.tab.on{color:#58a6ff;box-shadow:inset 0 2px 0 #58a6ff}
.frame{flex:1;min-height:0;margin:0 10px 10px;background:#0f151e;border:1px solid #263448;border-radius:10px;display:flex;flex-direction:column;overflow:hidden;box-shadow:0 6px 24px rgba(0,0,0,.35),inset 0 1px 0 rgba(255,255,255,.03)}
.sbar{flex-shrink:0;display:flex;align-items:center;gap:5px;padding:7px 8px;background:#131b26;border-bottom:1px solid #202b3c}
.slist{flex:1;min-height:0;overflow-y:auto;overscroll-behavior:contain;-webkit-overflow-scrolling:touch;padding:8px}
input{flex:1;min-width:0;height:30px;background:#0b1017;color:#d6deeb;border:1px solid #283548;border-radius:6px;padding:0 8px;font:inherit;outline:none}
input:focus{border-color:#58a6ff}
button{height:30px;background:#192332;color:#c9d1d9;border:1px solid #2e3d52;border-radius:6px;padding:0 9px;font:700 10.5px ui-monospace,monospace;cursor:pointer;white-space:nowrap;display:inline-flex;align-items:center;justify-content:center;gap:4px;flex-shrink:0;transition:transform .08s,background .12s,border-color .12s}
button:active{transform:scale(.97);background:#25354c}button:disabled{opacity:.55;cursor:default}
@keyframes spin{to{transform:rotate(360deg)}}.spin svg{animation:spin .7s linear infinite}
.gbtn{color:#8b949e}.gbtn.on{background:#162922;color:#3fb950;border-color:#2a5743}
.ibtn{width:30px;padding:0;color:#58a6ff;border-color:#334660}
.ibtn.asc{color:#e3b341;border-color:#57461f}
.b-red{background:linear-gradient(180deg,#2e1418,#220f12);color:#ff7b72;border-color:#7a2e34}
.b-kill{background:linear-gradient(180deg,#da3633,#b62324);color:#fff;border-color:#f85149;box-shadow:0 2px 8px rgba(248,81,73,.28)}
.b-kill:active{background:#9e1c1e}
.b-yel{background:linear-gradient(180deg,#2b2212,#20190d);color:#e3b341;border-color:#6b511e}
.b-pur{background:linear-gradient(180deg,#241838,#1b122b);color:#d2a8ff;border-color:#563885}
.b-grn{background:linear-gradient(180deg,#142b1f,#0f2117);color:#3fb950;border-color:#285c3b}
.b-blu{background:linear-gradient(180deg,#162942,#112033);color:#79c0ff;border-color:#32598c}
.item{background:#131a25;border:1px solid #212d3f;border-radius:8px;padding:7px 9px;margin-bottom:6px;cursor:pointer;transition:border-color .12s}
.item:last-child{margin-bottom:0}.item:active{border-color:#58a6ff}
.irw{display:flex;justify-content:space-between;align-items:center;gap:8px}
.item-l{min-width:0;flex:1}.item-l b{display:flex;align-items:center;gap:5px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.bdg{background:#1e3048;color:#79c0ff;border:1px solid #2f4b72;border-radius:4px;padding:1px 6px;font-size:10px;font-weight:700;flex-shrink:0}
.bdg.ok{background:#12291c;color:#3fb950;border-color:#26593c}
.bdg.wrn{background:#291f11;color:#e3b341;border-color:#5e461b}
.bdg.err{background:#2b1316;color:#ff7b72;border-color:#6e292e}
.sent-btn{cursor:pointer;transition:border-color .15s,background .15s}.sent-btn:active{background:#263f61;border-color:#58a6ff}
.item-r{text-align:right;flex-shrink:0;display:flex;align-items:center;gap:4px}
.mbar{height:2px;background:#1b2433;border-radius:2px;overflow:hidden;margin-top:5px}
.mbar i{display:block;height:100%;background:#388bfd}
.sec{background:#121823;border:1px solid #212e40;border-radius:9px;padding:8px 9px;margin-bottom:7px}
.sec:last-child{margin-bottom:0}
.shd{display:flex;justify-content:space-between;align-items:center;gap:6px;padding-bottom:6px;margin-bottom:6px;border-bottom:1px solid #1d2838}
.shd b{font-size:11px;color:#e6edf3;display:flex;align-items:center;gap:5px;letter-spacing:.3px}
.hpills{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:5px}
@media(min-width:640px){.hpills{grid-template-columns:repeat(4,minmax(0,1fr))}}
.hp{background:#0b1018;border:1px solid #1d293a;border-radius:7px;padding:5px 7px;cursor:pointer;transition:border-color .12s}
.hp:active{border-color:#58a6ff}
.hp-top{display:flex;justify-content:space-between;align-items:center;font-size:10px;color:#7d8590}
.hp-val{font-size:11.5px;font-weight:700;color:#e6edf3;margin-top:2px;display:flex;justify-content:space-between;align-items:baseline}
.hp-val span{font-size:9.5px;font-weight:400;color:#7d8590}
.kvgrid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));grid-auto-rows:1fr;gap:6px;width:100%}.kvgrid>.kv{width:100%;overflow:hidden;display:flex;flex-direction:column;justify-content:center}.kvgrid>.kv span,.kvgrid>.kv b{white-space:nowrap;overflow:hidden;text-overflow:ellipsis;display:block}
.kv{background:#0b1018;border:1px solid #1c2738;border-radius:6px;padding:5px 7px;min-width:0}
.kv span{display:block;font-size:9.5px;color:#7d8590}
.kv b{display:block;font-size:11px;color:#e6edf3;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;margin-top:1px}
.capgrid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:4px;margin-bottom:7px}
.capi{background:#0b1018;border:1px solid #1b2636;border-radius:5px;padding:3.5px 6px;display:flex;align-items:center;justify-content:space-between;gap:4px;min-width:0;font-size:10px}
.capl{display:flex;align-items:center;gap:4px;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:#c9d1d9}
.cdot{width:5px;height:5px;border-radius:50%;flex-shrink:0}
.cdot.ok{background:#3fb950}.cdot.lim{background:#e3b341}.cdot.off{background:#f85149}
.capv{font-size:9px;color:#7d8590;flex-shrink:0}
.trow{display:flex;justify-content:space-between;align-items:center;gap:6px;padding:4.5px 4px;border-bottom:1px dashed #1b2534;cursor:pointer;border-radius:4px}
.trow:last-child{border-bottom:0}.trow:active{background:#182232}
.tnm{min-width:0;flex:1;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;color:#d6deeb}
.tmet{display:flex;align-items:center;gap:8px;flex-shrink:0;font-size:10.5px;color:#8b949e}
.tmet b{color:#d6deeb;min-width:44px;text-align:right}
.cgrid{display:grid;grid-template-columns:1fr;gap:7px;margin-bottom:7px}
.t5grid{display:grid;grid-template-columns:1fr;gap:7px}
@media(min-width:760px){.cgrid{grid-template-columns:repeat(2,minmax(0,1fr))}.t5grid{grid-template-columns:repeat(3,minmax(0,1fr))}.t5tabs{display:none!important}.t5col{display:block!important}}
.pill-sw{display:flex;gap:3px}
.pill-sw button{height:24px;padding:0 7px;font-size:10px;background:#0d131c;border-color:#243246;color:#7d8590}
.pill-sw button.on{background:#1b2a40;color:#58a6ff;border-color:#3d6aa3}
.crumb{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:#79c0ff;font-size:11px;padding:0 4px}
.tchips{flex-shrink:0;display:flex;gap:5px;padding:6px 8px;background:#131b26;border-bottom:1px solid #202b3c;overflow-x:auto}
.chip{height:24px;padding:0 8px;font-size:10.5px;background:#0c121b;border-color:#253346;color:#8b949e}
.chip.emg{border-color:#4b351b;color:#e3b341}
.tout{flex:1;min-height:0;overflow-y:auto;overscroll-behavior:contain;padding:8px;background:#070b10;display:flex;flex-direction:column;gap:7px}
.tblk{background:#0d131c;border:1px solid #1e2a3b;border-left:3px solid #388bfd;border-radius:6px;padding:6px 8px}
.tblk.err{border-left-color:#f85149}
.thdr{display:flex;justify-content:space-between;align-items:center;gap:6px;font-size:10px;color:#7d8590;margin-bottom:3px}
.tusr{color:#3fb950;font-weight:700}.tcwd{color:#58a6ff}
.trc{padding:0 5px;border-radius:4px;font-weight:700;background:#13261c;color:#3fb950}.trc.bad{background:#2a1417;color:#ff7b72}
.tcmd{color:#f0c674;font-weight:700;word-break:break-all;margin-bottom:4px}
.tcmd::before{content:'$ ';color:#39c5cf}
.tres{margin:0;color:#c9d1d9;font:11px/1.38 ui-monospace,monospace;white-space:pre-wrap;word-break:break-word}
.tin{flex-shrink:0;display:flex;align-items:center;gap:5px;padding:6px 8px;background:#131b26;border-top:1px solid #202b3c}
.bg{position:fixed;inset:0;height:var(--app-h,100dvh);background:rgba(3,6,10,.88);backdrop-filter:blur(6px);-webkit-backdrop-filter:blur(6px);display:flex;align-items:center;justify-content:center;padding:12px;opacity:0;pointer-events:none;transition:opacity .15s ease;z-index:50;overscroll-behavior:none}
.bg.show{opacity:1;pointer-events:auto}
.mdl{background:#121822;border:1px solid #2f3e54;border-radius:12px;width:100%;max-width:390px;max-height:calc(var(--app-h,100dvh) - 24px);display:flex;flex-direction:column;overflow:hidden;box-shadow:0 18px 44px rgba(0,0,0,.88);transform:scale(.96);transition:transform .15s ease}
.bg.show .mdl{transform:scale(1)}
.mh{flex-shrink:0;display:flex;justify-content:space-between;align-items:center;gap:8px;padding:7px 10px;background:#161e2b;border-bottom:1px solid #222e40}
.mh b{min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-size:11.5px}
.mb{flex:1;min-height:0;overflow-y:auto;overscroll-behavior:contain;-webkit-overflow-scrolling:touch;padding:8px 10px}
.mf{flex-shrink:0;padding:5px 10px;background:#0e131b;border-top:1px solid #202b3c;color:#7d8590;font-size:10px;text-align:right}
.crow{display:flex;align-items:center;gap:9px;margin-bottom:8px}
.cico{width:30px;height:30px;border-radius:8px;flex-shrink:0;display:flex;align-items:center;justify-content:center;background:#261417;border:1px solid #5c282c;color:#ff7b72}
.cico.blu{background:#132338;border-color:#2d507d;color:#58a6ff}
.ctxt{min-width:0;flex:1}
.ctxt h4{margin:0 0 2px;font-size:12px;color:#e6edf3}.ctxt p{margin:0;color:#8b949e;font-size:11px;line-height:1.3;word-break:break-word}
.cbtns{display:flex;gap:5px;flex-wrap:wrap}.cbtns button{flex:1;height:30px}
.pbar-lg{height:6px;background:#1b2433;border-radius:4px;overflow:hidden;margin:6px 0 4px;border:1px solid #28364a}
.pbar-lg i{display:block;height:100%;background:linear-gradient(90deg,#1f6feb,#3fb950);transition:width .12s linear}
.tstat{display:flex;justify-content:space-between;font-size:10.5px;color:#8b949e}
.toast{position:fixed;bottom:18px;left:50%;transform:translateX(-50%);background:#1f6feb;color:#fff;padding:6px 13px;border-radius:20px;font-size:11px;display:none;z-index:60;box-shadow:0 6px 20px rgba(0,0,0,.6)}
body:not(.adm-f) .tab[title="File Manager"],body:not(.adm-t) .tab[title="Terminal"]{display:none}
body:not(.adm-f) .dsplit,body:not(.adm-f) #fbar{display:none!important}
body:not(.adm-t) .dsplit2,body:not(.adm-t) #tbox{display:none!important}
body:not(.adm-f):not(.adm-t) .dcol-adm{display:none!important}
@media(min-width:860px){body:not(.adm-f):not(.adm-t) .desk-wrap{grid-template-columns:minmax(0,1fr) minmax(0,1fr)}}
.admbar{align-items:center;justify-content:space-between;gap:8px;padding:5px 12px;background:#2b1a0c;border-bottom:1px solid #7a4a12;color:#f0b35a;font-size:11px;font-weight:700}
.admbar button{height:24px;padding:0 10px}
@media(max-width:859px){.lout-txt{display:none}.top button{height:34px!important;min-width:34px}.toast{bottom:calc(64px + env(safe-area-inset-bottom,0px))}}
.top{padding-top:calc(6px + env(safe-area-inset-top,0px))}
</style></head><body>
<div class="head">
  <div class="top">
    <div class="top-l"><i class="dot" id="dt"></i><b id="hn">UMON</b><span class="bdg sent-btn" id="ks" onclick="openSentinel()">SENTINEL</span></div>
    <div style="display:flex;gap:5px">
      <button class="ibtn" style="height:26px;padding:0 8px;font-size:10px" onclick="location.href='/trend'" title="Trends: 24 hours - 30 days">TRENDS</button><!--thm--><button id="rbtn" class="ibtn" style="height:26px;width:28px" onclick="tick(true)" title="Refresh"><svg width="13" height="13" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"><path d="M13.5 8a5.5 5.5 0 1 1-1.4-3.7M13.5 2.5v2.5H11"/></svg></button>
      <button class="b-red" style="height:26px;padding:0 8px" onclick="logout()"><svg width="13" height="13" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"><path d="M6 2.5H3.5a1 1 0 0 0-1 1v9a1 1 0 0 0 1 1H6M10.5 11.5 14 8l-3.5-3.5M14 8H6"/></svg><span class="lout-txt">Logout</span></button>
    </div>
  </div>
  <div class="subbar"><span id="osinfo">Loading...</span><span id="up">UP -</span></div>
  <div class="admbar" id="admbar" style="display:none"><span id="admtxt"></span><button class="b-red" onclick="admOff()">Turn off</button></div>
  <div class="grid" id="g"></div>
</div>
<div class="frame" id="pane">
  <div class="sbar" id="pbar" style="display:none">
    <input id="psearch" placeholder="Filter process / port..." oninput="Q=this.value.toLowerCase();render()">
    <button id="pown" class="b-blu" onclick="cycleOwn()">All</button>
    <button id="pmetric" onclick="SMET=SMET==='rss'?'cpu':'rss';render()">↓ RAM</button>
  </div>
  <div class="sbar" id="fbar" style="display:none">
    <button class="ibtn" onclick="fsUp()">↑</button>
    <div class="crumb" id="fcrumb">~/</div>
    <button class="ibtn" onclick="fsMkdir()">+</button>
    <button class="b-grn" onclick="fup.click()">Upload</button>
    <input type="file" id="fup" multiple style="display:none" onchange="fsUpload(this.files);this.value=''">
  </div>
  <div class="slist" id="plist"></div>
  <div id="tbox" style="display:none;flex:1;min-height:0;flex-direction:column">
    <div class="tchips">
      <button class="chip" onclick="runCmd('umon status')">status</button>
      <button class="chip" onclick="runCmd('umon cap')">umon cap</button>
      <button class="chip emg" onclick="runCmd('ps -eo pid,user,%mem,%cpu,comm --sort=-%mem | head -n 8')">top ram</button>
      <button class="chip emg" onclick="runCmd('dmesg -T 2>/dev/null | tail -n 10 || journalctl -n 10 --no-pager')">kernel log</button>
      <button class="chip" style="color:#ff7b72" onclick="tout.innerHTML=''">clear</button>
    </div>
    <div class="tout" id="tout"></div>
    <div class="tin"><span style="color:#39c5cf;font-weight:700">$</span><input id="tcmd" placeholder="Type a command..." onkeydown="tKey(event)"><button class="b-blu" onclick="runCmd()">Run</button></div>
  </div>
  <div class="desk-wrap" id="dwrap">
    <div class="dcol"><div class="dscroll" id="dcol1"></div></div>
    <div class="dcol">
      <div class="sbar">
        <input placeholder="Filter process / port..." oninput="Q=this.value.toLowerCase();render()">
        <button id="dpown" class="b-blu" onclick="cycleOwn()">All</button>
        <button id="dpmet" onclick="SMET=SMET==='rss'?'cpu':'rss';render()">↓ RAM</button>
      </div>
      <div class="dscroll" id="dcol2"></div>
    </div>
    <div class="dcol dcol-adm">
      <div class="dsplit">
        <div class="sbar">
          <button class="ibtn" style="height:26px;width:26px" onclick="fsUp()">↑</button>
          <span class="crumb" id="dfcrumb">~/</span>
          <button class="ibtn" style="height:26px;width:auto;padding:0 7px;font-size:10.5px" onclick="fsMkdir()" title="New Folder">+ Folder</button>
          <label style="margin:0;cursor:pointer;display:inline-flex;align-items:center;justify-content:center;height:26px;padding:0 8px;background:#192332;border:1px solid #2e3d52;border-radius:6px;color:#58a6ff;font-size:10.5px;font-weight:700" title="Upload"><input type="file" multiple style="display:none" onchange="fsUpFile(this)">+ Upload</label>
        </div>
        <div class="dscroll" id="dcol3f"></div>
      </div>
      <div class="dsplit2">
        <div class="tchips">
          <button class="chip emg" onclick="dRunCmd('uptime; free -m')">mem</button>
          <button class="chip emg" onclick="dRunCmd('ps -eo pid,user,%mem,%cpu,comm --sort=-%mem | head -n 8')">top ram</button>
          <button class="chip emg" onclick="dRunCmd('dmesg -T 2>/dev/null | tail -n 10 || journalctl -n 10 --no-pager')">kernel</button>
          <button class="chip" style="color:#ff7b72" onclick="document.getElementById('dtout').innerHTML=''">clear</button>
        </div>
        <div class="tout" id="dtout"></div>
        <div class="tin"><span style="color:#39c5cf;font-weight:700">$</span><input id="dtcmd" placeholder="Command..." onkeydown="if(event.key==='Enter')dRunCmd()"><button class="b-blu" onclick="dRunCmd()">Run</button></div>
      </div>
    </div>
  </div>
</div>
<nav class="tabs">
  <button type="button" class="tab on" onclick="go(0)"><svg width="20" height="20" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"><path d="M1.5 8.5h3l2-5 3 9 2-4h3"/></svg><span>Status</span></button>
  <button type="button" class="tab" onclick="go(1)"><svg width="20" height="20" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"><path d="M5.5 4h9M5.5 8h9M5.5 12h9M2 4h.5M2 8h.5M2 12h.5"/></svg><span>Processes</span></button>
  <button type="button" class="tab" onclick="go(2)"><svg width="20" height="20" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="4" width="8" height="8" rx="1.5"/><path d="M6.5 1.5v2M9.5 1.5v2M6.5 12.5v2M9.5 12.5v2M1.5 6.5h2M1.5 9.5h2M12.5 6.5h2M12.5 9.5h2"/></svg><span>System</span></button>
  <button type="button" class="tab" onclick="go(3)" title="File Manager"><svg width="20" height="20" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"><path d="M1.5 4.5a1.5 1.5 0 0 1 1.5-1.5h3.2l1.5 1.5H13a1.5 1.5 0 0 1 1.5 1.5v5.5A1.5 1.5 0 0 1 13 13H3a1.5 1.5 0 0 1-1.5-1.5z"/></svg><span>Files</span></button>
  <button type="button" class="tab" onclick="go(4)" title="Terminal"><svg width="20" height="20" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"><rect x="1.5" y="2.5" width="13" height="11" rx="2"/><path d="M4.5 6.5l2.2 1.8-2.2 1.8M8 10h3.5"/></svg><span>Terminal</span></button>
</nav>
<div class="bg" id="bg" onclick="if(event.target===this&&!LOCK_MDL)cls()">
  <div class="mdl">
    <div class="mh"><b id="mt"></b><button id="mcls" class="ibtn" style="height:24px;width:24px;color:#c9d1d9;border-color:#303d4f" onclick="cls()">✕</button></div>
    <div class="sbar" id="mbar" style="display:none;background:#121822;padding:6px 9px">
      <input id="msearch" placeholder="Filter..." oninput="MQ=this.value.toLowerCase();renderModal()">
      <button id="mgrup" class="gbtn" onclick="MGRP=!MGRP;mb.scrollTop=0;renderModal()"></button>
      <button id="msort" class="ibtn" onclick="MDIR=MDIR==='desc'?'asc':'desc';mb.scrollTop=0;renderModal()"></button>
    </div>
    <div class="mb" id="mb"></div>
    <div class="mf" id="mf"></div>
  </div>
</div>
<div class="toast" id="ts"></div>
"""
HTML += r"""<script>
let D=null, TAB=0, Q='', POWN='all', SMET='rss', MCARD=null, MQ='', MGRP=true, MDIR='desc', TX=0, TY=0;
let FDIR='', FLIST=[], BUSY=false, LAST_T=0, LAST_ACT=Date.now(), LOCK_MDL=false, THIST=[], THIDX=-1, T5MODE='ram', ROOT_ALL=false;
const IDLE_LIMIT=3600000;
const ICO_DESC='<svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 3v10M4 13l-2.5-2.5M4 13l2.5-2.5M8.5 4h5.5M8.5 8h4M8.5 12h2.5"/></svg>';
const ICO_ASC='<svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 13V3M4 3L1.5 5.5M4 3l2.5 2.5M8.5 4h2.5M8.5 8h4M8.5 12h5.5"/></svg>';
const ICO_GRP='<svg width="13" height="13" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5"><rect x="2" y="2" width="5" height="5" rx="1"/><rect x="9" y="2" width="5" height="5" rx="1"/><rect x="2" y="9" width="5" height="5" rx="1"/><rect x="9" y="9" width="5" height="5" rx="1"/></svg>';
const ICO_FLD='<svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="#58a6ff" stroke-width="1.5"><path d="M1.5 4.5A1.5 1.5 0 0 1 3 3h3l1.5 1.5H13A1.5 1.5 0 0 1 14.5 6v5.5A1.5 1.5 0 0 1 13 13H3a1.5 1.5 0 0 1-1.5-1.5V4.5z"/></svg>';
const ICO_FIL='<svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="#8b949e" stroke-width="1.5"><path d="M3.5 2h6l3 3v8.5a1 1 0 0 1-1 1h-8a1 1 0 0 1-1-1V3a1 1 0 0 1 1-1z"/><path d="M9.5 2v3h3"/></svg>';
const ICO_TRASH='<svg width="15" height="15" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M2.5 4.5h11M6 4.5V3a1 1 0 0 1 1-1h2a1 1 0 0 1 1 1v1.5M4.5 4.5l.6 8.5a1 1 0 0 0 1 .9h3.8a1 1 0 0 0 1-.9l.6-8.5"/></svg>';
const ICO_UP='<svg width="15" height="15" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M8 11V3M8 3L4.5 6.5M8 3l3.5 3.5M2.5 13h11"/></svg>';
const ICO_PAUSE='<svg width="12" height="12" viewBox="0 0 16 16" fill="currentColor"><rect x="4" y="3" width="3" height="10" rx="1"/><rect x="9" y="3" width="3" height="10" rx="1"/></svg>';
const ICO_PLAY='<svg width="12" height="12" viewBox="0 0 16 16" fill="currentColor"><path d="M4.5 3.2 12.5 8l-8 4.8V3.2z"/></svg>';
const ICO_SHD='<svg width="12" height="12" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6"><path d="M8 2 3 4v4c0 3.3 2.1 5.4 5 6 2.9-.6 5-2.7 5-6V4L8 2z"/></svg>';
const ICO_KILL='<svg width="12" height="12" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><path d="M8 2v5M4.6 4.3a5.5 5.5 0 1 0 6.8 0"/></svg>';
const ICO_DOC='<svg width="12" height="12" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M1.5 8h3l1.7-4.5 3.2 9 1.8-4.5h3.3"/></svg>';
const fmt=s=>{let d=Math.floor(s/86400),h=Math.floor(s%86400/3600),m=Math.floor(s%3600/60);return(d?d+'d ':'')+(h?h+'h ':'')+m+'m'};
const fsz=b=>b>=1073741824?(b/1073741824).toFixed(2)+' GB':b>=1048576?(b/1048576).toFixed(2)+' MB':b>=1024?(b/1024).toFixed(1)+' KB':b+' B';
const cl=p=>p>85?'r':p>70?'y':'g';
const esc=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const isOpen=()=>document.getElementById('bg').classList.contains('show');
const msg=t=>{let e=document.getElementById('ts');e.textContent=t;e.style.display='block';setTimeout(()=>e.style.display='none',2400)};

function cls(){if(LOCK_MDL)return;MCARD=null;document.getElementById('bg').classList.remove('show');}
document.addEventListener('keydown',e=>{if(e.key==='Escape')cls()});

['pointerdown','keydown','touchstart'].forEach(ev=>document.addEventListener(ev,()=>{LAST_ACT=Date.now();},{passive:true}));
setInterval(()=>{if(Date.now()-LAST_ACT>=IDLE_LIMIT)logout();},10000);

function syncViewport(){
  const h=window.visualViewport?window.visualViewport.height:window.innerHeight;
  document.documentElement.style.setProperty('--app-h',Math.round(h)+'px');
  window.scrollTo(0,0);
}
syncViewport();
window.addEventListener('resize',syncViewport);
if(window.visualViewport){
  window.visualViewport.addEventListener('resize',syncViewport);
  window.visualViewport.addEventListener('scroll',syncViewport);
}

function setGrpBtn(el,on){el.innerHTML=ICO_GRP+(on?'Grup':'PID');el.classList.toggle('on',on);}
function setSortBtn(el,dir){el.innerHTML=dir==='desc'?ICO_DESC:ICO_ASC;el.classList.toggle('asc',dir==='asc');}
function cycleOwn(){POWN=POWN==='all'?'user':POWN==='user'?'root':'all';render();}

function groupList(list){
  const m=new Map();
  for(const p of list){
    let g=m.get(p.name);
    if(!g){g={name:p.name,count:0,rss:0,mp:0,cpu:0,swp:0,up:0,users:new Set(),items:[]};m.set(p.name,g);}
    g.count++; g.rss+=p.rss; g.mp+=p.mp; g.cpu+=p.cpu; g.swp+=p.swp;
    if((p.up||0)>g.up) g.up=p.up||0;
    g.users.add(p.user); g.items.push(p);
  }
  return [...m.values()].map(g=>({...g,rss:+g.rss.toFixed(1),mp:+g.mp.toFixed(1),cpu:+g.cpu.toFixed(1),swp:+g.swp.toFixed(1),user:[...g.users].join(',')}));
}

function pop(t,h,f='',withBar=false,showGrp=false,locked=false){
  MCARD=null; LOCK_MDL=locked;
  document.getElementById('mcls').style.display=locked?'none':'inline-flex';
  document.getElementById('mt').textContent=t;
  document.getElementById('mbar').style.display=withBar?'flex':'none';
  document.getElementById('mgrup').style.display=showGrp?'inline-flex':'none';
  const mb=document.getElementById('mb');
  mb.innerHTML=h; mb.scrollTop=0;
  const mf=document.getElementById('mf');
  mf.style.display=f?'block':'none'; mf.textContent=f;
  document.getElementById('bg').classList.add('show');
}

function askConfirm(title,desc,okLabel,onOk){
  pop('Confirm',
    `<div class="crow"><div class="cico">${ICO_TRASH}</div><div class="ctxt"><h4>${esc(title)}</h4><p>${desc}</p></div></div>
    <div class="cbtns"><button onclick="cls()">Cancel</button><button id="cok" class="b-kill">${ICO_KILL}${esc(okLabel)}</button></div>`);
  document.getElementById('cok').onclick=()=>{cls();onOk();};
}

function askPrompt(title,desc,placeholder,okLabel,onOk){
  pop(title,
    `<div class="crow"><div class="cico blu">${ICO_FLD}</div><div class="ctxt"><h4>${esc(title)}</h4><p>${esc(desc)}</p></div></div>
    <input id="pinp" placeholder="${esc(placeholder)}" style="width:100%;margin-bottom:8px">
    <div class="cbtns"><button onclick="cls()">Cancel</button><button id="pok" class="b-blu">${esc(okLabel)}</button></div>`);
  const inp=document.getElementById('pinp');
  setTimeout(()=>inp.focus(),40);
  const goP=()=>{const v=inp.value.trim();if(v){cls();onOk(v);}};
  inp.onkeydown=e=>{if(e.key==='Enter')goP();};
  document.getElementById('pok').onclick=goP;
}

function openSentinel(){
  if(!D)return;
  const pv=D.priv||{}, cp=D.cap||{}, ins=cp.install||{}, sm=cp.summary||{};
  const roleTag=pv.is_root?'ROOT · FULL':pv.in_sudo?'USER · SUDO':'USER';
  const roleCls=pv.is_root?'ok':pv.in_sudo?'':'wrn';
  const flat=[];
  for(const sec of (cp.sections||[])){
    for(const it of (sec.items||[])) flat.push(it);
  }
  const pills=flat.map(it=>`<div class="capi"><span class="capl"><i class="cdot ${it.status}"></i>${esc(it.name)}</span><span class="capv">${esc(it.detail)}</span></div>`).join('');
  pop(`UMON v${D.ver||''} · Capabilities (${sm.ok||'-'}/${sm.total||'-'})`,
    `<div class="irw" style="margin-bottom:6px">
      <span style="font-size:10px;color:#8b949e">Install: <b style="color:#d6deeb">${esc((ins.mode||'user').toUpperCase())}</b> · Daemon: <b style="color:#d6deeb">${esc(ins.daemon_owner||'-')}</b></span>
      <span class="bdg ${roleCls}">${roleTag}</span>
    </div>
    <div class="capgrid">${pills}</div>
    <div class="cbtns">
      <button class="b-blu" onclick="doAct({act:'cap'})">${ICO_SHD}CLI cap</button>
      <button class="b-grn" onclick="doAct({act:'doctor'})">${ICO_DOC}Doctor</button>
    </div>`);
}

let ADM={term:false,files:false,left:{}};
function admOk(i){return i<3||(i===3&&ADM.files)||(i===4&&ADM.term);}
function admLeft(s){return Math.max(1,Math.ceil((s||0)/60))+'m';}
function applyAdm(a){
  ADM={term:!!a.term,files:!!a.files,left:a.left||{}};
  document.body.classList.toggle('adm-t',ADM.term);
  document.body.classList.toggle('adm-f',ADM.files);
  const bar=document.getElementById('admbar');
  if(ADM.term||ADM.files){
    const p=[];if(ADM.term)p.push('TERMINAL '+admLeft(ADM.left.term));if(ADM.files)p.push('FILE/SFTP '+admLeft(ADM.left.files));
    document.getElementById('admtxt').textContent='⚠ ACTIVE: '+p.join(' · ')+' — close when not in use';
    bar.style.display='flex';
  }else bar.style.display='none';
  if(!ADM.files)window._FS_INIT=false;
  if(!admOk(TAB))go(0);
}
async function admOff(){await fetch('/api/admin/off',{method:'POST',headers:{'X-Umon':'1'}});tick(true);}
function goRel(d){let i=TAB;for(let k=0;k<5;k++){i=(i+d+5)%5;if(admOk(i))break;}go(i);}
function go(i){
  i=(i+5)%5;
  if(!admOk(i))return;
  TAB=i;
  document.querySelectorAll('.tab').forEach((e,k)=>e.classList.toggle('on',k===TAB));
  const pl=document.getElementById('plist');
  if(TAB!==4){pl.innerHTML=''; pl.scrollTop=0;}
  if(TAB===3) fsLoad(FDIR); else render();
}

const pn=document.getElementById('pane');
pn.addEventListener('touchstart',e=>{if(isOpen())return;TX=e.touches[0].clientX;TY=e.touches[0].clientY},{passive:true});
pn.addEventListener('touchend',e=>{
  if(isOpen())return;
  let dx=e.changedTouches[0].clientX-TX, dy=e.changedTouches[0].clientY-TY;
  if(Math.abs(dx)>60 && Math.abs(dx)>Math.abs(dy)*1.4) goRel(dx<0?1:-1);
},{passive:true});

function renderFsDesk(){
  const c3=document.getElementById('dcol3f');
  if(!c3)return;
  c3.innerHTML=FLIST.length?FLIST.map((f,i)=>{
    const dlBtn=f.dir?'':`<button class="ibtn" style="height:24px;width:24px" onclick="event.stopPropagation();fsDlIdx(${i})" title="Download">↓</button>`;
    const rnBtn=`<button class="ibtn" style="height:24px;width:24px" onclick="event.stopPropagation();fsRenIdx(${i})" title="Rename">✎</button>`;
    return `<div class="item" onclick="fsOpenIdx(${i})"><div class="irw"><div class="item-l"><b>${f.dir?ICO_FLD:ICO_FIL} ${esc(f.name)}</b><small>${f.dir?'FOLDER':fsz(f.size)}</small></div><div class="item-r">${dlBtn}${rnBtn}<button class="ibtn b-red" style="height:24px;width:24px" onclick="event.stopPropagation();fsDelIdx(${i})" title="Delete">✕</button></div></div></div>`;
  }).join(''):'<small>Empty folder.</small>';
  c3.scrollTop=0;
}
function fsOpenIdx(i){
  const f=FLIST[i]; if(!f)return;
  const rel=FDIR?(FDIR+'/'+f.name):f.name;
  if(f.dir===true || f.dir===1){
    fsLoad(rel);
    return;
  }
  pop('Detail File',
    `<div class="kvgrid">
      <div class="kv"><span>Name</span><b>${esc(f.name)}</b></div>
      <div class="kv"><span>Size</span><b>${fsz(f.size)}</b></div>
      <div class="kv"><span>Modified</span><b>${esc(f.mtime||'-')}</b></div>
      <div class="kv"><span>Permission</span><b>${esc(f.mode||'-')}</b></div>
    </div>
    <div class="cbtns" style="margin-top:8px">
      <button class="b-blu" onclick="cls();fsDlIdx(${i})">↓ Download</button>
      <button onclick="cls();fsRenIdx(${i})">✎ Rename</button>
      <button class="b-red" onclick="cls();fsDelIdx(${i})">✕ Delete</button>
    </div>`
  );
}
function fsDlIdx(i){
  const f=FLIST[i]; if(!f||f.dir)return;
  const rel=FDIR?(FDIR+'/'+f.name):f.name;
  location.href='/api/fs/dl?path='+encodeURIComponent(rel);
}
function fsRenIdx(i){
  const f=FLIST[i]; if(!f)return;
  fsRename(f.name);
}
function fsDelIdx(i){
  const f=FLIST[i]; if(!f)return;
  fsDel(f.name,!!f.dir);
}
async function fsLoad(dir){
  const c3=document.getElementById('dcol3f');
  if(c3) c3.style.opacity='0.6';
  try{
    let clean=String(dir||'').trim();
    if(clean.startsWith('~/')) clean=clean.slice(2);
    else if(clean==='~') clean='';
    while(clean.startsWith('/')) clean=clean.slice(1);
    while(clean.endsWith('/')) clean=clean.slice(0,-1);
    const resp=await fetch('/api/fs?path='+encodeURIComponent(clean));
    const r=await resp.json();
    if(!r.ok){msg(r.msg||'Failed to open folder');return;}
    FDIR=r.dir||''; FLIST=r.items||[];
    const txt='~/'+(FDIR?FDIR+'/':'');
    const fc=document.getElementById('fcrumb'), dfc=document.getElementById('dfcrumb');
    if(fc) fc.textContent=txt;
    if(dfc) dfc.textContent=txt;
    renderFsDesk();
    if(TAB===3) render();
  }catch(e){msg('Err: '+(e&&e.message?e.message:'Failed to load directory'));}
  finally{if(c3) c3.style.opacity='1';}
}
function fsUp(){
  if(!FDIR)return;
  const parts=FDIR.split('/'); parts.pop();
  fsLoad(parts.join('/'));
}

function fsMkdir(){
  askPrompt('New Folder','Location: ~/'+(FDIR?FDIR+'/':''),'Folder name...','Create',async nm=>{
    const r=await(await fetch('/api/fs/mkdir',{method:'POST',headers:{'X-Umon':'1','Content-Type':'application/json'},body:JSON.stringify({dir:FDIR,name:nm})})).json();
    msg(r.msg||'Done'); if(r.ok)fsLoad(FDIR);
  });
}
function fsRename(oldName){
  askPrompt('Rename', 'Item: ' + oldName, 'New name...', 'Save', async nm=>{
    if(!nm || nm===oldName) return;
    const r=await(await fetch('/api/fs/rename',{method:'POST',headers:{'X-Umon':'1','Content-Type':'application/json'},body:JSON.stringify({dir:FDIR,old:oldName,new:nm})})).json();
    msg(r.msg||'Done'); if(r.ok)fsLoad(FDIR);
  });
}
function fsUpFile(inp){ if(inp && inp.files) fsUpload(inp.files); inp.value=''; }


function uploadOne(file,idx,total){
  return new Promise(resolve=>{
    const xhr=new XMLHttpRequest();
    const t0=Date.now();
    document.getElementById('upfn').textContent=`(${idx}/${total}) ${file.name}`;
    document.getElementById('upbar').style.width='0%';
    document.getElementById('uppct').textContent='0%';
    document.getElementById('upsz').textContent=`0 B / ${fsz(file.size)}`;
    document.getElementById('upspd').textContent='Calculating...';
    document.getElementById('upcan').onclick=()=>{xhr.abort();resolve({ok:false,abort:true});};

    xhr.upload.onprogress=e=>{
      if(!e.lengthComputable)return;
      const pct=Math.min(100,Math.round(e.loaded*100/e.total));
      const dt=Math.max(0.1,(Date.now()-t0)/1000);
      const spd=e.loaded/dt;
      const eta=spd>0?Math.ceil((e.total-e.loaded)/spd):0;
      document.getElementById('upbar').style.width=pct+'%';
      document.getElementById('uppct').textContent=pct+'%';
      document.getElementById('upsz').textContent=`${fsz(e.loaded)} / ${fsz(e.total)}`;
      document.getElementById('upspd').textContent=`${fsz(spd)}/s · ~${eta}s`;
    };
    xhr.onload=()=>{try{resolve(JSON.parse(xhr.responseText));}catch(e){resolve({ok:false,msg:'Invalid response'});}};
    xhr.onerror=()=>resolve({ok:false,msg:'Connection lost'});
    xhr.open('POST','/api/fs/upload');
    xhr.setRequestHeader('X-Umon','1');
    xhr.setRequestHeader('X-Dir',encodeURIComponent(FDIR));
    xhr.setRequestHeader('X-Name',encodeURIComponent(file.name));
    xhr.send(file);
  });
}

async function fsUpload(files){
  if(!files||!files.length)return;
  const list=[...files];
  pop('Upload to Server',
    `<div class="crow"><div class="cico blu">${ICO_UP}</div><div class="ctxt"><h4 id="upfn">Preparing...</h4><p>Destination: ~/${FDIR?FDIR+'/':''}</p></div></div>
    <div class="pbar-lg"><i id="upbar" style="width:0%"></i></div>
    <div class="tstat"><span id="upsz">0 B</span><b id="uppct" style="color:#58a6ff">0%</b><span id="upspd">-</span></div>
    <div class="cbtns" style="margin-top:8px"><button id="upcan" class="b-red">Cancel</button></div>`,
    '',false,false,true);

  let ok=0;
  for(let i=0;i<list.length;i++){
    const res=await uploadOne(list[i],i+1,list.length);
    if(res.abort){LOCK_MDL=false;cls();msg('Transfer cancelled');if(ok)fsLoad(FDIR);return;}
    if(res.ok)ok++; else msg(res.msg||`Failed: ${list[i].name}`);
  }
  LOCK_MDL=false; cls();
  if(ok){msg(`${ok} file(s) uploaded`); fsLoad(FDIR);}
}

function fsDel(name,isDir){
  const rel=FDIR?`${FDIR}/${name}`:name;
  askConfirm(`Delete ${isDir?'Folder':'File'}?`,`<b style="color:#ff7b72">${esc(name)}</b> will be permanently deleted.`,'Delete',async()=>{
    const r=await(await fetch('/api/fs/delete',{method:'POST',headers:{'X-Umon':'1','Content-Type':'application/json'},body:JSON.stringify({path:rel,recursive:isDir})})).json();
    msg(r.msg||'Deleted'); if(r.ok)fsLoad(FDIR);
  });
}

async function doAct(pl){
  const r=await(await fetch('/api/act',{method:'POST',headers:{'X-Umon':'1','Content-Type':'application/json'},body:JSON.stringify(pl)})).json();
  if(r.out)pop(r.title||'Result',`<pre style="white-space:pre-wrap;font-size:10.5px;line-height:1.35;margin:0">${esc(r.out)}</pre>`);
  else{msg(r.msg||'Done');cls();tick(true);}
}

function tKey(e){
  if(e.key==='Enter'){runCmd();return;}
  if(e.key==='ArrowUp'&&THIST.length){e.preventDefault();THIDX=Math.min(THIST.length-1,THIDX+1);e.target.value=THIST[THIDX];}
  if(e.key==='ArrowDown'){e.preventDefault();THIDX=Math.max(-1,THIDX-1);e.target.value=THIDX>=0?THIST[THIDX]:'';}
}

async function runCmd(preset){
  const inp=document.getElementById('tcmd'), out=document.getElementById('tout');
  const cmd=(preset!==undefined?preset:inp.value).trim();
  if(!cmd)return;
  if(preset===undefined)inp.value='';
  THIST.unshift(cmd); if(THIST.length>30)THIST.pop(); THIDX=-1;

  const blk=document.createElement('div');
  blk.className='tblk';
  const cwd='~/'+(FDIR||'');
  const who=`${D?.user||'user'}@${D?.host||'host'}`;
  blk.innerHTML=`<div class="thdr"><span><span class="tusr">${esc(who)}</span>:<span class="tcwd">${esc(cwd)}</span></span><span class="trc">RUN</span></div><div class="tcmd">${esc(cmd)}</div><pre class="tres">...</pre>`;
  out.appendChild(blk); out.scrollTop=out.scrollHeight;

  try{
    const r=await(await fetch('/api/term',{method:'POST',headers:{'X-Umon':'1','Content-Type':'application/json'},body:JSON.stringify({cmd})})).json();
    const badge=blk.querySelector('.trc');
    badge.textContent=r.ok?`✓ ${r.rc}`:`✗ ${r.rc}`;
    if(!r.ok){badge.classList.add('bad');blk.classList.add('err');}
    blk.querySelector('.tres').textContent=r.out||'';
  }catch(e){
    blk.classList.add('err');
    blk.querySelector('.trc').textContent='✗ ERR';
    blk.querySelector('.trc').classList.add('bad');
    blk.querySelector('.tres').textContent='[Connection error]';
  }
  out.scrollTop=out.scrollHeight;
}

function openGroup(name,owner=''){
  if(!D)return;
  const items=D.procs.filter(p=>p.name===name && (!owner || p.user===owner)).sort((a,b)=>b.rss-a.rss);
  const totR=items.reduce((s,p)=>s+p.rss,0).toFixed(1);
  const totC=items.reduce((s,p)=>s+p.cpu,0).toFixed(1);
  pop(`Group ${name} (${items.length}x)`,
    items.map((p,i)=>`<div class="item" onclick="openProc(${p.pid})"><div class="irw"><div class="item-l"><b>#${i+1} PID ${p.pid}</b><small>${esc(p.user)} · CPU ${p.cpu}% · UP ${fmt(p.up||0)} · ${esc(p.cmd)}</small></div><div class="item-r"><div><b>${p.rss}M</b><small>${p.mp}%</small></div></div></div></div>`).join(''),
    `Total ${items.length} processes · RAM ${totR} MB · CPU ${totC}%`);
}

function renderModal(){
  if(!D||!MCARD)return;
  const dirLabel=MDIR==='desc'?'Highest → Lowest':'Lowest → Highest';
  const mul=MDIR==='desc'?-1:1;
  setGrpBtn(document.getElementById('mgrup'),MGRP);
  setSortBtn(document.getElementById('msort'),MDIR);
  const mb=document.getElementById('mb'), st=mb.scrollTop;

  if(MCARD==='ram'||MCARD==='cpu'||MCARD==='swp'){
    let base=MCARD==='swp'?D.procs.filter(p=>p.swp>0):D.procs;
    base=base.filter(p=>!MQ||p.name.toLowerCase().includes(MQ)||String(p.pid).includes(MQ));
    let rows=MGRP?groupList(base):base;
    const key=MCARD==='ram'?'rss':MCARD==='cpu'?'cpu':'swp';
    rows.sort((a,b)=>mul*((a[key]-b[key])||(a.rss-b.rss)));
    document.getElementById('mt').textContent=`${MCARD.toUpperCase()} ${MGRP?'Group':'PID'} · ${dirLabel}`;
    mb.innerHTML=rows.length?rows.map((p,i)=>{
      const isG=MGRP&&p.count>1;
      const clk=isG?`openGroup('${esc(p.name)}')`:`openProc(${MGRP?p.items[0].pid:p.pid})`;
      const bdg=isG?`<span class="bdg">${p.count}x</span>`:'';
      const sub=isG?`Total ${p.count} processes · ${esc(p.user)} · CPU ${p.cpu}%`:`PID ${MGRP?p.items[0].pid:p.pid} · ${esc(p.user)} · CPU ${p.cpu}%`;
      const val=MCARD==='ram'?`${p.rss}M`:MCARD==='cpu'?`${p.cpu}%`:`${p.swp}M`;
      const subR=MCARD==='ram'?`${p.mp}%`:MCARD==='cpu'?`${p.rss}M`:`${p.mp}%`;
      const pct=MCARD==='cpu'?p.cpu:p.mp*2;
      return `<div class="item" onclick="${clk}"><div class="irw"><div class="item-l"><b>#${i+1} ${esc(p.name)} ${bdg}</b><small>${sub}</small></div><div class="item-r"><div><b>${val}</b><small>${subR}</small></div></div></div><div class="mbar"><i style="width:${Math.min(100,pct)}%"></i></div></div>`;
    }).join(''):'<small>No data.</small>';
    document.getElementById('mf').textContent=`${rows.length} ${MGRP?'groups':'processes'}`;
  }else if(MCARD==='dsk'){
    document.getElementById('mt').textContent=`DISK ${dirLabel} (${D.dsk.u}/${D.dsk.t}G)`;
    let ls=[...(D.dsk.top||[])].sort((a,b)=>mul*(a.mb-b.mb)).filter(f=>!MQ||f.name.toLowerCase().includes(MQ));
    mb.innerHTML=ls.length?ls.map((f,i)=>`<div class="item"><div class="irw"><div class="item-l"><b>#${i+1} ~/${esc(f.name)}</b></div><div class="item-r"><b>${f.mb>=1024?(f.mb/1024).toFixed(1)+'G':f.mb+'M'}</b></div></div></div>`).join(''):'<small>Empty.</small>';
    document.getElementById('mf').textContent=`Free: ${(D.dsk.t-D.dsk.u).toFixed(1)} GB`;
  }
  mb.scrollTop=st;
}

function openCard(k){
  if(!D)return;
  MQ=''; MDIR='desc';
  const ms=document.getElementById('msearch');
  ms.value=''; ms.placeholder=k==='dsk'?'Filter folder...':'Filter processes / PID...';
  pop('','',' ',true,k!=='dsk');
  MCARD=k;
  renderModal();
}

function openProc(pid){
  let p=D.procs.find(x=>x.pid===pid); if(!p)return;
  const sudoOk=!!D.sudo_ok;
  const isRoot=(p.user==='root');
  const unitName=p.unit||'';
  const dim='opacity:.26;filter:grayscale(1);cursor:not-allowed;pointer-events:none';
  const lockProc=(p.prot || (isRoot && !sudoOk));
  const lockUnit=(!unitName || !sudoOk);
  const bStyle='width:100%;height:32px;display:inline-flex;align-items:center;justify-content:center;gap:5px;font-size:11px;font-weight:600;margin:0';

  const acts=`<div style="display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:6px;margin-top:8px">
      <button class="b-yel" style="${bStyle};${lockProc?dim:''}" ${lockProc?'disabled':''} onclick="doAct({act:'stop',pid:${p.pid}})">${ICO_PAUSE}Pause</button>
      <button class="b-grn" style="${bStyle};${lockProc?dim:''}" ${lockProc?'disabled':''} onclick="doAct({act:'resume',pid:${p.pid}})">${ICO_PLAY}Resume</button>
      <button class="b-pur" style="${bStyle};${lockProc?dim:''}" ${lockProc?'disabled':''} onclick="doAct({act:'quarantine',pid:${p.pid}})">${ICO_SHD}Quarantine</button>
      <button id="pkill" class="b-kill" style="${bStyle};${lockProc?dim:''}" ${lockProc?'disabled':''}>${ICO_KILL}Kill PID</button>
      <button id="pstopu" class="b-kill" style="${bStyle};${lockUnit?dim:''}" ${lockUnit?'disabled':''}>⏹ Stop Unit</button>
      <button id="prstu" class="b-blu" style="${bStyle};${lockUnit?dim:''}" ${lockUnit?'disabled':''}>↻ Restart Unit</button>
    </div>` + (!sudoOk && (D.mode!=='system-sudo') ? `<div style="margin-top:6px;text-align:center"><small style="color:#8b949e">USER-LOCAL mode: root &amp; systemd controls locked</small></div>` : '');

  pop(`PID ${p.pid} · ${p.name}`,
    `<div class="item" style="margin-bottom:6px;cursor:default"><small style="white-space:normal;word-break:break-all;color:#c9d1d9">${esc(p.cmd)}</small></div>
    <div class="kvgrid">
      <div class="kv"><span>Owner &amp; State</span><b>${esc(p.user)} · ${p.st}</b></div>
      <div class="kv"><span>Uptime</span><b>${fmt(p.up||0)}</b></div>
      <div class="kv"><span>RSS Memory</span><b>${p.rss} MB (${p.mp}%)</b></div>
      <div class="kv"><span>Systemd Unit</span><b>${unitName?esc(unitName):'Standalone'}</b></div>
    </div>`+acts);
  if(!lockProc){
    document.getElementById('pkill').onclick=()=>askConfirm(`Terminate ${p.name}?`,`Send SIGKILL to <b style="color:#ff7b72">PID ${p.pid}</b>?`,'Kill PID',()=>doAct({act:'kill',pid:p.pid}));
  }
  if(!lockUnit){
    document.getElementById('pstopu').onclick=()=>askConfirm(`Stop ${unitName}?`,`Run <b style="color:#ff7b72">systemctl stop ${esc(unitName)}</b>? Service will stay stopped until started again.`,'Stop Unit',()=>doAct({act:'stop_svc',unit:unitName,pid:p.pid}));
    document.getElementById('prstu').onclick=()=>askConfirm(`Restart ${unitName}?`,`Run <b style="color:#79c0ff">systemctl restart ${esc(unitName)}</b>?`,'Restart Unit',()=>doAct({act:'restart_svc',unit:unitName,pid:p.pid}));
  }
}

function openSvc(idx){
  let p=(D.snap?.processes||[])[idx]; if(!p)return;
  let btns='';
  if(p.pid) btns+=`<button class="b-blu" onclick="openProc(${p.pid})">PID ${p.pid}</button>`;
  if(p.unit) btns+=`<button class="b-yel" onclick="doAct({act:'restart_svc',unit:'${esc(p.unit)}'})">Restart</button>`;
  pop(`Service · ${p.displayName||p.name}`,
    `<div class="kvgrid">
      <div class="kv"><span>Status & PID</span><b>${p.running?'RUNNING':'DOWN'} · ${p.pid||'-'}</b></div>
      <div class="kv"><span>Port / TLS</span><b>${p.health?p.health.port+(p.health.tlsOk?' (TLS)':''):'-'}</b></div>
      <div class="kv"><span>RAM / Peak</span><b>${p.memoryRssMb}M / ${p.memoryPeakMb||p.memoryRssMb}M</b></div>
      <div class="kv"><span>Uptime / Restart</span><b>${fmt(p.uptimeSeconds||0)} · ${p.restartCount24h||0}x</b></div>
    </div>`+
    (btns?`<div class="cbtns" style="margin-top:8px">${btns}</div>`:''));
}

function grpRowsHtml(grps,owner){
  return grps.map(g=>{
    const clk=g.count>1?`openGroup('${esc(g.name)}','${esc(owner)}')`:`openProc(${g.items[0].pid})`;
    return `<div class="trow" onclick="${clk}"><span class="tnm">${esc(g.name)}<span style="color:#58a6ff">[${g.count}]</span></span><div class="tmet"><span>${g.cpu.toFixed(1)}%</span><b>${g.rss.toFixed(1)}M</b><span style="min-width:44px;text-align:right">${fmt(g.up)}</span></div></div>`;
  }).join('');
}

function render(){
  if(!D&&TAB!==3)return;
  const s=D?.snap||{}, pl=document.getElementById('plist'), pb=document.getElementById('pbar'), fb=document.getElementById('fbar'), tb=document.getElementById('tbox'), st=pl.scrollTop;
  pb.style.display=TAB===1?'flex':'none';
  fb.style.display=TAB===3?'flex':'none';
  pl.style.display=TAB===4?'none':'block';
  tb.style.display=TAB===4?'flex':'none';
  if(TAB===4)return;

  if(TAB===0){
    const rawWs=s.warnings||[], ps=s.processes||[], mt=D.meta||{};
    const ws=rawWs.filter(w=>!String(w.message||'').toLowerCase().includes('beancounters'));
    const healthy=ws.length===0;
    const topCpu=[...D.procs].sort((a,b)=>(b.cpu-a.cpu)||(b.rss-a.rss)).slice(0,5);
    const topRam=[...D.procs].sort((a,b)=>b.rss-a.rss).slice(0,5);
    const topDsk=(D.dsk.top||[]).slice(0,5);
    const rxGb=D.net.rx>=1024?(D.net.rx/1024).toFixed(1)+'G':D.net.rx+'M';
    const warnLine=healthy?'':`<small style="white-space:normal;color:#e3b341;margin-bottom:6px">${ws.map(w=>esc(w.message)).join(' · ')}</small>`;

    const svcHtml=ps.length?`<div class="sec"><div class="shd"><b>MONITORED SERVICES</b><span class="bdg">${ps.length} ACTIVE</span></div>`+
      ps.map((p,i)=>`<div class="trow" onclick="openSvc(${i})"><span class="tnm"><b>${esc(p.displayName||p.name)}</b> <span style="color:#7d8590">· ${p.health?p.health.port+(p.health.tlsOk?' TLS':''):'-'}</span></span><div class="tmet"><b>${p.memoryRssMb}M</b><span style="color:${p.running?'#3fb950':'#f85149'};font-weight:700">${p.running?'RUN':'DOWN'}</span></div></div>`).join('')+`</div>`:'';

    pl.innerHTML=
      `<div class="sec">
        <div class="shd"><b>VPS HEALTH (6H)</b><span class="bdg ${healthy?'ok':'wrn'}">${healthy?'● HEALTHY':'▲ ATTENTION'}</span></div>
        ${warnLine}
        <div class="hpills">
          <div class="hp" onclick="openSentinel()"><div class="hp-top"><span>Daemon</span><span>↗</span></div><div class="hp-val"><b style="color:${mt.daemon==='active'?'#3fb950':'#ff7b72'}">${mt.daemon||'off'}</b><span>${mt.cycle}ms</span></div></div>
          <div class="hp" onclick="openSentinel()"><div class="hp-top"><span>Quarantine</span><span>↗</span></div><div class="hp-val"><b style="color:${(mt.q||0)>0?'#e3b341':'#79c0ff'}">${mt.q||0} PID</b><span>shield</span></div></div>
          <div class="hp" onclick="openSentinel()"><div class="hp-top"><span>Telegram</span><span>↗</span></div><div class="hp-val"><b style="color:${mt.cloud==='on'?'#3fb950':'#8b949e'}">${mt.cloud||'off'}</b><span>bot</span></div></div>
          <div class="hp" onclick="go(1)"><div class="hp-top"><span>Open Ports</span><span>↗</span></div><div class="hp-val"><b style="color:#79c0ff">${(D.ports||[]).length} PORT</b><span>RX ${rxGb}</span></div></div>
        </div>
      </div>`+
      svcHtml+
      `<div class="sec" style="margin-bottom:0">
        <div class="shd"><b>TOP 5 RESOURCE</b>
          <div class="pill-sw t5tabs">
            <button class="${T5MODE==='ram'?'on':''}" onclick="T5MODE='ram';render()">RAM</button>
            <button class="${T5MODE==='cpu'?'on':''}" onclick="T5MODE='cpu';render()">CPU</button>
            <button class="${T5MODE==='dsk'?'on':''}" onclick="T5MODE='dsk';render()">DISK</button>
          </div>
        </div>
        <div class="t5grid">
          <div class="t5col" style="display:${T5MODE==='ram'?'block':'none'}">
            <small style="color:#58a6ff;font-weight:700;margin-bottom:3px">TOP 5 RAM</small>
            ${topRam.map(p=>`<div class="trow" onclick="openProc(${p.pid})"><span class="tnm">${esc(p.name)}</span><div class="tmet"><b>${p.rss}M</b><span>${p.mp}%</span></div></div>`).join('')}
          </div>
          <div class="t5col" style="display:${T5MODE==='cpu'?'block':'none'}">
            <small style="color:#3fb950;font-weight:700;margin-bottom:3px">TOP 5 CPU</small>
            ${topCpu.map(p=>`<div class="trow" onclick="openProc(${p.pid})"><span class="tnm">${esc(p.name)}</span><div class="tmet"><b>${p.cpu}%</b><span>${p.rss}M</span></div></div>`).join('')}
          </div>
          <div class="t5col" style="display:${T5MODE==='dsk'?'block':'none'}">
            <small style="color:#e3b341;font-weight:700;margin-bottom:3px">TOP 5 DISK (~)</small>
            ${topDsk.map(f=>`<div class="trow" onclick="go(3)"><span class="tnm">${esc(f.name)}</span><div class="tmet"><b>${f.mb>=1024?(f.mb/1024).toFixed(1)+'G':f.mb+'M'}</b></div></div>`).join('')}
          </div>
        </div>
      </div>`;
  }else if(TAB===1){
    const ownBtn=document.getElementById('pown');
    ownBtn.textContent=POWN==='all'?'All':POWN==='user'?D.user:'root';
    ownBtn.className=POWN==='all'?'b-blu':'b-grn';
    document.getElementById('pmetric').textContent=SMET==='rss'?'↓ RAM':'↓ CPU';

    const sortFn=(a,b)=>SMET==='cpu'?((b.cpu-a.cpu)||(b.rss-a.rss)):(b.rss-a.rss);
    const totP=D.procs.length;
    const matchQ=p=>!Q||p.name.toLowerCase().includes(Q)||String(p.pid).includes(Q);

    const uProcs=D.procs.filter(p=>p.user===D.user && !p.kt && matchQ(p));
    const rProcs=D.procs.filter(p=>p.user==='root' && !p.kt && matchQ(p));
    const kProcs=D.procs.filter(p=>p.kt || (p.user!==D.user && p.user!=='root'));
    const uGrps=groupList(uProcs).sort(sortFn);
    const rGrps=groupList(rProcs).sort(sortFn);
    const uRam=uProcs.reduce((a,b)=>a+b.rss,0).toFixed(1), uCpu=uProcs.reduce((a,b)=>a+b.cpu,0).toFixed(1);
    const rRam=rProcs.reduce((a,b)=>a+b.rss,0).toFixed(1), rCpu=rProcs.reduce((a,b)=>a+b.cpu,0).toFixed(1);
    const rShown=(ROOT_ALL||Q)?rGrps:rGrps.slice(0,8);

    const ports=(D.ports||[]).filter(pt=>!Q||String(pt.port).includes(Q)||pt.name.toLowerCase().includes(Q));
    const portsSec=`<div class="sec" style="margin-bottom:0">
      <div class="shd"><b>LISTENING PORTS</b><span class="bdg">${ports.length} OPEN</span></div>
      ${ports.length?ports.map(pt=>{
        const clk=pt.pid?`openProc(${pt.pid})`:`msg('Port ${pt.port} · System / Root')`;
        const sub=pt.pid?`PID ${pt.pid} · ${esc(pt.user)}`:'System / Root';
        return `<div class="trow" onclick="${clk}"><span class="tnm"><b style="color:#79c0ff">:${pt.port}</b> · ${esc(pt.name)}</span><div class="tmet"><span>${sub}</span><span style="color:#58a6ff">↗</span></div></div>`;
      }).join(''):'<small>No open ports.</small>'}
    </div>`;

    const uCard=(POWN==='all'||POWN==='user')?`<div class="sec" style="margin-bottom:0">
      <div class="shd"><b>${esc(D.user.toUpperCase())}<span style="color:#58a6ff">[${uProcs.length}/${totP}]</span></b><span style="color:#8b949e;font-size:10.5px">CPU ${uCpu}% · RAM ${uRam}M</span></div>
      ${uGrps.length?grpRowsHtml(uGrps,D.user):'<small>Empty.</small>'}
    </div>`:'';

    const rCard=(POWN==='all'||POWN==='root')?`<div class="sec" style="margin-bottom:0">
      <div class="shd"><b>ROOT<span style="color:#58a6ff">[${rProcs.length}/${totP}]</span></b><span style="color:#8b949e;font-size:10.5px">CPU ${rCpu}% · RAM ${rRam}M</span></div>
      ${rShown.length?grpRowsHtml(rShown,'root'):'<small>Empty.</small>'}
      ${(!Q && rGrps.length>8)?`<div class="trow" onclick="ROOT_ALL=!ROOT_ALL;render()"><span class="tnm" style="color:#58a6ff">${ROOT_ALL?'▲ Collapse':'▼ +'+(rGrps.length-8)+' more'}</span></div>`:''}
      <div class="trow" style="cursor:default;opacity:.75"><span class="tnm">System<span style="color:#7d8590">[${kProcs.length}]</span></span><div class="tmet"><span>Kernel</span><span>${fmt(D.up)}</span></div></div>
    </div>`:'';

    pl.innerHTML=`<div class="cgrid">${uCard}${rCard}</div>${portsSec}`;
  }else if(TAB===2){
    const rawWs=s.warnings||[], cs=s.crashes||[], pv=D.priv||{};
    const ws=rawWs.filter(w=>!String(w.message||'').toLowerCase().includes('beancounters'));
    const ifaces=D.net.ifaces||[];
    const sshCnt=D.procs.filter(p=>p.name==='sshd').length;
    const grpC=new Map();
    for(const c of cs){
      const k=`${c.process}|${c.message}`;
      let it=grpC.get(k);
      if(!it){it={process:c.process,message:c.message,count:0};grpC.set(k,it);}
      it.count++;
    }
    const cList=[...grpC.values()];

    pl.innerHTML=
      `<div class="sysgrid"><div class="sec">
        <div class="shd"><b>SYSTEM & KERNEL</b><span class="bdg">${esc(D.arch||'x86_64')}</span></div>
        <div class="kvgrid">
          <div class="kv" onclick="openSysBox('os')"><span>Operating System ↗</span><b>${esc(D.os)}</b></div>
          <div class="kv" onclick="openSysBox('virt')"><span>Virtualization ↗</span><b>${esc(D.virt||'KVM')}</b></div>
          <div class="kv" onclick="openSysBox('kern')"><span>Kernel & Uptime ↗</span><b>${esc(D.kern)} · ${fmt(D.up)}</b></div>
          <div class="kv" onclick="openSysBox('cpu')"><span>Processor & Load ↗</span><b>${D.cpu.c}C · L ${D.cpu.ld[0]}</b></div>
        </div>
      </div>`+
      `<div class="sec">
        <div class="shd"><b>NETWORK INTERFACES</b><span style="color:#79c0ff;font-size:10.5px">${esc((D.net.ips||[]).join(' · ')||D.host)}</span></div>
        ${ifaces.length?ifaces.map(nf=>`<div class="trow" style="cursor:default"><span class="tnm"><b>${esc(nf.name)}</b></span><div class="tmet"><span>RX <b style="color:#3fb950">${nf.rx}M</b></span><span>TX <b style="color:#58a6ff">${nf.tx}M</b></span></div></div>`).join(''):'<small>Empty.</small>'}
      </div>`+
      `<div class="sec">
        <div class="shd"><b>SECURITY & SESSION</b><span class="bdg ok">PBKDF2 · 60M</span></div>
        <div class="kvgrid">
          <div class="kv"><span>Web User</span><b>${esc(pv.user||D.user)} (${pv.in_sudo?'sudo':'user'})</b></div>
          <div class="kv"><span>SSH Sessions / Blocked</span><b>${sshCnt} sshd · ${pv.blocked_ips||0} blocked</b></div>
        </div>
      </div>`+
      `<div class="sec" style="margin-bottom:0">
        <div class="shd"><b>EVENTS & DIAGNOSTICS</b><button class="b-blu" style="height:24px;padding:0 8px" onclick="doAct({act:'doctor'})">${ICO_DOC}Doctor</button></div>
        ${ws.map(w=>`<div class="trow" style="cursor:default"><span class="tnm" style="color:#e3b341">▲ ${esc(w.message)}</span></div>`).join('')}
        ${cList.length?cList.map(c=>`<div class="trow" style="cursor:default"><span class="tnm"><b>${esc(c.process)}</b> · <span style="color:#8b949e">${esc(c.message)}</span></span><span class="bdg wrn">${c.count}x</span></div>`).join(''):'<small>Nihil.</small>'}
      </div></div>`;
  }else if(TAB===3){
    pl.innerHTML=FLIST.length?FLIST.map((f,i)=>{
      const dlBtn=f.dir?'':`<button class="ibtn" style="height:26px;width:26px" onclick="event.stopPropagation();fsDlIdx(${i})" title="Download">↓</button>`;
      const rnBtn=`<button class="ibtn" style="height:26px;width:26px" onclick="event.stopPropagation();fsRenIdx(${i})" title="Rename">✎</button>`;
      return `<div class="item" onclick="fsOpenIdx(${i})"><div class="irw"><div class="item-l"><b>${f.dir?ICO_FLD:ICO_FIL} ${esc(f.name)}</b><small>${f.dir?'FOLDER':fsz(f.size)} · ${f.mtime} · ${f.mode}</small></div><div class="item-r">${dlBtn}${rnBtn}<button class="ibtn b-red" style="height:26px;width:26px" onclick="event.stopPropagation();fsDelIdx(${i})" title="Delete">✕</button></div></div></div>`;
    }).join(''):'<small>Empty folder.</small>';
  }
  pl.scrollTop=st;
  if(window.innerWidth>=860 && D){
    const c1=document.getElementById('dcol1'),c2=document.getElementById('dcol2'),c3=document.getElementById('dcol3f');
    const dpo=document.getElementById('dpown'),dpm=document.getElementById('dpmet'),dfc=document.getElementById('dfcrumb');
    if(dpo)dpo.textContent=POWN==='all'?'All':POWN.toUpperCase();
    if(dpm)dpm.textContent=SMET==='rss'?'↓ RAM':'↓ CPU';
    if(dfc)dfc.textContent='~/'+(FDIR||'');
    if(c1 && c2 && TAB===0){
      const s=D.snap||{},ws=(s.warnings||[]).filter(w=>!String(w.message||'').toLowerCase().includes('beancounters'));
      const ifaces=D.net.ifaces||[],pv=D.priv||{},sshCnt=D.procs.filter(p=>p.name==='sshd').length;
      const tRam=[...D.procs].sort((a,b)=>b.rss-a.rss).slice(0,5);
      const tCpu=[...D.procs].sort((a,b)=>b.cpu-a.cpu).slice(0,5);
      const tDsk=(D.dsk?.top||[]).slice(0,5);
      const miniCol=(ttl,clr,arr,fn)=>`<div style="background:#0b1018;border:1px solid #1c2738;border-radius:7px;padding:6px;min-width:0;display:flex;flex-direction:column"><div style="font-size:9.5px;font-weight:700;color:${clr};height:16px;line-height:16px;margin-bottom:3px;white-space:nowrap">${ttl}</div>`+
        (arr.length?arr.map((x,idx)=>`<div class="trow" ${x.pid?`onclick="openProc(${x.pid})"`:''} style="cursor:${x.pid?'pointer':'default'};height:22px;min-height:22px;max-height:22px;padding:0 2px;margin:0;gap:5px;display:flex;align-items:center;justify-content:space-between;box-sizing:border-box;${idx===arr.length-1?'border-bottom:none':''}"><span style="font-size:10px;line-height:1;color:#c9d1d9;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;min-width:0;flex:1;display:block">${esc(x.name)}</span><b style="font-size:10px;line-height:1;color:#e6edf3;white-space:nowrap;flex-shrink:0;display:block">${fn(x)}</b></div>`).join(''):'<small>-</small>')+`</div>`;
      const t5Html=`<div class="sec"><div class="shd"><b>TOP 5 RESOURCE</b><span class="bdg">RAM · CPU · DISK</span></div><div style="display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:5px">`+
        miniCol('TOP 5 RAM','#58a6ff',tRam,x=>x.rss+'M')+
        miniCol('TOP 5 CPU','#3fb950',tCpu,x=>x.cpu+'%')+
        miniCol('TOP 5 DISK','#e3b341',tDsk,x=>x.mb+'M')+`</div></div>`;
      const baseHealth=pl.innerHTML.replace(/<div class="sec" style="margin-bottom:0">[\s\S]*$/,'');
      c1.innerHTML=baseHealth+t5Html+
        `<div class="sec"><div class="shd"><b>SYSTEM & KERNEL</b><span class="bdg">${esc(D.arch||'x86_64')}</span></div><div class="kvgrid"><div class="kv" onclick="openSysBox('os')"><span>Operating System ↗</span><b>${esc(D.os)}</b></div><div class="kv" onclick="openSysBox('virt')"><span>Virtualization ↗</span><b>${esc(D.virt||'KVM')}</b></div><div class="kv" onclick="openSysBox('kern')"><span>Kernel & Uptime ↗</span><b>${esc(D.kern)} · ${fmt(D.up)}</b></div><div class="kv" onclick="openSysBox('cpu')"><span>Processor & Load ↗</span><b>${D.cpu.c}C · L ${D.cpu.ld[0]}</b></div></div></div>`+
        `<div class="sec"><div class="shd"><b>NETWORK & SECURITY</b><span class="bdg ok">${sshCnt} sshd · ${pv.blocked_ips||0} blk</span></div>${ifaces.map(nf=>`<div class="trow" style="cursor:default"><span class="tnm"><b>${esc(nf.name)}</b></span><div class="tmet"><span>RX <b style="color:#3fb950">${nf.rx}M</b></span><span>TX <b style="color:#58a6ff">${nf.tx}M</b></span></div></div>`).join('')}${ws.length?ws.map(w=>`<div class="trow" style="cursor:default"><span class="tnm" style="color:#e3b341">▲ ${esc(w.message)}</span></div>`).join(''):`<div class="trow" onclick="openSentinel()"><span class="tnm" style="color:#3fb950">● Kernel Sentinel Active</span><span style="color:#7d8590;font-size:10px">No 6H spikes ↗</span></div>`}</div>`+
        `<div class="sec"><div class="shd"><b>OPEN PORTS</b><span class="bdg ok">${(D.ports||[]).length} LISTENING</span></div>${(D.ports||[]).length?(D.ports||[]).map(pt=>`<div class="trow" onclick="${pt.pid?`openProc(${pt.pid})`:`msg('Port ${pt.port} · System / Root')`}"><span class="tnm"><b style="color:#79c0ff">:${pt.port}</b> · ${esc(pt.name)}</span><div class="tmet"><span style="color:#8b949e">${pt.pid?'PID '+pt.pid+' · '+esc(pt.user):'System / Root'}</span><span style="color:#58a6ff">↗</span></div></div>`).join(''):'<small>No open ports.</small>'}</div>`;
      const totP=D.procs.length;
      const ports=(D.ports||[]).filter(pt=>!Q||String(pt.port).includes(Q)||pt.name.toLowerCase().includes(Q)||pt.user.toLowerCase().includes(Q));
      const mkGrps=arr=>{
        const mp=new Map();
        for(const pr of arr){
          if(Q && !pr.name.toLowerCase().includes(Q) && !String(pr.pid).includes(Q) && !pr.user.toLowerCase().includes(Q)) continue;
          let g=mp.get(pr.name);
          if(!g){g={name:pr.name,count:0,cpu:0,rss:0,up:0,items:[]};mp.set(pr.name,g);}
          g.count++; g.cpu+=pr.cpu; g.rss+=pr.rss; if((pr.up||0)>g.up)g.up=pr.up||0; g.items.push(pr);
        }
        return [...mp.values()].sort((a,b)=>SMET==='cpu'?(b.cpu-a.cpu):(b.rss-a.rss));
      };
      const uProcs=D.procs.filter(x=>x.user===D.user);
      const rProcs=D.procs.filter(x=>x.user==='root' && !x.kthread);
      const kProcs=D.procs.filter(x=>x.kthread);
      const uGrps=mkGrps(uProcs), rGrps=mkGrps(rProcs);
      const uCpu=uProcs.reduce((a,b)=>a+b.cpu,0).toFixed(1), uRam=uProcs.reduce((a,b)=>a+b.rss,0).toFixed(1);
      const rCpu=rProcs.reduce((a,b)=>a+b.cpu,0).toFixed(1), rRam=rProcs.reduce((a,b)=>a+b.rss,0).toFixed(1);
      const rShown=rGrps;
      const uSec=(POWN==='all'||POWN==='user')?`<div class="sec"><div class="shd"><b>${esc(D.user.toUpperCase())}<span style="color:#58a6ff">[${uProcs.length}/${totP}]</span></b><span style="display:inline-flex;align-items:center;gap:5px;flex-shrink:0"><span class="bdg ok">CPU ${uCpu}%</span><span class="bdg">RAM ${uRam}M</span></span></div>${uGrps.length?grpRowsHtml(uGrps,D.user):'<small>Empty.</small>'}</div>`:'';
      const rSec=(POWN==='all'||POWN==='root')?`<div class="sec"><div class="shd"><b>ROOT<span style="color:#58a6ff">[${rProcs.length}/${totP}]</span></b><span style="display:inline-flex;align-items:center;gap:5px;flex-shrink:0"><span class="bdg ok">CPU ${rCpu}%</span><span class="bdg">RAM ${rRam}M</span></span></div>${rShown.length?grpRowsHtml(rShown,'root'):'<small>Empty.</small>'}<div class="trow" style="cursor:default;opacity:.7"><span class="tnm">System<span style="color:#7d8590">[${kProcs.length}]</span></span><div class="tmet"><span>Kernel</span><span>${fmt(D.up)}</span></div></div></div>`:'';
      const pSec=`<div class="sec" style="margin-bottom:0"><div class="shd"><b>OPEN PORTS</b><span class="bdg ok">${ports.length} LISTENING</span></div>${ports.length?ports.map(pt=>`<div class="trow" onclick="${pt.pid?`openProc(${pt.pid})`:`msg('Port ${pt.port} · System / Root')`}"><span class="tnm"><b style="color:#79c0ff">:${pt.port}</b> · ${esc(pt.name)}</span><div class="tmet"><span style="color:#8b949e">${pt.pid?'PID '+pt.pid+' · '+esc(pt.user):'System / Root'}</span><span style="color:#58a6ff">↗</span></div></div>`).join(''):'<small>No open ports.</small>'}</div>`;
      c2.innerHTML=uSec+rSec;
    }

  }
}
function dSwitch(m){
  document.getElementById('dsw-t').classList.toggle('on',m===0);
  document.getElementById('dsw-f').classList.toggle('on',m===1);
  document.getElementById('dpane-t').style.display=m===0?'flex':'none';
  document.getElementById('dttools').style.display=m===0?'flex':'none';
  document.getElementById('dcol3f').style.display=m===1?'block':'none';
  document.getElementById('dftools').style.display=m===1?'flex':'none';
  if(m===1 && typeof fsLoad==='function') fsLoad(FDIR||'');
}
async function dRunCmd(preset){
  const inp=document.getElementById('dtcmd'),out=document.getElementById('dtout');
  const cmd=preset||(inp?inp.value.trim():'');if(!cmd)return;if(!preset&&inp)inp.value='';
  const r=await fetch('/api/term',{method:'POST',headers:{'X-Umon':'1','Content-Type':'application/json'},body:JSON.stringify({cmd})});
  const d=await r.json();
  out.innerHTML+=`<div class="tblk ${d.rc?'err':''}"><div class="tcmd">${esc(cmd)}</div><pre class="tres">${esc(d.out||'(ok)')}</pre></div>`;
  out.scrollTop=out.scrollHeight;
}

function openSysBox(k){
  if(!D)return;
  const vd=D.virt_det||{}, m={
    os:['Operating System',[['Distro',D.os],['Host',D.host],['Arch',D.arch||'x86_64']]],
    virt:['Virtualization & Net',[['Platform',vd.virt||D.virt||'KVM'],['Network',vd.net||'-'],['IPs',(D.net.ips||[]).join(', ')||'-']]],
    kern:['Kernel & Uptime',[['Kernel',D.kern],['Uptime',fmt(D.up)],['Processes',D.procs.length+' PID']]],
    cpu:['Processor & Load',[['Model',D.cpu.c+' vCPU @ '+(D.ghz||'-')],['Load 1/5/15m',D.cpu.ld.join(' / ')],['Usage',D.cpu.pct+'%']]]
  }[k];
  if(!m)return;
  MCARD=null;
  document.getElementById('mbar').style.display='none';
  document.getElementById('mt').textContent=m[0];
  document.getElementById('mb').innerHTML=m[1].map(([a,b])=>`<div class="trow" style="cursor:default"><span class="tnm" style="color:#8b949e">${esc(a)}</span><b style="color:#e6edf3">${esc(b)}</b></div>`).join('');
  document.getElementById('mf').textContent='Tap outside / ✕ to close';
  document.getElementById('bg').classList.add('show');
}
let LAST_PROC_T=0;
async function logout(){
  await fetch('/api/logout',{method:'POST',headers:{'X-Umon':'1'}});
  location.reload();
}

async function tick(manual=false){
  const now=Date.now();
  if(BUSY||(manual&&now-LAST_T<1200))return;
  BUSY=true; LAST_T=now;
  const rb=document.getElementById('rbtn');
  if(manual&&rb)rb.classList.add('spin');
  try{
    const hdrs=(now-LAST_ACT<15000)?{'X-User-Active':'1'}:{};
    const r=await fetch('/api',{headers:hdrs});
    if(r.status===401){location.reload();return;}
    const nd=await r.json();
    if(!manual && D && D.procs && (now-LAST_PROC_T<10000) && TAB!==1 && !MCARD){nd.procs=D.procs;}
    else{LAST_PROC_T=now;}
    D=nd;
    applyAdm(nd.adm||{});
    document.getElementById('dt').classList.remove('off');
    document.getElementById('hn').textContent='UMON · '+D.host;
    document.getElementById('ks').textContent=`SENTINEL (${D.procs.length}) ↗`;
    document.getElementById('osinfo').textContent=`${D.os} · ${D.ghz||D.cpu.c+' vCPU'} · ${D.kern}`;
    document.getElementById('up').textContent='UP '+fmt(D.up);
    const cd=(k,t,v,p)=>`<div class="card" onclick="openCard('${k}')"><div class="rw"><b>${t} ↗</b><span>${v}</span></div><div class="bar"><i class="${cl(p)}" style="width:${Math.min(100,p)}%"></i></div></div>`;
    document.getElementById('g').innerHTML=
      cd('cpu','CPU',`${D.cpu.pct}% (${D.cpu.c}C·L${D.cpu.ld[0]})`,D.cpu.pct)+
      cd('ram','RAM',`${D.mem.u}M(${D.mem.p}%)/${Math.round(D.mem.t)}M`,D.mem.p)+
      cd('swp','SWAP',`${D.swp.u}M(${D.swp.p}%)/${Math.round(D.swp.t)}M`,D.swp.p)+
      cd('dsk','DISK',`${D.dsk.u}G(${D.dsk.p}%)/${D.dsk.t}G`,D.dsk.p);
    if(ADM.files && window.innerWidth>=860 && !window._FS_INIT && typeof fsLoad==='function'){window._FS_INIT=true;fsLoad('');}
    if(TAB!==3)render();
    if(MCARD)renderModal();
  }catch(e){document.getElementById('dt').classList.add('off');}
  finally{BUSY=false;if(rb)setTimeout(()=>rb.classList.remove('spin'),250);}
}
tick();setInterval(()=>tick(false),2500);
</script></body></html>"""

PUBLIC_PAGE = None      # status page file, set by serve()
PANEL_ON = True         # False: only the status page is served

CSP = ("default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; "
       "img-src 'self' data:; manifest-src 'self'; frame-src 'self'; frame-ancestors 'self'; base-uri 'none'; form-action 'self'")
MAX_CLIENTS = 32


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, *args):
        self.slots = threading.BoundedSemaphore(MAX_CLIENTS)
        super().__init__(*args)

    def process_request(self, request, address):
        if not self.slots.acquire(False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            self.slots.release()


def _app_page(page):
    """Adds the theme, the installable-app head tags and lets the page reach under notches."""
    from . import pwa, theme
    page = theme.apply(page.replace("<!--thm-->", theme.BUTTON, 1))   # first: the head tags below hold a literal color
    page = page.replace('content="width=device-width,initial-scale=1', 'content="width=device-width,initial-scale=1,viewport-fit=cover', 1)
    return page.replace("<title>", pwa.HEAD + "<title>", 1)


class H(BaseHTTPRequestHandler):
    timeout = 20                      # idle or trickling clients are dropped
    server_version, sys_version = "umon", ""

    def log_message(self, *a): pass

    def end_headers(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "SAMEORIGIN")     # the login pop-up is a same-origin iframe
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", CSP)
        if hasattr(self.connection, "cipher"):
            self.send_header("Strict-Transport-Security", "max-age=15552000")
        super().end_headers()
    def _ip(self):
        return _client_info(self.headers, self.client_address)[0]

    def _gate(self):
        if webguard.ip_allowed(WEB_VAR_DIR, self.client_address[0], self.headers, _trust_proxy()):
            return True
        self._send(403, "application/json", b'{"ok":false,"msg":"Forbidden"}')
        return False

    def _same_origin(self):
        """CSRF guard. A page on another origin (including another port of this host, which SameSite
        treats as same-site) cannot set a custom header without a CORS preflight, which we never grant."""
        if self.headers.get("X-Umon") != "1":
            return False
        return self.headers.get("Sec-Fetch-Site") in (None, "same-origin", "none")

    def _audit(self, action, detail="", ok=True):
        return webguard.audit(WEB_VAR_DIR, self._ip(), action, detail, ok)

    def _must_audit(self, action, detail=""):
        if self._audit(action, detail):
            return True
        self._send(503, "application/json", b'{"ok":false,"msg":"Audit write failed; action refused."}')
        return False

    def _logged_in(self, auth):
        return _verify_session(self.headers.get("Cookie", ""), auth, self._ip())

    def _cookie_hdr(self, auth, new=False):
        sec = "; Secure" if hasattr(self.connection, "cipher") or self.headers.get("X-Forwarded-Proto") == "https" else ""
        tok = _session_token(self.headers.get("Cookie", ""))
        if new:                      # login: fresh token, the previous one dies
            websession.revoke(WEB_VAR_DIR, tok)
            tok = _sign_session(auth.get("user", "admin"), auth["secret"], self._ip())
        else:                        # user activity on a session already verified
            websession.touch(WEB_VAR_DIR, tok)
        return f"umon_sid={tok}; Path=/; HttpOnly; SameSite=Strict; Max-Age={SESSION_TTL}{sec}"

    def _send(self, code, ct, body, cookie=None):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Cache-Control", "no-store")
        if cookie: self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(body)

    def _json_body(self, limit=MAX_BODY):
        """-> dict, or None after an error reply. The length comes from the client: check it before reading."""
        try:
            n = int(self.headers.get("Content-Length") or 0)
            if not 0 <= n <= limit:
                self._send(413, "application/json", b'{"ok":false,"msg":"Payload too large."}')
                return None
            data = json.loads(self.rfile.read(n).decode("utf-8") or "{}")
            if isinstance(data, dict):
                return data
        except (ValueError, RecursionError):
            pass
        self._send(400, "application/json", b'{"ok":false,"msg":"Invalid request."}')
        return None

    def _fs_download(self, rel):
        p = _safe_path(rel)
        if not p.is_file():
            raise ValueError("Not a regular file")
        size = p.stat().st_size
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(size))
        self.send_header("Content-Disposition", "attachment; filename*=UTF-8''" + quote(p.name, safe=""))
        self.end_headers()
        with open(p, "rb") as f:
            while True:
                chunk = f.read(65536)
                if not chunk: break
                self.wfile.write(chunk)

    def do_GET(self):
        if PUBLIC_PAGE and urlparse(self.path).path == "/":
            ck = self.headers.get("Cookie", "") if PANEL_ON else ""
            if not ck or not self._logged_in(_get_auth()):
                from . import statuspage
                self._send(200, "text/html; charset=utf-8", statuspage.front_page(PUBLIC_PAGE, PANEL_ON)); return
        if not PANEL_ON and urlparse(self.path).path != "/metrics":
            self._send(404, "application/json", _NF); return
        if not self._gate(): return
        u = urlparse(self.path)
        if u.path.startswith(("/app.", "/icon-", "/apple-touch-")):
            from . import pwa                         # no login needed: browsers fetch these without cookies
            found = pwa.asset(u.path)
            if found:
                self._send(200, found[0], found[1]); return
        auth = _get_auth()
        ok = self._logged_in(auth)
        if ok:
            _touch()
        qs = parse_qs(u.query)
        if u.path == "/metrics":
            if not webguard.metrics_on(WEB_VAR_DIR):
                self._send(404, "application/json", _NF); return
            if not (ok or webguard.metrics_token_ok(WEB_VAR_DIR, self.headers.get("Authorization"))):
                self._send(401, "application/json", b'{"ok":false,"msg":"Unauthorized"}'); return
            from . import metrics
            _touch()                      # a scrape with a valid token keeps the web server alive
            self._send(200, metrics.CONTENT_TYPE, metrics.render(str(UMON_HOME / "data")).encode()); return
        if u.path.startswith("/api"):
            if not ok:
                self._send(401, "application/json", b'{"ok":false,"msg":"Unauthorized"}'); return
            refresh_ck = self._cookie_hdr(auth) if self.headers.get("X-User-Active") == "1" else None
            if u.path == "/api/trend":
                body = json.dumps(_trend_points(qs.get("r", ["24h"])[0])).encode()
                self._send(200, "application/json", body, refresh_ck); return
            if u.path.startswith("/api/fs"):
                if not _adm_on("files") or u.path not in ("/api/fs", "/api/fs/dl"):
                    self._send(404, "application/json", _NF); return
                try:
                    if u.path == "/api/fs":
                        self._send(200, "application/json", json.dumps(_fs_list(qs.get("path", [""])[0])).encode(), refresh_ck)
                    else:
                        if not self._must_audit("fs.download", qs.get("path", [""])[0]): return
                        self._fs_download(qs.get("path", [""])[0])
                except Exception as e:
                    self._send(400, "application/json", json.dumps({"ok": False, "msg": str(e)}).encode())
                return
            live = dict(_live())
            act = _admin()
            live["adm"] = {"term": "term" in act, "files": "files" in act, "left": act}
            self._send(200, "application/json", json.dumps(webi18n.live(_lang(), live)).encode(), refresh_ck)
        else:
            if ok and u.path == "/trend":
                from . import trends
                self._send(200, "text/html; charset=utf-8", _app_page(webi18n.page(_lang(), trends.PAGE, webi18n.TRENDS)).encode(), self._cookie_hdr(auth))
            elif ok and u.path == "/report":
                from . import cfg as cfgmod, report_month
                conf = cfgmod.deep_merge(cfgmod.DEFAULTS, _jload(UMON_HOME / "config" / "config.json", {}))
                self._send(200, "text/html; charset=utf-8", report_month.render(conf).encode(), self._cookie_hdr(auth))
            elif ok:
                self._send(200, "text/html; charset=utf-8", _app_page(webi18n.page(_lang(), HTML)).encode(), self._cookie_hdr(auth))
            else:
                ip, cc, country = _client_info(self.headers, self.client_address)
                self._send(200, "text/html; charset=utf-8", _app_page(_render_login(ip, cc, country, auth)).encode())

    def do_POST(self):
        if not PANEL_ON:
            self._send(404, "application/json", _NF); return
        if not self._gate(): return
        if not self._same_origin():
            self._send(403, "application/json", b'{"ok":false,"msg":"Cross-origin request refused. Reload the page."}'); return
        auth = _get_auth()
        sec = "; Secure" if hasattr(self.connection, "cipher") or self.headers.get("X-Forwarded-Proto") == "https" else ""
        if self.path == "/api/logout":
            if self._logged_in(auth):
                if _adm_lease: _adm_lease.web_revoke(WEB_VAR_DIR)
                self._audit("logout")
                websession.revoke(WEB_VAR_DIR, _session_token(self.headers.get("Cookie", "")))
            self._send(200, "application/json", b'{"ok":true}', f"umon_sid=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0{sec}")
            return
        if self.path == "/api/login":
            ip, cc, country = _client_info(self.headers, self.client_address)
            pl = self._json_body(4096)
            if pl is None: return
            with _LOGIN_LOCK:
                locks = _jload(LOCK_FILE, {})
                now = time.time()
                rec = locks.get(ip, {"c": 0, "until": 0})
                if rec.get("until", 0) > now:
                    self._send(429, "application/json", json.dumps({"ok": False, "msg": tr(_lang(), "IP %s locked (%ds).") % (ip, int(rec["until"] - now))}).encode()); return
                cnt = rec.get("c", 0) + 1
                locks[ip] = {"c": 0, "until": now + 900} if cnt >= 5 else {"c": cnt, "until": 0}
                _jsave(LOCK_FILE, locks)
            if str(pl.get("hp", "")).strip():
                with _LOGIN_LOCK:
                    locks = _jload(LOCK_FILE, {})
                    locks[ip] = {"c": 0, "until": time.time() + 900}; _jsave(LOCK_FILE, locks)
                self._send(403, "application/json", json.dumps({"ok": False, "msg": tr(_lang(), "Bot detected.")}).encode()); return
            if not _verify_pow(pl.get("chal", ""), pl.get("nonce", -1), ip, auth["secret"]):
                self._send(400, "application/json", json.dumps({"ok": False, "reload": True, "msg": tr(_lang(), "PoW token expired, reloading...")}).encode()); return
            if webaccount.verify(AUTH_FILE.parent, pl.get("user", ""), str(pl.get("pass", ""))) and webguard.check_otp(WEB_VAR_DIR, pl.get("otp", "")):
                self._audit("login")
                with _LOGIN_LOCK:
                    locks = _jload(LOCK_FILE, {})
                    locks.pop(ip, None); _jsave(LOCK_FILE, locks)
                _touch()
                self._send(200, "application/json", b'{"ok":true}', self._cookie_hdr(auth, new=True))
            else:
                self._audit("login", "attempt %d" % cnt, False)
                time.sleep(min(4.0, 0.8 * cnt))
                msg = tr(_lang(), "5 failures (%s). Locked for 15 minutes.") % ip if cnt >= 5 else tr(_lang(), "ACCESS DENIED (%d/5).") % cnt
                self._send(401, "application/json", json.dumps({"ok": False, "msg": msg}).encode())
            return

        if not self._logged_in(auth):
            self._send(401, "application/json", b'{"ok":false,"msg":"Unauthorized"}'); return
        _touch()
        ck = self._cookie_hdr(auth)

        if self.path == "/api/admin/off":
            if _adm_lease: _adm_lease.web_revoke(WEB_VAR_DIR)
            self._audit("admin.off")
            self._send(200, "application/json", b'{"ok":true}', ck)
            return
        if self.path == "/api/term" and not _adm_on("term"):
            self._send(404, "application/json", _NF); return
        if self.path.startswith("/api/fs/") and not _adm_on("files"):
            self._send(404, "application/json", _NF); return
        if self.path == "/api/act":
            pl = self._json_body(4096)
            if pl is None: return
            if pl.get("act") not in ("doctor", "cap"):
                self._send(403, "application/json", json.dumps(webi18n.result(_lang(), {"ok": False, "msg": "Write actions are disabled (Web UI read-only)."})).encode())
                return
            self._audit("act", str(pl.get("act")))
            self._send(200, "application/json", json.dumps(webi18n.result(_lang(), _act(pl))).encode(), ck)
            return

        if self.path == "/api/fs/upload":
            try:
                ln = int(self.headers.get("Content-Length", 0))
                if ln <= 0 or ln > MAX_UPLOAD:
                    self._send(413, "application/json", json.dumps(webi18n.result(_lang(), {"ok": False, "msg": "File size exceeds the 64MB limit"})).encode()); return
                rel_dir = unquote(self.headers.get("X-Dir", ""))
                fname = os.path.basename(unquote(self.headers.get("X-Name", "")).strip())
                if not fname or fname in (".", ".."):
                    self._send(400, "application/json", json.dumps(webi18n.result(_lang(), {"ok": False, "msg": "Invalid file name"})).encode()); return
                dst_dir = _safe_path(rel_dir)
                dst_dir.mkdir(parents=True, exist_ok=True)
                dst_file = _safe_path(f"{rel_dir}/{fname}")
                if not self._must_audit("fs.upload", f"{rel_dir}/{fname} ({ln} bytes)"): return
                rem = ln
                with open(dst_file, "wb") as f:
                    while rem > 0:
                        chunk = self.rfile.read(min(65536, rem))
                        if not chunk: break
                        f.write(chunk)
                        rem -= len(chunk)
                self._send(200, "application/json", json.dumps(webi18n.result(_lang(), {"ok": True, "msg": f"Saved: {fname}"})).encode(), ck)
            except Exception as e:
                self._send(400, "application/json", json.dumps({"ok": False, "msg": str(e)}).encode())
            return

        pl = self._json_body()
        if pl is None: return
        if self.path.startswith("/api/fs/") or self.path == "/api/term":
            detail = str(pl.get("cmd", "")) if self.path == "/api/term" else json.dumps(pl)
            if not self._must_audit(self.path[5:].replace("/", "."), detail): return
        if self.path == "/api/fs/delete":
            try:
                res = _fs_delete(pl.get("path", ""), bool(pl.get("recursive", False)))
                self._send(200, "application/json", json.dumps(webi18n.result(_lang(), res)).encode(), ck)
            except Exception as e:
                self._send(400, "application/json", json.dumps({"ok": False, "msg": str(e)}).encode())
        elif self.path == "/api/fs/mkdir":
            try:
                res = _fs_mkdir(pl.get("dir", ""), pl.get("name", ""))
                self._send(200, "application/json", json.dumps(webi18n.result(_lang(), res)).encode(), ck)
            except Exception as e:
                self._send(400, "application/json", json.dumps({"ok": False, "msg": str(e)}).encode())
        elif self.path == "/api/fs/rename":
            try:
                res = _fs_rename(pl.get("dir", ""), pl.get("old", ""), pl.get("new", ""))
                self._send(200, "application/json", json.dumps(webi18n.result(_lang(), res)).encode(), ck)
            except Exception as e:
                self._send(400, "application/json", json.dumps({"ok": False, "msg": str(e)}).encode())
        elif self.path == "/api/act":
            self._send(200, "application/json", json.dumps(webi18n.result(_lang(), _act(pl))).encode(), ck)
        elif self.path == "/api/term":
            self._send(200, "application/json", json.dumps(_term(pl.get("cmd", ""))).encode(), ck)

def _drop_privileges_if_root():
    if os.geteuid() != 0:
        return
    target = webaccount.sys_user(_target_linux_user())
    if not target or target == "root":
        raise RuntimeError("UMON security: the Web UI must not run as root and no non-root account was found.")
    pw = pwd.getpwnam(target)
    try:
        WEB_VAR_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chown(WEB_VAR_DIR, pw.pw_uid, pw.pw_gid)
        if PANEL_MODE:
            FS_ROOT.mkdir(mode=0o700, exist_ok=True)
            os.chown(str(FS_ROOT), pw.pw_uid, pw.pw_gid)
    except Exception:
        pass
    os.initgroups(pw.pw_name, pw.pw_gid)
    os.setgid(pw.pw_gid)
    os.setuid(pw.pw_uid)
    os.environ["HOME"] = pw.pw_dir
    os.environ["USER"] = pw.pw_name
    os.environ["LOGNAME"] = pw.pw_name

_LAST_SEEN = [0.0]          # monotonic time of the last VALID session (not just any connection: scanner bots do not keep the web alive)


def _touch():
    _LAST_SEEN[0] = time.monotonic()


def _idle_watch(srv, secs, busy=None):
    """Stop the server if there is no valid session for `secs` and no admin feature (terminal/file) is active. Start again: umon web on."""
    busy = busy or _admin
    while True:
        time.sleep(min(15.0, max(0.05, secs / 4.0)))
        if time.monotonic() - _LAST_SEEN[0] >= secs and not busy():
            srv.shutdown()
            return


def serve(host="127.0.0.1", port=8787):
    from . import lean
    # read config and certificate before dropping privileges; on failure the web does not run rather than silently using HTTP
    raw = lean.read_cfg_best_effort() or {}
    tls = webtls.prepare(raw.get("web") or {})
    global PUBLIC_PAGE, PANEL_ON
    PANEL_ON = bool((raw.get("web") or {}).get("enabled"))
    PUBLIC_PAGE = os.path.join((raw.get("paths") or {}).get("base") or str(UMON_HOME / "data"), "public", "index.html")
    if (raw.get("web") or {}).get("trust_proxy"):
        os.environ["UMON_TRUST_PROXY"] = "1"
    _drop_privileges_if_root()
    _get_auth()
    from . import lean
    srv = Server((host, port), H)
    webtls.wrap(srv, tls)
    _touch()
    srv.serve_forever()
