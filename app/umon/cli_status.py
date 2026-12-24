"""`umon status` command."""
import json
import os
import time

from .cli_cfg import load_cfg
from .cli_events import _read_6h_history, _read_events
from .cli_tz import _header_time_line
from .util import lazy

shutil = lazy("shutil")
from .i18n import STATUS, lines


def _cached_top_disk(home_dir):
    import json, os, time

    cache_fp = f"/tmp/.umon_dcache_{os.getuid()}.json"
    now = time.time()
    try:
        if os.path.exists(cache_fp):
            st = os.stat(cache_fp)
            if now - st.st_mtime < 300:
                data = json.load(open(cache_fp, encoding="utf-8"))
                return [(x[0], float(x[1])) for x in data]
    except Exception:
        pass

    items = []
    t0 = time.time()
    if os.path.isdir(home_dir):
        try:
            for ent in os.scandir(home_dir):
                if time.time() - t0 > 0.45:
                    break
                if ent.name in (".cache", ".local", ".npm", ".pip"):
                    continue
                sz = 0
                if ent.is_dir(follow_symlinks=False):
                    for rd, _, fns in os.walk(ent.path):
                        if time.time() - t0 > 0.45:
                            break
                        for fn in fns:
                            try:
                                sz += os.path.getsize(os.path.join(rd, fn))
                            except OSError:
                                pass
                else:
                    try:
                        sz = ent.stat(follow_symlinks=False).st_size
                    except OSError:
                        pass
                if sz >= 52428800 or (ent.is_dir(follow_symlinks=False) and sz > 0):
                    items.append((ent.name[:8], round(sz / (1024 ** 3), 1)))
        except OSError:
            pass

    items.sort(key=lambda x: -x[1])
    while len(items) < 5:
        items.append(("-", 0.0))
    res = items[:5]
    try:
        json.dump(res, open(cache_fp, "w", encoding="utf-8"))
    except Exception:
        pass
    return res


def _pid_ports(pids):
    import os
    inodes = set()
    for pid in pids:
        fd_dir = f"/proc/{pid}/fd"
        try:
            for fd in os.listdir(fd_dir):
                try:
                    lnk = os.readlink(os.path.join(fd_dir, fd))
                    if lnk.startswith("socket:[") and lnk.endswith("]"):
                        inodes.add(lnk[8:-1])
                except OSError:
                    pass
        except OSError:
            pass
    if not inodes:
        return []
    ports = set()
    for net_fp in ("/proc/net/tcp", "/proc/net/tcp6", "/proc/net/udp", "/proc/net/udp6"):
        try:
            with open(net_fp, encoding="utf-8") as f:
                next(f, None)
                for ln in f:
                    parts = ln.split()
                    if len(parts) >= 10 and parts[9] in inodes:
                        st = parts[3]
                        if net_fp.endswith(("tcp", "tcp6")) and st != "0A":
                            continue
                        loc = parts[1]
                        if ":" in loc:
                            ports.add(int(loc.rsplit(":", 1)[1], 16))
        except Exception:
            pass
    return sorted(ports)


def _fmt_ago(sec):
    sec = int(max(0, sec))
    if sec >= 86400:
        return f"{sec // 86400}d {(sec % 86400) // 3600}h"
    if sec >= 3600:
        return f"{sec // 3600}h {(sec % 3600) // 60}m"
    if sec >= 60:
        return f"{sec // 60}m"
    return f"{max(1, sec)}s"


def cmd_service_status(target, args, t_uid, ghz, ram_tot, procs, alerts):
    import json, os, pwd, subprocess, sys, time

    lang = load_cfg().get("language", "en")

    raw_t = target.strip()
    unit_name = raw_t if raw_t.endswith(".service") else f"{raw_t}.service"
    short_t = raw_t[:-8] if raw_t.endswith(".service") else raw_t

    def _query_systemd(scope_user=False):
        cmd = ["systemctl"]
        env = dict(os.environ)
        if scope_user:
            cmd.append("--user")
            rdir = f"/run/user/{t_uid}"
            if os.path.isdir(rdir):
                env["XDG_RUNTIME_DIR"] = rdir
                bus = os.path.join(rdir, "bus")
                if os.path.exists(bus):
                    env["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path={bus}"
        cmd += [
            "show", unit_name,
            "--property=Id,LoadState,ActiveState,SubState,MainPID,NRestarts,ActiveEnterTimestampMonotonic,ExecMainStartTimestampMonotonic,FragmentPath"
        ]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=3, env=env)
            if r.returncode != 0:
                return None
            kv = {}
            for ln in r.stdout.splitlines():
                if "=" in ln:
                    k, v = ln.split("=", 1)
                    kv[k] = v.strip()
            if kv.get("LoadState") in ("loaded", "masked"):
                kv["_scope"] = "user" if scope_user else "system"
                return kv
        except Exception:
            pass
        return None

    uinfo = _query_systemd(scope_user=False) or _query_systemd(scope_user=True)

    # collect the PIDs belonging to this service
    matched_pids = []
    main_pid = 0
    if uinfo:
        try:
            main_pid = int(uinfo.get("MainPID") or 0)
        except Exception:
            main_pid = 0
        if main_pid > 0 and os.path.exists(f"/proc/{main_pid}"):
            matched_pids.append(main_pid)

    needle = short_t.lower()
    my_pid = os.getpid()
    for k_pid, pr in procs.items():
        try:
            pid = int(pr["pid"] if (isinstance(pr, dict) and "pid" in pr) else k_pid)
        except Exception:
            continue
        if pid == my_pid:
            continue
        comm = ((pr.get("comm") or pr.get("name") or "") if isinstance(pr, dict) else "").lower()
        cmdline = ""
        try:
            cmdline = open(f"/proc/{pid}/cmdline", "rb").read().replace(b"\x00", b" ").decode("utf-8", "ignore").lower()
        except Exception:
            pass
        if needle in comm or needle in cmdline:
            if pid not in matched_pids:
                matched_pids.append(pid)

    if not uinfo and not matched_pids:
        print(lines(lang, f"[SERVICE] '{raw_t}' not found.", STATUS))
        if "--check" in args:
            sys.exit(1)
        return

    # compute resources of those PIDs
    tot_rss_kb = 0
    tot_threads = 0
    tot_fds = 0
    exe_path = "-"
    owner_name = "-"
    for idx, pid in enumerate(matched_pids):
        try:
            for ln in open(f"/proc/{pid}/status", encoding="utf-8", errors="ignore"):
                if ln.startswith("VmRSS:"):
                    tot_rss_kb += int(ln.split()[1])
                elif ln.startswith("Threads:"):
                    tot_threads += int(ln.split()[1])
                elif ln.startswith("Uid:") and owner_name == "-":
                    u_id = int(ln.split()[1])
                    try:
                        owner_name = pwd.getpwuid(u_id).pw_name
                    except KeyError:
                        owner_name = str(u_id)
        except Exception:
            pass
        try:
            tot_fds += len(os.listdir(f"/proc/{pid}/fd"))
        except Exception:
            pass
        if idx == 0:
            try:
                exe_path = os.readlink(f"/proc/{pid}/exe")
            except Exception:
                pass

    rss_mb = round(tot_rss_kb / 1024.0, 1)
    ram_pct = round((tot_rss_kb / 1048576.0) / ram_tot * 100.0, 1) if ram_tot > 0 else 0.0
    svc_ports = _pid_ports(matched_pids)
    port_str = ",".join(str(x) for x in svc_ports) if svc_ports else "-"

    # compute service uptime
    up_str = "-"
    if uinfo:
        try:
            mono_us = int(uinfo.get("ActiveEnterTimestampMonotonic") or uinfo.get("ExecMainStartTimestampMonotonic") or 0)
            now_mono = float(open("/proc/uptime").read().split()[0])
            if mono_us > 0:
                diff = max(0, int(now_mono - (mono_us / 1_000_000.0)))
                d, rem = divmod(diff, 86400)
                h, rem = divmod(rem, 3600)
                m_u = rem // 60
                up_str = f"{d}d {h}h {m_u}m" if d > 0 else f"{h}h {m_u}m"
        except Exception:
            pass
    elif matched_pids:
        try:
            st_raw = open(f"/proc/{matched_pids[0]}/stat", encoding="utf-8").read()
            fields = st_raw[st_raw.rfind(")") + 2:].split()
            hz = os.sysconf(os.sysconf_names["SC_CLK_TCK"])
            start_s = int(fields[19]) / hz
            now_mono = float(open("/proc/uptime").read().split()[0])
            diff = max(0, int(now_mono - start_s))
            d, rem = divmod(diff, 86400)
            h, rem = divmod(rem, 3600)
            up_str = f"{d}d {h}h {rem // 60}m"
        except Exception:
            pass

    active_st = f"{uinfo['ActiveState']} ({uinfo['SubState']})" if uinfo else ("running" if matched_pids else "inactive")
    scope_lbl = uinfo["_scope"] if uinfo else "proc"
    restarts = uinfo.get("NRestarts", "0") if uinfo else "-"
    svc_alerts = [a for a in alerts if a.get("pid") in matched_pids]

    if "--json" in args:
        payload = {
            "service": uinfo["Id"] if uinfo else short_t,
            "scope": scope_lbl,
            "state": active_st,
            "main_pid": main_pid or (matched_pids[0] if matched_pids else 0),
            "pids": matched_pids,
            "uptime": up_str,
            "restarts": restarts,
            "rss_mb": rss_mb,
            "ram_pct": ram_pct,
            "threads": tot_threads,
            "open_fds": tot_fds,
            "ports": svc_ports,
            "owner": owner_name,
            "exe": exe_path,
            "alerts": svc_alerts,
        }
        print(json.dumps(payload, indent=2))
        if "--check" in args and (not matched_pids or svc_alerts):
            sys.exit(1)
        return

    if "--tsv" in args:
        tab = chr(9)
        for k, v in [
            ("service", uinfo["Id"] if uinfo else short_t),
            ("scope", scope_lbl),
            ("state", active_st),
            ("pids", ",".join(str(x) for x in matched_pids)),
            ("uptime", up_str),
            ("restarts", restarts),
            ("rss_mb", rss_mb),
            ("threads", tot_threads),
            ("open_fds", tot_fds),
            ("ports", ",".join(str(x) for x in svc_ports)),
            ("alerts", len(svc_alerts)),
        ]:
            print(f"{k}{tab}{v}")
        if "--check" in args and (not matched_pids or svc_alerts):
            sys.exit(1)
        return

    # take the last 3 log lines from journalctl if systemd is available
    log_lines = []
    if uinfo:
        jcmd = ["journalctl"]
        jenv = dict(os.environ)
        if scope_lbl == "user":
            jcmd.append("--user")
            rdir = f"/run/user/{t_uid}"
            if os.path.isdir(rdir):
                jenv["XDG_RUNTIME_DIR"] = rdir
        jcmd += ["-u", uinfo["Id"], "-n", "3", "--no-pager", "-o", "cat"]
        try:
            jr = subprocess.run(jcmd, capture_output=True, text=True, timeout=3, env=jenv)
            for ln in jr.stdout.splitlines():
                ln = ln.strip()
                if ln:
                    log_lines.append(ln[:36])
        except Exception:
            pass

    disp_exe = exe_path.replace(os.path.expanduser(f"~{owner_name}"), "~") if owner_name != "-" else exe_path
    if len(disp_exe) > 28:
        disp_exe = "..." + disp_exe[-25:]

    pid_disp = str(main_pid or (matched_pids[0] if matched_pids else "-"))
    if len(matched_pids) > 1:
        pid_disp += f" (+{len(matched_pids)-1})"

    out = [
        "=" * 38,
        f"[SERVICE] {(uinfo['Id'] if uinfo else short_t)[:21]} ({scope_lbl})",
        "=" * 38,
        f"Status : {active_st[:29]}",
        f"PID    : {pid_disp} | Owner: {owner_name}",
        f"Uptime : {up_str} | Restart: {restarts}",
        "-" * 38,
        f"RAM    : {rss_mb} MB ({ram_pct}%)",
        f"Threads: {tot_threads} | Open FDs: {tot_fds}",
        f"Ports  : {port_str}",
        f"Binary : {disp_exe}",
        f"Guard  : {'WARNING (' + str(len(svc_alerts)) + ')' if svc_alerts else 'SAFE (0 alerts)'}",
    ]
    if log_lines:
        out += ["-" * 38, "LAST LOG:"]
        for l in log_lines[-3:]:
            out.append(f"• {l}")

    print(lines(lang, chr(10).join(out), STATUS))
    if "--check" in args and (not matched_pids or svc_alerts):
        sys.exit(1)


def _hb_label():
    """'on' / 'OFF' from config.json; '?' if the config is unreadable (e.g. non-root CLI, config 0750 root:umon)."""
    path = os.path.join(os.environ.get("UMON_HOME") or os.path.expanduser("~/umon"), "config", "config.json")
    try:
        with open(path, "r", encoding="utf-8") as f:
            return "on" if (json.load(f).get("heartbeat") or {}).get("enabled") else "OFF"
    except (OSError, ValueError):
        return "?"


def _daemon_state():
    """umondb systemd unit if present (system install); without a unit (user-local, or systemctl says 'unknown') -> check the collector process."""
    import subprocess
    try:
        st = subprocess.run(["systemctl", "is-active", "umondb"], capture_output=True, text=True, timeout=2).stdout.strip()
    except Exception:
        st = ""
    if st in ("active", "activating", "failed", "inactive"):
        return st
    try:
        for n in os.listdir("/proc"):
            if n.isdigit():
                try:
                    with open("/proc/%s/cmdline" % n, "rb") as f:
                        if b"umon.collector" in f.read():
                            return "active (user)"
                except OSError:
                    pass
    except OSError:
        pass
    return "off"


def cmd_status(args=None):
    import json, os, pwd, shutil, subprocess, sys
    from . import caps, exporter, guard, procfs, quarantine

    args = args or []
    cfg = load_cfg()
    lang = cfg.get("language", "en")
    env = caps.detect_env()
    s = exporter.build_snapshot(cfg)
    raw = exporter.to_json(cfg, compact=True)
    m, p = s["metrics"], s["privilege"]

    procs = procfs.scan()
    alerts = guard.scan_intrusions(procs)
    sus = [x for x in procs.values() if isinstance(x, dict) and x.get("state") == "T"]
    vault = quarantine.list_vault()

    t_uid = os.getuid()
    if t_uid == 0:
        for cand in (cfg.get("run_user", ""), os.environ.get("SUDO_USER", "")):
            if cand:
                try:
                    t_uid = pwd.getpwnam(cand).pw_uid
                    break
                except KeyError:
                    pass

    mhz = 0.0
    try:
        for ln in open("/proc/cpuinfo", encoding="utf-8"):
            if ln.lower().startswith("cpu mhz"):
                mhz = max(mhz, float(ln.split(":", 1)[1].strip()))
    except Exception:
        pass
    ghz = round(mhz / 1000.0, 1) if mhz > 0 else 0.0

    mt_kb, ma_kb, _mm = 0, 0, {}
    try:
        for ln in open("/proc/meminfo", encoding="utf-8"):
            if ln.startswith("MemTotal:"):
                mt_kb = int(ln.split()[1])
            elif ln.startswith(("MemAvailable:", "MemFree:", "Buffers:", "Cached:")):
                _k = ln.split(":")[0]
                _mm[_k] = int(ln.split()[1])
    except Exception:
        pass
    from .util import mem_avail
    ma_kb = mem_avail(_mm) if _mm else 0
    ram_t = round(mt_kb / 1048576.0, 1)

    pos_args = [a for a in args if not a.startswith("-")]
    if pos_args:
        cmd_service_status(pos_args[0], args, t_uid, ghz, ram_t, procs, alerts)
        return

    if "--json" in args:
        d = json.loads(raw)
        d.update({"alerts": alerts, "suspended_count": len(sus), "quarantine_count": len(vault)})
        print(json.dumps(d, indent=2))
        if "--check" in args and (alerts or sus):
            sys.exit(1)
        return

    if "--alerts" in args:
        tab = chr(9)
        for a in alerts:
            print(f"{a['pid']}{tab}{a['type']}{tab}{a.get('comm','')}")
        if "--check" in args and alerts:
            sys.exit(1)
        return

    d_st = _daemon_state()

    ports = guard.listening_ports()
    ccfg = cfg.get("cloud") or {}
    w_on = "on" if ccfg.get("worker_url") else "off"
    p_on = "on" if ccfg.get("ping_url") else "off"
    c_st = "on" if (w_on == "on" or p_on == "on") else "off"

    if "--tsv" in args:
        tab = chr(9)
        kv = [
            ("node", s["node"]), ("class", p["class"]), ("features", f"{p['active']}/{p['total']}"),
            ("cpu_pct", m["cpu_pct"]), ("mem_pct", m["mem_pct"]), ("disk_pct", m["disk_pct"]),
            ("proc_count", m["proc_count"]), ("daemon", d_st), ("ports", ",".join(str(x) for x in ports)),
            ("alerts", len(alerts)), ("sigstop", len(sus)), ("quarantine", len(vault)),
            ("cloud_worker", w_on), ("cloud_ping", p_on),
        ]
        for k, v in kv:
            print(f"{k}{tab}{v}")
        if "--check" in args and (alerts or sus):
            sys.exit(1)
        return

    port_str = ",".join(str(x) for x in ports[:6]) if ports else "-"
    if len(ports) > 6:
        port_str += f"+{len(ports)-6}"

    if "-s" in args or "--short" in args:
        out = [
            f"[{s['node']}] {p['class']} ({p['active']}/{p['total']})",
            "=" * 38,
            f"CPU: {m['cpu_pct']}% | RAM: {m['mem_pct']}% | Disk: {m['disk_pct']}%",
            f"Proc: {m['proc_count']} | Daemon: {d_st}",
            f"Ports: {port_str}",
            f"Guard: {len(alerts)} alert | STOP: {len(sus)} | Q: {len(vault)}",
            f"Cloud: W={w_on} P={p_on} ({len(raw)}B)",
        ]
        for a in alerts[:3]:
            out.append(f"! [{a['type']}] PID {a['pid']} {a.get('comm','')[:12]}")
        print(lines(lang, chr(10).join(out), STATUS))
        if "--check" in args and (alerts or sus):
            sys.exit(1)
        return

    os_name = "Linux"
    try:
        for ln in open("/etc/os-release", encoding="utf-8"):
            if ln.startswith("PRETTY_NAME="):
                os_name = " ".join(ln.split("=", 1)[1].strip().strip('"').split()[:2])
                break
    except Exception:
        pass

    cpu_u = round(ghz * (float(m.get("cpu_pct", 0.0)) / 100.0), 1)
    cpu_i = round(max(0.0, ghz - cpu_u), 1)
    ram_u = round(max(0, mt_kb - ma_kb) / 1048576.0, 1)
    ram_i = round(max(0.0, ram_t - ram_u), 1)

    du = shutil.disk_usage("/")
    dsk_t = round(du.total / (1024 ** 3), 1)
    dsk_u = round(du.used / (1024 ** 3), 1)
    dsk_i = round(max(0.0, dsk_t - dsk_u), 1)

    kver = os.uname().release.split("-")[0]
    try:
        up_now = float(open("/proc/uptime").read().split()[0])
    except Exception:
        up_now = 0.0
    up_s = int(up_now)
    up_str = f"{up_s // 86400}d {(up_s % 86400) // 3600}h" if up_now > 0 else "-"

    try:
        t_user = pwd.getpwuid(t_uid).pw_name.upper()
    except KeyError:
        t_user = f"UID{t_uid}"

    def _fmt_up(sec):
        sec = int(max(0, sec))
        if sec >= 86400:
            return f"{sec // 86400}d {(sec % 86400) // 3600}h"
        if sec >= 3600:
            return f"{sec // 3600}h {(sec % 3600) // 60}m"
        if sec >= 60:
            return f"{sec // 60}m"
        return f"{max(1, sec)}s"

    def _smart_name(pid, comm, is_kernel):
        if is_kernel:
            return "Kernel"
        base = comm or "proc"
        try:
            cg = open(f"/proc/{pid}/cgroup", encoding="utf-8", errors="ignore").read()
            if "umontg.service" in cg:
                return "umontg"
            if "umondb.service" in cg:
                return "umondb"
        except Exception:
            pass
        try:
            raw_cmd = open(f"/proc/{pid}/cmdline", "rb").read().split(bytes([0]))
            argv = [a.decode("utf-8", "ignore") for a in raw_cmd if a]
            joined = " ".join(argv).lower()
            if "umon" in joined:
                if "tg" in joined or "telegram" in joined:
                    return "umontg"
                if any(k in joined for k in ("daemon", "db", "watch", "loop")):
                    return "umondb"
                return "umon"
            if base.startswith(("python", "node", "ruby", "perl")) and len(argv) > 1:
                if "-m" in argv:
                    idx = argv.index("-m")
                    if idx + 1 < len(argv):
                        return argv[idx + 1].split(".")[-1][:12]
                for arg in argv[1:]:
                    if not arg.startswith("-"):
                        bn = os.path.basename(arg)
                        for ext in (".py", ".js", ".rb", ".pl"):
                            if bn.endswith(ext):
                                bn = bn[:-len(ext)]
                        if bn:
                            return bn[:12]
        except Exception:
            pass
        return base[:12]

    hz = os.sysconf(os.sysconf_names["SC_CLK_TCK"])
    my_pid = os.getpid()
    enriched = []
    for k_pid, pr in procs.items():
        try:
            pid = int(pr["pid"] if (isinstance(pr, dict) and "pid" in pr) else k_pid)
        except Exception:
            continue
        if pid == my_pid:
            continue
        comm = (pr.get("comm") or pr.get("name") or "") if isinstance(pr, dict) else ""
        uid = -1
        ppid = 0
        rss_kb = 0
        cpu_pct = float(pr.get("cpu_pct") or pr.get("cpu") or 0.0) if isinstance(pr, dict) else 0.0
        cpu_ticks = 0
        proc_up = 0.0
        try:
            for ln in open(f"/proc/{pid}/status", encoding="utf-8", errors="ignore"):
                if ln.startswith("Name:") and not comm:
                    comm = ln.split(":", 1)[1].strip()
                elif ln.startswith("PPid:"):
                    ppid = int(ln.split()[1])
                elif ln.startswith("Uid:"):
                    uid = int(ln.split()[1])
                elif ln.startswith("VmRSS:"):
                    rss_kb = int(ln.split()[1])
        except Exception:
            continue
        try:
            st_raw = open(f"/proc/{pid}/stat", encoding="utf-8", errors="ignore").read()
            rp = st_raw.rfind(")")
            if rp != -1:
                fields = st_raw[rp + 2:].split()
                cpu_ticks = int(fields[11]) + int(fields[12])
                if up_now > 0 and len(fields) > 19:
                    proc_up = max(0.0, up_now - (int(fields[19]) / hz))
        except Exception:
            pass
        is_kernel = (pid == 2 or ppid == 2)
        enriched.append({
            "pid": pid,
            "uid": uid,
            "comm": _smart_name(pid, comm, is_kernel),
            "rss_kb": rss_kb,
            "cpu_pct": cpu_pct,
            "cpu_ticks": cpu_ticks,
            "up_sec": proc_up,
            "is_kernel": is_kernel,
        })

    def _agg(plist):
        by_n = {}
        for pr in plist:
            nm = pr["comm"][:12]
            # [count, cpu_ghz, ram_gb, rss_kb, max_up_sec]
            cur = by_n.setdefault(nm, [0, 0.0, 0.0, 0, 0.0])
            cur[0] += 1
            cur[1] += ghz * (pr["cpu_pct"] / 100.0)
            cur[2] += pr["rss_kb"] / 1048576.0
            cur[3] += pr["rss_kb"]
            if pr["up_sec"] > cur[4]:
                cur[4] = pr["up_sec"]
        return sorted(by_n.items(), key=lambda kv: (kv[0] != "Kernel", -kv[1][3], -kv[1][1], -kv[1][0], kv[0]))

    tot_n = len(enriched)
    dk = _cached_top_disk(os.path.expanduser(f"~{t_user.lower()}"))
    u_dsk = round(sum(v for _, v in dk), 1)
    r_dsk = round(max(0.0, dsk_u - u_dsk), 1)

    usr_p = [pr for pr in enriched if pr["uid"] == t_uid and not pr["is_kernel"]]
    other_human = {}
    for pr in enriched:
        u = pr["uid"]
        if u != t_uid and 1000 <= u < 65534 and not pr["is_kernel"]:
            other_human.setdefault(u, []).append(pr)
    root_p = [pr for pr in enriched if pr["uid"] == 0 and not pr["is_kernel"]]
    sys_p = [pr for pr in enriched if pr["is_kernel"] or (pr["uid"] not in (0, t_uid) and not (1000 <= pr["uid"] < 65534))]

    def _render_tier(title_name, plist, dsk_val=None, max_rows=10, sep_kernel=False):
        agg = _agg(plist)
        t_cpu = round(sum(v[1] for _, v in agg), 1)
        t_ram = round(sum(v[2] for _, v in agg), 1)
        d_str = f"{dsk_val:.1f}GB" if isinstance(dsk_val, float) else "-"
        hdr = f"{title_name + '[' + str(len(plist)) + '/' + str(tot_n) + ']':<17} {t_cpu:>4.1f} {t_ram:>6.1f} {d_str:>8}"
        block = ["", hdr, "=" * 38]
        shown = agg[:max_rows]
        for nm, (cnt, cv, rv, _, m_up) in shown:
            up_lbl = _fmt_up(m_up)
            block.append(f"{(nm + '[' + str(cnt) + ']')[:17]:<17} {cv:>4.1f} {rv:>6.1f} {up_lbl:>8}")
            if sep_kernel and nm == "Kernel" and len(shown) > 1:
                block.append("-" * 38)
        if len(agg) > max_rows:
            rg = len(agg) - max_rows
            rp = sum(v[0] for _, v in agg[max_rows:])
            rem_up = _fmt_up(max(v[4] for _, v in agg[max_rows:]))
            block += ["-" * 38, f"{'+' + str(rg) + ' more[' + str(rp) + ']':<17} {'0.0':>4} {'0.0':>6} {rem_up:>8}"]
        return block

    out = [
        "=" * 38,
        _header_time_line(cfg),
        f"[{s['node']}] {p['class']} ({p['active']}/{p['total']})",
        f"{os_name:<14} {ghz:>4.1f}GHz {ram_t:>5.1f}GB {dsk_t:>5.1f}GB",
        "=" * 38,
        f"{kver + ' · ' + up_str:<17} {'CPU':>4} {'RAM':>6} {'DISK':>8}",
        f"{'USED':<17} {cpu_u:>4.1f} {ram_u:>6.1f} {dsk_u:>8.1f}",
        f"{'IDLE':<17} {cpu_i:>4.1f} {ram_i:>6.1f} {dsk_i:>8.1f}",
        "-" * 38,
        f"Daemon: {d_st} | HB: {_hb_label()} | Cloud: {c_st}",
        f"Ports : {port_str}",
    ]
    for v in vault[-2:]:
        out.append(f"! [VAULT] {v['id'][:26]}")

    out += _render_tier(t_user, usr_p, dsk_val=u_dsk, max_rows=10)

    if env["is_root"] or env["has_user_sysd"]:
        for o_uid in sorted(other_human.keys()):
            try:
                o_name = pwd.getpwuid(o_uid).pw_name.upper()
            except KeyError:
                o_name = f"UID{o_uid}"
            out += _render_tier(o_name, other_human[o_uid], dsk_val=None, max_rows=6)

        if root_p:
            out += _render_tier("ROOT", root_p, dsk_val=r_dsk, max_rows=10)
            if sys_p:
                s_cpu = round(sum(ghz * (x["cpu_pct"] / 100.0) for x in sys_p), 1)
                s_ram = round(sum(x["rss_kb"] / 1048576.0 for x in sys_p), 1)
                s_up = _fmt_up(max((x["up_sec"] for x in sys_p), default=0.0))
                if len(_agg(sys_p)) <= 10 and len(_agg(root_p)) <= 10:
                    out.append("-" * 38)
                out.append(f"{'System[' + str(len(sys_p)) + ']':<17} {s_cpu:>4.1f} {s_ram:>6.1f} {s_up:>8}")

    sc_p = [pr for pr in (enriched if (env["is_root"] or env["has_user_sysd"]) else usr_p) if not pr["is_kernel"]]
    tc = sorted(sc_p, key=lambda x: (x["cpu_pct"], x["cpu_ticks"]), reverse=True)[:5]
    tr = sorted(sc_p, key=lambda x: x["rss_kb"], reverse=True)[:5]

    out += ["", "=" * 38, "TOP 5 CPU    TOP 5 RAM    TOP 5 DISK", "=" * 38]
    for i in range(5):
        cn = tc[i]["comm"][:8] if i < len(tc) else "-"
        cv = round(ghz * (tc[i]["cpu_pct"] / 100.0), 1) if i < len(tc) else 0.0
        rn = tr[i]["comm"][:8] if i < len(tr) else "-"
        rv = round(tr[i]["rss_kb"] / 1048576.0, 1) if i < len(tr) else 0.0
        dn, dv = dk[i]
        out.append(f"{cn:<8}{cv:>4.1f} {rn:<8}{rv:>4.1f} {dn:<8}{dv:>4.1f}")

    if alerts:
        try:
            from . import exporter
            for a in alerts:
                exporter.record_event(a["type"], f"Process {a.get('comm','')} ({a.get('reason', a['type'])})", pid=a["pid"], comm=a.get("comm", ""), cooldown_sec=300)
        except Exception:
            pass

    hist_rows = _read_6h_history()
    ev_6h = _read_events(hours=6)
    now_ts = __import__("time").time()

    peak_line = None
    if hist_rows:
        max_cpu = max(float(r.get("cpu", 0)) for r in hist_rows)
        max_mem = max(float(r.get("mem", 0)) for r in hist_rows)
        max_dsk = max(float(r.get("dsk", 0)) for r in hist_rows)
        peak_line = f"• 6h peak: CPU {max_cpu:.1f}% | RAM {max_mem:.1f}%"
        if max_dsk >= 85.0:
            peak_line += f" | D {max_dsk:.0f}%"

    # merge active alerts + the last 6 hours of records
    combined = []
    seen_pids = set()
    for a in alerts:
        seen_pids.add(a["pid"])
        combined.append({"ts": now_ts, "type": a["type"], "pid": a["pid"], "comm": a.get("comm", ""), "detail": a.get("reason", a["type"])})
    for x in sus:
        combined.append({"ts": now_ts, "type": "SIGSTOP", "pid": x["pid"], "comm": x.get("comm", ""), "detail": "Process frozen"})
    for ev in ev_6h:
        if ev.get("pid") and ev["pid"] in seen_pids and (now_ts - float(ev.get("ts", 0)) < 120):
            continue
        combined.append(ev)

    _snap_file = os.path.join(os.environ.get("UMON_HOME") or os.path.expanduser("~/umon"), "data", "snapshot.json")
    _snap_stale = True
    try:
        if os.path.exists(_snap_file) and (time.time() - os.path.getmtime(_snap_file)) <= 180:
            _snap_stale = False
    except Exception:
        pass

    out += ["", "=" * 38, "LAST 6 HOURS HISTORY", "=" * 38]
    if _snap_stale and not combined:
        out.extend([
            "[Health] NOT MONITORED",
            "• Umon collector down / stale data",
            "• Start the daemon to monitor.",
        ])
    elif not combined:
        out.append("[Health] HEALTHY")
        if peak_line:
            out.append(peak_line)
        else:
            out.append("• all systems normal")
        out.extend([
            "• No spikes or alerts",
            "  in the last 6 hours.",
        ])
    elif len(combined) <= 3:
        out.append(f"[Health] WARNING ({len(combined)} record{'' if len(combined) == 1 else 's'})")
        if peak_line:
            out.append(peak_line)
        for item in combined:
            ago = _fmt_ago(now_ts - float(item.get("ts", now_ts)))
            pid_p = f"PID {item['pid']} " if item.get("pid") else ""
            lbl = f"! [{item['type']}] {pid_p}{item.get('comm','')[:10]} ({ago})"
            out.append(lbl[:38])
    else:
        # auto-group by event category to stay compact
        groups = {}
        for item in combined:
            tp = item.get("type", "ALERT")
            g = groups.setdefault(tp, [0, 0.0])
            g[0] += 1
            g[1] = max(g[1], float(item.get("ts", now_ts)))
        out.append(f"[Health] WARNING ({len(combined)} record{'' if len(combined) == 1 else 's'})")
        if peak_line:
            out.append(peak_line)
        for tp, (cnt, latest_t) in sorted(groups.items(), key=lambda kv: (-kv[1][0], -kv[1][1]))[:4]:
            ago = _fmt_ago(now_ts - latest_t)
            out.append(f"• [{tp}] {cnt}x events ({ago} ago)"[:38])
        out.append("→ Details: history [keyword]")

    print(lines(lang, chr(10).join(out), STATUS))
    if "--check" in args and (alerts or sus):
        sys.exit(1)
