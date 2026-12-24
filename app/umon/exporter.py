import sys as _s; from pathlib import Path as _P; _s.path.insert(0, str(_P(__file__).resolve().parents[2])); from umon_env import UMON_HOME
"""Unified Telemetry Payload v1.5.0 — compact JSON bundle (~1-2 KB) for Edge Offloading."""
import json
import os
import shutil
import time
from . import caps, guard, heal, procfs, quarantine


def build_snapshot(cfg=None, top_n=15):
    cfg = cfg or {}
    env = caps.detect_env()
    groups = caps.build_groups(env)
    tot_f = sum(len(items) for _, items in groups)
    on_f = sum(1 for _, items in groups for _, ok, _ in items if ok)

    procs = procfs.scan()
    mem_pct = round(heal._mem_used_pct(), 1)
    cpu_pct = round(min(100.0, sum(float(i.get("cpu_pct", 0.0)) for i in procs.values())), 1)

    disk_path = (cfg.get("vps") or {}).get("disk_path", "/")
    try:
        du = shutil.disk_usage(disk_path)
        disk_pct = round((du.used / du.total) * 100.0, 1) if du.total else 0.0
    except OSError:
        disk_pct = 0.0

    try:
        with open("/proc/loadavg", "r", encoding="utf-8") as f:
            load = [float(x) for x in f.read().split()[:3]]
    except OSError:
        load = [0.0, 0.0, 0.0]

    try:
        with open("/proc/uptime", "r", encoding="utf-8") as f:
            uptime_sec = int(float(f.read().split()[0]))
    except OSError:
        uptime_sec = 0

    whitelist = set(heal.DEFAULT_WHITELIST) | set((cfg.get("auto_heal") or {}).get("whitelist", []))
    ranked = sorted(
        procs.values(),
        key=lambda x: (float(x.get("cpu_pct", 0.0)), int(x.get("rss_kb", 0))),
        reverse=True,
    )
    top_procs = []
    for info in ranked:
        pid = info.get("pid", 0)
        comm = info.get("comm", "")
        if pid <= 2 or comm.startswith("["):
            continue
        state = info.get("state", "")
        zona = "SUSPEND" if state == "T" else ("IMMUNE" if comm in whitelist else "ACTIVE")
        top_procs.append({
            "pid": pid,
            "comm": comm,
            "zona": zona,
            "cpu": round(float(info.get("cpu_pct", 0.0)), 1),
            "ram_mb": int(info.get("rss_kb", 0)) // 1024,
        })
        if len(top_procs) >= top_n:
            break

    alerts = guard.scan_intrusions(procs)
    vault = quarantine.list_vault()
    suspended = [p["pid"] for p in top_procs if p["zona"] == "SUSPEND"]

    return {
        "v": "1.5.0",
        "node": cfg.get("node_name") or os.uname().nodename,
        "ts": int(time.time()),
        "uptime_sec": uptime_sec,
        "load": load,
        "privilege": {
            "class": env["pclass"],
            "active": on_f,
            "total": tot_f,
        },
        "metrics": {
            "cpu_pct": cpu_pct,
            "mem_pct": mem_pct,
            "disk_pct": disk_pct,
            "proc_count": len(procs),
        },
        "security": {
            "guard_alerts": alerts,
            "suspended_pids": suspended,
            "quarantine_count": len(vault),
            "quarantine": [
                {"id": m.get("id"), "reason": m.get("reason"), "sha256": (m.get("sha256") or "")[:12]}
                for m in vault[-10:]
            ],
        },
        "processes": top_procs,
    }


def to_json(cfg=None, compact=True):
    snap = build_snapshot(cfg)
    if compact:
        return json.dumps(snap, separators=(",", ":"))
    return json.dumps(snap, indent=2)


if __name__ == "__main__":
    raw = to_json(compact=True)
    print(f"Payload size: {len(raw)} bytes")
    print(raw[:320] + ("..." if len(raw) > 320 else ""))

def _state_dir():
    import os
    uid = os.getuid()
    if uid == 0 and os.path.isdir(str(UMON_HOME / "data")):
        return str(UMON_HOME / "data")
    d = f"/tmp/.umon_state_{uid}"
    os.makedirs(d, exist_ok=True)
    return d


def record_event(etype, detail, pid=None, comm="", cooldown_sec=300):
    import json, os, time
    try:
        sdir = _state_dir()
        now = time.time()
        cd_fp = os.path.join(sdir, "alert_cooldown.json")
        cd_map = {}
        if os.path.exists(cd_fp):
            try:
                cd_map = json.load(open(cd_fp, encoding="utf-8"))
            except Exception:
                cd_map = {}
        cd_key = f"{etype}:{pid or 0}:{comm}"
        last_ts = float(cd_map.get(cd_key, 0))
        if cooldown_sec > 0 and (now - last_ts) < cooldown_sec:
            return False
        cd_map[cd_key] = round(now, 1)
        cd_map = {k: v for k, v in cd_map.items() if now - float(v) < 86400}
        json.dump(cd_map, open(cd_fp, "w", encoding="utf-8"))

        ev_fp = os.path.join(sdir, "events_6h.jsonl")
        rows = []
        if os.path.exists(ev_fp):
            with open(ev_fp, encoding="utf-8") as f:
                for ln in f:
                    try:
                        obj = json.loads(ln)
                        if now - float(obj.get("ts", 0)) <= 86400:
                            rows.append(obj)
                    except Exception:
                        pass
        rows.append({
            "ts": round(now, 1),
            "type": str(etype),
            "pid": int(pid) if pid else 0,
            "comm": str(comm)[:24],
            "detail": str(detail)[:80],
        })
        with open(ev_fp, "w", encoding="utf-8") as f:
            for r in rows[-500:]:
                f.write(json.dumps(r) + "\n")
        return True
    except Exception:
        return False


def record_history_sample(snap, cfg=None):
    import json, os, time
    try:
        sdir = _state_dir()
        fp = os.path.join(sdir, "history_6h.jsonl")
        now = time.time()
        m = snap.get("metrics") or {}
        cpu_v = float(m.get("cpu_pct", 0.0))
        mem_v = float(m.get("mem_pct", 0.0))
        dsk_v = float(m.get("disk_pct", 0.0))
        rec = {"ts": round(now, 1), "cpu": cpu_v, "mem": mem_v, "dsk": dsk_v}

        rows = []
        if os.path.exists(fp):
            with open(fp, encoding="utf-8") as f:
                for ln in f:
                    try:
                        obj = json.loads(ln)
                        if now - float(obj.get("ts", 0)) <= 21600:
                            rows.append(obj)
                    except Exception:
                        pass
        if not rows or (now - float(rows[-1].get("ts", 0)) >= 55):
            rows.append(rec)
            with open(fp, "w", encoding="utf-8") as f:
                for r in rows[-400:]:
                    f.write(json.dumps(r) + "\n")

        th = ((cfg or {}).get("thresholds") or {})
        c_lim = float(th.get("cpu_pct", 85.0))
        m_lim = float(th.get("mem_pct", 85.0))
        if cpu_v >= c_lim:
            record_event("CPU_SPIKE", f"CPU reached {cpu_v:.1f}%", cooldown_sec=300)
        if mem_v >= m_lim:
            record_event("RAM_SPIKE", f"RAM reached {mem_v:.1f}%", cooldown_sec=300)
        if dsk_v >= 90.0:
            record_event("DISK_WARN", f"Disk used {dsk_v:.1f}%", cooldown_sec=600)
    except Exception:
        pass
