#!/usr/bin/env python3
"""UMON T13: benchmark umon on this machine (no root, no dependencies).

Measures: daemon RSS/PSS, idle daemon CPU, time of each CLI command, and dead-service detection time.
Run:  python3 tools/bench.py [--secs 60] [--runs 5] [--kill-runs 3] [--out result.json]
Uses a temporary UMON_HOME; the real install is not touched. Figures apply only to the machine running the script.
"""
import argparse
import json
import os
import shutil
import signal
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MARK = "umon-bench-sleeper"
TICK = os.sysconf("SC_CLK_TCK")


def kb(pid, key, f="status"):
    try:
        with open("/proc/%d/%s" % (pid, f)) as fh:
            for ln in fh:
                if ln.startswith(key):
                    return int(ln.split()[1])
    except OSError:
        pass
    return None


def cpu_ticks(pid):
    with open("/proc/%d/stat" % pid) as fh:
        p = fh.read().rsplit(")", 1)[1].split()
    return int(p[11]) + int(p[12])


def mem(pid):
    rss = kb(pid, "VmRSS:")
    pss = kb(pid, "Pss:", "smaps_rollup")
    return {"rss_mb": round(rss / 1024.0, 1) if rss else None, "pss_mb": round(pss / 1024.0, 1) if pss else None}


def alive(pid):
    try:
        with open("/proc/%d/stat" % pid) as fh:
            return fh.read().rsplit(")", 1)[1].split()[0] != "Z"
    except OSError:
        return False


def snap_proc(path, name):
    try:
        with open(path) as fh:
            for p in json.load(fh).get("processes") or []:
                if p.get("name") == name:
                    return p
    except (OSError, ValueError):
        pass
    return None


def wait(cond, limit):
    t0 = time.monotonic()
    while time.monotonic() - t0 < limit:
        v = cond()
        if v:
            return time.monotonic() - t0
        time.sleep(0.02)
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--secs", type=int, default=60, help="seconds to measure idle daemon CPU")
    ap.add_argument("--runs", type=int, default=5, help="repeats of each CLI command")
    ap.add_argument("--kill-runs", type=int, default=3, help="repeats of the dead-service detection test")
    ap.add_argument("--out", default="")
    a = ap.parse_args()

    home = tempfile.mkdtemp(prefix="umon-bench-")
    os.makedirs(os.path.join(home, "config"))
    os.makedirs(os.path.join(home, "data"))
    cfgp = os.path.join(home, "config", "config.json")
    me = __import__("pwd").getpwuid(os.geteuid()).pw_name
    env = dict(os.environ, UMON_HOME=home, PYTHONDONTWRITEBYTECODE="1",
               PYTHONPATH=os.path.join(ROOT, "app") + os.pathsep + ROOT)
    snap = os.path.join(home, "data", "snapshot.json")
    # same as install.sh: build .pyc first so results do not depend on leftover __pycache__
    subprocess.run([sys.executable, "-m", "compileall", "-q", "--invalidation-mode", "checked-hash",
                    os.path.join(ROOT, "app", "umon"), os.path.join(ROOT, "umon_env.py"),
                    os.path.join(ROOT, "umon_shield.py")], stdout=subprocess.DEVNULL, check=False)
    res = {"machine": {"kernel": os.uname().release, "cpu": os.cpu_count(), "python": sys.version.split()[0]}}
    sleepers = []

    def spawn():
        p = subprocess.Popen([sys.executable, "-c", "import time;time.sleep(3600)", MARK],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        sleepers.append(p)
        return p

    sl = spawn()
    time.sleep(0.3)
    comm = open("/proc/%d/comm" % sl.pid).read().strip()
    with open(cfgp, "w") as fh:
        json.dump({"run_user": me, "paths": {"disk_path": "/"}, "logs": {"system_log": None},
                   "processes": [{"name": "benchsvc", "comm": comm, "match_contains": [MARK]}]}, fh)
    d = subprocess.Popen([sys.executable, "-m", "umon.collector", "--config", cfgp], env=env,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd=ROOT)
    try:
        t = wait(lambda: (snap_proc(snap, "benchsvc") or {}).get("running"), 60)
        res["start_to_snapshot_s"] = round(t, 2) if t else None
        if t is None:
            print("daemon failed to create a snapshot", file=sys.stderr)
            return 1
        time.sleep(5)                                         # skip the startup spike
        res["memory_start"] = mem(d.pid)
        c0, w0 = cpu_ticks(d.pid), time.monotonic()
        time.sleep(a.secs)
        c1, w1 = cpu_ticks(d.pid), time.monotonic()
        res["idle_cpu_percent"] = round(100.0 * (c1 - c0) / TICK / (w1 - w0), 3)
        res["idle_cpu_seconds"] = a.secs
        res["memory_end"] = mem(d.pid)

        cmds = {"version": ["version"], "status": ["status"], "history": ["history"], "cap": ["cap"],
                "doctor": ["doctor", "--json"], "check": ["check"]}
        res["commands_ms"] = {}
        for k, args in cmds.items():
            ts, rcs = [], set()
            for _ in range(a.runs):
                s = time.monotonic()
                r = subprocess.run([sys.executable, "-m", "umon.cli"] + args, env=env, cwd=ROOT,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)
                ts.append((time.monotonic() - s) * 1000)
                rcs.add(r.returncode)
            res["commands_ms"][k] = {"median": round(statistics.median(ts)), "max": round(max(ts)), "exit_codes": sorted(rcs)}

        det = []
        for _ in range(a.kill_runs):
            if not alive(sl.pid):
                sl = spawn()
            wait(lambda: (snap_proc(snap, "benchsvc") or {}).get("pid") == sl.pid, 40)
            time.sleep(1)
            s = time.monotonic()
            sl.kill()
            sl.wait()
            t = wait(lambda: not (snap_proc(snap, "benchsvc") or {}).get("running", True), 150)
            det.append(round(t, 2) if t else None)
            sl = spawn()
            wait(lambda: (snap_proc(snap, "benchsvc") or {}).get("running"), 150)
        ok = [x for x in det if x is not None]
        res["death_detection_s"] = {"runs": det, "median": statistics.median(ok) if ok else None,
                                   "max": max(ok) if ok else None}
    finally:
        d.send_signal(signal.SIGTERM)
        try:
            d.wait(10)
        except subprocess.TimeoutExpired:
            d.kill()
        for p in sleepers:
            if alive(p.pid):
                p.kill()
                p.wait()
        shutil.rmtree(home, ignore_errors=True)
    out = json.dumps(res, indent=2, ensure_ascii=False)
    print(out)
    if a.out:
        with open(a.out, "w") as fh:
            fh.write(out + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
