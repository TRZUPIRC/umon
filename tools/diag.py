#!/usr/bin/env python3
"""UMON T14: diagnosis test. Each scenario = real evidence input -> the kind that MUST come out.

Run:  python3 tools/diag.py        (no root, no systemd; exit code 1 if any scenario is wrong)
Part A: classify_exit/text_hints/cgroup_verdict on the evidence usually carried by systemd hook/journal/cgroup.
Part B: end to end without systemd (/proc only): real daemon + test process killed; the ledger MUST honestly say
          'unknown' (no invented cause) and `umon history` MUST show it.
"""
import json
import os
import signal
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "app"), ROOT]
from umon import classify as C  # noqa: E402

K, T, D = C.CLD_EXITED, C.CLD_KILLED, C.CLD_DUMPED
STRONG = {"d_oom_kill": 1, "path": "/sys/fs/cgroup/system.slice/svc.service", "mem_max": 512 << 20, "mem_pct": 99.0}
PARENT = {"d_oom_kill": 0, "anc": [{"path": "/sys/fs/cgroup/system.slice", "d_oom_kill": 0}], "anc_win_s": 30,
          "path": "/sys/fs/cgroup/system.slice/svc.service"}
# (scenario name, expected kind, function producing the result)
A = [
    ("kill -9 by hand (no OOM evidence)", "killed_signal", lambda: C.classify_exit("svc", T, 9)),
    ("kill -9 + parent cgroup: OOM counter did not rise", "killed_signal",
     lambda: C.classify_exit("svc", T, 9, cg=C.cgroup_verdict(PARENT))),
    ("OOM: unit oom_kill counter rose", "oom_killed",
     lambda: C.classify_exit("svc", T, 9, cg=C.cgroup_verdict(STRONG))),
    ("OOM: systemd result oom-kill", "oom_killed", lambda: C.classify_exit("svc", T, 9, result="oom-kill")),
    ("OOM: kernel log line only", "oom_killed", lambda: C.classify_exit("svc", T, 9, oom=True)),
    ("OpenVZ: failcnt rose", "resource_limit", lambda: C.classify_exit("svc", T, 9, bc_rose={"numproc"})),
    ("SIGSEGV", "segfault", lambda: C.classify_exit("svc", D, 11)),
    ("SIGABRT", "abort", lambda: C.classify_exit("svc", D, 6)),
    ("SIGBUS", "killed_signal", lambda: C.classify_exit("svc", D, 7)),
    ("systemctl stop (SIGTERM)", "external_restart", lambda: C.classify_exit("svc", T, 15)),
    ("exit code 0", "external_restart", lambda: C.classify_exit("svc", K, 0)),
    ("crash with code 1 after a long run", "exit_nonzero", lambda: C.classify_exit("svc", K, 1, run_seconds=3600)),
    ("failed start (code 1 within 2 s)", "start_failed", lambda: C.classify_exit("svc", K, 1, run_seconds=2)),
    ("watchdog systemd", "hang_watchdog", lambda: C.classify_exit("svc", None, None, result="watchdog")),
    ("start-limit systemd", "start_failed", lambda: C.classify_exit("svc", None, None, result="start-limit")),
    ("no evidence at all", "unknown", lambda: C.classify_exit("svc", None, None)),
]
TXT = [
    ("log: oom-killer", "oom_killed", ["Out of memory: Killed process 123 (myapp)"]),
    ("log: segfault", "segfault", ["myapp[123]: segfault at 0 ip 0000 sp 0000"]),
    ("log: corrupt heap", "abort", ["free(): invalid pointer"]),
    ("log: port in use", "config_error", ["Couldn't bind to port 6697"]),
    ("log: irrelevant", None, ["Started Session 1 of user root."]),
]


def part_a():
    bad = []
    print("A. Classifier (%d scenarios)" % (len(A) + len(TXT)))
    for name, want, fn in A:
        got = fn()["kind"]
        print("  %-3s %-48s %s" % ("OK" if got == want else "BAD", name, got))
        if got != want:
            bad.append((name, want, got))
    for name, want, lines in TXT:
        got = C.text_hints(lines)[0]
        print("  %-3s %-48s %s" % ("OK" if got == want else "BAD", name, got))
        if got != want:
            bad.append((name, want, got))
    return bad


def part_b():
    print("B. End to end without systemd (real daemon)")
    bad = []
    home = tempfile.mkdtemp(prefix="umon-diag-")
    os.makedirs(home + "/config")
    os.makedirs(home + "/data")
    mark = "umon-diag-svc"

    def spawn():
        return subprocess.Popen([sys.executable, "-c", "import time;time.sleep(3600)", mark])
    sl = spawn()
    time.sleep(0.3)
    comm = open("/proc/%d/comm" % sl.pid).read().strip()
    cfgp = home + "/config/config.json"
    json.dump({"run_user": __import__("pwd").getpwuid(os.geteuid()).pw_name, "paths": {"disk_path": "/"},
               "logs": {"system_log": None},
               "processes": [{"name": "svc", "comm": comm, "match_contains": [mark]}]}, open(cfgp, "w"))
    env = dict(os.environ, UMON_HOME=home, PYTHONDONTWRITEBYTECODE="1", PYTHONPATH=os.path.join(ROOT, "app") + os.pathsep + ROOT)
    d = subprocess.Popen([sys.executable, "-m", "umon.collector", "--config", cfgp], env=env, cwd=ROOT,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def ledger():
        try:
            return [json.loads(x) for x in open(home + "/data/ledger.jsonl")]
        except (OSError, ValueError):
            return []
    try:
        time.sleep(4)
        for name, sig in (("kill -9", signal.SIGKILL), ("kill -TERM", signal.SIGTERM), ("kill -SEGV", signal.SIGSEGV)):
            n = len({r["id"] for r in ledger()})
            sl.send_signal(sig)
            sl.wait()
            t0 = time.time()
            while time.time() - t0 < 30 and len({r["id"] for r in ledger()}) <= n:
                time.sleep(0.3)
            new = [r for r in ledger() if r["occurredAt"] / 1000.0 >= t0 - 40][-1:]
            kind = new[0]["kind"] if new else None
            ok = bool(new) and kind == "unknown" and "cause not recorded" in new[0]["message"]
            print("  %-3s %-48s %s" % ("OK" if ok else "BAD", name + " without hook: ledger says 'unknown'", kind))
            if not ok:
                bad.append((name, "unknown", kind))
            sl = spawn()
            time.sleep(4)
        h = subprocess.run([sys.executable, "-m", "umon.cli", "history", "svc"], env=env, cwd=ROOT,
                           capture_output=True, text=True).stdout
        ok = "UNKNOWN" in h.upper() and "svc" in h
        print("  %-3s %-48s" % ("OK" if ok else "BAD", "`umon history svc` shows the ledger event"))
        if not ok:
            bad.append(("history", "includes the ledger", h[-200:]))
    finally:
        d.terminate()
        sl.kill()
    return bad


if __name__ == "__main__":
    b = part_a() + part_b()
    print("\n%s" % ("ALL SCENARIOS MATCH" if not b else "%d SCENARIOS WRONG: %s" % (len(b), b)))
    sys.exit(1 if b else 0)
