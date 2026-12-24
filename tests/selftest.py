#!/usr/bin/env python3
"""UMON v2.4.14 selftest: runs WITHOUT root, using temporary directories (UMON_SHM_DIR). Run: python3 tests/selftest.py"""
import contextlib
import io
import json
import os
import select
import shutil
import struct
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "app"), ROOT]
from umon import blackbox as bb          # noqa: E402
from umon import chain as chainmod       # noqa: E402
from umon import psi as psimod           # noqa: E402
from umon import cgroup as cgm           # noqa: E402
from umon import classify as clsmod      # noqa: E402
from umon import state as statemod       # noqa: E402


def tmpdir():
    return tempfile.mkdtemp(prefix="umon-test-")


def top(n=3):
    return [{"pid": 1000 + i, "comm": "proc%d-averyveryverylongname" % i, "rss_mb": 10.5 + i} for i in range(n)]


class RingFormat(unittest.TestCase):
    def test_sizes(self):
        self.assertEqual(bb.BODY_SIZE, 160)
        self.assertEqual(bb.SLOT_SIZE, 176)

    def test_roundtrip_wrap_order(self):
        d = os.path.join(tmpdir(), "shm")
        fr = bb.FlightRecorder(maxlen=60, shm_dir=d)
        self.assertIsNone(fr.start())
        self.assertEqual(fr.backend, "mmap")
        for i in range(100):
            fr.record(0.1 + i * 0.001, 40.0, top(), psi={"memory": 1.0, "io": 2.0})
        fs = fr.frames()
        self.assertEqual(len(fs), 60)
        self.assertEqual([f["ts"] for f in fs], sorted(f["ts"] for f in fs))
        self.assertAlmostEqual(fs[-1]["load1"], 0.1 + 99 * 0.001, places=2)
        self.assertEqual(fs[-1]["top"][0]["pid"], 1000)
        self.assertEqual(len(fs[-1]["top"][0]["comm"]), 16)               # comm truncated to 16 B
        self.assertEqual(fs[-1]["psi"], {"memory": 1.0, "io": 2.0})        # no cpu -> absent
        fr.close()

    def test_file_mode_and_dir_mode(self):
        d = os.path.join(tmpdir(), "shm")
        fr = bb.FlightRecorder(shm_dir=d)
        fr.start()
        self.assertEqual(stat.S_IMODE(os.stat(d).st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(d, "ring.bin")).st_mode), 0o600)
        self.assertEqual(os.stat(os.path.join(d, "ring.bin")).st_size, bb.HEADER_SIZE + 60 * bb.SLOT_SIZE)
        fr.close()


class Recovery(unittest.TestCase):
    def test_sigkill_recovery_unclean(self):
        d = os.path.join(tmpdir(), "shm")
        pid = os.fork()
        if pid == 0:                                       # child: write 25 samples, then SIGKILL itself
            fr = bb.FlightRecorder(shm_dir=d)
            fr.start()
            for i in range(25):
                fr.record(0.5, 50.0, top(), psi={})
            os.kill(os.getpid(), signal.SIGKILL)
        _, status = os.waitpid(pid, 0)
        self.assertTrue(os.WIFSIGNALED(status) and os.WTERMSIG(status) == signal.SIGKILL)
        fr2 = bb.FlightRecorder(shm_dir=d)
        rec = fr2.start()
        self.assertIsNotNone(rec)
        frames, clean = rec
        self.assertFalse(clean)
        self.assertEqual(len(frames), 25)
        fr2.close()

    def test_clean_close_flag(self):
        d = os.path.join(tmpdir(), "shm")
        fr = bb.FlightRecorder(shm_dir=d)
        fr.start()
        fr.record(0.1, 10.0, [], psi={})
        fr.close(clean=True)
        fr2 = bb.FlightRecorder(shm_dir=d)
        frames, clean = fr2.start()
        self.assertTrue(clean)
        self.assertEqual(len(frames), 1)
        fr2.close()

    def test_torn_slot_is_skipped(self):
        d = os.path.join(tmpdir(), "shm")
        fr = bb.FlightRecorder(shm_dir=d)
        fr.start()
        for _ in range(10):
            fr.record(0.2, 20.0, top(), psi={})
        fr.close(clean=False)
        path = os.path.join(d, "ring.bin")
        with open(path, "r+b") as f:                       # corrupt one body byte in the third slot
            f.seek(bb.HEADER_SIZE + 2 * bb.SLOT_SIZE + 20)
            f.write(b"\xff")
        frames, clean = bb.FlightRecorder(shm_dir=d).start()
        self.assertEqual(len(frames), 9)
        self.assertFalse(clean)

    def test_bad_header_ignored(self):
        d = os.path.join(tmpdir(), "shm")
        fr = bb.FlightRecorder(shm_dir=d)
        fr.start()
        fr.close(clean=False)
        with open(os.path.join(d, "ring.bin"), "r+b") as f:
            f.write(b"XXXX")
        fr2 = bb.FlightRecorder(shm_dir=d)
        self.assertIsNone(fr2.start())
        self.assertEqual(fr2.backend, "mmap")
        fr2.close()


class Security(unittest.TestCase):
    def test_second_writer_falls_back_to_memory(self):
        d = os.path.join(tmpdir(), "shm")
        a = bb.FlightRecorder(shm_dir=d)
        a.start()
        b = bb.FlightRecorder(shm_dir=d)
        self.assertIsNone(b.start())
        self.assertEqual(b.backend, "memory")
        b.record(0.1, 10.0, top(), psi={})
        self.assertEqual(len(b.frames()), 1)
        a.close()

    def test_loose_dir_refused(self):
        d = os.path.join(tmpdir(), "shm")
        os.mkdir(d, 0o755)
        os.chmod(d, 0o755)
        fr = bb.FlightRecorder(shm_dir=d)
        self.assertIsNone(fr.start())
        self.assertEqual(fr.backend, "memory")

    def test_symlink_ring_refused(self):
        base = tmpdir()
        d = os.path.join(base, "shm")
        os.mkdir(d, 0o700)
        victim = os.path.join(base, "victim")
        with open(victim, "w") as vf:
            vf.write("DO NOT OVERWRITE")
        os.symlink(victim, os.path.join(d, "ring.bin"))
        fr = bb.FlightRecorder(shm_dir=d)
        self.assertIsNone(fr.start())
        self.assertEqual(fr.backend, "memory")
        with open(victim) as vf:
            self.assertEqual(vf.read(), "DO NOT OVERWRITE")

    def test_symlink_dir_refused(self):
        base = tmpdir()
        real = os.path.join(base, "real")
        os.mkdir(real, 0o700)
        link = os.path.join(base, "shm")
        os.symlink(real, link)
        fr = bb.FlightRecorder(shm_dir=link)
        self.assertIsNone(fr.start())
        self.assertEqual(fr.backend, "memory")
        self.assertEqual(os.listdir(real), [])


class Detection(unittest.TestCase):
    def test_record_returns_tuple_and_flags_spike(self):
        fr = bb.FlightRecorder(shm_dir=os.path.join(tmpdir(), "s"))
        fr.start()
        for _ in range(15):
            r = fr.record(0.2, 40.0, [], psi={})
            self.assertIsInstance(r, tuple)
            self.assertFalse(r[0])
        base_before = fr.ewma_load
        anom, why = fr.record(9.0, 40.0, [], psi={})
        self.assertTrue(anom)
        self.assertIn("load spike", why)
        self.assertLess(fr.ewma_load, base_before + 0.15 * 0.25 * 9.0 + 0.01)   # the baseline only shifts slightly
        anom, why = fr.record(0.2, 99.0, [], psi={})
        self.assertTrue(anom)
        self.assertIn("RAM spike", why)
        anom, why = fr.record(0.2, 40.0, [], psi={"memory": 30.0})
        self.assertTrue(anom)
        self.assertIn("PSI", why)
        fr.close()

    def test_no_anomaly_during_warmup(self):
        fr = bb.FlightRecorder(shm_dir=os.path.join(tmpdir(), "s"))
        fr.start()
        for _ in range(3):
            fr.record(0.1, 10.0, [], psi={})
        self.assertFalse(fr.record(50.0, 10.0, [], psi={})[0])
        fr.close()


class Freeze(unittest.TestCase):
    def setUp(self):
        self.base = tmpdir()
        self.fr = bb.FlightRecorder(shm_dir=os.path.join(self.base, "s"))
        self.fr.start()
        for _ in range(5):
            self.fr.record(0.3, 30.0, top(), psi={})
        self.data = os.path.join(self.base, "data")

    def test_dump_atomic_mode_content(self):
        fn = self.fr.freeze(self.data, "TEST")
        self.assertTrue(fn and os.path.isfile(fn))
        self.assertEqual(stat.S_IMODE(os.stat(fn).st_mode), 0o600)
        with open(fn) as jf:
            doc = json.load(jf)
        self.assertEqual(doc["trigger"], "TEST")
        self.assertEqual(len(doc["frames"]), 5)
        self.assertEqual(doc["schema"], 2)
        self.assertEqual([n for n in os.listdir(self.data) if n.startswith(".")], [])   # no leftover .tmp

    def test_debounce_and_force(self):
        self.assertIsNotNone(self.fr.freeze(self.data, "A"))
        self.assertIsNone(self.fr.freeze(self.data, "B"))
        self.assertIsNotNone(self.fr.freeze(self.data, "C", force=True))
        self.assertEqual(len(os.listdir(self.data)), 2)                                   # same-second collision -> name is shifted

    def test_rotation_keeps_20(self):
        for i in range(25):
            self.fr.freeze(self.data, "R%d" % i, force=True)
        names = sorted(os.listdir(self.data))
        self.assertEqual(len(names), 20)
        with open(os.path.join(self.data, names[-1])) as nf:
            self.assertEqual(json.load(nf)["trigger"], "R24")                         # the newest one must survive
        self.assertTrue(all(n.startswith("blackbox-") and n.endswith(".json") for n in names))

    def test_cli_compat_keys(self):
        fn = self.fr.freeze(self.data, "X")
        with open(fn) as jf:
            doc = json.load(jf)
        self.assertIn("trigger", doc)
        self.assertIn("load1", doc["baseline"])
        self.assertIn("mem_pct", doc["baseline"])


class PsiWatcherLogic(unittest.TestCase):
    def setUp(self):
        self.root = tmpdir()
        for n in ("memory", "io"):
            open(os.path.join(self.root, n), "w").close()
        self.w = psimod.PsiWatcher(root=self.root)
        self.assertEqual(self.w.arm(), ["memory", "io"])
        self.poller = select.poll()
        self.w.register(self.poller)

    def tearDown(self):
        self.w.close()

    def test_event_then_cooldown_then_rearm(self):
        fd = next(f for f, n in self.w._fds.items() if n == "memory")
        t0 = 1000.0
        self.assertEqual(self.w.handle(fd, select.POLLPRI, now=t0), "memory")
        self.assertIsNotNone(self.w.next_rearm_in(now=t0 + 1))
        self.w.rearm_due(now=t0 + 1)
        self.assertEqual(len(self.w._rearm), 1)                                  # still in cooldown
        self.w.rearm_due(now=t0 + psimod.COOLDOWN_S + 0.1)
        self.assertEqual(len(self.w._rearm), 0)

    def test_pollerr_disables(self):
        fd = next(f for f, n in self.w._fds.items() if n == "io")
        self.assertIsNone(self.w.handle(fd, select.POLLERR))
        self.assertEqual(self.w.active, ["memory"])

    def test_arm_missing_is_graceful(self):
        w = psimod.PsiWatcher(root=os.path.join(self.root, "missing"))
        self.assertEqual(w.arm(), [])


class EndToEnd(unittest.TestCase):
    """Run the real daemon (temporary UMON_HOME). Checks: SIGTERM fast+clean, SIGKILL -> COLLECTOR_RESTART dump."""

    def _start(self, home, shm):
        env = dict(os.environ, UMON_HOME=home, UMON_SHM_DIR=shm, PYTHONDONTWRITEBYTECODE="1",
                   PYTHONPATH=os.path.join(ROOT, "app") + ":" + ROOT)
        env.pop("NOTIFY_SOCKET", None)
        return subprocess.Popen([sys.executable, "-m", "umon.collector", "--config", os.path.join(home, "config", "config.json")],
                                env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, cwd=ROOT)

    def _home(self):
        home = tmpdir()
        os.makedirs(os.path.join(home, "config"))
        with open(os.path.join(home, "config", "config.json"), "w") as cf:
            json.dump({"interval_seconds": 5, "fast_check_seconds": 1, "processes": [], "guard": {"enabled": False},
                       "telegram": {"enabled": False}}, cf)
        return home

    def _wait_ring(self, shm, timeout=15):
        end = time.time() + timeout
        p = os.path.join(shm, "ring.bin")
        while time.time() < end:
            if os.path.exists(p):
                # raw read without a lock
                with open(p, "rb") as f:
                    raw = f.read()
                if any(raw[bb.HEADER_SIZE:bb.HEADER_SIZE + 8]):
                    return True
            time.sleep(0.2)
        return False

    def test_sigterm_fast_and_clean(self):
        home, shm = self._home(), os.path.join(tmpdir(), "shm")
        p = self._start(home, shm)
        try:
            self.assertTrue(self._wait_ring(shm), "ring not filled")
            t0 = time.time()
            p.send_signal(signal.SIGTERM)
            p.wait(timeout=10)
            self.assertLess(time.time() - t0, 3.0, "stopped too slowly (poll not woken by the signal?)")
        finally:
            if p.poll() is None:
                p.kill()
        out = p.stdout.read().decode("utf-8", "replace")
        self.assertNotIn("Traceback", out)
        fr = bb.FlightRecorder(shm_dir=shm)
        frames, clean = fr.start()
        self.assertTrue(clean, out)
        fr.close()

    def test_sigkill_then_restart_freezes(self):
        home, shm = self._home(), os.path.join(tmpdir(), "shm")
        p = self._start(home, shm)
        self.assertTrue(self._wait_ring(shm), "ring not filled")
        p.kill()
        p.wait()
        p.stdout.close()
        p2 = self._start(home, shm)
        try:
            end = time.time() + 15
            dumps = []
            data = os.path.join(home, "data")
            while time.time() < end and not dumps:
                time.sleep(0.3)
                dumps = [n for n in (os.listdir(data) if os.path.isdir(data) else []) if n.startswith("blackbox-")]
            self.assertTrue(dumps, "no COLLECTOR_RESTART dump appeared")
            with open(os.path.join(data, dumps[0])) as jf:
                doc = json.load(jf)
            self.assertEqual(doc["trigger"], "COLLECTOR_RESTART")
            self.assertGreaterEqual(len(doc["frames"]), 1)
            self.assertEqual(stat.S_IMODE(os.stat(os.path.join(data, dumps[0])).st_mode), 0o600)
        finally:
            p2.send_signal(signal.SIGTERM)
            try:
                p2.wait(timeout=10)
            except subprocess.TimeoutExpired:
                p2.kill()


# =====================================================================================================
# Stage B: cgroup v2 evidence (fake cgroupfs in a temporary directory; file format = kernel format)
# =====================================================================================================
MB = 1048576


class FakeWorld(object):
    """/sys/fs/cgroup + /proc fakes: system.slice (parent, stays) + app.service (removed when the unit dies)."""
    UNIT = "app.service"

    def __init__(self, v2=True):
        self.base = tmpdir()
        self.root, self.proc = os.path.join(self.base, "cg"), os.path.join(self.base, "proc")
        os.makedirs(os.path.join(self.root, "system.slice"))
        if v2:
            self.w("cgroup.controllers", "cpuset cpu io memory pids\n")
        self.slice_kill = self.slice_max_ev = 0
        self.write_slice()
        self.pid = 4242
        self.start()

    def w(self, rel, text):
        with open(os.path.join(self.root, rel), "w") as f:
            f.write(text)

    def write_slice(self, mem_max="max"):
        self.w("system.slice/memory.events", "low 0\nhigh 0\nmax %d\noom 0\noom_kill %d\noom_group_kill 0\n"
               % (self.slice_max_ev, self.slice_kill))
        self.w("system.slice/memory.max", mem_max + "\n")

    def start(self, pid=None):
        if pid:
            self.pid = pid
        d = os.path.join(self.root, "system.slice", self.UNIT)
        os.makedirs(d, exist_ok=True)
        pd = os.path.join(self.proc, str(self.pid))
        os.makedirs(pd, exist_ok=True)
        with open(os.path.join(pd, "cgroup"), "w") as f:
            f.write("0::/system.slice/%s\n" % self.UNIT)
        self.unit(cur=100 * MB, mem_max="max")

    def unit(self, cur=None, mem_max=None, ev_max=0, oom_kill=0, high=0, some10=0.0, full10=0.0,
             thr=None, per=None, quota="max", pids_cur=None, pids_max=None, pids_ev=0):
        u = "system.slice/%s/" % self.UNIT
        if cur is not None:
            self.w(u + "memory.current", "%d\n" % cur)
        if mem_max is not None:
            self.w(u + "memory.max", mem_max + "\n")
        self.w(u + "memory.events", "low 0\nhigh %d\nmax %d\noom %d\noom_kill %d\n" % (high, ev_max, oom_kill, oom_kill))
        self.w(u + "memory.pressure", "some avg10=%.2f avg60=1.00 avg300=0.50 total=12345\n"
                                       "full avg10=%.2f avg60=0.00 avg300=0.00 total=100\n" % (some10, full10))
        cpu = "usage_usec 5000000\nuser_usec 3000000\nsystem_usec 2000000\n"
        if thr is not None:
            cpu += "nr_periods %d\nnr_throttled %d\nthrottled_usec 777\n" % (per, thr)
        self.w(u + "cpu.stat", cpu)
        self.w(u + "cpu.max", "%s 100000\n" % quota)
        if pids_max is not None:
            self.w(u + "pids.current", "%d\n" % pids_cur)
            self.w(u + "pids.max", "%s\n" % pids_max)
            self.w(u + "pids.events", "max %d\n" % pids_ev)

    def stop(self):
        import shutil
        shutil.rmtree(os.path.join(self.root, "system.slice", self.UNIT))

    def pc(self):
        return {"name": "app", "unit": self.UNIT}

    def tracker(self):
        st = statemod.State(os.path.join(self.base, "state.json"))
        return st, cgm.Tracker(st, cgm.Reader(self.root, self.proc))


class CgroupParsers(unittest.TestCase):
    def test_keyed_and_limit(self):
        self.assertEqual(cgm.parse_keyed("low 0\nhigh 3\nmax 12\noom 1\noom_kill 1\nx y\n"),
                         {"low": 0, "high": 3, "max": 12, "oom": 1, "oom_kill": 1})
        self.assertEqual(cgm.parse_limit("max\n"), (True, None))
        self.assertEqual(cgm.parse_limit("536870912\n"), (True, 536870912))
        self.assertEqual(cgm.parse_limit("???"), (False, None))
        self.assertEqual(cgm.parse_limit(None), (False, None))

    def test_pressure_and_cpu_max(self):
        p = cgm.parse_pressure("some avg10=12.50 avg60=3.00 avg300=1.00 total=999\nfull avg10=2.00 avg60=0.50 avg300=0.10 total=77\n")
        self.assertEqual((p["some10"], p["full10"], p["some_us"], p["full_us"]), (12.5, 2.0, 999, 77))
        self.assertEqual(cgm.parse_pressure(""), {})
        self.assertEqual(cgm.parse_cpu_max("max 100000\n"), (None, 100000))
        self.assertEqual(cgm.parse_cpu_max("50000 100000"), (50000, 100000))
        self.assertIsNone(cgm.parse_cpu_max("garbage"))


class CgroupReader(unittest.TestCase):
    def test_hybrid_or_v1_is_unavailable(self):
        w = FakeWorld(v2=False)
        self.assertFalse(cgm.Reader(w.root, w.proc).available())

    def test_available_and_relpath(self):
        w = FakeWorld()
        rd = cgm.Reader(w.root, w.proc)
        self.assertTrue(rd.available())
        self.assertEqual(rd.unit_relpath(w.pid, "app.service"), "/system.slice/app.service")
        self.assertEqual(rd.unit_relpath(w.pid, "app"), "/system.slice/app.service")      # no suffix
        self.assertIsNone(rd.unit_relpath(w.pid, "other.service"))                         # not that unit's cgroup
        self.assertIsNone(rd.unit_relpath(w.pid, None))                                   # no unit: shared cgroup
        self.assertIsNone(rd.unit_relpath(999999, "app.service"))

    def test_relpath_subcgroup_and_deleted(self):
        w = FakeWorld()
        with open(os.path.join(w.proc, str(w.pid), "cgroup"), "w") as f:
            f.write("0::/system.slice/app.service/sub/leaf (deleted)\n")
        self.assertEqual(cgm.Reader(w.root, w.proc).unit_relpath(w.pid, "app.service"), "/system.slice/app.service")
        with open(os.path.join(w.proc, str(w.pid), "cgroup"), "w") as f:
            f.write("0::/system.slice/../etc/app.service\n")
        self.assertIsNone(cgm.Reader(w.root, w.proc).unit_relpath(w.pid, "app.service"))   # traversal refused

    def test_read_snapshot(self):
        w = FakeWorld()
        w.unit(cur=300 * MB, mem_max=str(512 * MB), ev_max=4, oom_kill=1, some10=30.0, thr=50, per=200, quota="50000",
               pids_cur=95, pids_max="100", pids_ev=2)
        s = cgm.Reader(w.root, w.proc).read("/system.slice/app.service", 1000)
        self.assertEqual(s["mem"], {"cur": 300 * MB, "max": 512 * MB})
        self.assertEqual(s["ev"], {"high": 0, "max": 4, "oom": 1, "oom_kill": 1})
        self.assertEqual(s["psi"]["some10"], 30.0)
        self.assertEqual((s["cpu"]["thr"], s["cpu"]["per"], s["cpu"]["quota"]), (50, 200, 50000))
        self.assertEqual(s["pids"], {"cur": 95, "max": 100, "evmax": 2})
        self.assertEqual(s["anc"], [{"p": "/system.slice", "k": 0, "m": 0, "mm": None}])

    def test_unlimited_vs_unreadable(self):
        w = FakeWorld()
        s = cgm.Reader(w.root, w.proc).read("/system.slice/app.service", 1)
        self.assertIn("max", s["mem"])
        self.assertIsNone(s["mem"]["max"])                      # 'max' = unlimited -> None
        os.unlink(os.path.join(w.root, "system.slice", w.UNIT, "memory.max"))
        s = cgm.Reader(w.root, w.proc).read("/system.slice/app.service", 1)
        self.assertNotIn("max", s["mem"])                       # unreadable -> key absent

    def test_removed_cgroup_returns_none(self):
        w = FakeWorld()
        w.stop()
        self.assertIsNone(cgm.Reader(w.root, w.proc).read("/system.slice/app.service", 1))


class CgroupEvidence(unittest.TestCase):
    T0 = 1000000000000

    def observe(self, w, tr, dt_s, pid=None):
        return tr.observe(w.pc(), pid or w.pid, 5000, self.T0 + dt_s * 1000)

    def death(self, w, tr, last_dt, dead_dt):
        """The unit lives until last_dt s, its cgroup is removed, the event is recorded at dead_dt s."""
        w.stop()
        t = self.T0 + dead_dt * 1000
        ev = tr.evidence("app", t, t + 20000)
        return ev, clsmod.cgroup_verdict(ev)

    def test_own_limit_oom_is_strong(self):
        w = FakeWorld()
        st, tr = w.tracker()
        w.unit(cur=200 * MB, mem_max=str(512 * MB))
        self.observe(w, tr, 0)
        w.unit(cur=500 * MB, mem_max=str(512 * MB), ev_max=7)
        self.observe(w, tr, 30)
        w.slice_kill, w.slice_max_ev = 1, 1                      # the kernel kills a unit process; the parent counts it too
        w.write_slice()
        ev, v = self.death(w, tr, 30, 40)
        self.assertEqual(ev["mem_max"], 512 * MB)
        self.assertEqual(ev["d_max"], 7)
        self.assertEqual(ev["anc"][0]["d_oom_kill"], 1)
        self.assertEqual((v["level"], v["scope"], v["oom"]), ("strong", "unit", True))
        self.assertIn("memory.max 512 MB", " ".join(v["lines"]))
        c = clsmod.classify_exit("app", 2, 9, cg=v)
        self.assertEqual(c["kind"], "oom_killed")
        self.assertIn("unit", c["message"])

    def test_host_oom_is_medium_not_unit(self):
        w = FakeWorld()
        st, tr = w.tracker()
        w.unit(cur=300 * MB)
        self.observe(w, tr, 0)
        self.observe(w, tr, 30)
        w.slice_kill = 1
        w.write_slice()
        ev, v = self.death(w, tr, 30, 35)
        self.assertEqual((v["level"], v["scope"], v["oom"]), ("medium", "parent", True))
        self.assertIn("another unit", " ".join(v["lines"]))          # honest about victim ambiguity
        self.assertEqual(clsmod.classify_exit("app", 2, 9, cg=v)["kind"], "oom_killed")

    def test_no_oom_counter_is_negative_evidence(self):
        w = FakeWorld()
        st, tr = w.tracker()
        self.observe(w, tr, 0)
        self.observe(w, tr, 30)
        ev, v = self.death(w, tr, 30, 35)                        # parent unchanged
        self.assertTrue(v["neg"])
        self.assertFalse(v["oom"])
        self.assertIn("a kernel OOM kill is unlikely", " ".join(v["lines"]))
        self.assertEqual(clsmod.classify_exit("app", 2, 9, cg=v)["kind"], "killed_signal")

    def test_own_oom_kill_counter_inside_unit_is_strong(self):
        w = FakeWorld()
        st, tr = w.tracker()
        self.observe(w, tr, 0)
        w.unit(cur=50 * MB, oom_kill=2)                          # a child worker is OOM-killed while the unit stays up
        self.observe(w, tr, 30)
        ev, v = self.death(w, tr, 30, 40)
        self.assertEqual(ev["d_oom_kill"], 2)
        self.assertEqual((v["level"], v["scope"]), ("strong", "unit"))

    def test_stale_sample_is_not_evidence(self):
        w = FakeWorld()
        st, tr = w.tracker()
        self.observe(w, tr, 0)
        w.slice_kill = 1
        w.write_slice()
        ev, v = self.death(w, tr, 0, 900)                        # 15 min since the last sample
        self.assertTrue(ev["stale"])
        self.assertEqual((v["level"], v["oom"], v["lines"]), (None, False, []))

    def test_ancestor_window_too_wide_gives_no_claim(self):
        w = FakeWorld()
        st, tr = w.tracker()
        self.observe(w, tr, 0)
        w.slice_kill = 3
        w.write_slice()
        w.stop()
        t = self.T0 + 40000
        ev = tr.evidence("app", t, t + 3600 * 1000)              # read an hour later
        v = clsmod.cgroup_verdict(ev)
        self.assertFalse(v["oom"])
        self.assertFalse(v["neg"])

    def test_restart_creates_new_incarnation_and_keeps_old(self):
        w = FakeWorld()
        st, tr = w.tracker()
        w.unit(cur=480 * MB, mem_max=str(512 * MB), ev_max=3)
        self.observe(w, tr, 0)
        self.observe(w, tr, 30)
        w.stop()
        w.start(pid=5151)                                        # systemd restart: new cgroup and pid, counters at zero
        w.unit(cur=20 * MB, mem_max=str(512 * MB))
        tr.observe(w.pc(), 5151, 9000, self.T0 + 60000)
        incs = st.proc("app")["cg"]["inc"]
        self.assertEqual([i["pid"] for i in incs], [4242, 5151])
        ev = tr.evidence("app", self.T0 + 40000, self.T0 + 70000)   # the death happened before the new incarnation's first sample
        self.assertEqual(ev["mem_cur"], 480 * MB)                # evidence from the OLD life, not the new zeroed counters
        self.assertEqual(ev["d_max"], 0)

    def test_pids_cpu_pressure_notes(self):
        w = FakeWorld()
        st, tr = w.tracker()
        w.unit(thr=10, per=100, quota="50000", pids_cur=10, pids_max="100", pids_ev=0)
        self.observe(w, tr, 0)
        w.unit(thr=90, per=200, quota="50000", some10=40.0, full10=15.0, pids_cur=99, pids_max="100", pids_ev=5)
        self.observe(w, tr, 30)
        ev, v = self.death(w, tr, 30, 33)
        txt = " ".join(v["notes"])
        self.assertIn("pids.max=100 reached", txt)
        self.assertIn("CPUQuota 50%", txt)
        self.assertIn("80%", txt)                                # (90-10)/(200-100)
        self.assertIn("memory.pressure", txt)

    def test_quiet_unit_has_no_notes(self):
        w = FakeWorld()
        st, tr = w.tracker()
        w.unit(thr=0, per=100, quota="50000", pids_cur=5, pids_max="100")
        self.observe(w, tr, 0)
        self.observe(w, tr, 30)
        ev, v = self.death(w, tr, 30, 33)
        self.assertEqual(v["notes"], [])

    def test_unavailable_host_is_graceful(self):
        w = FakeWorld(v2=False)
        st, tr = w.tracker()
        self.assertIsNone(self.observe(w, tr, 0))
        self.assertIn("pure cgroup v2 not available", tr.blind_spot("app"))
        self.assertIsNone(tr.evidence("app", self.T0, self.T0))
        self.assertEqual(clsmod.cgroup_verdict(None)["lines"], [])

    def test_no_unit_in_config_is_refused(self):
        w = FakeWorld()
        st, tr = w.tracker()
        self.assertIsNone(tr.observe({"name": "app", "unit": None}, w.pid, 5000, self.T0))
        self.assertIn("unit", tr.blind_spot("app"))

    def test_state_survives_restart_of_collector(self):
        w = FakeWorld()
        st, tr = w.tracker()
        w.unit(cur=400 * MB, mem_max=str(512 * MB))
        self.observe(w, tr, 0)
        self.observe(w, tr, 30)
        st.save(force=True)
        st2 = statemod.State(os.path.join(w.base, "state.json"))
        tr2 = cgm.Tracker(st2, cgm.Reader(w.root, w.proc))
        w.slice_kill = 1
        w.write_slice()
        w.stop()
        ev = tr2.evidence("app", self.T0 + 35000, self.T0 + 55000)
        self.assertEqual(ev["anc"][0]["d_oom_kill"], 1)
        self.assertEqual(ev["mem_pct"], 78.1)

    def test_state_size_is_bounded(self):
        w = FakeWorld()
        st, tr = w.tracker()
        w.unit(cur=100 * MB, mem_max=str(512 * MB), thr=1, per=10, pids_cur=3, pids_max="50")
        for i in range(400):                                     # ~3.3 hours at a 30 s interval
            self.observe(w, tr, i * 30)
        inc = st.proc("app")["cg"]["inc"][-1]
        self.assertLessEqual(len(inc["hist"]), cgm.HIST_KEEP)
        self.assertLess(len(json.dumps(st.d)), 8192)


class SystemdOomResult(unittest.TestCase):
    def test_result_oom_kill_with_sigkill(self):
        c = clsmod.classify_exit("app", 2, 9, result="oom-kill")
        self.assertEqual((c["kind"], c["severity"]), ("oom_killed", "critical"))
        self.assertIn("oom-kill", c["message"])

    def test_result_oom_kill_without_code(self):
        self.assertEqual(clsmod.classify_exit("app", None, None, result="oom-kill")["kind"], "oom_killed")

    def test_sigkill_without_evidence_stays_killed_signal(self):
        self.assertEqual(clsmod.classify_exit("app", 2, 9)["kind"], "killed_signal")

    def test_log_rule_matches_new_systemd_messages(self):
        for ln in ("systemd[1]: app.service: A process of this unit has been killed by the OOM killer.",
                   "systemd[1]: app.service: Failed with result 'oom-kill'.",
                   "systemd-oomd[512]: Killed /system.slice/app.service due to memory pressure for /system.slice being 71%"):
            self.assertEqual(clsmod.text_hints([ln])[0], "oom_killed", ln)
        self.assertIsNone(clsmod.text_hints(["app: connected to irc.example.net"])[0])


class DetectorCgroup(unittest.TestCase):
    """The real Detector (real Ledger + State) with a fake cgroupfs."""
    T0 = 1700000000000

    def make(self, with_cg=True):
        from umon import cfg as cfgmod, detect
        from umon.ledger import Ledger
        w = FakeWorld()
        conf = cfgmod.deep_merge(cfgmod.DEFAULTS, {"processes": [{"name": "app", "unit": "app.service", "port": 6697, "match_contains": ["app"]}],
                                                   "journal": {"enabled": False}})
        conf = cfgmod.validate(conf)
        st = statemod.State(os.path.join(w.base, "state.json"))
        tr = cgm.Tracker(st, cgm.Reader(w.root, w.proc))
        ledger = Ledger(os.path.join(w.base, "ledger.jsonl"), 500, 20, 600, True)

        class W(object):
            def poll(self):
                return []
        det = detect.Detector(conf, st, ledger, None, {"app": []}, W(), props_fn=lambda u: None,
                              cgroup=tr if with_cg else None)
        return w, st, tr, ledger, det, conf["processes"][0]

    def test_sigkill_with_cgroup_evidence_becomes_oom_killed(self):
        w, st, tr, ledger, det, pc = self.make()
        w.unit(cur=500 * MB, mem_max=str(512 * MB), ev_max=6)
        tr.observe(w.pc(), w.pid, 5000, self.T0)
        w.unit(cur=510 * MB, mem_max=str(512 * MB), ev_max=9)
        tr.observe(w.pc(), w.pid, 5000, self.T0 + 30000)
        w.slice_kill = 1
        w.write_slice()
        w.stop()
        rec = det.record_exit(pc, w.pid, self.T0 + 40000, self.T0 + 45000, 2, 9, None, 3600, "hook")
        self.assertEqual(rec["kind"], "oom_killed")
        self.assertIn("cgroup", rec["sources"])
        self.assertEqual(rec["cgroup"]["level"], "strong")
        self.assertEqual(rec["cgroup"]["memMaxMb"], 512)
        self.assertIn("memory.max 512 MB", rec["rootCauseHint"])

    def test_sigkill_without_oom_counter_says_not_kernel_oom(self):
        w, st, tr, ledger, det, pc = self.make()
        tr.observe(w.pc(), w.pid, 5000, self.T0)
        tr.observe(w.pc(), w.pid, 5000, self.T0 + 30000)
        w.stop()
        rec = det.record_exit(pc, w.pid, self.T0 + 40000, self.T0 + 45000, 2, 9, None, 3600, "hook")
        self.assertEqual(rec["kind"], "killed_signal")
        self.assertIn("a kernel OOM kill is unlikely", rec["rootCauseHint"])

    def test_late_cgroup_evidence_upgrades_killed_signal(self):
        w, st, tr, ledger, det, pc = self.make(with_cg=False)
        tr.observe(w.pc(), w.pid, 5000, self.T0)
        tr.observe(w.pc(), w.pid, 5000, self.T0 + 30000)
        w.slice_kill = 1
        w.write_slice()
        w.stop()
        rec = det.record_exit(pc, w.pid, self.T0 + 40000, self.T0 + 45000, 2, 9, None, 3600, "hook")
        self.assertEqual(rec["kind"], "killed_signal")           # without the cgroup module: still uncertain
        det.cg = tr
        det._final_evidence(rec, self.T0 + 60000)
        rec = ledger.recs[rec["id"]]
        self.assertEqual(rec["kind"], "oom_killed")              # the final evidence upgrades the verdict
        self.assertEqual(rec["cgroup"]["level"], "medium")

    def test_unknown_death_with_unit_oom_kill_counter(self):
        w, st, tr, ledger, det, pc = self.make()
        tr.observe(w.pc(), w.pid, 5000, self.T0)
        w.unit(oom_kill=1)
        tr.observe(w.pc(), w.pid, 5000, self.T0 + 30000)
        w.stop()
        rec, _ = ledger.open_event("app", w.pid, self.T0 + 40000, self.T0 + 45000, kind="unknown", severity="error",
                                   source="proc", sources=["proc"], message="app stopped (cause not recorded)")
        det._final_evidence(rec, self.T0 + 60000)
        rec = ledger.recs[rec["id"]]
        self.assertEqual(rec["kind"], "oom_killed")
        self.assertIsNone(rec["signal"])                         # no signal is claimed; only the counter speaks

    def test_blind_spot_listed_when_cgroup_missing(self):
        w, st, tr, ledger, det, pc = self.make()
        os.unlink(os.path.join(w.root, "cgroup.controllers"))
        tr.rd._avail = None
        tr.observe(w.pc(), w.pid, 5000, self.T0)
        self.assertIn("cgroup", " ".join(det._blind_spots(pc, None, False)))


# =====================================================================================================
# Stage C: umon-helper (SO_PEERCRED + allowlist)
# =====================================================================================================
class HelperTests(unittest.TestCase):
    def policy(self, run_uid=None, kill_on=True, **kw):
        from umon import cfg as cfgmod, helper
        conf = cfgmod.validate(cfgmod.deep_merge(cfgmod.DEFAULTS, {
            "processes": [{"name": "app", "unit": "app.service", "port": 6697, "match_contains": ["app"]}],
            "telegram": {"enabled": True, "bot_token": "x", "chat_id": "1", "commands": {"enabled": True, "allowed_user_ids": [1], "kill": {"enabled": kill_on}}}}))
        calls = []
        pol = helper.Policy(conf, os.getuid() if run_uid is None else run_uid,
                            sysctl=lambda a, t=30: (calls.append(a) or (0, "ok")), **kw)
        return pol, calls

    def test_unit_whitelist_and_protection(self):
        pol, calls = self.policy()
        self.assertTrue(pol.handle(os.getuid(), {"op": "unit", "action": "restart", "unit": "app.service"})["ok"])
        self.assertEqual(calls[0], ["restart", "app.service"])
        for bad in ({"action": "restart", "unit": "sshd.service"},          # not on the allowlist
                    {"action": "restart", "unit": "umon-col.service"},      # protected
                    {"action": "mask", "unit": "app.service"},              # action not allowed
                    {"action": "restart", "unit": "app.service; reboot"}):  # injection
            self.assertFalse(pol.handle(os.getuid(), dict(op="unit", **bad))["ok"], bad)
        self.assertEqual(len(calls), 2)                                      # restart + show; nothing else

    def test_unknown_op_and_kill_switch(self):
        pol, _ = self.policy()
        self.assertFalse(pol.handle(os.getuid(), {"op": "exec", "cmd": "id"})["ok"])
        off, calls = self.policy(kill_on=False)
        self.assertFalse(off.handle(os.getuid(), {"op": "unit", "action": "stop", "unit": "app.service"})["ok"])
        self.assertEqual(calls, [])

    def test_peercred_rejects_other_uid_over_real_socket(self):
        from umon import helper
        pol, calls = self.policy(run_uid=os.getuid() + 12345)               # the "legitimate" bot is another uid; we are neither root nor the bot
        pol.allowed_uids = {os.getuid() + 12345}                             # (also covers running the tests as root)
        path = os.path.join(tmpdir(), "h.sock")
        srv = helper.Server(pol, helper.bind_socket(path), idle_s=0)
        import threading
        th = threading.Thread(target=lambda: srv.run(stop=lambda: srv.hits is None or getattr(srv, "done", False)))
        th.daemon = True
        th.start()
        r = helper.Client(path, timeout=5).call({"op": "unit", "action": "restart", "unit": "app.service"})
        srv.done = True
        th.join(3)
        self.assertFalse(r["ok"])
        self.assertIn("not allowed", r["error"])
        self.assertEqual(calls, [])

    def test_kill_roundtrip_starttime_and_system_refusal(self):
        from umon import helper, procfs
        proc = subprocess.Popen(["sleep", "60"])
        try:
            time.sleep(0.2)
            st = procfs.scan()[proc.pid]["starttime"]
            pol, _ = self.policy(kill_many=lambda p, f, w, e: (len(p), ["pid %d killed" % x for x in p]))
            pol.kill_system = True
            self.assertEqual(pol.handle(os.getuid(), {"op": "kill", "targets": [[proc.pid, st + 1]]})["done"], 0)   # reused pid
            r = pol.handle(os.getuid(), {"op": "kill", "targets": [[proc.pid, st]]})
            self.assertEqual(r["done"], 1)
            pol.kill_system = False
            if os.getuid() < 1000:                                           # root/system processes are refused by default
                r = pol.handle(os.getuid(), {"op": "kill", "targets": [[proc.pid, st]]})
                self.assertEqual(r["done"], 0)
                self.assertIn("owned by root/system", " ".join(r["lines"]))
            self.assertFalse(pol.handle(os.getuid(), {"op": "kill", "targets": [[1] * 3]})["ok"])      # malformed
        finally:
            proc.kill()
            proc.wait()


class ChainTests(unittest.TestCase):
    """Stage D: HMAC-SHA256 chain between blackbox dumps."""

    def setUp(self):
        self.base = tmpdir()
        self.data = os.path.join(self.base, "data")
        self.secret = os.path.join(self.base, "secret")
        self.fr = self.recorder(self.secret)

    def recorder(self, chain_dir):
        fr = bb.FlightRecorder(shm_dir=os.path.join(self.base, "s"), chain_dir=chain_dir)
        fr.start()
        for _ in range(3):
            fr.record(0.3, 30.0, [{"pid": 7, "comm": "\u00fcn\u00ef-pro\u00e7", "rss_mb": 12.34}], psi={})
        return fr

    def dumps(self, n, fr=None):
        return [(fr or self.fr).freeze(self.data, "T%d" % i, force=True) for i in range(n)]

    def verify(self):
        return chainmod.verify(self.data, self.secret)

    def msgs(self, rep, level="FAIL"):
        return " | ".join(m for lv, m in rep["items"] if lv == level)

    def load(self, path):
        with open(path) as f:
            return json.load(f)

    def save(self, path, doc):
        with open(path, "w") as f:
            json.dump(doc, f, indent=1)

    def test_sign_verify_and_files(self):
        paths = self.dumps(3)
        docs = [self.load(p) for p in paths]
        self.assertEqual([d["chain"]["seq"] for d in docs], [1, 2, 3])
        self.assertEqual(docs[0]["chain"]["prev"], chainmod.ZERO)
        self.assertEqual(docs[1]["chain"]["prev"], docs[0]["chain"]["mac"])
        rep = self.verify()
        self.assertEqual((rep["status"], rep["tip"], rep["chained"]), ("OK", 3, 3), rep["items"])
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.secret, "chain.key")).st_mode), 0o600)
        self.assertEqual(os.stat(os.path.join(self.secret, "chain.key")).st_size, 32)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.secret, "chain.head")).st_mode), 0o600)
        self.assertFalse(any("key" in n or "head" in n for n in os.listdir(self.data)))     # the key is never in data/
        with open(os.path.join(self.secret, "chain.key"), "rb") as kf, open(paths[0]) as df:
            self.assertNotIn(kf.read().hex(), df.read())

    def test_content_edit_detected_including_unicode_roundtrip(self):
        paths = self.dumps(3)
        self.assertEqual(self.verify()["status"], "OK")                  # unicode + float survive a JSON round trip
        doc = self.load(paths[1])
        doc["frames"][0]["load1"] = 99.0
        self.save(paths[1], doc)
        rep = self.verify()
        self.assertEqual(rep["status"], "FAIL")
        self.assertIn("MAC mismatch", self.msgs(rep))

    def test_trigger_edit_and_relinked_fields_still_fail(self):
        paths = self.dumps(3)
        doc = self.load(paths[1])
        doc["trigger"] = "disguised"
        doc["chain"]["mac"] = "a" * 64                                   # the attacker guesses a mac
        self.save(paths[1], doc)
        rep = self.verify()
        self.assertEqual(rep["status"], "FAIL")
        self.assertIn("MAC mismatch", self.msgs(rep))

    def test_delete_middle(self):
        paths = self.dumps(4)
        os.unlink(paths[1])
        rep = self.verify()
        self.assertEqual(rep["status"], "FAIL")
        self.assertIn("chain broken: seq 1 -> 3", self.msgs(rep))

    def test_delete_tail_via_head_and_gap_after_new_dump(self):
        paths = self.dumps(3)
        os.unlink(paths[2])
        rep = self.verify()
        self.assertEqual(rep["status"], "FAIL")
        self.assertIn("1 newest dumps deleted", self.msgs(rep))
        self.fr.freeze(self.data, "AGAIN", force=True)                    # the collector resumes from head -> seq 4, the gap at 3 stays visible
        rep = self.verify()
        self.assertEqual(rep["status"], "FAIL")
        self.assertIn("seq 2 -> 4", self.msgs(rep))

    def test_insert_unsigned_forged_and_duplicate(self):
        paths = self.dumps(2)
        doc = self.load(paths[1])
        legacy = {k: v for k, v in doc.items() if k != "chain"}
        ep = int(os.path.basename(paths[1])[9:-5])
        self.save(os.path.join(self.data, "blackbox-%d.json" % (ep + 5)), legacy)
        rep = self.verify()
        self.assertIn("unsigned after the chain began", self.msgs(rep))
        dup = dict(doc)
        self.save(os.path.join(self.data, "blackbox-%d.json" % (ep + 9)), dup)
        self.assertIn("duplicate seq 2", self.msgs(self.verify()))
        self.assertEqual(self.verify()["status"], "FAIL")

    def test_rotation_is_not_tampering(self):
        self.dumps(25)
        self.assertEqual(len([n for n in os.listdir(self.data) if n.startswith("blackbox-")]), 20)
        rep = self.verify()
        self.assertEqual((rep["status"], rep["tip"]), ("OK", 25), rep["items"])

    def test_key_missing_fails_but_legacy_only_does_not(self):
        self.dumps(2)
        os.unlink(os.path.join(self.secret, "chain.key"))
        rep = self.verify()
        self.assertEqual(rep["status"], "FAIL")
        self.assertIn("chain key", self.msgs(rep))
        base2 = tmpdir()
        fr = bb.FlightRecorder(shm_dir=os.path.join(base2, "s"))         # without chain_dir = old behavior
        fr.start()
        fr.freeze(os.path.join(base2, "data"), "OLD", force=True)
        rep = chainmod.verify(os.path.join(base2, "data"), os.path.join(base2, "secret"))
        self.assertEqual((rep["status"], rep["legacy"]), ("LEGACY", 1))

    def test_no_key_access_is_structural_only(self):
        paths = self.dumps(4)
        orig = chainmod.load_key_readonly
        chainmod.load_key_readonly = lambda sd: (None, "denied")
        try:
            rep = self.verify()
            self.assertEqual(rep["status"], "NOKEY")                     # never claims "OK" without the key
            os.unlink(paths[1])
            self.assertEqual(self.verify()["status"], "FAIL")            # the gap stays visible without the key
        finally:
            chainmod.load_key_readonly = orig

    def test_legacy_then_chain_start(self):
        old = self.recorder(None)
        old.freeze(self.data, "OLD", force=True)
        time.sleep(1.1)
        self.dumps(2)
        rep = self.verify()
        self.assertEqual((rep["status"], rep["legacy"], rep["chained"]), ("OK", 1, 2), rep["items"])

    def test_head_lag_after_crash_window_is_ok_and_missing_head_recovers(self):
        self.dumps(1)
        head = os.path.join(self.secret, "chain.head")
        with open(head, "rb") as hf:
            keep = hf.read()
        self.dumps(1)
        with open(head, "wb") as hf:                                     # head is 1 behind (crash between the dump rename and the head write)
            hf.write(keep)
        os.chmod(head, 0o600)
        self.assertEqual(self.verify()["status"], "OK")
        os.unlink(head)
        rep = self.verify()
        self.assertEqual(rep["status"], "WARN")
        self.assertIn("chain.head is missing", self.msgs(rep, "WARN"))
        self.fr.freeze(self.data, "RECOVER", force=True)                   # the tip is computed from the dumps, head is rewritten
        rep = self.verify()
        self.assertEqual((rep["status"], rep["tip"]), ("OK", 3), rep["items"])

    def test_forged_head_detected(self):
        self.dumps(2)
        head = os.path.join(self.secret, "chain.head")
        with open(head) as hf:
            doc = json.load(hf)
        doc["seq"] = 1
        with open(head, "w") as hf:
            json.dump(doc, hf)
        rep = self.verify()
        self.assertEqual(rep["status"], "FAIL")
        self.assertIn("chain.head corrupt", self.msgs(rep))

    def test_seal_failure_still_writes_dump_and_is_flagged(self):
        self.dumps(2)
        blocker = os.path.join(self.base, "blocker")
        open(blocker, "w").close()
        broken = self.recorder(blocker)                                  # chain_dir is a file -> OSError
        path = broken.freeze(self.data, "BROKEN", force=True)
        doc = self.load(path)
        self.assertNotIn("chain", doc)
        self.assertIn("chain_error", doc)
        rep = self.verify()
        self.assertEqual(rep["status"], "FAIL")
        self.assertIn("chain_error", self.msgs(rep))

    def test_other_key_is_warning_not_forgery(self):
        self.dumps(2)
        kp = os.path.join(self.secret, "chain.key")
        os.unlink(kp)
        self.dumps(1)                                                    # a new key is created automatically (warning logged)
        rep = self.verify()
        self.assertIn("another key", self.msgs(rep, "WARN"))
        self.assertNotEqual(rep["status"], "OK")

    def test_symlink_and_oversize_dumps_never_followed(self):
        self.dumps(1)
        secretfile = os.path.join(self.base, "s3cret.txt")
        with open(secretfile, "w") as sf:
            sf.write("TOKEN-RAHASIA")
        os.symlink(secretfile, os.path.join(self.data, "blackbox-99999999999.json"))
        with open(os.path.join(self.data, "blackbox-99999999998.json"), "w") as f:
            f.write(" " * (chainmod.MAX_DUMP_BYTES + 10))
        rep = self.verify()
        self.assertEqual(rep["status"], "FAIL")
        text = self.msgs(rep)
        self.assertIn("blackbox-99999999999.json: cannot be opened", text)
        self.assertIn("too large", text)
        self.assertNotIn("TOKEN-RAHASIA", text)

    def test_valid_mac_but_broken_prev_link(self):
        paths = self.dumps(1)
        with open(os.path.join(self.secret, "chain.key"), "rb") as kf:
            key = kf.read()
        payload = {"schema": 2, "trigger": "FORK", "frozen_epoch": int(time.time()), "frames": []}
        prev = "b" * 64                                                  # not the mac of dump seq 1
        doc = dict(payload, chain={"v": 1, "kid": chainmod.key_id(key), "seq": 2, "prev": prev,
                                   "mac": chainmod.dump_mac(key, 2, prev, payload)})
        ep = int(os.path.basename(paths[0])[9:-5]) + 1
        self.save(os.path.join(self.data, "blackbox-%d.json" % ep), doc)
        rep = self.verify()
        self.assertEqual(rep["status"], "FAIL")
        self.assertIn("prev does not link", self.msgs(rep))
        self.assertNotIn("MAC mismatch", self.msgs(rep))

    def test_all_dumps_deleted_is_detected(self):
        paths = self.dumps(1)
        os.unlink(paths[0])
        rep = self.verify()
        self.assertEqual(rep["status"], "FAIL")
        self.assertIn("all dumps are gone", self.msgs(rep))
        base2 = tmpdir()                                                 # a fresh install (no head) stays NONE
        self.assertEqual(chainmod.verify(os.path.join(base2, "data"), os.path.join(base2, "secret"))["status"], "NONE")

    def test_cli_bb_verify_exit_codes(self):
        home = self.base
        env = dict(os.environ, UMON_HOME=home, PYTHONPATH=os.pathsep.join([os.path.join(ROOT, "app"), ROOT]),
                   PYTHONDONTWRITEBYTECODE="1")
        env.pop("UMON_SECRET_DIR", None)
        env.pop("UMON_CONFIG", None)
        paths = self.dumps(3)
        r = subprocess.run([sys.executable, "-m", "umon.cli", "bb", "verify"], env=env, capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("INTACT", r.stdout)
        r = subprocess.run([sys.executable, "-m", "umon.cli", "bb"], env=env, capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("HMAC chain   : INTACT", r.stdout)
        os.unlink(paths[1])
        r = subprocess.run([sys.executable, "-m", "umon.cli", "bb", "verify"], env=env, capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("chain broken", r.stdout)


class AutoSudoTests(unittest.TestCase):
    """v2.4.7: config-changing commands by non-root are re-run through sudo (system install only)."""

    def setUp(self):
        from unittest import mock
        from umon import cli_web as cli
        self.cli, self.mock = cli, mock
        self.calls = []

    def run_auto(self, args, euid=1000, tty=True, system=True, sudo="/usr/bin/sudo", env=None):
        cli, mock = self.cli, self.mock
        with mock.patch.object(cli.os, "geteuid", return_value=euid), \
                mock.patch.object(cli.sys.stdin, "isatty", return_value=tty), \
                mock.patch.object(cli, "_system_install", return_value=system), \
                mock.patch.object(cli.shutil, "which", return_value=sudo), \
                mock.patch.object(cli.os, "execv", side_effect=lambda p, a: self.calls.append((p, a))), \
                mock.patch.dict(cli.os.environ, env or {}, clear=False):
            for k in ("UMON_AUTOSUDO", "UMON_TG"):
                if not env or k not in env:
                    cli.os.environ.pop(k, None)
            try:
                cli._autosudo(args)
                return None
            except SystemExit as exc:
                return exc.code

    def test_needs_root_matrix(self):
        n = self.cli._needs_root
        for a in (["web", "on"], ["web", "off"], ["tg", "on"], ["tg", "setup", "T"], ["telegram", "off"], ["setup"],
                  ["setup", "tg", "T", "1"], ["setup", "alert", "85", "85"], ["setup", "time", "UTC+8"]):
            self.assertTrue(n(a), a)
        for a in ([], ["status"], ["web"], ["web", "status"], ["tg"], ["tg", "status"], ["tg", "web"], ["setup", "show"],
                  ["history"], ["doctor"], ["bb", "verify"], ["q", "123"], ["uninstall"]):
            self.assertFalse(n(a), a)

    def test_reexec_via_sudo_with_env_and_same_args(self):
        self.assertIsNone(self.run_auto(["web", "on"]))
        path, argv = self.calls[0]
        self.assertEqual(path, "/usr/bin/sudo")
        self.assertEqual(argv[1], "env")
        self.assertIn("UMON_AUTOSUDO=1", argv)
        self.assertTrue(any(x.startswith("PYTHONPATH=") for x in argv))
        self.assertEqual(argv[-5:], [sys.executable, "-m", "umon.cli", "web", "on"])

    def test_no_reexec_cases(self):
        self.assertIsNone(self.run_auto(["web", "on"], euid=0))                          # already root
        self.assertIsNone(self.run_auto(["status"]))                                     # read-only
        self.assertIsNone(self.run_auto(["web", "on"], system=False))                    # user-local / code is writable
        self.assertIsNone(self.run_auto(["web", "on"], env={"UMON_AUTOSUDO": "1"}))      # prevent recursion
        self.assertIsNone(self.run_auto(["setup"], env={"UMON_TG": "1"}))                # bot context
        self.assertEqual(self.calls, [])

    def test_no_tty_or_no_sudo_gives_message_not_hang(self):
        self.assertEqual(self.run_auto(["web", "on"], tty=False), 1)
        self.assertEqual(self.run_auto(["tg", "on"], sudo=None), 1)
        self.assertEqual(self.calls, [])

    def test_system_install_requires_root_owned_unwritable_app(self):
        base = tmpdir()
        os.makedirs(os.path.join(base, "app"))
        with self.mock.patch.object(self.cli, "UMON_HOME", type(self.cli.UMON_HOME)(base)):
            self.assertFalse(self.cli._system_install())                                # owned by us and writable
        with self.mock.patch.object(self.cli, "UMON_HOME", type(self.cli.UMON_HOME)(base + "/missing")):
            self.assertFalse(self.cli._system_install())


class AdminLeaseTests(unittest.TestCase):
    """v2.4.12: Terminal + File/SFTP web hidden, CLI only, turns off automatically (lease in tmpfs)."""

    def setUp(self):
        from unittest import mock
        from umon import adminlease
        self.m, self.al = mock, adminlease
        base = tmpdir()
        self.run = os.path.join(base, "run")
        self.web = os.path.join(base, "web")
        os.makedirs(self.web)
        self.env = mock.patch.dict(os.environ, {"UMON_ADMIN_DIR": self.run, "UMON_WEB_DIR": self.web})
        self.env.start()
        self.me = {"pid": os.getpid(), "st": adminlease._starttime(os.getpid()), "user": "t", "comm": "python3"}

    def tearDown(self):
        self.env.stop()

    def test_default_off_and_hidden(self):
        self.assertEqual(self.al.status()["active"], {})
        self.assertFalse(self.al.is_active("term"))

    def test_grant_then_each_condition_kills_it(self):
        now = time.time()
        st = self.al.grant(("term",), 10, self.me, now=now)
        self.assertEqual(list(st["active"]), ["term"])
        self.assertFalse(self.al.is_active("files", now=now))                        # other features stay off
        self.assertFalse(self.al.is_active("term", now=now + 601))                   # time is up
        dead = dict(self.me, st=self.me["st"] + 1)                                   # reused pid / dead session
        self.al.grant(("term",), 10, dead, now=now)
        self.assertEqual(self.al.status(now=now)["reason"], "the enabling session has logged out")
        self.al.grant(("term",), 10, self.me, now=now)
        with self.m.patch.object(self.al, "boot_id", return_value="boot-other"):      # reboot
            self.assertFalse(self.al.is_active("term", now=now))

    def test_web_logout_revokes_and_needs_manual_reactivation(self):
        now = time.time()
        self.al.grant(("term", "files"), 30, self.me, now=now)
        self.assertEqual(sorted(self.al.status(now=now)["active"]), ["files", "term"])
        self.al.web_revoke(now=now + 1)
        self.assertEqual(self.al.status(now=now + 2)["active"], {})
        self.al.grant(("term",), 30, self.me, now=now + 3)                           # new manual activation: on again
        self.assertEqual(list(self.al.status(now=now + 3.5)["active"]), ["term"])

    def test_off_one_feature_keeps_other(self):
        now = time.time()
        self.al.grant(("term", "files"), 30, self.me, now=now)
        self.al.revoke(("term",), now=now)
        self.assertEqual(list(self.al.status(now=now)["active"]), ["files"])
        self.al.revoke(None, now=now)
        self.assertFalse(os.path.exists(self.al.lease_path()))

    def test_untrusted_or_tampered_lease_fails_closed(self):
        now = time.time()
        self.al.grant(("term",), 30, self.me, now=now)
        lp = str(self.al.lease_path())
        os.chmod(lp, 0o666)                                                          # world-writable
        self.assertEqual(self.al.status(now=now)["active"], {})
        os.chmod(lp, 0o600)
        self.assertEqual(list(self.al.status(now=now)["active"]), ["term"])
        open(lp, "w").write("{not json")
        self.assertEqual(self.al.status(now=now)["active"], {})
        os.unlink(lp)
        real = os.path.join(self.run, "real.json")
        open(real, "w").write("{}")
        os.symlink(real, lp)                                                         # symlinks are not followed
        self.assertEqual(self.al.status(now=now)["active"], {})

    def test_minutes_clamped(self):
        self.assertEqual(self.al.clamp_minutes(9999), 120)
        self.assertEqual(self.al.clamp_minutes(0), 1)
        self.assertEqual(self.al.clamp_minutes("x"), 30)

    def test_find_owner_skips_sudo_and_umon_wrappers(self):
        chain = {500: (400, "python3", "python3 -m umon.cli web term on"), 400: (300, "sudo", "sudo env x"),
                 300: (200, "bash", "bash /usr/local/bin/umon web"), 200: (1, "bash", "-bash")}
        al = self.al
        with self.m.patch.object(al, "_ppid", side_effect=lambda p: chain[p][0] if p in chain else 0), \
                self.m.patch.object(al, "_comm", side_effect=lambda p: chain[p][1]), \
                self.m.patch.object(al, "_cmdline", side_effect=lambda p: chain[p][2]), \
                self.m.patch.object(al, "_starttime", return_value=77):
            o = al.find_owner(start=500)
        self.assertEqual((o["pid"], o["st"]), (200, 77))                             # the login shell, not the sudo/wrapper

    def run_cli(self, av, up=True, tty=True, answer="YES", tg=False, owner="alice"):
        al = self.al
        with self.m.patch.object(al, "find_owner", return_value=self.me if owner else None):
            return al.cli_web_admin(av, lambda: up, tg_ctx=tg, tty=tty, input_fn=lambda _p: answer)

    def test_cli_refusals_do_not_activate(self):
        for kw in ({"up": False}, {"tty": False}, {"tg": True}, {"answer": "yes"}, {"answer": ""}, {"owner": None}):
            self.assertEqual(self.run_cli(["term", "on"], **kw), 1, kw)
            self.assertEqual(self.al.status()["active"], {}, kw)

    def test_cli_on_off_status_and_warning(self):
        import io
        from contextlib import redirect_stdout
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(self.run_cli(["sftp", "on", "15"]), 0)
        out = buf.getvalue()
        self.assertIn("SECURITY WARNING", out)
        self.assertIn("umon web admin off", out)                                     # the warning tells how to turn it off again
        self.assertIn("15", out)
        self.assertEqual(list(self.al.status()["active"]), ["files"])
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(self.run_cli(["admin", "status"]), 0)
        self.assertIn("ACTIVE", buf.getvalue())
        with redirect_stdout(io.StringIO()):
            self.assertEqual(self.run_cli(["admin", "off"]), 0)
        self.assertEqual(self.al.status()["active"], {})

    def test_needs_root_matrix_for_admin(self):
        from umon import cli_web as cli
        for a in (["web", "term", "on"], ["web", "files", "off"], ["web", "admin", "on"], ["web", "sftp", "on", "5"]):
            self.assertTrue(cli._needs_root(a), a)
        for a in (["web", "admin", "status"], ["web", "admin"], ["web", "term", "status"]):
            self.assertFalse(cli._needs_root(a), a)


class AdminWebHttpTests(unittest.TestCase):
    """Real HTTP server: endpoints 404 when off, on with a valid lease, off again after web logout."""

    @classmethod
    def setUpClass(cls):
        import http.client
        import threading
        from unittest import mock
        cls.hc = http.client
        base = tmpdir()
        cls.env = mock.patch.dict(os.environ, {"UMON_ADMIN_DIR": os.path.join(base, "run"), "UMON_WEB_DIR": os.path.join(base, "web"),
                                               "UMON_HOME": base})
        cls.env.start()
        os.makedirs(os.path.join(base, "web"))
        from umon import web, adminlease
        cls.web, cls.al = web, adminlease
        cls.home = os.path.join(base, "home")
        os.makedirs(cls.home)
        open(os.path.join(cls.home, "a.txt"), "w").write("halo")
        cls.auth = {"user": "tester", "secret": "s" * 16}
        cls.pt = [mock.patch.object(web, "_get_auth", return_value=cls.auth),
                  mock.patch.object(web, "_get_fs_root", return_value=web.Path(cls.home).resolve()),
                  mock.patch.object(web, "WEB_VAR_DIR", web.Path(base) / "web"),
                  mock.patch.object(web, "_live", return_value={"host": "x"})]
        for p in cls.pt: p.start()
        cls.srv = web.ThreadingHTTPServer(("127.0.0.1", 0), web.H)
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.me = {"pid": os.getpid(), "st": adminlease._starttime(os.getpid()), "user": "t", "comm": "python3"}

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        for p in cls.pt: p.stop()
        cls.env.stop()

    def req(self, method, path, body=None, auth=True, extra=None, csrf=True):
        c = self.hc.HTTPConnection("127.0.0.1", self.port, timeout=5)
        h = {"Content-Type": "application/json"}
        if csrf:
            h["X-Umon"] = "1"
        h.update(extra or {})
        if auth:
            h["Cookie"] = "umon_sid=" + self.web._sign_session("tester", self.auth["secret"])
        c.request(method, path, body=json.dumps(body) if body is not None else None, headers=h)
        r = c.getresponse()
        data = r.read()
        c.close()
        return r.status, data

    def test_logout_revokes_token(self):
        ck = {"Cookie": "umon_sid=" + self.web._sign_session("tester", self.auth["secret"])}
        get = lambda: self.req("GET", "/api/trend", auth=False, extra=ck)[0]
        self.assertEqual(get(), 200)
        self.req("POST", "/api/logout", auth=False, extra=ck)
        self.assertEqual(get(), 401)

    def test_session_limits(self):
        from umon import websession as ws
        d = tmpdir()
        t = ws.create(d, "k", "1.1.1.1", now=1000)
        self.assertTrue(ws.check(d, t, "k", "1.1.1.1", now=1001))
        self.assertFalse(ws.check(d, t, "k", "2.2.2.2", now=1001))           # other IP
        self.assertFalse(ws.check(d, t, "other", "1.1.1.1", now=1001))       # password / 2FA changed
        self.assertFalse(ws.check(d, t, "k", "1.1.1.1", now=1000 + ws.IDLE))
        for n in range(1, 30):
            ws.touch(d, t, now=1000 + n * 1800)
        self.assertFalse(ws.check(d, t, "k", "1.1.1.1", now=1000 + ws.ABSOLUTE))

    def test_forwarded_for_spoof(self):
        old = os.environ.get("UMON_TRUST_PROXY")
        os.environ["UMON_TRUST_PROXY"] = "1"
        try:
            h = {"X-Forwarded-For": "1.1.1.1, 203.0.113.9", "CF-Connecting-IP": "2.2.2.2"}
            self.assertEqual(self.web._client_info(h, ("127.0.0.1", 1))[0], "203.0.113.9")
        finally:
            os.environ.pop("UMON_TRUST_PROXY")
            if old is not None:
                os.environ["UMON_TRUST_PROXY"] = old

    def test_security_headers(self):
        c = self.hc.HTTPConnection("127.0.0.1", self.port, timeout=5)
        c.request("GET", "/")
        r = c.getresponse()
        r.read()
        self.assertIn("frame-ancestors 'self'", r.getheader("Content-Security-Policy"))
        self.assertEqual(r.getheader("X-Frame-Options"), "SAMEORIGIN")
        c.close()

    def test_password_rules_and_hash_upgrade(self):
        wa = self.web.webaccount
        for pw in ("short", "passwordpassword", "a" * 20, "Admin1234567890!"):
            self.assertIsNotNone(wa.weak(pw, "bob", wa.MIN_PASSWORD), pw)
        self.assertIsNone(wa.weak("kopi-biru-27", "bob", wa.MIN_PASSWORD))
        d = tmpdir()
        salt = "00" * 16
        wa.save(d, {"user": "bob", "salt": salt, "rounds": 1000, "hash": wa._hash("old-password", salt, 1000), "secret": "s"})
        self.assertFalse(wa.verify(d, "bob", "wrong"))
        self.assertTrue(wa.verify(d, "bob", "old-password"))
        self.assertFalse(wa._outdated(wa.load(d)))
        self.assertEqual(wa.load(d)["secret"], "s")
        self.assertTrue(wa.verify(d, "bob", "old-password"))

    def test_tls_by_default_on_public_address(self):
        from umon import webflow
        d = tmpdir()
        for wc in ({"trust_proxy": True}, {"allow_http": True}):
            self.assertFalse(webflow.secure_default(wc, "0.0.0.0", d))
        self.assertFalse(webflow.secure_default({}, "127.0.0.1", d))
        wc = {}
        self.assertTrue(webflow.secure_default(wc, "0.0.0.0", d))
        self.assertTrue(os.path.isfile(wc["tls_cert"]) and os.path.isfile(wc["tls_key"]))

    def test_request_body_limits(self):
        ck = "umon_sid=" + self.web._sign_session("tester", self.auth["secret"])
        def post(path, length, body=b""):
            c = self.hc.HTTPConnection("127.0.0.1", self.port, timeout=5)
            c.putrequest("POST", path)
            for k, v in (("X-Umon", "1"), ("Cookie", ck), ("Content-Length", length)):
                c.putheader(k, v)
            c.endheaders(body)
            code = c.getresponse().status
            c.close()
            return code
        for path in ("/api/login", "/api/admin/nothing", "/api/act"):
            for length in ("-1", "999999999"):
                self.assertEqual(post(path, length), 413, (path, length))
            self.assertEqual(post(path, "abc"), 400, path)
            self.assertEqual(post(path, "2", b"[]"), 400, path)

    def test_session_list_and_end(self):
        from umon import websession as ws
        d = tmpdir()
        a, b = ws.create(d, "k", "1.1.1.1"), ws.create(d, "k", "2.2.2.2")
        rows = ws.listing(d)
        self.assertEqual(len(rows), 2)
        self.assertNotIn(a, json.dumps(rows))
        one = [r for r in rows if r["ip"] == "1.1.1.1"][0]["id"]
        self.assertEqual(ws.end(d, one), 1)
        self.assertFalse(ws.check(d, a, "k", "1.1.1.1"))
        self.assertTrue(ws.check(d, b, "k", "2.2.2.2"))
        self.assertEqual(ws.end(d), 1)
        self.assertEqual(ws.listing(d), [])

    def test_csrf_refused(self):
        self.assertEqual(self.req("POST", "/api/logout", csrf=False)[0], 403)
        for site in ("same-site", "cross-site"):
            self.assertEqual(self.req("POST", "/api/logout", extra={"Sec-Fetch-Site": site})[0], 403)
        self.assertEqual(self.req("POST", "/api/logout", extra={"Sec-Fetch-Site": "same-origin"})[0], 200)

    def test_flow(self):
        al = self.al
        al.revoke(None)
        # off: everything is 404 (not 403), the tabs are not in the payload
        self.assertEqual(self.req("GET", "/api/fs?path=")[0], 404)
        self.assertEqual(self.req("GET", "/api/fs/dl?path=a.txt")[0], 404)
        self.assertEqual(self.req("POST", "/api/term", {"cmd": "id"})[0], 404)
        self.assertEqual(self.req("POST", "/api/fs/mkdir", {"dir": "", "name": "x"})[0], 404)
        self.assertEqual(self.req("POST", "/api/fs/upload")[0], 404)
        code, data = self.req("GET", "/api")
        self.assertEqual(json.loads(data)["adm"]["term"], False)
        self.assertEqual(self.req("GET", "/api/fs?path=", auth=False)[0], 401)
        # terminal only
        al.grant(("term",), 5, self.me)
        code, data = self.req("POST", "/api/term", {"cmd": "echo hello-umon"})
        self.assertEqual(code, 200)
        self.assertIn("hello-umon", json.loads(data)["out"])
        self.assertEqual(self.req("GET", "/api/fs?path=")[0], 404)                   # files stays hidden
        # files on
        al.grant(("term", "files"), 5, self.me)
        code, data = self.req("GET", "/api/fs?path=")
        self.assertEqual(code, 200)
        self.assertEqual([i["name"] for i in json.loads(data)["items"]], ["a.txt"])
        code, data = self.req("GET", "/api/fs/dl?path=a.txt")
        self.assertEqual((code, data), (200, b"halo"))
        self.assertEqual(self.req("GET", "/api/fs?path=../../etc")[0], 400)           # leaving home is refused
        self.assertEqual(json.loads(self.req("GET", "/api")[1])["adm"]["files"], True)
        # logout with a valid session revokes everything
        self.assertEqual(self.req("POST", "/api/logout")[0], 200)
        time.sleep(0.01)
        self.assertEqual(self.req("GET", "/api/fs?path=")[0], 404)
        self.assertEqual(self.req("POST", "/api/term", {"cmd": "id"})[0], 404)
        # logout without a valid session does NOT revoke (cannot be used to turn it off from outside)
        time.sleep(0.01)
        al.grant(("term",), 5, self.me)
        self.assertEqual(self.req("POST", "/api/logout", auth=False)[0], 200)
        self.assertEqual(self.req("POST", "/api/term", {"cmd": "echo ok"})[0], 200)
        # the turn-off button in the web UI
        self.assertEqual(self.req("POST", "/api/admin/off")[0], 200)
        self.assertEqual(self.req("POST", "/api/term", {"cmd": "id"})[0], 404)


class LeanRamTests(unittest.TestCase):
    """T1: RAM footprint -- lean profile, web idle limit, collector without heavy imports."""

    def _meminfo(self, kb):
        p = os.path.join(tmpdir(), "meminfo")
        with open(p, "w") as f:
            f.write("MemTotal:       %d kB\nMemFree: 1 kB\n" % kb)
        return p

    def test_profile_auto_by_ram(self):
        from umon import lean
        self.assertTrue(lean.is_lean({}, self._meminfo(985000)))
        self.assertFalse(lean.is_lean({}, self._meminfo(2000000)))
        self.assertFalse(lean.is_lean({}, os.path.join(tmpdir(), "missing")))        # unreadable RAM = normal
        self.assertTrue(lean.is_lean({"profile": "lean"}, self._meminfo(8000000)))
        self.assertFalse(lean.is_lean({"profile": "normal"}, self._meminfo(500000)))

    def test_web_idle_seconds(self):
        from umon import lean
        lo, hi = self._meminfo(900000), self._meminfo(4000000)
        self.assertEqual(lean.web_idle_seconds({}, lo), 15 * 60)
        self.assertEqual(lean.web_idle_seconds({}, hi), 60 * 60)
        self.assertEqual(lean.web_idle_seconds({"web": {"idle_minutes": 0}}, lo), 0)        # 0 = disabled
        self.assertEqual(lean.web_idle_seconds({"web": {"idle_minutes": 5}}, hi), 300)
        self.assertEqual(lean.web_idle_seconds({"web": {"idle_minutes": 99999}}, hi), 1440 * 60)
        self.assertEqual(lean.web_idle_seconds({"web": {"idle_minutes": "x"}}, hi), 60 * 60)

    def test_apply_lean_caps_log_buffers_only(self):
        from umon import lean
        cfg = {"profile": "lean", "logs": {"ring_lines": 200, "max_read_bytes": 262144}, "ledger": {"max_lines": 500}}
        self.assertTrue(lean.apply_lean(cfg))
        self.assertEqual((cfg["logs"]["ring_lines"], cfg["logs"]["max_read_bytes"]), (100, 131072))
        self.assertEqual(cfg["ledger"]["max_lines"], 500)                                    # evidence settings are unchanged
        cfg2 = {"profile": "normal", "logs": {"ring_lines": 200, "max_read_bytes": 262144}}
        self.assertFalse(lean.apply_lean(cfg2))
        self.assertEqual(cfg2["logs"]["ring_lines"], 200)

    def test_rss_reading(self):
        from umon import lean
        self.assertGreater(lean.rss_mb(), 1.0)
        self.assertIsNone(lean.rss_mb("99999999"))

    def test_collector_import_stays_light(self):
        code = ("import sys, umon.collector\n"
                "bad = [m for m in ('ssl', 'urllib.request', 'http.client', 'http.server', 'hashlib', 'shutil',\n"
                "                   'umon.cli', 'umon.status', 'umon.tgcmd', 'umon.web') if m in sys.modules]\n"
                "print(','.join(bad))")
        out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                             env=dict(os.environ, PYTHONPATH=os.path.join(ROOT, "app") + ":" + ROOT, UMON_HOME=tmpdir()), cwd=ROOT)
        self.assertEqual(out.stdout.strip(), "", out.stderr)

    def test_idle_watch_stops_only_when_idle_and_not_busy(self):
        from umon import web

        class Srv(object):
            stopped = False

            def shutdown(self):
                self.stopped = True

        busy = [True]
        srv = Srv()
        web._touch()
        t = threading.Thread(target=web._idle_watch, args=(srv, 0.2, lambda: busy[0]), daemon=True)
        t.start()
        time.sleep(0.7)
        self.assertFalse(srv.stopped)                    # admin active: no stop even when idle
        busy[0] = False
        t.join(3)
        self.assertTrue(srv.stopped)
        srv2 = Srv()
        web._touch()
        t2 = threading.Thread(target=web._idle_watch, args=(srv2, 1.5, lambda: False), daemon=True)
        t2.start()
        for _ in range(4):
            time.sleep(0.3)
            web._touch()                                 # the valid session stays active
        self.assertFalse(srv2.stopped)

    def test_ledger_id_unchanged_without_openssl(self):
        import hashlib
        from umon import ledger
        k = "sample|key"
        self.assertEqual(ledger._sha1(k.encode()).hexdigest(), hashlib.sha1(k.encode()).hexdigest())


class WebGuard(unittest.TestCase):
    SEC = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"

    def test_totp_rfc6238_and_replay(self):
        from umon import webguard as wg
        self.assertEqual(wg.totp(self.SEC, 59 // 30), "287082")
        d = tmpdir()
        self.assertTrue(wg.check_otp(d, ""))                       # off by default
        wg.save(d, {"totp": self.SEC})
        self.assertFalse(wg.check_otp(d, "", now=59))
        self.assertTrue(wg.check_otp(d, "287082", now=59))
        self.assertFalse(wg.check_otp(d, "287082", now=59))        # reused code

    def test_allowlist_corrupt_and_recovery(self):
        from umon import webguard as wg
        d = tmpdir()
        wg.save(d, {"allow": ["203.0.113.0/24"]})
        self.assertTrue(wg.ip_allowed(d, "203.0.113.9", {}, False))
        self.assertFalse(wg.ip_allowed(d, "198.51.100.1", {}, False))
        spoof = {"CF-Connecting-IP": "203.0.113.9", "X-Forwarded-For": "198.51.100.1"}
        self.assertFalse(wg.ip_allowed(d, "127.0.0.1", spoof, True))
        with open(os.path.join(d, wg.GUARD), "w") as f:
            f.write("{broken")
        self.assertFalse(wg.ip_allowed(d, "203.0.113.9", {}, False))
        self.assertFalse(wg.check_otp(d, "287082", now=59))
        self.assertEqual(wg.cli(["2fa", "off"], d, tty=True), 0)
        self.assertEqual(wg.load(d), {})

    def test_audit_redacts_and_fails_closed(self):
        from umon import webguard as wg
        d = tmpdir()
        for cmd in ("PGPASSWORD=s3cret1 psql", "curl -u a:s3cret2 x", "x --password 's3cret3'",
                    "git clone https://u:s3cret4@h/r", "mysql -u r -ps3cret5", "echo s3cret6 | sudo -S id"):
            self.assertTrue(wg.audit(d, "1.2.3.4", "term", cmd))
        with open(os.path.join(d, wg.AUDIT)) as f:
            self.assertNotIn("s3cret", f.read())
        self.assertFalse(wg.audit(os.path.join(d, wg.AUDIT), "1.2.3.4", "term", "id"))

    def test_http_login_requires_totp(self):
        import hashlib, itertools, urllib.request, urllib.error
        from pathlib import Path
        from unittest import mock
        from umon import web, webguard as wg
        d = Path(tmpdir())
        wg.save(d, {"totp": self.SEC})
        web.webaccount.create(d, "bob", "right-password")
        self.assertFalse(web.webaccount.verify(d, "bob", "wrong-password"))
        self.assertFalse(web.webaccount.verify(d, "other", "right-password"))
        with mock.patch.multiple(web, WEB_VAR_DIR=d, AUTH_FILE=d / "web_auth.json", LOCK_FILE=d / "l.json"), mock.patch("time.sleep"):
            srv = web.ThreadingHTTPServer(("127.0.0.1", 0), web.H)
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            self.addCleanup(srv.server_close)
            self.addCleanup(srv.shutdown)

            def login(otp):
                ch = web._make_pow_challenge("127.0.0.1", web._get_auth()["secret"])
                n = next(i for i in itertools.count() if hashlib.sha256(("%s:%d" % (ch, i)).encode()).hexdigest().startswith("000"))
                body = json.dumps({"user": "bob", "pass": "right-password", "otp": otp, "chal": ch, "nonce": n}).encode()
                req = urllib.request.Request("http://127.0.0.1:%d/api/login" % srv.server_port, body, {"X-Umon": "1"})
                try:
                    return urllib.request.urlopen(req, timeout=5).status
                except urllib.error.HTTPError as e:
                    return e.code

            self.assertEqual(login(""), 401)
            with mock.patch.object(wg, "check_otp", lambda *a: True):     # mutation: without the gate, it passes
                self.assertEqual(login(""), 200)
            self.assertEqual(login(wg.totp(self.SEC, int(time.time() // 30))), 200)

    def test_metrics_off_by_default_and_needs_token(self):
        import urllib.request, urllib.error
        from pathlib import Path
        from unittest import mock
        from umon import web, webguard as wg
        d = Path(tmpdir())
        with mock.patch.multiple(web, WEB_VAR_DIR=d, AUTH_FILE=d / "a.json", UMON_HOME=d):
            srv = web.ThreadingHTTPServer(("127.0.0.1", 0), web.H)
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            self.addCleanup(srv.server_close)
            self.addCleanup(srv.shutdown)

            def get(tok):
                req = urllib.request.Request("http://127.0.0.1:%d/metrics" % srv.server_port,
                                             headers={"Authorization": "Bearer " + tok})
                try:
                    return urllib.request.urlopen(req, timeout=5).status
                except urllib.error.HTTPError as e:
                    return e.code

            self.assertEqual(get("abc"), 404)
            out = io.StringIO()
            with contextlib.redirect_stdout(out), mock.patch.object(wg.os, "geteuid", lambda: 1000):   # the tests may run as root
                self.assertEqual(wg.cli(["metrics", "on"], d, tty=True), 0)
            tok = out.getvalue().splitlines()[1].strip()
            self.assertNotIn(tok, (d / wg.GUARD).read_text())
            self.assertEqual(get("abc"), 401)
            self.assertEqual(get(tok), 200)
            with mock.patch.object(wg, "metrics_token_ok", lambda *a: True):      # mutation: without the gate, it passes
                self.assertEqual(get("abc"), 200)

    def test_admin_watch_reports_short_session(self):
        from unittest import mock
        from umon import webguard as wg
        with mock.patch.dict(os.environ, {"UMON_ADMIN_DIR": tmpdir(), "UMON_WEB_DIR": tmpdir()}):
            w, out = wg.AdminWatch(), []
            w.poll(out.append)
            self.assertEqual(out, [])
            wg.adminlease.grant(["term"], 5, {"pid": os.getpid()})
            wg.adminlease.revoke()
            w.poll(out.append)
            w.poll(out.append)
            self.assertEqual(len(out), 2)


class DomainExpiry(unittest.TestCase):
    def test_warning_manual_date_cache_and_validation(self):
        from umon import cfg as cfgmod, checks
        soon = time.strftime("%Y-%m-%d", time.gmtime(time.time() + 10 * 86400))
        t = {"name": "d", "type": "domain", "domain": "example.com", "expires": soon}
        ck = dict(cfgmod.DEFAULTS["checks"], targets=[t], inode_paths=[])
        cfgmod._validate_checks(ck)
        r, st = checks.Runner(ck, 14), {}
        r._merge(st, r.round(False), time.time())
        w = [x for x in r.warnings(st) if x[1] == "CHECK_DOMAIN"]
        self.assertEqual((w[0][0], w[0][3]), ("warning", True))
        self.assertFalse([x for x in r.warnings(st) if x[1] == "CHECK_CERT"])
        real, calls = checks.rdap_expiry, []

        def fake(domain, timeout):
            calls.append(domain)
            if len(calls) > 1:
                raise OSError("down")
            return 2000000000

        checks.rdap_expiry = fake
        self.addCleanup(setattr, checks, "rdap_expiry", real)
        self.addCleanup(checks._RDAP.clear)
        auto = {"domain": "Cache.example"}
        for now in (0, 60, checks.RDAP_OK_S + 60):          # asked, cached, outage keeps the last date
            self.assertEqual(checks.domain_expiry(auto, 1, now), (2000000000, None))
        self.assertEqual(len(calls), 2)
        for bad in ({"domain": "no spaces.com"}, {"expires": "2027-13-01"}, {"cert_days": 5}):
            with self.assertRaises(cfgmod.ConfigError):
                cfgmod._validate_checks(dict(ck, targets=[dict(t, **bad)]))


class BackupCheck(unittest.TestCase):
    def test_stale_small_missing_unit_and_validation(self):
        from umon import cfg as cfgmod, checks
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder)
        t = {"name": "b", "type": "backup", "path": folder + "/db-*.gz", "max_age_hours": 2}
        self.assertIn("no backup", checks.backup_problem(t, 1))
        with open(folder + "/db-1.gz", "wb") as f:
            f.write(b"x" * 2048)
        self.assertIsNone(checks.backup_problem(t, 1))
        self.assertIsNone(checks.backup_problem(dict(t, path=folder), 1))
        self.assertIn("stale", checks.backup_problem(t, 1, time.time() + 3 * 3600))
        self.assertIn("too small", checks.backup_problem(dict(t, min_size_kb=4), 1))
        self.assertIn("cannot read", checks.backup_problem(dict(t, path=folder + "/no/x"), 1))
        real = checks.unit_failure
        checks.unit_failure = lambda unit, timeout: "unit failed"
        self.addCleanup(setattr, checks, "unit_failure", real)
        self.assertEqual(checks.backup_problem(dict(t, unit="b.service"), 1), "unit failed")
        ck = dict(cfgmod.DEFAULTS["checks"], targets=[t], inode_paths=[])
        cfgmod._validate_checks(ck)
        r = checks.Runner(ck, 14)
        self.assertEqual(r.warnings({})[0][1], "CHECK_BACKUP")
        for bad in ({"path": "relative"}, {"path": "/a*/x"}, {"unit": "-x"}, {"max_age_hours": 0}):
            with self.assertRaises(cfgmod.ConfigError):
                cfgmod._validate_checks(dict(ck, targets=[dict(t, **bad)]))


class MemoryLeak(unittest.TestCase):
    def run_series(self, value, pid=lambda i: 7):
        from umon import memleak
        st, step = {}, 600000                       # 6 h window = one sample per 10 minutes
        for i in range(37):
            memleak.update(st, i * step, pid(i), value(i), 6)
        return memleak.growth(st, 6, 50, 20)

    def test_only_a_rising_floor_of_one_process(self):
        self.assertIsNotNone(self.run_series(lambda i: 100 + 3 * i + (40 if i % 5 == 0 else 0)))
        self.assertIsNone(self.run_series(lambda i: 100 + (300 if i % 2 else 0)))      # spikes
        self.assertIsNone(self.run_series(lambda i: 100 if i < 5 else 300))            # one step, then flat
        self.assertIsNone(self.run_series(lambda i: 1000 + 3 * i))                     # under 20 percent
        self.assertIsNone(self.run_series(lambda i: 100 + 3 * i, pid=lambda i: i // 20))   # restarted


class InstallableApp(unittest.TestCase):
    def test_manifest_icons_and_head(self):
        from umon import pwa
        ct, body = pwa.asset("/app.webmanifest")
        for icon in json.loads(body.decode("utf-8"))["icons"]:
            png = pwa.asset(icon["src"])[1]
            self.assertEqual(png[:8], b"\x89PNG\r\n\x1a\n")
            self.assertEqual("%dx%d" % struct.unpack(">II", png[16:24]), icon["sizes"])
        self.assertIsNone(pwa.asset("/icon-../x"))


class Theme(unittest.TestCase):
    def test_colors_become_variables_with_light_values(self):
        from umon import theme
        page = theme.apply('<head></head><i style="color:#0AF"></i>&#10003; #fff:#fff <svg stroke="#080c11"></svg>')
        self.assertIn('style="color:var(--u-00aaff)"', page)
        self.assertIn('style="stroke:var(--u-080c11)"', page)
        self.assertIn("&#10003; #fff:#fff", page)

        def lum(c):
            return sum(int(c[i:i + 2], 16) for i in (1, 3, 5))

        self.assertGreater(lum(theme.light("080c11")), 600)        # dark page becomes light
        self.assertLess(lum(theme.light("d6deeb")), 200)           # light text becomes dark
        self.assertGreater(lum(theme.light("151d2a")), lum(theme.light("080c11")))


class AlertEngine(unittest.TestCase):
    T = time.mktime((2026, 12, 16, 12, 0, 0, 0, 0, -1))          # Wednesday noon, local time

    def cfg(self, **kw):
        c = {"enabled": True, "dedup_minutes": 30, "stable_minutes": 5, "repeat_hours": 6,
             "quiet": {"from": "", "to": ""}, "webhook_url": "", "summary": "off", "summary_at": "07:05"}
        c.update(kw)
        return c

    def test_storm_is_one_message_and_flap_one_recovery(self):
        from umon import alerts
        e, out, t = alerts.Engine(self.cfg(), {}), [], self.T
        for i in range(20):
            out += e.process([("k", "error", "alert", "down")], set(), t + i * 60)
            out += e.process([("k", "info", "clear", "recovered")], set(), t + i * 60 + 30)
        self.assertEqual([o[2] for o in out], ["down"])
        self.assertEqual([o[2] for o in e.process([], set(), t + 3600)], ["recovered"])
        self.assertEqual(len(e.process([("k", "error", "alert", "down")], set(), t + 3601)), 1)

    def test_quiet_holds_noncritical_only(self):
        from umon import alerts
        e = alerts.Engine(self.cfg(quiet={"from": "22:00", "to": "13:00"}), {})   # across midnight
        out = e.process([("a", "warning", "alert", "A"), ("b", "critical", "alert", "B")], set(), self.T)
        self.assertEqual([o[2] for o in out], ["B"])
        later = e.process([], set(), self.T + 3700)
        self.assertEqual(len(later), 1)
        self.assertIn("- A", later[0][2])

    def test_weekly_summary_only_monday(self):
        from umon import alerts
        e = alerts.Engine(self.cfg(summary="weekly"), {})
        self.assertEqual(e.process([], set(), self.T), [])
        self.assertIn("Weekly", e.process([], set(), self.T + 5 * 86400)[0][2])

    def test_notifier_and_webhook(self):
        from http.server import BaseHTTPRequestHandler, HTTPServer
        from umon import cfg as cfgmod, notify
        got = []

        class Recv(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                got.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
                self.send_response(204)
                self.end_headers()

        srv = HTTPServer(("127.0.0.1", 0), Recv)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)

        class St:
            d, dirty = {}, False

        conf = {"telegram": {"enabled": False, "min_severity": "error", "notify_recovery": True, "notify_warnings": True,
                             "max_per_cycle": 5, "advice": False}, "processes": [], "node_name": "n1",
                "alerts": self.cfg(webhook_url="http://127.0.0.1:%d/h" % srv.server_port)}
        n = notify.Notifier(conf, St())
        n.process({}, int(self.T * 1000))
        for i in range(8):
            n.process({"crashes": [{"id": str(i), "process": "app", "kind": "crash", "severity": "error", "recovered": True}]},
                      int((self.T + i) * 1000))
        n.hook.drain()
        self.assertEqual([g["key"] for g in got], ["hello", "c:app:crash"])
        self.assertIsNone(notify.Notifier(dict(conf, alerts=self.cfg(enabled=False)), St()).hook)
        self.assertFalse(cfgmod.DEFAULTS["alerts"]["enabled"])
        base = cfgmod.deep_merge(cfgmod.DEFAULTS, {})
        cfgmod.validate(base)
        base["alerts"] = self.cfg(webhook_url="http://example.com/h")
        with self.assertRaises(Exception):
            cfgmod.validate(base)

    def test_discord_and_ntfy(self):
        from umon import alerts, notify
        item = {"node": "n\u00e9", "severity": "critical", "key": "k", "text": "@everyone " + "\u00e9" * 5000, "ts": 0}
        body = json.loads(alerts.Discord("https://x/y")._encode(item)[0].decode("utf-8"))
        self.assertEqual((len(body["content"]), body["allowed_mentions"]), (2000, {"parse": []}))
        data, head = alerts.Ntfy("https://x/y")._encode(item)
        self.assertLessEqual(len(data), 4000)
        self.assertEqual((head["Title"], head["Priority"]), ("umon n?", "5"))
        conf = {"telegram": {"enabled": False, "min_severity": "error"}, "processes": [],
                "alerts": self.cfg(discord_url="https://x/d", ntfy_url="https://x/n")}

        class St:
            d, dirty = {}, False

        n = notify.Notifier(conf, St())
        self.assertEqual(len(n.hook.all), 2)
        got = []
        for h in n.hook.chat:
            h.put = lambda *a: got.append(a[2])
        n.direct.put("guard")
        self.assertEqual(got, ["guard", "guard"])
        self.assertIsNone(notify.Notifier(dict(conf, alerts=self.cfg()), St()).direct)

    def test_webhook_url_rules(self):
        from umon import alerts
        self.assertTrue(alerts.url_ok("https://example.com/h"))
        for u in ("http://example.com/h", "file:///etc/passwd", "ftp://x/y", "https://"):
            self.assertFalse(alerts.url_ok(u))


class Evidence(unittest.TestCase):
    def make(self, n=4):
        root = tmpdir()
        data, sec = os.path.join(root, "data"), os.path.join(root, "secret")
        os.mkdir(data)
        for i in range(n):
            payload = {"frozen_epoch": 1000 + i, "note": "event %d password=s3cret0" % i}
            link, commit = chainmod.seal(sec, data, payload)
            with open(os.path.join(data, "blackbox-%d.json" % (1000 + i)), "w") as f:
                json.dump(dict(payload, chain=link), f)
            commit()
        return root, data, sec

    def test_scheduled_check_detects_tampering(self):
        import shutil
        from umon import evidence

        def edit(d):
            p = os.path.join(d, "blackbox-1001.json")
            with open(p) as f:
                s = f.read()
            with open(p, "w") as f:
                f.write(s.replace("event", "edited"))

        for tamper in (edit, lambda d: os.unlink(os.path.join(d, "blackbox-1003.json")),
                       lambda d: shutil.copy(os.path.join(d, "blackbox-1001.json"), os.path.join(d, "blackbox-1009.json"))):
            _r, data, sec = self.make()
            state = {}
            self.assertEqual(evidence.scheduled(state, 1, data, sec, 0)[0], "OK")
            tamper(data)
            self.assertEqual(evidence.scheduled(state, 1, data, sec, 60000)[0], "OK")      # not due yet
            self.assertEqual(evidence.scheduled(state, 1, data, sec, 3600000)[0], "FAIL")

    def test_bundle_verifies_elsewhere(self):
        from umon import evidence
        root, data, sec = self.make()
        out = os.path.join(root, "paket.json")
        evidence.export(data, sec, os.path.join(data, "ledger.jsonl"), out)
        key = evidence.export_key(sec)
        keyfile = os.path.join(tmpdir(), "k")
        with open(keyfile, "w") as f:
            f.write(key)
        r = subprocess.run([sys.executable, "-m", "umon.evidence", "check", out, keyfile], env={"PYTHONPATH": os.path.join(ROOT, "app")},
                           cwd=tmpdir(), stdout=subprocess.PIPE, timeout=30)
        self.assertEqual(r.returncode, 0, r.stdout)
        with open(out) as f:
            s = f.read()
        self.assertNotIn("s3cret0", s)
        self.assertEqual(os.stat(out).st_mode & 0o777, 0o600)
        self.assertFalse(evidence.check(out, "00" * 32)[0])
        with open(out, "w") as f:
            f.write(s.replace("event 2", "event 9"))
        self.assertFalse(evidence.check(out, key)[0])
        with self.assertRaises(OSError):
            evidence.export(data, sec, "", out)                    # does not overwrite the file


class SecurityWatch(unittest.TestCase):
    def setUp(self):
        from umon import cfg as cfgmod, secwatch
        self.sw, d = secwatch, tmpdir()
        self.log, self.key = os.path.join(d, "auth.log"), os.path.join(d, "keys")
        open(self.log, "w").close()
        with open(self.key, "w") as f:
            f.write("a")
        self.cfg = cfgmod.deep_merge(cfgmod.DEFAULTS, {"paths": {"ledger": os.path.join(d, "ledger.jsonl")},
                                     "security": {"enabled": True, "auth_log": self.log, "fail_threshold": 3,
                                                  "watch_files": [self.key]}})
        self.state, self.flags = {}, [True, True]

    def watcher(self):
        w = self.sw.Watcher(self.cfg, self.state)
        w.ufw, w.f2b = (lambda: self.flags[0]), (lambda: self.flags[1])
        return w

    def add(self, *msgs):
        with open(self.log, "a") as f:
            for m in msgs:
                f.write("%s host sshd[9]: %s\n" % (time.strftime("%b %d %H:%M:%S"), m))

    def codes(self, w):
        return [k.split(":")[1] for k, _, _ in w.poll(time.time())]

    def test_ssh_files_services(self):
        w = self.watcher()
        self.assertEqual(self.codes(w), [])
        self.add(*["Failed password for root from 6.6.6.6 port 1 ssh2"] * 3)
        self.assertEqual(self.codes(w), ["SSH_BRUTE"])
        self.add("Accepted password for root from 6.6.6.6 port 2 ssh2")
        self.assertEqual(self.codes(w), ["SSH_LOGIN_AFTER_FAILS"])
        self.add("Accepted publickey for amy from 10.0.0.1 port 3 ssh2")
        self.assertEqual(self.codes(w), ["SSH_NEW_LOGIN"])
        self.add("Accepted publickey for amy from 10.0.0.1 port 4 ssh2")
        with open(self.key, "w") as f:
            f.write("b")
        self.flags[:] = [False, False]
        self.assertEqual(self.codes(w), ["FILE_CHANGED", "UFW_OFF", "FAIL2BAN_OFF"])
        self.assertEqual(self.codes(w), [])
        self.add("Accepted password for eve from 7.7.7.7 port 5 ssh2")     # while the daemon is down
        self.assertEqual(self.codes(self.watcher()), ["SSH_NEW_LOGIN"])
        lines = self.sw.history_lines(self.sw.events_path(self.cfg), limit=20)
        self.assertEqual(len(lines), 8)

    def test_forged_username_is_not_a_login(self):
        w = self.watcher()
        w.poll(time.time())
        self.add("Invalid user Jan  1 00:00:00 h sshd[1]: Accepted password for root from 1.1.1.1 port 1 from 6.6.6.6 port 9")
        self.assertEqual(self.codes(w), [])
        self.assertEqual([f[1] for f in self.state["fails"]], ["6.6.6.6"])

    def test_events_reach_notifier_and_off_by_default(self):
        from umon import cfg as cfgmod, notify
        self.assertFalse(cfgmod.DEFAULTS["security"]["enabled"])
        sent = []

        class Sender(object):
            def put(self, m):
                sent.append(m)
        c = cfgmod.deep_merge(cfgmod.DEFAULTS, {"telegram": {"enabled": True}})
        n = notify.Notifier(c, statemod.State(os.path.join(tmpdir(), "s.json")), Sender())
        n.process({}, 1000, [("sec:X:1", "warning", "security-message")])
        self.assertIn("security-message", sent)


class Containers(unittest.TestCase):
    ID = "a" * 64

    def setUp(self):
        from umon import cfg as cfgmod, containers
        self.m, d = containers, tmpdir()
        self.root, self.dock = os.path.join(d, "cg"), os.path.join(d, "docker")
        self.scope = os.path.join(self.root, "system.slice", "docker-%s.scope" % self.ID)
        os.makedirs(os.path.join(self.dock, self.ID))
        os.makedirs(self.root)
        open(os.path.join(self.root, "cgroup.controllers"), "w").close()
        self.cfg = cfgmod.deep_merge(cfgmod.DEFAULTS, {"paths": {"ledger": os.path.join(d, "ledger.jsonl")}})
        self.w = containers.Watcher(self.cfg, {}, self.root, self.dock)

    def put(self, running=True, oom=False, code=0, fin="0001-01-01T00:00:00Z", kills=0):
        with open(os.path.join(self.dock, self.ID, "config.v2.json"), "w") as f:
            json.dump({"Name": "/web", "State": {"Running": running, "OOMKilled": oom, "ExitCode": code,
                                                 "FinishedAt": fin}}, f)
        if running:
            if not os.path.isdir(self.scope):
                os.makedirs(self.scope)
            for n, v in (("memory.events", "oom_kill %d\n" % kills), ("memory.current", "1048576"), ("memory.max", "max")):
                with open(os.path.join(self.scope, n), "w") as f:
                    f.write(v)
        elif os.path.isdir(self.scope):
            for n in os.listdir(self.scope):
                os.unlink(os.path.join(self.scope, n))
            os.rmdir(self.scope)

    def step(self, t, klog=()):
        sent = [k.split(":")[1] for k, _, _ in self.w.poll(t, {}, klog)]
        return sent, [e["code"] for e in self.m.secwatch.read_events(self.w.path)]

    def test_oom_differs_from_manual_stop(self):
        self.put()
        self.assertEqual(self.step(1000), ([], []))
        self.put(False, False, 137, "2026-01-01T00:00:01Z")                  # docker kill / stop
        self.assertEqual(self.step(1030), ([], ["CONTAINER_STOPPED"]))
        self.assertEqual(self.step(1060)[0], [])
        self.put()
        self.step(1090)
        self.put(False, True, 137, "2026-01-01T00:02:00Z")
        self.assertEqual(self.step(1120)[0], ["CONTAINER_OOM"])
        self.assertEqual(self.step(1150)[0], [])

    def test_oom_while_alive_and_kernel_log(self):
        self.put()
        self.step(1000)
        self.put(kills=1)
        self.assertEqual(self.step(1030)[0], ["CONTAINER_OOM"])
        line = "x host kernel: oom-kill:constraint=CONSTRAINT_MEMCG,task_memcg=/system.slice/docker-%s.scope,task=x" % self.ID
        self.put()                                                           # quick restart: counters at zero again
        self.assertEqual(self.step(1400, [(1399000, line)])[0], ["CONTAINER_OOM"])
        self.assertEqual(self.step(1600, [(1399000, line)])[0], [])

    def test_old_oom_is_baseline_and_top(self):
        self.put(False, True, 137, "2026-01-01T00:00:01Z")
        self.assertEqual(self.step(1000), ([], []))
        self.assertEqual(self.step(1030), ([], []))
        self.put()
        rows = self.m.top(self.root, self.dock, wait=0)
        self.assertEqual((rows[0]["name"], rows[0]["mem"]), ("web", 1048576))
        self.assertIn("web", self.m.render(rows, {"docker": True, "containerd": True, "socket": True}))


class Packaging(unittest.TestCase):
    def test_root_scripts_are_wrappers(self):
        for n in ("install.sh", "uninstall.sh"):
            with open(os.path.join(ROOT, n)) as f:
                self.assertIn("deploy/%s" % n, f.read().splitlines()[-1])

    @unittest.skipUnless(os.path.exists("/usr/bin/dpkg-deb"), "needs dpkg-deb")
    def test_deb_contents_and_checksum(self):
        out = tmpdir()
        deb = subprocess.check_output(["bash", os.path.join(ROOT, "packaging", "build-deb.sh"), out]).decode().strip()
        listing = subprocess.check_output(["dpkg-deb", "-c", deb]).decode()
        for p in ("./opt/umon/app/umon/collector.py", "./opt/umon/deploy/install.sh", "./usr/share/man/man1/umon.1.gz"):
            self.assertIn(p, listing)
        for p in ("__pycache__", "config/config.json", "/tests/"):
            self.assertNotIn(p, listing)
        subprocess.check_call(["sha256sum", "-c", "--quiet", os.path.basename(deb) + ".sha256"], cwd=out)


class Upgrade(unittest.TestCase):
    def pkg(self, version, extra=None):
        import hashlib, zipfile
        d = tmpdir()
        path = os.path.join(d, "u.zip")
        with zipfile.ZipFile(path, "w") as z:
            z.writestr("umon/app/umon/__init__.py", 'VERSION = "%s"\n' % version)
            z.writestr("umon/deploy/install.sh", "exit 0\n")
            if extra:
                z.writestr(extra, "x")
        with open(path, "rb") as f:
            return path, hashlib.sha256(f.read()).hexdigest()

    def go(self, path, *opts, **kw):
        from umon import upgrade as up
        ran = []

        def run(cmd, **_):
            ran.append(cmd)
            return kw.get("rc", 0)
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                up.upgrade([path, "--yes"] + list(opts), run=run, is_deb=lambda: False, home=tmpdir(), current="2.0.0")
        except up.Refused as e:
            return str(e), ran
        return "", ran

    def test_checksum_is_mandatory_and_must_match(self):
        path, digest = self.pkg("2.0.1")
        self.assertIn("no checksum", self.go(path)[0])
        err, ran = self.go(path, "--sha256", "0" * 64)
        self.assertIn("does NOT match", err)
        self.assertEqual(ran, [])
        with open(path + ".sha256", "w") as f:
            f.write("%s  u.zip\n" % digest)
        err, ran = self.go(path)
        self.assertEqual(err, "")
        self.assertTrue(any(c[0] == "bash" and c[1].endswith("deploy/install.sh") for c in ran))

    def test_downgrade_traversal_and_failed_install_refused(self):
        path, digest = self.pkg("1.9.9")
        self.assertIn("older than", self.go(path, "--sha256", digest)[0])
        self.assertEqual(self.go(path, "--sha256", digest, "--allow-downgrade")[0], "")
        path, digest = self.pkg("2.0.1", extra="../jahat")
        err, ran = self.go(path, "--sha256", digest)
        self.assertIn("dangerous", err)
        self.assertEqual(ran, [])
        path, digest = self.pkg("2.0.1")
        self.assertIn("failed", self.go(path, "--sha256", digest, rc=1)[0])


class Trends(unittest.TestCase):
    def test_fixed_size_rollup_and_ranges(self):
        from umon import trends
        p, now = os.path.join(tmpdir(), trends.NAME), 1800000000
        for h in range(40 * 24):                                  # 40 days: the ring wraps, the size stays fixed
            t = now - (40 * 24 - 1 - h) * 3600
            trends.record(p, [10.0, 10.0, 50.0, 50.0, 70.0, 1.0, trends.NAN, 0.0], t)
            trends.record(p, [30.0, 30.0, 50.0, 50.0, 70.0, 1.0, 100.0, 0.0], t + 1)
        self.assertEqual(os.path.getsize(p), trends.SIZE)
        self.assertLess(trends.SIZE, 5 * 1024 * 1024)
        week = trends.read(p, "7d", now + 2)
        self.assertEqual(len(week), 7 * 24)
        self.assertEqual(week[-1][1:], [20.0, 30.0, 50.0, 50.0, 70.0, 1.0, 100.0, 0.0])
        self.assertEqual(len(trends.read(p, "30d", now + 2)), 720)
        self.assertEqual(len(trends.read(p, "24h", now + 2)), 24)

    def test_symlink_not_followed_and_sampler(self):
        from umon import trends
        d = tmpdir()
        victim, p = os.path.join(d, "korban"), os.path.join(d, trends.NAME)
        with open(victim, "w") as f:
            f.write("asli")
        os.symlink(victim, p)
        s = trends.Sampler()
        s.sample("/", now=1)
        v = s.sample("/", now=2)
        trends.record(p, v, 2)
        with open(victim) as f:
            self.assertEqual(f.read(), "asli")
        self.assertFalse(os.path.islink(p))
        self.assertTrue(0 <= v[2] <= 100 and 0 <= v[4] <= 100)

    def test_web_requires_login(self):
        import urllib.request, urllib.error
        from pathlib import Path
        from unittest import mock
        from umon import web
        d = Path(tmpdir())
        with mock.patch.multiple(web, WEB_VAR_DIR=d, AUTH_FILE=d / "a.json", LOCK_FILE=d / "l.json"):
            srv = web.ThreadingHTTPServer(("127.0.0.1", 0), web.H)
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            self.addCleanup(srv.server_close)
            self.addCleanup(srv.shutdown)
            url = "http://127.0.0.1:%d" % srv.server_port
            with self.assertRaises(urllib.error.HTTPError) as e:
                urllib.request.urlopen(url + "/api/trend", timeout=5)
            self.assertEqual(e.exception.code, 401)
            self.assertNotIn(b"Network in", urllib.request.urlopen(url + "/trend", timeout=5).read())
            auth = web._get_auth()
            req = urllib.request.Request(url + "/api/trend?r=7d", headers={"Cookie": "umon_sid=" + web._sign_session(auth["user"], auth["secret"])})
            self.assertTrue(json.loads(urllib.request.urlopen(req, timeout=5).read())["ok"])



class HistoryLedger(unittest.TestCase):
    """T14: `umon history` includes ledger events (why a service stopped), filtered by time window and keyword."""

    def test_ledger_in_history(self):
        from umon import cli_history as ch
        d = tmpdir()
        lp = os.path.join(d, "ledger.jsonl")
        now = int(time.time() * 1000)
        rows = [{"id": "a", "process": "app", "occurredAt": now - 60000, "kind": "oom_killed",
                 "message": "app killed by SIGKILL; OOM"},
                {"id": "b", "process": "web", "occurredAt": now - 3 * 24 * 3600 * 1000, "kind": "segfault",
                 "message": "web exited: SIGSEGV"}]
        with open(lp, "w") as f:
            for r in rows:
                f.write(json.dumps(r) + "\n")
        orig = ch.load_cfg
        ch.load_cfg = lambda: {"paths": {"ledger": lp}}
        try:
            ev = ch._ledger_events(6)
            self.assertEqual([e["type"] for e in ev], ["OOM_KILLED"])      # the one from 3 days ago is outside the window
            self.assertEqual(ev[0]["comm"], "app")
            self.assertEqual(ch._ledger_events(6, "oom")[0]["comm"], "app")
            self.assertEqual(ch._ledger_events(6, "web"), [])
        finally:
            ch.load_cfg = orig


class WhyCommand(unittest.TestCase):
    """T17: `umon why <service>` = cause (ledger) + top processes before the event (blackbox dump), nothing invented."""

    def _setup(self, with_dump=True, kind="oom_killed"):
        d = tmpdir()
        now = time.time()
        t_ms = int((now - 120) * 1000)
        with open(os.path.join(d, "ledger.jsonl"), "w") as f:
            f.write(json.dumps({"id": "a", "process": "app", "occurredAt": t_ms, "kind": kind, "severity": "critical",
                                "message": "app killed by OOM", "rootCauseHint": "RAM exhausted", "signal": 9,
                                "recovered": True, "downtimeSeconds": 12}) + "\n")
        if with_dump:
            frames = [{"ts": now - 120 - 40 + i * 10, "load1": 1.0 + i, "mem_pct": 70.0 + i * 5, "psi": {"memory": 5.0 * i},
                       "top": [{"pid": 7, "comm": "mysqld", "rss_mb": 300.0}, {"pid": 9, "comm": "app", "rss_mb": 50.0 + i * 40}],
                       "anomaly": i == 3} for i in range(4)]
            with open(os.path.join(d, "blackbox-%d.json" % int(now - 100)), "w") as f:
                json.dump({"schema": 2, "frames": frames}, f)
        return d

    def _build(self, d, name="app", nth=1):
        from umon import cli_why
        return cli_why.build({"paths": {"ledger": os.path.join(d, "ledger.jsonl"), "base": d}}, name, nth)

    def test_cause_and_evidence(self):
        from umon import cli_why
        res = self._build(self._setup())
        self.assertEqual(res["event"]["kind"], "oom_killed")
        e = res["blackbox"]["evidence"]
        self.assertEqual(e["frames"], 4)
        self.assertEqual(e["top_last"][0]["comm"], "mysqld")
        self.assertEqual(e["own_rss"], {"first_mb": 50.0, "last_mb": 170.0, "samples": 4})
        self.assertTrue(e["anomaly"])
        out = cli_why.render(res)
        self.assertIn("OOM_KILLED", out)
        self.assertIn("(up)", out)
        self.assertIn("mysqld", out)

    def test_no_invention_without_evidence(self):
        from umon import cli_why
        res = self._build(self._setup(with_dump=False, kind="unknown"))
        self.assertEqual(res["blackbox"]["evidence"], {})
        out = cli_why.render(res)
        self.assertIn("Cause not recorded", out)
        self.assertIn("no frames", out)
        self.assertNotIn("Top processes", out)

    def test_unknown_service_and_window(self):
        from umon import cli_why
        d = self._setup()
        self.assertEqual(self._build(d, "web")["error"], "none")
        self.assertEqual(self._build(d, "AP")["total"], 1)                       # partial match, case-insensitive
        far = [{"name": "blackbox-1.json", "doc": {"frames": [{"ts": 1.0, "top": []}]}}]
        self.assertEqual(cli_why.frames_before(far, time.time()), ([], []))      # frames outside the window are ignored


class InstallBytecode(unittest.TestCase):
    """T15: install.sh builds .pyc (checked-hash) so the daemon does not compile sources at every start."""

    def test_install_compiles_pyc(self):
        import glob
        src = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        d = tmpdir()
        stub, home, dst = (os.path.join(d, n) for n in ("stub", "home", "umon"))
        os.makedirs(stub)
        os.makedirs(home)
        # simulation: user-local mode into a temporary folder, no daemon, crontab, or real systemd
        for name, body in (("id", '[ "$1" = -u ] && echo 1000 || echo tester'),
                           ("getent", 'echo "tester:x:1000:1000::%s:/bin/sh"' % home),
                           ("nohup", "exit 0"), ("crontab", "exit 0"), ("systemctl", "exit 1"), ("pkill", "exit 0")):
            p = os.path.join(stub, name)
            with open(p, "w") as f:
                f.write("#!/bin/sh\n%s\n" % body)
            os.chmod(p, 0o755)
        env = dict(os.environ, PATH=stub + os.pathsep + os.environ["PATH"], HOME=home, UMON_HOME=dst,
                   PYTHONDONTWRITEBYTECODE="1")
        env.pop("SUDO_USER", None)
        r = subprocess.run(["bash", os.path.join(src, "deploy", "install.sh")], env=env,
                           capture_output=True, text=True, timeout=120)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        pyc = glob.glob(os.path.join(dst, "app", "umon", "__pycache__", "collector.*.pyc"))
        self.assertEqual(len(pyc), 1)
        with open(pyc[0], "rb") as f:
            self.assertEqual(int.from_bytes(f.read(8)[4:], "little"), 3)     # hash bit + source check


class MuteWindow(unittest.TestCase):
    T = 1800000000

    def setUp(self):
        from umon import mute
        self.m, self.base = mute, tmpdir()
        self.p = os.path.join(self.base, "mute.json")

    def test_duration_parse(self):
        for s_, want in (("30", 30), ("30m", 30), ("2h", 120), ("1h30", 90), ("1h30m", 90), ("24h", 1440)):
            self.assertEqual(self.m.parse_duration(s_), want, s_)
        for s_ in ("", "0", "25h", "1441", "h", "-5", "abc", "1.5h", "off"):
            self.assertIsNone(self.m.parse_duration(s_), s_)

    def test_read_fails_closed(self):
        from unittest import mock
        m, T = self.m, self.T
        self.assertIsNone(m.read(self.p, T))                                   # no file = no pause
        m.start(self.p, 30, "apt upgrade password=s3cret", False, T, "amy")
        r = m.read(self.p, T + 60)
        self.assertEqual(r["until"], T + 1800)
        self.assertNotIn("s3cret", r["reason"])
        self.assertIsNone(m.read(self.p, T + 1800))                            # expired
        for bad in ("{broken", "[]", json.dumps({"since": T, "until": T + 99, "critical": "yes"}),
                    json.dumps({"since": T, "until": True, "critical": False}),
                    json.dumps({"since": T, "until": T + 90000, "critical": False}),     # longer than the limit
                    json.dumps({"since": T + 5000, "until": T + 5900, "critical": False})):   # from the future
            with open(self.p, "w") as f:
                f.write(bad)
            self.assertIsNone(m.read(self.p, T + 10), bad)
        with mock.patch.object(m, "MAX_MIN", 10 ** 9):                          # mutation: without the limit, a fake pause passes
            with open(self.p, "w") as f:
                f.write(json.dumps({"since": T, "until": T + 90000, "critical": False}))
            self.assertIsNotNone(m.read(self.p, T + 10))

    def test_apply_hold_notice_and_summary(self):
        m, T, st = self.m, self.T, {}
        items = [("a", "warning", "A\nbaris2"), ("b", "critical", "B")]
        self.assertIs(m.apply(st, self.p, items, T), items)                    # no pause: unchanged
        m.start(self.p, 30, "upgrade", False, T, "amy")
        out = m.apply(st, self.p, items, T + 1)
        self.assertEqual([o[0] for o in out], ["mute-start"])                  # everything held, the start notice passes
        self.assertIn("upgrade", out[0][2])
        self.assertEqual(m.apply(st, self.p, [("c", "error", "C")], T + 31), [])
        self.assertEqual(st["n"], 3)
        end = m.apply(st, self.p, [("d", "info", "D")], T + 1801)
        self.assertEqual([o[0] for o in end], ["mute-end", "d"])
        self.assertIn("Held 3", end[0][2])
        self.assertEqual(end[0][1], "critical")
        self.assertIn("- A", end[0][2])
        self.assertNotIn("baris2", end[0][2])
        self.assertEqual(st, {})
        self.assertIs(m.apply(st, self.p, items, T + 1900), items)

    def test_critical_passthrough_and_extend_keeps_held(self):
        m, T, st = self.m, self.T, {}
        m.start(self.p, 30, "", True, T)
        out = m.apply(st, self.p, [("a", "warning", "A"), ("b", "critical", "B")], T + 1)
        self.assertEqual([o[0] for o in out], ["mute-start", "b"])
        m.start(self.p, 60, "", True, T + 100)
        out = m.apply(st, self.p, [("c", "error", "C")], T + 101)
        self.assertEqual([o[0] for o in out], ["mute-start"])
        self.assertIn("updated", out[0][2])
        self.assertEqual(st["n"], 2)
        self.assertFalse(m.stop(self.p) is False)
        end = m.apply(st, self.p, [], T + 102)                                 # an early off is summarized too
        self.assertIn("Held 2", end[0][2])

    def test_held_capped(self):
        m, T, st = self.m, self.T, {}
        m.start(self.p, 30, "", False, T)
        for i in range(70):
            m.apply(st, self.p, [("k%d" % i, "warning", "W%d" % i)], T + 1)
        self.assertEqual(len(st["held"]), 50)
        end = m.apply(st, self.p, [], T + 1801)
        self.assertIn("Held 70", end[0][2])
        self.assertIn("+55 more", end[0][2])

    def test_notifier_holds_without_engine(self):
        from umon import cfg as cfgmod, notify
        sent = []

        class Sender(object):
            def put(self, m):
                sent.append(m)
        c = cfgmod.deep_merge(cfgmod.DEFAULTS, {"telegram": {"enabled": True}, "paths": {"base": self.base}})
        n = notify.Notifier(c, statemod.State(os.path.join(self.base, "s.json")), Sender())
        now = time.time()
        n.process({}, int(now * 1000))
        self.m.start(self.p, 30, "test", False, int(now))
        n.process({}, int(now * 1000) + 1000, [("sec:X:1", "warning", "secret-message-1")])
        self.assertTrue(any("Maintenance pause active" in x for x in sent))
        self.assertFalse(any("secret-message-1" in x for x in sent))
        self.assertEqual(n.d["mute"]["n"], 1)
        self.m.stop(self.p)
        n.process({}, int(now * 1000) + 2000)
        self.assertTrue(any("over" in x and "secret-message-1" in x for x in sent))

    def test_cli_roundtrip_and_validation(self):
        env = dict(os.environ, UMON_HOME=self.base, PYTHONPATH=os.path.join(ROOT, "app") + os.pathsep + ROOT,
                   UMON_AUTOSUDO="1")

        def run(*a):
            return subprocess.run([sys.executable, "-m", "umon.cli", "mute"] + list(a), env=env, cwd=self.base,
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True, timeout=60)
        r = run()
        self.assertIn("not active", r.stdout)
        self.assertEqual(run("banyak").returncode, 2)
        self.assertEqual(run("25h").returncode, 2)
        r = run("45m", "--critical", "replace", "disk")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertTrue(os.path.exists(os.path.join(self.base, "data", "mute.json")))
        r = run("status")
        self.assertIn("ACTIVE", r.stdout)
        self.assertIn("replace disk", r.stdout)
        self.assertIn("still gets through", r.stdout)
        self.assertEqual(run("off").returncode, 0)
        self.assertIn("not active", run("status").stdout)

    def test_needs_root_only_for_changes(self):
        from umon import cli_web
        self.assertFalse(cli_web._needs_root(["mute"]))
        self.assertFalse(cli_web._needs_root(["mute", "status"]))
        self.assertTrue(cli_web._needs_root(["mute", "30m"]))
        self.assertTrue(cli_web._needs_root(["mute", "off"]))


if __name__ == "__main__":
    unittest.main(verbosity=2)
