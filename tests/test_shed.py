"""Shed tests (no root, real services untouched): python3 tests/test_shed.py"""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "app"))
from umon import cfg as cfgmod  # noqa: E402
from umon import shed  # noqa: E402

CRIT = dict(mem_some10=60.0, mem_full10=14.0, avail_mb=45.0)
MID = dict(mem_some10=15.0, mem_full10=0.5, avail_mb=130.0)       # between crit and calm: hysteresis zone
CALM = dict(mem_some10=2.0, mem_full10=0.0, avail_mb=320.0)


def R(t, **kw):
    return shed.Reading(float(t), **kw)


class FakeT1(object):
    def __init__(self, running, env):
        self.running, self.calls, self.times, self.env = running, [], [], env

    def stop(self, t):
        self.calls.append(("stop", t.name))
        self.times.append(self.env.now)
        self.running[t.name][0] = False
        return True, "ok"

    def start(self, t):
        self.calls.append(("start", t.name))
        self.running[t.name][0] = True
        return True, "ok"


class FakeT2(object):
    def __init__(self, ladder, log):
        self.ladder, self.levels, self.log = ladder, [], log

    def apply(self, level, why=""):
        self.levels.append(level)
        self.log.append(("t2", level))


class Env(object):
    def __init__(self, services=None, mode="act", cfg=None, overrides=None, procs=None):
        services = services or [("app", "low", 120, "auto"), ("ircd", "medium", 80, "auto"),
                                ("proxy", "high", 60, "manual"), ("sshd", "never", 9, "auto")]
        self.running = dict((n, [True, float(m)]) for n, _c, m, _r in services)
        raw = {"mode": mode, "tier1": {"services": [{"name": n, "class": c, "recover": rc, "unit": n + ".service"}
                                                      for n, c, _m, rc in services]}}
        raw.update(cfg or {})
        self.cfg = shed.load_cfg(raw)
        self.plan = shed.build_plan(self.cfg, procs or [], overrides)
        self.order = []
        self.now = 0
        self.t1 = FakeT1(self.running, self)
        self.t2 = FakeT2(self.cfg["tier2"]["ladder"], self.order)
        self.tmp = tempfile.mkdtemp()
        self.ring = shed.ShedRing(self.tmp, 64)
        self.gasps = []
        self.sink = shed.Sink(self.ring, gasp=lambda txt: (self.gasps.append(txt), self.order.append(("gasp", len(self.t2.levels)))))
        self.eng = shed.Engine(self.cfg, self.plan, self.t1, self.t2, self.sink,
                               probe=lambda t: shed.Probe(self.running[t.name][0], self.running[t.name][1]))

    def run(self, t0, t1, kw):
        for t in range(t0, t1):
            self.now = t
            self.eng.step(R(t, **(kw(t) if callable(kw) else kw)), float(t))

    def kinds(self):
        return [f["kind"] for f in self.ring.frames()]


class TestShed(unittest.TestCase):
    def test_full_escalation_order_and_pacing(self):
        e = Env()
        e.run(0, 200, CRIT)
        stops = [n for _k, n in e.t1.calls if _k == "stop"]
        self.assertEqual(stops, ["app", "ircd", "proxy"])                 # low -> medium -> high; sshd is immune
        self.assertEqual(e.t2.levels, [1, 2, 3, 4])                       # then the internal ladder
        self.assertEqual(e.eng.state, "CORE_ONLY")
        t_shed = e.t1.times
        self.assertEqual(len(t_shed), 3)
        self.assertTrue(all(b - a >= 10 for a, b in zip(t_shed, t_shed[1:])))   # 1 target per settle window, not all at once
        self.assertEqual(len(e.gasps), 1)
        self.assertLess(e.order.index(("gasp", 3)), e.order.index(("t2", 4)))   # emergency message BEFORE the network is shut down

    def test_stops_when_relieved_and_hysteresis_band(self):
        e = Env()
        e.run(0, 8, CRIT)
        self.assertEqual(e.t1.calls, [("stop", "app")])
        e.run(8, 400, MID)                                                # relieved but not yet calm: no escalation, no recovery
        self.assertEqual(e.t1.calls, [("stop", "app")])
        self.assertEqual(e.eng.status()["shed"], ["app"])

    def test_recovery_internal_first_then_lifo_and_manual(self):
        e = Env()
        e.run(0, 200, CRIT)
        e.run(200, 1500, CALM)
        starts = [n for k, n in e.t1.calls if k == "start"]
        self.assertEqual(starts, ["ircd", "app"])                         # LIFO; proxy recover=manual -> not started
        self.assertEqual(e.t2.levels[-4:], [3, 2, 1, 0])                  # internal modules are restored first
        self.assertLess(e.order.index(("t2", 0)), len(e.order))
        self.assertIn("MANUAL_PENDING", e.kinds())
        self.assertEqual(e.eng.state, "NORMAL")

    def test_dry_run_touches_nothing_but_logs(self):
        e = Env(mode="dry_run")
        e.run(0, 120, CRIT)
        self.assertEqual(e.t1.calls, [])
        self.assertEqual(e.t2.levels, [])
        self.assertEqual(e.gasps, [])
        fr = e.ring.frames()
        self.assertTrue(fr and all(f["detail"].startswith("[DRY]") for f in fr if f["kind"] != "RESULT"))

    def test_blind_sensor_never_recovers_services(self):
        e = Env()
        e.run(0, 8, CRIT)
        self.assertEqual(e.eng.status()["shed"], ["app"])
        e.run(8, 2000, {})                                                # sensor blind for long: a fake 'calm' must not start anything
        self.assertEqual(e.t1.calls, [("stop", "app")])
        self.assertEqual(e.eng.status()["shed"], ["app"])

    def test_off_and_blind_never_act(self):
        e = Env(mode="off")
        e.run(0, 100, CRIT)
        self.assertEqual((e.t1.calls, e.t2.levels), ([], []))
        e = Env()
        e.run(0, 100, {})                                                 # blind sensor (all None)
        self.assertEqual((e.t1.calls, e.t2.levels), ([], []))

    def test_never_is_enforced_even_if_user_asks(self):
        e = Env(services=[("sshd", "low", 500, "auto"), ("umon-ctl", "low", 300, "auto")])
        e.run(0, 100, CRIT)
        self.assertEqual(e.t1.calls, [])                                  # sshd/umon are forced to 'never'
        self.assertTrue(all(t.cls == "never" for t in e.plan))

    def test_tiny_services_skipped_go_to_tier2(self):
        e = Env(services=[("tiny", "low", 5, "auto")])
        e.run(0, 40, CRIT)
        self.assertEqual(e.t1.calls, [])
        self.assertEqual(e.t2.levels[:1], [1])

    def test_relapse_makes_target_sticky_and_backs_off(self):
        e = Env(services=[("app", "low", 120, "auto")])
        e.run(0, 8, CRIT)
        e.run(8, 140, CALM)
        self.assertEqual(e.t1.calls, [("stop", "app"), ("start", "app")])
        e.run(140, 150, CRIT)                                             # relapse <10 minutes after recovery
        self.assertIn("RELAPSE", e.kinds())
        self.assertIn("app", e.eng.sticky)
        self.assertGreater(e.eng.calm_need, 90)
        e.run(150, 3000, CALM)
        self.assertEqual(e.t1.calls.count(("start", "app")), 1)           # not auto-started again
        self.assertIn("MANUAL_PENDING", e.kinds())

    def test_admin_hold_pauses_everything(self):
        e = Env()
        e.eng.hold(60, 0.0)
        e.run(1, 59, CRIT)
        self.assertEqual(e.t1.calls, [])
        e.run(59, 80, CRIT)
        self.assertTrue(e.t1.calls)

    def test_user_overrides_win(self):
        ov = {"class": {"app": "high"}, "first": ["proxy"], "recover": {}}
        e = Env(overrides=ov)
        e.run(0, 8, CRIT)
        self.assertEqual(e.t1.calls, [("stop", "proxy")])                 # 'first' overrides everything
        names = [t.name for t in e.plan]
        self.assertEqual(shed.norm_class("HIGH"), "high")
        self.assertIn("app", names)
        self.assertEqual(dict((t.name, t.cls) for t in e.plan)["app"], "high")

    def test_rate_cap_blocks_tier1_flapping(self):
        e = Env(cfg={"pace": {"max_actions_per_hour": 1}})
        e.run(0, 60, CRIT)
        self.assertEqual(len([c for c in e.t1.calls if c[0] == "stop"]), 1)
        self.assertIn("RATE_LIMIT", e.kinds())

    def test_config_validation_fails_closed(self):
        with self.assertRaises(shed.ShedConfigError):
            shed.load_cfg({"sensor": {"calm": {"mem_some10": 50.0}}})
        with self.assertRaises(shed.ShedConfigError):
            shed.load_cfg({"tier2": {"ladder": [{"modules": ["flight_recorder"]}]}})
        with self.assertRaises(shed.ShedConfigError):
            shed.load_cfg({"mode": "yes"})

    def test_judge_without_psi_uses_meminfo(self):
        s = shed.load_cfg({})["sensor"]
        self.assertEqual(shed.judge(R(0, avail_mb=40.0), s)[0], "crit")
        self.assertEqual(shed.judge(R(0, avail_mb=400.0), s)[0], "ok")

    def test_ring_persists_and_orders(self):
        d = tempfile.mkdtemp()
        r1 = shed.ShedRing(d, 8)
        for i in range(12):
            r1.push("SKIP", 0, 0, i, 0, "n%d" % i, "x")
        r2 = shed.ShedRing(d, 8)                                          # process 'restart'
        fr = r2.frames()
        self.assertEqual([f["seq"] for f in fr], list(range(5, 13)))
        r2.push("ALL_CLEAR", 0, 0, 0, 0, "", "")
        self.assertEqual(r2.frames()[-1]["seq"], 13)

    def test_gate_is_failsafe(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "shed.level")
        g = shed.Gate(p)
        self.assertFalse(g.off("web"))                                    # no file -> normal
        t2 = shed.Tier2Actuator(shed.DEFAULTS["tier2"]["ladder"], p)
        t2.apply(2)
        self.assertTrue(g.off("web") and g.off("trends") and not g.off("tg_bot"))
        with open(p, "w") as f:
            f.write("{broken")
        os.utime(p, (1, 1))
        self.assertFalse(g.off("web"))                                    # broken -> normal, not everything off

    def test_sensor_fast_from_counters(self):
        d = tempfile.mkdtemp()
        mem = os.path.join(d, "memory")
        mi = os.path.join(d, "meminfo")
        with open(mi, "w") as f:
            f.write("MemTotal: 900000 kB\nMemAvailable: 102400 kB\n")
        clock = [100.0]
        s = shed.Sensor(d, mi, lambda: clock[0])

        def put(total):
            with open(mem, "w") as f:
                f.write("some avg10=1.00 avg60=0.5 avg300=0.1 total=%d\nfull avg10=0.5 avg60=0.2 avg300=0.1 total=%d\n"
                        % (total, total // 2))
        put(0)
        s.sample()
        clock[0] = 102.0
        put(1000000)                                                      # 1 s of stall in 2 s = 50%
        r = s.sample()
        self.assertAlmostEqual(r.mem_some_fast, 50.0, places=1)
        self.assertAlmostEqual(r.mem_full_fast, 25.0, places=1)
        self.assertAlmostEqual(r.avail_mb, 100.0, places=1)

    def test_tier1_actuator_uses_systemctl_stop_then_sigkill(self):
        calls, killed, alive = [], [], [True]
        probe = lambda t: shed.Probe(alive[0], 100, [(4242, 7)])
        act = shed.Tier1Actuator(probe=probe, run=lambda a, to: calls.append(a) or 0, sleep=lambda s: None,
                                 kill=lambda pid, sig: (killed.append((pid, sig)), alive.__setitem__(0, False)), grace=1.0)
        ok, how = act.stop(shed.Target("app", "app.service"))
        self.assertTrue(ok)
        self.assertEqual(calls[0][:3], ["systemctl", "--no-block", "stop"])
        self.assertEqual(killed[0][0], 4242)
        self.assertIn("SIGKILL", how)


class FakeSensor(object):
    def __init__(self, clock):
        self.clock, self.kw = clock, CRIT

    def sample(self):
        return R(self.clock[0], **self.kw)


class TestRunner(unittest.TestCase):
    def make(self, mode="act", services=None):
        self.base, self.ringdir = tempfile.mkdtemp(), tempfile.mkdtemp()
        self.running = {"app": [True, 120.0]}
        self.msgs, self.clock = [], [0.0]
        cfg = {"paths": {"base": self.base}, "processes": [{"name": "app", "comm": "app", "unit": "app.service"}],
               "shed": {"mode": mode, "log": {"dir": self.ringdir},
                        "tier1": {"services": services or [{"name": "app", "class": "low"}]}}}
        self.t1 = FakeT1(self.running, self)
        self.now = 0
        self.sensor = FakeSensor(self.clock)
        return shed.Runner(cfg, notify=self.msgs.append, sensor=self.sensor, t1=self.t1,
                           probe=lambda t: shed.Probe(self.running[t.name][0], self.running[t.name][1]),
                           clock=lambda: self.clock[0])

    def go(self, r, t0, t1):
        for t in range(t0, t1):
            self.clock[0] = float(t)
            self.now = t
            r.tick(float(t))

    def test_act_writes_level_state_and_notifies(self):
        r = self.make()
        self.go(r, 0, 60)
        self.assertEqual(self.t1.calls, [("stop", "app")])
        lvl = json.load(open(os.path.join(self.base, "shed.level")))
        self.assertGreaterEqual(lvl["level"], 1)
        self.assertIn("trends", lvl["off"])
        st = json.load(open(os.path.join(self.base, "shed.state.json")))
        self.assertEqual(st["shed"], ["app"])
        self.assertTrue(any("SHED_T1" in m for m in self.msgs))
        self.assertTrue(r.active())
        r.close()
        self.assertEqual(json.load(open(os.path.join(self.base, "shed.level")))["level"], 0)

    def test_dry_run_leaves_system_untouched(self):
        r = self.make("dry_run")
        self.go(r, 0, 80)
        self.assertEqual(self.t1.calls, [])
        self.assertFalse(os.path.exists(os.path.join(self.base, "shed.level")))
        self.assertFalse(r.active())                                        # dry-run does not put the collector into slow mode
        self.assertTrue(any("[DRY]" in m for m in self.msgs))

    def test_hold_file_and_overrides_are_live(self):
        r = self.make()
        with open(os.path.join(self.base, "shed.hold"), "w") as f:
            f.write("100")
        self.go(r, 1, 60)
        self.assertEqual(self.t1.calls, [])                                 # held by the admin
        shed.save_overrides(os.path.join(self.base, "shed-overrides.json"), {"class": {"app": "never"}, "first": [], "recover": {}})
        self.go(r, 101, 160)
        self.assertEqual(self.t1.calls, [])                                 # the 'never' override is reloaded without a restart

    def test_start_fails_closed(self):
        base = tempfile.mkdtemp()
        self.assertIsNone(shed.start({"paths": {"base": base}, "processes": [], "shed": {"mode": "off"}}))
        bad = {"paths": {"base": base}, "processes": [], "shed": {"mode": "act", "sensor": {"calm": {"mem_some10": 99.0}}}}
        self.assertIsNone(shed.start(bad))
        ok = {"paths": {"base": base}, "processes": [], "shed": {"mode": "dry_run", "log": {"dir": tempfile.mkdtemp()}}}
        r = shed.start(ok)
        self.assertTrue(r.thread.is_alive())
        r.close()
        r.thread.join(3)
        self.assertFalse(r.thread.is_alive())

    def test_gate_ignores_stale_file(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "shed.level")
        import time as _t
        with open(p, "w") as f:
            json.dump({"level": 3, "off": ["web"], "ts": _t.time() - 500}, f)
        self.assertFalse(shed.Gate(p).off("web"))                           # engine dead -> modules back to normal
        self.assertEqual(shed.Gate(p).level, 0)
        with open(p, "w") as f:
            json.dump({"level": 3, "off": ["web"], "ts": _t.time()}, f)
        self.assertTrue(shed.Gate(p).off("web"))


class TestMatchAndCfg(unittest.TestCase):
    def test_proc_probe_follows_umon_matching_rules(self):
        scan = {10: {"comm": "app", "starttime": 1}, 11: {"comm": "app", "starttime": 2}, 12: {"comm": "other", "starttime": 3},
                13: {"comm": "app", "starttime": 4}}
        cl = {10: "app --datadir=/a", 11: "app --datadir=/b", 12: "app --datadir=/a", 13: "app --datadir=/a --debug"}
        rss = lambda pid: 50.0
        t = shed.Target("app1", comm="app", contains=["--datadir=/a"], exclude=["--debug"])
        p = shed.proc_probe(t, scan, cl.get, rss)
        self.assertEqual(p.pids, [(10, 1)])                                 # same comm; /b, --debug and other comms are excluded
        self.assertEqual(p.rss_mb, 50.0)
        t = shed.Target("app2", comm="app", exact=["app --datadir=/b"])
        self.assertEqual(shed.proc_probe(t, scan, cl.get, rss).pids, [(11, 2)])
        self.assertFalse(shed.proc_probe(shed.Target("x"), scan, cl.get, rss).running)   # no comm = not recognized

    def test_cfg_default_off_and_example_loads(self):
        here = os.path.dirname(os.path.abspath(__file__))
        with open(os.path.join(here, "..", "config.example.json")) as f:
            raw = json.load(f)
        raw["run_user"] = "alice"                                          # template: run_user deliberately empty
        c = cfgmod.validate(cfgmod.deep_merge(cfgmod.DEFAULTS, raw))
        self.assertEqual(c["shed"]["mode"], "off")
        raw["shed"]["mode"] = "act"
        c = cfgmod.validate(cfgmod.deep_merge(cfgmod.DEFAULTS, raw))        # the full shed example is also valid when enabled
        self.assertEqual(c["shed"]["tier1"]["services"][0]["comm"], "myapp")
        self.assertEqual(cfgmod.deep_merge(cfgmod.DEFAULTS, {})["shed"], {"mode": "off"})

    def test_cfg_rejects_bad_shed(self):
        def check(raw):
            return cfgmod.validate(cfgmod.deep_merge(cfgmod.DEFAULTS, raw))
        with self.assertRaises(cfgmod.ConfigError):
            check({"shed": {"mode": "maybe"}})
        with self.assertRaises(cfgmod.ConfigError):
            check({"shed": {"mode": "act", "tier1": {"services": [{"name": "ghost", "class": "low"}]}}})   # unknown to the monitor
        with self.assertRaises(cfgmod.ConfigError):
            check({"shed": {"mode": "off", "sensor": {"calm": {"mem_some10": 99.0}}}})                     # wrong even when off
        check({"shed": {"mode": "act", "tier1": {"services": [{"name": "ghost", "comm": "ghost", "class": "low"}]}}})


if __name__ == "__main__":
    unittest.main(verbosity=1)
