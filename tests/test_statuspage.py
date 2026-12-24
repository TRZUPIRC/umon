import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "app")]
from umon import cfg, statuspage as sp  # noqa: E402

D = sp.DAY
NOW = 100 * D + D // 2


def conf():
    return cfg.deep_merge(cfg.DEFAULTS, {"processes": [{"name": "api", "display_name": "<API>"}]})


def rec(i, start, end):
    return {"id": i, "process": "api", "occurredAt": start, "recoveredAt": end, "message": "password=secret"}


class StatusPage(unittest.TestCase):
    def test_uptime_merges_overlaps(self):
        hist = {"since": {"api": NOW - 10 * D}}
        m = sp.collect(conf(), {}, [rec("a", NOW - 2 * D, NOW - D), rec("b", NOW - 2 * D, NOW - D)], hist, NOW)
        self.assertEqual(m["services"][0]["uptime"], 90.0)

    def test_history_survives_ledger_trim_and_gaps_are_not_counted(self):
        hist = {}
        sp.collect(conf(), {}, [rec("a", NOW - D, NOW - D + 1000)], hist, NOW)
        m = sp.collect(conf(), {}, [], hist, NOW + D)
        self.assertEqual(len(m["timeline"]), 1)
        self.assertEqual(hist["gaps"], [[NOW, NOW + D]])

    def test_page_is_escaped_and_leaks_nothing(self):
        snap = {"processes": [{"name": "api", "state": "failed", "pid": 4242}]}
        page = sp.render(sp.collect(conf(), snap, [rec("a", NOW - 1000, None)], {}, NOW))
        self.assertIn("&lt;API&gt;", page)
        self.assertIn("Some services are down", page)
        self.assertIn("Ongoing", page)
        for bad in ("<API>", "secret", "4242"):
            self.assertNotIn(bad, page)

    def test_indonesian_page(self):
        c = conf()
        c["language"] = "id"
        snap = {"processes": [{"name": "api", "state": "failed"}]}
        page = sp.render(sp.collect(c, snap, [rec("a", NOW - 1000, None)], {}, NOW))
        for text in ('lang="id"', "Sebagian layanan mati", "Riwayat insiden", "Berlangsung selama 1 dtk", "&lt;API&gt;"):
            self.assertIn(text, page)

    def test_update_writes_the_file(self):
        with tempfile.TemporaryDirectory() as d:
            c = conf()
            c["paths"]["base"] = d
            with open(sp.update(c, {}, [], NOW), encoding="utf-8") as f:
                self.assertIn("No incidents recorded", f.read())

    def test_web_front_page_is_public_but_dashboard_is_not(self):
        import threading
        from http.server import HTTPServer
        from urllib.error import HTTPError
        from urllib.request import urlopen
        from umon import web
        with tempfile.TemporaryDirectory() as d:
            c = conf()
            c["paths"]["base"] = d
            web.PUBLIC_PAGE = sp.update(c, {}, [], NOW)
            srv = HTTPServer(("127.0.0.1", 0), web.H)
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            url = "http://127.0.0.1:%d" % srv.server_port
            try:
                self.assertIn(b'href="/login"', urlopen(url + "/").read())
                self.assertNotIn(b"No incidents recorded", urlopen(url + "/login").read())
                with self.assertRaises(HTTPError) as err:
                    urlopen(url + "/api")
                self.assertEqual(err.exception.code, 401)
            finally:
                srv.shutdown()
                srv.server_close()
                web.PUBLIC_PAGE, web.PANEL_ON = None, True

    def test_panel_off_keeps_only_the_status_page(self):
        import threading
        from http.server import HTTPServer
        from urllib.error import HTTPError
        from urllib.request import urlopen
        from umon import web
        with tempfile.TemporaryDirectory() as d:
            c = cfg.deep_merge(cfg.DEFAULTS, {})
            c["paths"]["base"] = d
            web.PUBLIC_PAGE, web.PANEL_ON = sp.update(c, {"processes": []}, [], NOW), False
            srv = HTTPServer(("127.0.0.1", 0), web.H)
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            url = "http://127.0.0.1:%d" % srv.server_port
            try:
                page = urlopen(url + "/").read()
                self.assertIn(b"Server", page)
                self.assertNotIn(b'href="/login"', page)
                for path in ("/login", "/api"):
                    with self.assertRaises(HTTPError) as err:
                        urlopen(url + path)
                    self.assertEqual(err.exception.code, 404)
            finally:
                srv.shutdown()
                srv.server_close()
                web.PUBLIC_PAGE, web.PANEL_ON = None, True


class Privacy(unittest.TestCase):
    def test_hide_names_and_turn_off(self):
        import tempfile
        from umon import cfg, statuspage
        with tempfile.TemporaryDirectory() as d:
            conf = cfg.deep_merge(cfg.DEFAULTS, {"processes": [{"name": "secretbot"}]})
            conf["paths"] = dict(conf["paths"], base=d)
            rec = [{"id": "1", "process": "secretbot", "occurredAt": 1000, "recoveredAt": 2000}]
            for opts, expect in (({"show_names": False}, "Service 1"), ({"enabled": False}, "turned off")):
                conf["status_page"] = dict(cfg.DEFAULTS["status_page"], **opts)
                with open(statuspage.update(conf, None, rec, 90000000), encoding="utf-8") as f:
                    page = f.read()
                self.assertIn(expect, page)
                self.assertNotIn("secretbot", page)
                self.assertIn("<!--login-->", page)


if __name__ == "__main__":
    unittest.main()
