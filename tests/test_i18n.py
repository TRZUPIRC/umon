import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "app")]
from umon import advice, alerts, i18n, notify  # noqa: E402


class Indonesian(unittest.TestCase):
    def test_crash_alert(self):
        c = {"process": "api", "exitCode": 1, "message": "boom"}
        text = notify.fmt_crash(c, {"api": "API"}, lang="id")
        self.assertIn("kode 1", text)
        self.assertIn("Penyebab: boom", text)

    def test_advice(self):
        text = advice.narrative({"kind": "oom_killed"}, "api.service", "id")
        self.assertIn("memori habis", text)
        self.assertIn("Lihat pemakai terbesar", text)
        self.assertIn("api.service", advice.for_warning("PROCESS_DOWN", "api.service", "id")[0])

    def test_cause_and_warning_text(self):
        self.assertEqual(i18n.phrase("id", "api stopped (cause unknown)"), "api berhenti (penyebab tidak diketahui)")
        self.assertIn("memori terus naik", i18n.phrase("id", "api: memory keeps rising (1 -> 2 MB in 6 hours)"))
        self.assertIn("sertifikat", i18n.phrase("id", "web: certificate a:443 expires in 3 days"))
        self.assertEqual(i18n.phrase("en", "api stopped (cause unknown)"), "api stopped (cause unknown)")
        self.assertEqual(i18n.phrase("id", "something else"), "something else")

    def test_daily_history(self):
        from umon import cfg, status
        S = {"cpuPct": 1.0, "ramPct": 1.0, "zombies": 0}
        title, lines = status.history_lines(S, cfg.DEFAULTS["vps"], 86400000, {}, [], {}, minutes=1440, daily=True, lang="id")
        self.assertEqual(title, "RIWAYAT 24 JAM TERAKHIR")
        self.assertIn("SEHAT", lines[0])
        self.assertIn("Tidak ada lonjakan", lines[-1])

    def test_bot_help_fits_phone(self):
        from umon import views
        text = views.help_view("9.9.9", False, False, "id")[1]
        self.assertIn("SERING DIPAKAI", text)
        box = text.split("config  ")[0]
        self.assertTrue(all(len(x) <= 38 for x in box.splitlines()), box)

    def test_command_replies(self):
        self.assertEqual(i18n.reply("id", "app restart FAILED (code 1): x"), "app restart GAGAL (kode 1): x")
        self.assertIn("kini active", i18n.reply("id", "restart app: OK · now active/running · pid 1"))
        self.assertIn("kill MATI", i18n.reply("id", "kill is OFF. Turn on: /umon kill on"))
        self.assertEqual(i18n.reply("en", "scan failed: OSError"), "scan failed: OSError")

    def test_pid_and_limits(self):
        from umon import cfg, views
        S = {"cpuCap": 100.0, "ramTotalMb": 1000.0, "procs": [], "cpuPct": 1.0, "ramPct": 1.0, "zombies": 0}
        self.assertIn("tidak ada proses", views.pid_view(S, scan={}, lang="id")[1])
        self.assertIn("kurangi beban", views.limits_view(S, cfg.DEFAULTS["vps"], lang="id")[1])
        self.assertIn("reduce load", views.limits_view(S, cfg.DEFAULTS["vps"])[1])

    def test_why(self):
        from umon import vps
        S = {"cpuPct": 60.0, "cpuStat": {"user": 40, "nice": 0, "system": 10, "irq": 0, "softirq": 0, "steal": 0}, "load": [1, 1, 1],
             "ramUsedMb": 100, "ramTotalMb": 1000, "ramPct": 10.0, "n": 0, "zombies": 0, "procs": [], "cpuCap": 100.0, "fork": 2.0}
        text = vps.alert_text(S, None, lambda p: "x", {}, False, 0, "requested", title="LOAD CAUSE", lang="id")
        for part in ("PENYEBAB BEBAN", "diminta", "program yang menghitung berat", "proses baru/dtk", "tidak ada yang perlu dihentikan"):
            self.assertIn(part, text)

    def test_procs_and_history_lines(self):
        procs = i18n.lines("id", "\U0001F4CC HEAVIEST PROCESSES\n[Suspect] none (CPU 1%, RAM 2%; both below 50%)", i18n.WHY, i18n.PROCS)
        self.assertIn("PROSES TERBERAT", procs)
        self.assertIn("keduanya di bawah 50%", procs)
        text = i18n.lines("id", "umon history \u2014 1 of 2 records match\n   segfault \u00b7 NOT recovered\nlog:\n  service recovered", i18n.HISTORY)
        self.assertIn("1 dari 2 catatan", text)
        self.assertIn("BELUM pulih", text)
        self.assertIn("  service recovered", text)          # log lines are not translated

    def test_login_page(self):
        from umon import web
        old = web._lang
        web._lang = lambda: "id"
        try:
            page = web._render_login("1.2.3.4", "ID", "Indonesia", {"secret": "s"})
        finally:
            web._lang = old
        for part in ('lang="id"', "Nama pengguna", "Kata sandi", ">MASUK</span>", "Koneksi terputus"):
            self.assertIn(part, page)

    def test_summary(self):
        e = alerts.Engine({"summary": "daily", "summary_at": "00:00"}, {}, "id")
        self.assertTrue(e._summary(86400 * 10).startswith("Ringkasan harian: 0 kritis"))

    def test_dashboard(self):
        from umon import trends, web, webi18n
        for html, table in ((web.HTML, webi18n.DASH), (trends.PAGE, webi18n.TRENDS)):
            self.assertEqual(webi18n.page("en", html, table), html)
            for en, idn in table:
                self.assertIn(en, html)                       # a changed page must update the table
                for ch in () if "<html>" in en else ("'", '"', "`", "\\", "${", "<"):     # a translation must not change the code around it
                    self.assertEqual(en.count(ch), idn.count(ch), (en, idn))
        page = webi18n.page("id", web.HTML)
        for part in ('lang="id"', ">Batal</button>", "PORT TERBUKA", "<span>Proses</span>", 'title="Terminal"',
                     'title="File Manager"'):                  # the last two are CSS selectors
            self.assertIn(part, page)

    def test_dashboard_replies(self):
        from umon import webi18n
        self.assertEqual(webi18n.result("id", {"ok": True, "msg": "Deleted: a.txt"})["msg"], "Terhapus: a.txt")
        data = {"snap": {"warnings": [{"message": "VPS is hot"}]}}
        self.assertEqual(webi18n.live("id", data)["snap"]["warnings"][0]["message"], "VPS panas")
        self.assertEqual(data["snap"]["warnings"][0]["message"], "VPS is hot")

    def test_cli_help_and_doctor(self):
        import contextlib, io
        from unittest import mock
        from umon import cap, cli_doctor, cli_help
        text = cli_help.render_adaptive_help("id")
        self.assertIn("Ubah pengaturan", text)
        self.assertTrue(all(len(x) <= 38 for x in text.splitlines()), text)
        self.assertIn("Change settings", cli_help.render_adaptive_help("en"))
        out = io.StringIO()
        with mock.patch.object(cli_doctor, "load_cfg", lambda: {"language": "id"}), \
                mock.patch.object(cap, "collect_capabilities", lambda: {"sections": []}), contextlib.redirect_stdout(out):
            cli_doctor._print_clean_doctor("[FAIL] Memory : x", 1)
        self.assertIn("Uji mandiri: 1 masalah", out.getvalue())

    def test_cli_status_and_history(self):
        import contextlib, io
        from unittest import mock
        from umon import cli_history, cli_status
        for cmd, mod, args, expect in ((cli_status.cmd_status, cli_status, [], "RIWAYAT 6 JAM TERAKHIR"),
                                       (cli_history.cmd_history, cli_history, [], "RIWAYAT 6 JAM")):
            out = io.StringIO()
            with mock.patch.object(mod, "load_cfg", lambda: {"language": "id"}), contextlib.redirect_stdout(out):
                cmd(args)
            self.assertIn(expect, out.getvalue())
        table = i18n.lines("id", "USED               1.0\n• USED log", i18n.STATUS)
        self.assertEqual(table, "PAKAI              1.0\n• USED log")

    def test_cli_web_and_setup(self):
        from umon import cli_i18n, webflow
        notice = cli_i18n.text(webflow.NOTICE, "id")
        self.assertNotIn("reachable", notice)
        self.assertTrue(all(len(x) <= 38 for x in notice.splitlines()), notice)
        self.assertEqual(cli_i18n.text("     Open: http://a:1", "id"), "     Buka: http://a:1")
        self.assertEqual(cli_i18n.text("Web port [8787]: ", "id"), "Port web [8787]: ")
        self.assertEqual(cli_i18n.text("\nSaved.", "id"), "\nTersimpan.")
        self.assertEqual(cli_i18n.text("Saved.", "en"), "Saved.")

    def test_cli_web_security(self):
        from umon import adminlease, cli_i18n, webaccount
        self.assertEqual(cli_i18n.text("Umon password (8-15): ", "id"), "Kata sandi Umon (8-15): ")
        self.assertIn("Terlalu mudah", cli_i18n.text(webaccount.weak("password", "a", 8), "id"))
        self.assertEqual(cli_i18n.text("ab12  1.2.3.4  login 5m  active 1m", "id"), "ab12  1.2.3.4  login 5m  aktif 1m")
        en, idn = (t.format(what="x", mins=15).splitlines() for t in (adminlease.WARNING, adminlease.WARNING_ID))
        self.assertEqual([len(x) for x in en], [len(x) for x in idn])

    def test_cli_other_commands(self):
        import contextlib, io
        from unittest import mock
        from umon import cli, cli_i18n
        self.assertEqual(cli_i18n.text("[KILL] PID 7 killed (SIGKILL).", "id"), "[KILL] PID 7 dimatikan (SIGKILL).")
        self.assertEqual(cli_i18n.text('{"status": "Saved."}', "id"), '{"status": "Saved."}')
        out = io.StringIO()
        with mock.patch.object(cli_i18n, "load_cfg", lambda: {"language": "id"}), contextlib.redirect_stdout(out):
            cli.cmd_quarantine(["x"])
        self.assertIn("Cara pakai", out.getvalue())

    def test_monthly_report(self):
        import json, os, tempfile
        from umon import cfg, report_month
        with tempfile.TemporaryDirectory() as d:
            now = 40 * 86400000
            conf = cfg.deep_merge(cfg.DEFAULTS, {"language": "id", "processes": [{"name": "api"}]})
            conf["paths"] = dict(conf["paths"], base=d, ledger=os.path.join(d, "l.jsonl"))
            with open(conf["paths"]["ledger"], "w") as f:
                f.write(json.dumps({"id": "1", "process": "api", "occurredAt": now - 3600000, "message": "<b> stopped (cause unknown)",
                                    "downtimeSeconds": 60}) + "\n")
            with open(os.path.join(d, "statuspage.json"), "w") as f:
                json.dump({"incidents": {"1": ["api", now - 3600000, now - 3540000]}, "since": {"api": now - 86400000}}, f)
            page = report_month.render(conf, now)
            conf["paths"]["ledger"] = d                      # a directory: exists but cannot be read as a file
            blocked = report_month.render(conf, now)
        self.assertIn("tidak bisa dibaca", blocked)
        self.assertNotIn("Tidak ada insiden", blocked)
        self.assertIn("1 min", blocked.replace("1 mnt", "1 min"))
        for part in ("Laporan bulanan", "99.93%", "&lt;b&gt; berhenti", "Belum ada data tren"):
            self.assertIn(part, page)
        self.assertNotIn("<b> ", page)

    def test_telegram_usage_and_kill_result(self):
        from umon import tgcmd
        for text in (tgcmd.KILL_USAGE, tgcmd.UNIT_USAGE):
            self.assertTrue(i18n.reply("id", text).startswith("cara pakai"))
            self.assertEqual(i18n.reply("en", text), text)
        out = i18n.reply("id", "\n".join([
            "kill app (force): 1 of 2 processes stopped",
            "✔ pid 10 stopped (SIGKILL (SIGTERM for 4 s was not enough)): u/a.service run not found",
            "pid 11: not found"]))
        self.assertEqual(out.split("\n"), [
            "kill app (force): 1 dari 2 proses dihentikan",
            "✔ pid 10 berhenti (SIGKILL (SIGTERM selama 4 dtk tidak cukup)): u/a.service run not found",
            "pid 11: tidak ditemukan"])

    def test_copy_labels(self):
        from umon import views
        h, plain = views.pack(["x"], ["/umon kill 1"])
        self.assertIn("Ketuk untuk salin:", i18n.copy_labels("id", h))
        self.assertIn("Salin, lalu kirim:", i18n.copy_labels("id", plain))
        self.assertEqual(i18n.copy_labels("en", h), h)

    def test_history_cause_and_procs_file(self):
        out = i18n.hint("id", "Stopped by signal SIGTERM; the sender is unknown. System free memory 90 MB.")
        self.assertEqual(out, "Dihentikan sinyal SIGTERM; pengirimnya tidak diketahui. Memori bebas sistem 90 MB.")
        self.assertEqual(i18n.hint("en", "Recovered from the systemd journal."), "Recovered from the systemd journal.")
        self.assertIn("penyebab tidak tercatat", i18n.phrase("id", "api stopped (cause not recorded)"))
        self.assertEqual(i18n.lines("id", "[ACCOUNT bot] CPU 1%", i18n.FULL), "[AKUN bot] CPU 1%")

    def test_why_report(self):
        from umon import cli_why
        res = {"total": 1, "index": 1, "blackbox": {"status": "unavailable", "evidence": {}},
               "event": {"process": "api", "occurredAt": 0, "kind": "unknown", "message": "api stopped (cause unknown)",
                         "unknown": True, "log": ["Code    : x"]}}
        text = cli_why.render(res, "id")
        for part in ("KENAPA api", "api berhenti", "Pulih   : tidak tercatat", "  Code    : x", "tidak ada frame"):
            self.assertIn(part, text)
        self.assertTrue(all(len(x) <= 38 for x in text.splitlines()), text)
        self.assertIn("Restored: not recorded", cli_why.render(res))


if __name__ == "__main__":
    unittest.main()
