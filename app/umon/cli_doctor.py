"""`umon doctor` command."""

from .cli_cfg import load_cfg
from .cli_bb import _bb_chain_report
from .util import lazy

shutil = lazy("shutil")


def cmd_doctor(_args=None):
    import os, shutil, subprocess, tempfile, time
    from . import caps, ctl, exporter, guard, procfs, quarantine

    cfg = load_cfg()
    env = caps.detect_env()
    checks = []

    def add(name, ok, detail):
        checks.append(("PASS" if ok else "FAIL", name, detail))

    has_umon = shutil.which("umon") is not None
    mod_dir = os.path.dirname(os.path.abspath(__file__))
    req_mods = ["caps.py", "cli.py", "cloud.py", "ctl.py", "exporter.py", "guard.py", "heal.py", "procfs.py", "quarantine.py"]
    missing = [m for m in req_mods if not os.path.exists(os.path.join(mod_dir, m))]
    add("Core Binary & Mods", has_umon and not missing, f"umon={shutil.which('umon')} | missing={missing or 'none'}")

    try:
        snap = exporter.build_snapshot(cfg)
        raw = exporter.to_json(cfg, compact=True)
        add("Telemetry & Export", ("metrics" in snap and len(raw) > 50), f"payload={len(raw)}B")
    except Exception as e:
        add("Telemetry & Export", False, str(e))

    pclass = env["pclass"]
    if env["is_root"]:
        act_svc = False
        try:
            r = subprocess.run(["systemctl", "is-active", "umondb"], capture_output=True, text=True, timeout=2)
            act_svc = (r.stdout.strip() == "active")
        except Exception:
            pass
        add("Profile Mode", act_svc, f"{pclass} | umondb={'active' if act_svc else 'inactive'}")
    elif env["has_user_sysd"]:
        add("Profile Mode", True, f"{pclass} | user systemd available")
    else:
        add("Profile Mode", True, f"{pclass} | non-root mode is safe")

    try:
        ok_cmds = all(
            bool(ctl.handle_command("/" + c, cfg)) and bool(ctl.handle_command(c, cfg))
            for c in ("help", "status", "info", "q")
        )
        add("Unified Cmd Router", ok_cmds, "slash & plain command synced")
    except Exception as e:
        add("Unified Cmd Router", False, str(e))

    dummy = os.path.join(tempfile.gettempdir(), f".umon_doc_{os.getpid()}")
    try:
        p = guard.dummy_process(dummy, 15)
        time.sleep(0.25)
        hits = [a for a in guard.scan_intrusions(procfs.scan()) if a.get("pid") == p.pid]
        meta = quarantine.quarantine_pid(p.pid, reason="DOCTOR_SELFTEST")
        for ext in (".bin", ".json"):
            fp = os.path.join(quarantine.vault_dir(), meta["id"] + ext)
            if os.path.exists(fp):
                os.chmod(fp, 0o600)
                os.remove(fp)
        add("Guard & Quarantine", len(hits) >= 1 and bool(meta.get("id")), f"hits={len(hits)} | vault={meta.get('id')}")
    except Exception as e:
        add("Guard & Quarantine", False, str(e))
    finally:
        if os.path.exists(dummy):
            try:
                os.remove(dummy)
            except OSError:
                pass

    try:
        from . import chain
        rep = _bb_chain_report()
        st = rep["status"]
        if st == "FAIL":
            checks.append(("FAIL", "Blackbox Chain", chain.summary(rep)))
        elif st in ("WARN", "NOKEY"):
            checks.append(("WARN", "Blackbox Chain", chain.summary(rep)))
        else:
            add("Blackbox Chain", True, chain.summary(rep))
    except Exception as e:
        add("Blackbox Chain", False, f"{e.__class__.__name__}: {e}")

    try:                                                           # T1: daemon RSS vs budget
        from . import lean
        dr = lean.daemon_rss()
        mode = "lean" if lean.is_lean(cfg) else "normal"
        if dr is None:
            checks.append(("WARN", "Memory", f"daemon not running | {mode} profile"))
        else:
            ok = dr[1] <= lean.BUDGET_MB
            checks.append(("PASS" if ok else "WARN", "Memory", f"daemon {dr[1]}/{lean.BUDGET_MB:g}MB | {mode}"))
    except Exception as e:
        checks.append(("WARN", "Memory", f"{e.__class__.__name__}: {e}"))

    passed = sum(1 for c in checks if c[0] == "PASS")
    print(f"UMON DOCTOR -- {pclass} ({passed}/{len(checks)} PASS)")
    print("-" * 38)
    for st, name, det in checks:
        print(f"[{st}] {name:<20} : {det}")


def _print_clean_doctor(raw_out, rc):
    """One screen: health, add-ons, and what is limited on this account."""
    import re, textwrap
    from .cap import collect_capabilities
    found = re.findall(r"^\[(PASS|FAIL|WARN)\]\s*([^:]+?)\s*:\s*(.+)$", raw_out, re.M)
    info = collect_capabilities()
    items = {i["name"]: i for sec in info["sections"] for i in sec["items"]}
    bad = [(st, k, v) for st, k, v in found if st != "PASS"]
    if not found:
        bad = [("FAIL", "Self-test", "did not run")]
    on = lambda name: items.get(name, {}).get("status") == "ok"
    ind = load_cfg().get("language") == "id"
    t = lambda en, idn: idn if ind else en
    print("%s: %s" % (t("Self-test", "Uji mandiri"),
                      "OK (%d/%d)" % (len(found), len(found)) if not bad else t("%d problem(s)", "%d masalah") % len(bad)))
    for st, k, v in bad:
        print("  %s %s" % (st, k))
        print(textwrap.fill(v, 34, initial_indent="    ", subsequent_indent="    "))
    print()
    print("Daemon   " + ("ON" if on("Collector Daemon") else t("OFF  (rerun install.sh)", "OFF  (ulangi install.sh)")))
    print("Web      " + ("ON" if on("Web UI & Web-FTP") else "OFF  (umon web on)"))
    print("Telegram " + ("ON" if on("Telegram Bot (umontg)") else "OFF  (umon setup)"))
    limited = [n for n, i in items.items() if i["status"] != "ok" and i["detail"] in ("need root", "need sudo", "limited", "user only", "locked")]
    if limited:
        print(t("\nLimited on this account:", "\nTerbatas di akun ini:"))
        for n in limited:
            print("  " + n)
    return rc
