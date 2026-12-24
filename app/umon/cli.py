import sys as _s; from pathlib import Path as _P; _s.path.insert(0, str(_P(__file__).resolve().parents[2])); from umon_env import UMON_HOME


from . import VERSION
import os, time
import sys

from .util import lazy

htmlmod = lazy("html")                 # lazy: heavy modules load only when their command is used (T1, saves CLI RAM)
secrets = lazy("secrets")
shutil = lazy("shutil")
urllib_parse = lazy("urllib.parse")
urllib_request = lazy("urllib.request")

from .cli_cfg import load_cfg
from .cli_web import _autosudo, _web_fail, _web_pids, _web_start, _web_up


from .cli_i18n import say, text


def _web_owner():
    from umon import web
    return web._target_linux_user()


def _need_web_account():
    from umon import adminlease, webaccount
    folder = adminlease.web_state_dir()
    if webaccount.exists(folder):
        return
    if os.environ.get("UMON_TG") != "1" and sys.stdin.isatty() and sys.stdout.isatty():
        say("Create an Umon account first.")
        if webaccount.prompt(folder, _web_owner()):
            say()
            return
    else:
        say("[FAIL] No web account. Run: umon web passwd")
    sys.exit(1)


def cmd_uninstall(args):
    if "--help" in args or "-h" in args:
        say("Usage: umon uninstall [-y]   (system install: sudo umon uninstall)")
        say("  Removes Umon completely: all files, configuration & history.")
        return
    from .cli_web import _system_install
    if _system_install() and os.geteuid() != 0:
        say("sudo required: sudo umon uninstall")
        sys.exit(1)
    if "-y" not in args:
        ok = False
        if os.environ.get("UMON_TG") != "1" and sys.stdin.isatty():
            try:
                ok = input(text("Uninstall UMON and delete all its data? [y/N]: ")).strip().lower() in ("y", "yes")
            except (EOFError, KeyboardInterrupt):
                say()
        if not ok:
            say("Cancelled.")
            return
    os.execvp("bash", ["bash", str(UMON_HOME / "deploy/uninstall.sh")])


def cmd_version(args):
    say(f"Umon v{VERSION}")


def cmd_quarantine(args):
    from . import quarantine
    if not args:
        items = quarantine.list_vault()
        if not items:
            say("[QUARANTINE] Vault is clean (0 threats).")
            return
        for m in items:
            say(f"{m['id']} | {m['reason']} | sha256={m['sha256'][:12]} | origin={m['orig_path']}")
        return
    subq = args[0]
    if subq == "purge":
        n = quarantine.purge_vault()
        say(f"[QUARANTINE] {n} files permanently destroyed.")
    elif subq == "restore" and len(args) > 1:
        ok, msg = quarantine.restore_item(args[1])
        say(f"[QUARANTINE] {msg}")
    elif subq.isdigit():
        m = quarantine.quarantine_pid(int(subq))
        say(f"[QUARANTINE] PID {subq} ({m['comm']}) isolated -> {m['id']}")
    else:
        say("Usage: umon quarantine [PID | restore <ID> | purge]")


def cmd_cloud(args):
    from . import cloud, exporter
    cfg = load_cfg()
    ccfg = cfg.get("cloud") or {}
    if args and args[0] == "test":
        cloud._LAST_PUSH = 0.0
        cloud._LAST_PING = 0.0
        cloud.push_tick(cfg)
        say("[CLOUD] Push/ping test executed.")
        return
    raw = exporter.to_json(cfg, compact=True)
    t_on = (ccfg.get("tunnel_api") or {}).get("enabled", False)
    say(f"[CLOUD] Payload : {len(raw)} bytes (ready to send)")
    say(f"[CLOUD] Worker  : {ccfg.get('worker_url') or 'disabled'}")
    say(f"[CLOUD] Ping URL: {ccfg.get('ping_url') or 'disabled'}")
    say(f"[CLOUD] Tunnel  : {'enabled (127.0.0.1:' + str((ccfg.get('tunnel_api') or {}).get('port', 8787)) + ')' if t_on else 'disabled'}")


def _extract_pids(args):
    import sys
    pids = [int(a) for a in args if a.isdigit()]
    if not pids and not sys.stdin.isatty():
        for line in sys.stdin:
            tok = line.strip().split()
            if tok and tok[0].isdigit():
                pids.append(int(tok[0]))
    return pids


from .fmt38 import format_cli_38  # noqa: E402,F401  (moved so the collector does not pull in all of cli.py)

class _UmonAnsiStream:
    def __init__(self, s):
        self._s = s
        import re
        self._r = [
            (re.compile(r'(\[(?:PASS|OK)\])'), lambda m: f"\033[1;32m{m.group(1)}\033[0m"),
            (re.compile(r'(\[(?:WARN|~~)\])'), lambda m: f"\033[1;33m{m.group(1)}\033[0m"),
            (re.compile(r'(\[(?:FAIL|CRIT|--)\])'), lambda m: f"\033[1;31m{m.group(1)}\033[0m"),
            (re.compile(r'\b(PASS|RUNNING|ONLINE|ACTIVE|active|FULL SENTINEL)\b'), lambda m: f"\033[1;32m{m.group(1)}\033[0m"),
            (re.compile(r'\b(WARN|limited|need sudo|need root)\b'), lambda m: f"\033[1;33m{m.group(1)}\033[0m"),
            (re.compile(r'\b(FAIL|DOWN|CRITICAL|off|OFF)\b'), lambda m: f"\033[1;31m{m.group(1)}\033[0m"),
            (re.compile(r'^([=\-]{10,})$'), lambda m: f"\033[36m{m.group(1)}\033[0m"),
            (re.compile(r'^(\[[^\]]+\])'), lambda m: f"\033[1;36m{m.group(1)}\033[0m"),
            (re.compile(r'^([A-Z0-9 &/\(\)\-\.·]{4,34})(?=\s{2,}|\[|$)'), lambda m: f"\033[1;36m{m.group(1)}\033[0m"),
        ]
    def write(self, data):
        if not isinstance(data, str) or '\033[' in data: return self._s.write(data)
        res = []
        for ln in format_cli_38(data, 38).splitlines(keepends=True):
            if ln.lstrip().startswith(('{', '["', '[{"')): res.append(ln); continue
            b, nl = ln.rstrip('\r\n'), ln[len(ln.rstrip('\r\n')):]
            for pat, fn in self._r: b = pat.sub(fn, b)
            res.append(b + nl)
        return self._s.write(''.join(res))
    def flush(self): return self._s.flush()
    def isatty(self): return True
    def __getattr__(self, k): return getattr(self._s, k)

def _enable_umon_colors(av):
    import os, sys
    if sys.stdout.isatty() and '--no-color' not in av and '--json' not in av and not os.environ.get('NO_COLOR'):
        if not isinstance(sys.stdout, _UmonAnsiStream): sys.stdout = _UmonAnsiStream(sys.stdout)


def _handle_addon_cli(av):
    import json, os, signal, subprocess as sp, sys, time
    from pathlib import Path
    if not av: return None
    cmd, sub = av[0], (av[1] if len(av) > 1 else "")
    uh = Path(os.environ.get("UMON_HOME", Path.home() / "umon"))
    cp = uh / "config/config.json"
    lcfg = lambda: json.loads(cp.read_text()) if cp.exists() else {}
    def scfg(d):
        try:
            cp.parent.mkdir(parents=True, exist_ok=True)
            cp.write_text(json.dumps(d, indent=2) + "\n")
        except PermissionError:
            say("Config can only be changed by root: run with sudo.")
            sys.exit(1)
    def pids(pat):
        out = []
        for n in os.listdir("/proc"):
            if n.isdigit() and int(n) != os.getpid():
                try:
                    if pat in Path(f"/proc/{n}/cmdline").read_bytes().replace(b"\x00", b" ").decode("utf-8", "ignore"): out.append(int(n))
                except Exception: pass
        return out
    if cmd in ("cap", "capabilities", "features"):
        if "--json" in av:
            from umon.cap import run_cap; return run_cap(av[1:])
        av = ["doctor"]
        cmd = "doctor"
    if cmd == "mute":
        from umon import cfg as cfgmod, mute
        _rc = mute.cli(av[1:], cfgmod.deep_merge(cfgmod.DEFAULTS, load_cfg())["paths"]["base"])
        if _rc: sys.exit(_rc)
        return 0
    if cmd == "lang":
        if sub in ("en", "id"):
            d = lcfg(); d["language"] = sub; scfg(d)
            say("[OK] Language: %s. Restart the Umon service to apply." % sub)
        elif not sub:
            say("Language: %s (umon lang en|id)" % load_cfg().get("language", "en"))
        else:
            say("Usage: umon lang en|id"); sys.exit(2)
        return 0
    if cmd == "shed":
        from umon import cli_shed
        _rc = cli_shed.run(av[1:])
        if _rc: sys.exit(_rc)
        return 0
    if cmd == "check":
        from umon import cfg as cfgmod, checks
        try:
            c = cfgmod.deep_merge(cfgmod.DEFAULTS, load_cfg())
            cfgmod._validate_checks(c["checks"])
        except cfgmod.ConfigError as e:
            say("[FAIL] config: %s" % e)
            sys.exit(2)
        _rc = checks.cli(c["checks"], c["thresholds"]["cert_days"])
        if _rc: sys.exit(_rc)
        return 0
    if cmd == "doctor" and "--json" not in av and "--raw" not in av:
        r = sp.run([sys.executable, "-m", "umon.cli", "doctor", "--raw"], capture_output=True, text=True)
        from .cli_doctor import _print_clean_doctor
        return _print_clean_doctor((r.stdout or "") + "\n" + (r.stderr or ""), r.returncode)
    if cmd in ("uninstall", "remove"):
        cmd_uninstall(av[1:])
        return 0
    if cmd == "web" and sub.lower() == "setup":
        from .cli_setup import cmd_setup
        return cmd_setup(["web"])
    if cmd == "web" and sub.lower() == "passwd":
        if os.environ.get("UMON_TG") == "1" or not sys.stdin.isatty():
            say("[FAIL] Run this from a terminal."); sys.exit(1)
        from umon import adminlease, webaccount
        folder = adminlease.web_state_dir()
        if "--if-missing" in av and webaccount.exists(folder):
            return 0
        if not webaccount.prompt(folder, _web_owner()):
            sys.exit(1)
        return 0
    if cmd == "web" and sub.lower() == "tls":
        if os.environ.get("UMON_TG") == "1":
            say("Set TLS from the server terminal, not Telegram."); sys.exit(1)
        from umon import webtls
        cfg = lcfg(); wc = cfg.setdefault("web", {})
        _rc = webtls.cli(av[2:], wc, lambda: scfg(cfg))
        if _rc: sys.exit(_rc)
        return 0
    if cmd == "web" and sub.lower() == "sessions":
        if os.environ.get("UMON_TG") == "1":
            say("Manage web sessions from the server terminal, not Telegram."); sys.exit(1)
        from umon import adminlease, websession
        _rc = websession.cli(av[2:], adminlease.web_state_dir())
        if _rc: sys.exit(_rc)
        return 0
    if cmd == "web" and sub.lower() in ("2fa", "allow", "audit", "metrics"):
        from umon import adminlease, webguard
        _rc = webguard.cli(av[1:], adminlease.web_state_dir(), tg_ctx=os.environ.get("UMON_TG") == "1")
        if _rc: sys.exit(_rc)
        return 0
    if cmd == "web" and sub.lower() in ("term", "terminal", "files", "file", "sftp", "fm", "admin"):
        from umon import adminlease
        _c = lcfg(); _w = _c.get("web") or {}
        _h, _p = str(_w.get("host") or "127.0.0.1"), int(_w.get("port") or 8787)
        _rc = adminlease.cli_web_admin(av[1:], lambda: _web_up(_h, _p), tg_ctx=os.environ.get("UMON_TG") == "1")
        if _rc: sys.exit(_rc)
        return 0
    if cmd == "web" and sub in ("on", "enable", "start", "off", "disable", "stop", "status"):
        cfg = lcfg(); wc = cfg.setdefault("web", {"enabled": False, "host": "127.0.0.1", "port": 8787})
        h, pt = str(wc.get("host") or "127.0.0.1"), int(wc.get("port") or 8787)
        if sub in ("on", "enable", "start"):
            from umon import portslot, webtls
            from umon import adminlease, webaccount, webflow
            interactive = sys.stdin.isatty() and sys.stdout.isatty() and os.environ.get("UMON_TG") != "1"
            first = not webaccount.exists(adminlease.web_state_dir())
            if first and interactive:
                say(webflow.NOTICE)
            _need_web_account()
            if len(av) == 3 and av[2].isdigit():
                if not 1024 <= int(av[2]) <= 65535:
                    say("[FAIL] Port must be 1024-65535"); return 1
                h, pt = portslot.manual(wc, h, int(av[2]))
            elif len(av) > 2:
                h = av[2]; pt = int(av[3]) if len(av) > 3 else pt
            elif interactive and (first or portslot.limited()):
                try:
                    ans = webflow.ask_network(wc, running=bool(_web_pids()))
                    h, pt = webflow.apply_network(wc, ans, adminlease.web_state_dir(), _web_owner())
                except (EOFError, KeyboardInterrupt):
                    say("\nCancelled."); return 1
                except OSError as e:
                    say("[FAIL] Cannot create TLS certificate: %s" % e); return 1
            else:
                h, pt = portslot.pick(wc, h, pt, bool(_web_pids()))
            try:
                webflow.secure_default(wc, h, adminlease.web_state_dir(), _web_owner())
            except OSError as e:
                say("[FAIL] Cannot create TLS certificate: %s\n       Install openssl, or accept plain HTTP: umon web tls off" % e)
                return 1
            wc.update({"enabled": True, "host": h, "port": pt}); scfg(cfg)
            up, wpid = _web_start(h, pt, uh / "logs/web.log")
            if not up:
                return _web_fail(h, pt, uh / "logs/web.log")
            say(f"[OK] Web panel ON ({h}:{pt})\n     PID: {wpid or '?'}")
            if h != "127.0.0.1":
                import socket
                name = wc.get("public_host") or (socket.getfqdn() if h == "0.0.0.0" else h)
                say(f"     Open: {webtls.scheme(wc)}://{name}:{pt}")
                if not webtls.paths(wc):
                    say("     Warning: HTTP is not encrypted.")
                elif webtls.paths(wc)[0] == str(adminlease.web_state_dir() / "tls.crt"):
                    say("     Self-signed: browser will warn.")
                    say("     SHA-256: %s" % webtls.fingerprint(webtls.paths(wc)[0]))
            return 0
        if sub in ("off", "disable", "stop"):
            wc["enabled"] = False; scfg(cfg)
            try:
                from umon import adminlease; adminlease.revoke()
                from umon import websession; websession.end(adminlease.web_state_dir())
            except Exception: pass
            _web_start(h, pt, uh / "logs/web.log")
            say(f"[OK] Web panel OFF. Status page stays online on port {pt}."); return 0
        ps, up = _web_pids(), _web_up(h, pt)
        say("Status page: %s" % ("ONLINE (%s:%s)" % (h, pt) if up else "NOT LISTENING (check logs/web.log)"))
        say("Web panel  : %s" % ("ON" if wc.get("enabled") else "OFF"))
        try:
            from umon import adminlease
            if adminlease.status()["active"]: adminlease.print_status()
        except Exception: pass
        return 0
    if cmd in ("tg", "telegram") and sub in ("on", "enable", "start", "off", "disable", "stop", "status", "setup"):
        cfg = lcfg(); tc = cfg.setdefault("telegram", {"enabled": False})
        from . import tgsave
        from .notify import _read_token
        if sub == "setup":
            if len(av) < 3: say("Usage:\n  umon tg setup <TOKEN> <CHAT_ID>"); return 1
            on = tgsave.apply(cfg, cp, av[2], av[3] if len(av) > 3 else None); scfg(cfg)
            if not on: say("[OK] Token saved\n     Chat ID missing: umon tg setup <TOKEN> <CHAT_ID>"); return 0
            say("[OK] Telegram notifications on"); tgsave.restart(); return 0
        if sub in ("on", "enable", "start"):
            if not _read_token(tc.get("token_file") or str(cp.parent / "tg-token")): say("[FAIL] TG token empty\n       Run: umon tg setup <TOKEN> <CHAT_ID>"); return 1
            if tc.get("chat_id") in (None, ""): say("[FAIL] Chat ID empty\n       Run: umon tg setup <TOKEN> <CHAT_ID>"); return 1
            tc["enabled"] = True; scfg(cfg); tgsave.restart()
            say("[OK] Telegram notifications on"); return 0
        if sub in ("off", "disable", "stop"):
            tc["enabled"] = False; scfg(cfg)
            if os.geteuid() == 0: sp.run(["systemctl", "disable", "--now", "umontg.service"], capture_output=True)
            for pid in pids("umontg"):
                try: os.kill(pid, signal.SIGTERM)
                except Exception: pass
            tgsave.restart()
            say("[OK] Telegram bot OFF"); return 0
        ps = pids("umontg")
        say(f"TG Bot : {'ONLINE (PID ' + str(ps[0]) + ')' if ps else 'OFF'}\nToken  : {'configured' if _read_token(tc.get('token_file') or str(cp.parent / 'tg-token')) else 'empty'}"); return 0
    return None


def main(argv=None):
    import os, sys
    args = list(sys.argv[1:] if argv is None else argv)
    _enable_umon_colors(args)
    _autosudo(args)
    _rc = _handle_addon_cli(args)
    if _rc is not None:
        return _rc
    args = list(sys.argv[1:] if argv is None else argv)
    if not args:
        from .cli_help import render_adaptive_help
        say(render_adaptive_help())
        return

    sub = args[0].lstrip("/").lower()
    if sub == "block":
        from . import ipblock
        return ipblock.cli(args[1:])
    if sub in ("q", "quarantine") and "cmd_quarantine" in globals():
        cmd_quarantine(args[1:])
        return
    if sub == "setup":
        from .cli_setup import cmd_setup
        cmd_setup(args[1:])
        return
    if sub == "resume":
        for pid in _extract_pids(args[1:]):
            os.kill(pid, 18)
            say(f"[AUTO-HEAL] PID {pid} resumed (SIGCONT).")
        return

    if sub == "kill":
        for pid in _extract_pids(args[1:]):
            os.kill(pid, 9)
            say(f"[KILL] PID {pid} killed (SIGKILL).")
        return

    if sub in ("cloud", "edge"):
        if len(args) <= 1:
            from .cli_status import cmd_status
            cmd_status(args[1:])
            return
        if "cmd_cloud" in globals():
            cmd_cloud(args[1:])
            return

    if sub in ("history", "hist", "log", "logs"):
        from .cli_history import cmd_history
        cmd_history(args[1:])
        return
    if sub == "why":
        from .cli_why import cmd_why
        rc = cmd_why(args[1:])
        if rc:
            sys.exit(rc)
        return
    if sub == "upgrade":
        from umon import upgrade
        return sys.exit(upgrade.main(args[1:]))
    if sub in ("ct", "containers"):
        from umon import containers, procfs
        say(containers.render(containers.top(), containers.runtime_status(procfs.scan()),
                                os.path.exists(containers.CG_ROOT + "/cgroup.controllers")))
        return
    elif sub in ("doctor", "selftest"):
        from .cli_doctor import cmd_doctor
        cmd_doctor(args[1:])
        return

    if sub == "init":
        from .cli_tg import cmd_init
        cmd_init(args[1:])
        return

    if sub == "discover":
        from .cli_tg import cmd_discover
        cmd_discover(args[1:])
        return

    if sub == "tg":
        from .cli_tg import cmd_tg
        cmd_tg(args[1:])
        return

    if sub == "uninstall" and "cmd_uninstall" in globals():
        cmd_uninstall(args[1:])
        return

    if sub in ("version", "-v", "--version") and "cmd_version" in globals():
        cmd_version(args[1:])
        return

    if sub in ("help", "-h", "--help"):
        from .cli_help import render_adaptive_help
        say(render_adaptive_help())
        return
    if sub == "web":
        from . import web
        wc = load_cfg().get("web") or {}
        h, p = str(wc.get("host") or "127.0.0.1"), int(wc.get("port") or 8787)
        if len(args) == 2:
            if args[1].isdigit(): p = int(args[1])
            else: h = args[1]
        elif len(args) >= 3:
            h, p = args[1], int(args[2])
        web.serve(h, p)
        return
    if sub in ("blackbox", "bb"):
        from .cli_bb import _bb_print
        rc = _bb_print(args[1:])
        if rc:
            sys.exit(rc)
        return
    if sub in ("status", "st"):
        from .cli_status import cmd_status
        cmd_status(args[1:])
        return

    if sub == "guard":
        from . import guard, procfs
        if args[1:2] == ["test"]:
            say(guard.drill())
            return
        kill = "--kill" in args[1:]
        procs = procfs.scan()
        if kill:
            fresh = guard.enforce_and_alert(procs, auto_kill=True)
            say(guard.format_report(fresh) if fresh else "[GUARD] no anomalies.")
        else:
            alerts = guard.scan_intrusions(procs)
            say(guard.format_report(alerts) if alerts else "[GUARD] no anomalies.")
        return

    say(f"unknown command: {sub}")
    say("type: umon help")


if __name__ == "__main__":
    main()
