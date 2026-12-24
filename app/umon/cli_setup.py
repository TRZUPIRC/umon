"""`umon setup` command."""

from umon_env import UMON_HOME

from .cli_cfg import load_cfg
from .cli_i18n import say, text
from .cli_tz import _parse_tz_spec, _resolve_tz


def _detect_tg_info(cfg):
    import os, glob, json, subprocess
    tg = cfg.get("telegram") or cfg.get("tg") or {}
    from .notify import _read_token
    tok = (
        _read_token(tg.get("token_file") or "") or tg.get("token") or tg.get("bot_token")
        or cfg.get("token") or cfg.get("tg_token")
        or cfg.get("bot_token") or cfg.get("telegram_token")
        or os.environ.get("UMON_TG_TOKEN") or os.environ.get("TELEGRAM_BOT_TOKEN") or ""
    )
    cid = (
        tg.get("chat_id")
        or (tg.get("allowed_chats")[0] if tg.get("allowed_chats") else "")
        or cfg.get("chat_id") or cfg.get("tg_chat_id") or ""
    )
    if not tok:
        for pat in (str(UMON_HOME / "config" / "*.env"), str(UMON_HOME / "config" / "*.json"), os.path.expanduser("~/.config/umon/*.env")):
            for ef in glob.glob(pat):
                try:
                    if ef.endswith(".json"):
                        jd = json.load(open(ef, encoding="utf-8"))
                        jtg = jd.get("telegram") or jd.get("tg") or {}
                        tok = tok or jtg.get("token") or jd.get("token") or jd.get("tg_token") or jd.get("bot_token") or ""
                        cid = cid or jtg.get("chat_id") or jd.get("chat_id") or ""
                    else:
                        for ln in open(ef, encoding="utf-8"):
                            ln = ln.strip()
                            if "=" in ln and not ln.startswith("#"):
                                k, v = ln.split("=", 1)
                                v = v.strip().strip('"').strip("'")
                                if k.strip() in ("UMON_TG_TOKEN", "TELEGRAM_BOT_TOKEN", "BOT_TOKEN", "TG_TOKEN") and v:
                                    tok = v
                                elif k.strip() in ("UMON_CHAT_ID", "TELEGRAM_CHAT_ID", "CHAT_ID", "TG_CHAT_ID") and v and not cid:
                                    cid = v
                except Exception:
                    pass
    if not tok and cid:
        for cmd in (["systemctl", "is-active", "umontg"], ["systemctl", "--user", "is-active", "umontg"]):
            try:
                if subprocess.check_output(cmd, stderr=subprocess.DEVNULL, text=True).strip() == "active":
                    tok = "__systemd_env__"
                    break
            except Exception:
                pass
    return tok, cid


def _save_cfg(cfg):
    import json, os
    cands = [str(UMON_HOME / "config" / "config.json"), os.path.expanduser("~/.config/umon/config.json")]
    for fp in cands:
        try:
            d = os.path.dirname(fp)
            if os.path.exists(fp) or (fp.startswith("/etc/") and os.getuid() == 0) or not fp.startswith("/etc/"):
                os.makedirs(d, exist_ok=True)
                clean = {k: v for k, v in cfg.items() if k not in ("node", "hostname")}
                with open(fp, "w", encoding="utf-8") as f:
                    json.dump(clean, f, indent=2)
                return fp
        except PermissionError:
            continue
    return None


def _setup_time(args, cfg):
    import datetime
    if not args:
        tz_obj, utc_lbl, src = _resolve_tz(cfg)
        now_s = datetime.datetime.now(tz_obj).strftime("%Y-%m-%d %H:%M:%S")
        say("=" * 38)
        say("SETUP TIME / TIME ZONE")
        say("=" * 38)
        say(f"Zone   : {utc_lbl} [{src}]")
        say(f"Time   : {now_s}")
        say("-" * 38)
        say("Change : umon setup time <UTC+8|auto>")
        return

    req = args[0].strip()
    try:
        _, new_val = _parse_tz_spec(req)
    except Exception:
        say(f"[TIME] Invalid zone '{req}' (examples: UTC, UTC+8, -5, Asia/Tokyo, auto).")
        return

    cfg["timezone"] = new_val
    saved_to = _save_cfg(cfg)
    tz_obj, utc_lbl, _ = _resolve_tz(cfg)
    now_s = datetime.datetime.now(tz_obj).strftime("%H:%M:%S")
    say(f"[TIME] Set to '{new_val}' ({utc_lbl} | {now_s})")
    if saved_to:
        say(f"Config : {saved_to}")


def _setup_tg(args, cfg):
    tg = dict(cfg.get("telegram") or cfg.get("tg") or {})
    if not args:
        tok, cid = _detect_tg_info(cfg)
        masked = (tok[:8] + "..." + tok[-4:]) if len(tok) > 12 else ("installed (systemd env)" if tok == "__systemd_env__" else ("set" if tok else "not set"))
        say("=" * 38)
        say("SETUP TELEGRAM BOT")
        say("=" * 38)
        say(f"Token  : {masked}")
        say(f"ChatID : {cid or 'not set'}")
        say("-" * 38)
        say("Change : umon setup tg <TOKEN> <CHAT_ID>")
        return

    tok = args[0].strip()
    if tok.lower() in ("off", "disable", "none"):
        cfg.pop("telegram", None)
        cfg.pop("tg", None)
        _save_cfg(cfg)
        say("[TG] Telegram integration disabled.")
        from . import tgsave
        tgsave.restart()
        return

    from . import tgsave
    cfg["telegram"] = tg
    path = str(UMON_HOME / "config" / "config.json")
    on = tgsave.apply(cfg, path, tok, args[1] if len(args) > 1 else None)
    saved_to = _save_cfg(cfg)
    if not saved_to:
        say("[FAIL] Config not saved (run with sudo).")
        return
    say("[TG] Token saved." if not on else "[TG] Token & Chat ID saved; notifications on.")
    if not on:
        say("Chat ID missing: umon setup tg <TOKEN> <CHAT_ID>")
    say(f"Config : {saved_to}")
    tgsave.restart()


def _setup_cloud(args, cfg):
    ccfg = dict(cfg.get("cloud") or {})
    if not args:
        say("=" * 38)
        say("SETUP CLOUD EDGE")
        say("=" * 38)
        say(f"Worker : {ccfg.get('worker_url') or 'off'}")
        say(f"Ping   : {ccfg.get('ping_url') or 'off'}")
        say("-" * 38)
        say("Change : umon setup cloud <URL|off>")
        return

    act = args[0].strip()
    if act.lower() == "test":
        try:
            from . import exporter
            res = exporter.push_cloud(cfg) if hasattr(exporter, "push_cloud") else None
            say(f"[CLOUD] Test result: {res or 'sent'}")
        except Exception as e:
            say(f"[CLOUD] Test failed: {e}")
        return

    if act.lower() in ("off", "disable", "none"):
        cfg["cloud"] = {}
        _save_cfg(cfg)
        say("[CLOUD] Cloud integration disabled.")
        return

    ccfg["worker_url"] = act
    if len(args) > 1:
        ccfg["ping_url"] = args[1].strip()
    cfg["cloud"] = ccfg
    saved_to = _save_cfg(cfg)
    say("[CLOUD] Cloud URL saved.")
    if saved_to:
        say(f"Config : {saved_to}")


def _setup_alert(args, cfg):
    th = dict(cfg.get("thresholds") or {})
    if not args:
        say("=" * 38)
        say("ALERT THRESHOLD SETUP")
        say("=" * 38)
        say(f"CPU Max: {th.get('cpu_pct', 85.0)}%")
        say(f"RAM Max: {th.get('mem_pct', 85.0)}%")
        say("-" * 38)
        say("Change : umon setup alert <CPU%> <RAM%>")
        return

    try:
        cpu_l = float(args[0])
        ram_l = float(args[1]) if len(args) > 1 else float(th.get("mem_pct", 85.0))
        th["cpu_pct"] = max(10.0, min(100.0, cpu_l))
        th["ram_pct"] = max(10.0, min(100.0, ram_l))
        cfg["thresholds"] = th
        saved_to = _save_cfg(cfg)
        say(f"[ALERT] Thresholds set: CPU {th['cpu_pct']}% | RAM {th['ram_pct']}%")
        if saved_to:
            say(f"Config : {saved_to}")
    except ValueError:
        say("[ALERT] Enter valid percentages (e.g. umon setup alert 85 85).")


def _setup_show(cfg):
    _, utc_lbl, src = _resolve_tz(cfg)
    _tok, _cid = _detect_tg_info(cfg)
    has_tg = "on" if _tok else "off"
    ccfg = cfg.get("cloud") or {}
    has_cl = "on" if (ccfg.get("worker_url") or ccfg.get("ping_url")) else "off"
    th = cfg.get("thresholds") or {}
    say("=" * 38)
    say("ACTIVE UMON CONFIGURATION")
    say("=" * 38)
    say(f"Time   : {utc_lbl} [{src}]")
    say(f"Tele   : {has_tg} (chat={_cid or '-'})")
    say(f"Cloud  : {has_cl}")
    say(f"Alert  : CPU>{th.get('cpu_pct', 85.0)}% | RAM>{th.get('mem_pct', 85.0)}%")
    say("-" * 38)
    say("Submenu: setup <time|tg|cloud|alert>")


def _setup_web(cfg):
    """Port, tunnel, TLS. A running web server is restarted."""
    import os, subprocess, sys
    from . import adminlease, webflow
    from .cli_web import _web_pids
    from .web import _target_linux_user
    wc = cfg.setdefault("web", {})
    running = bool(_web_pids())
    ans = webflow.ask_network(wc, running=running)
    webflow.apply_network(wc, ans, adminlease.web_state_dir(), _target_linux_user())
    return running


def cmd_setup(args=None):
    import os, signal, subprocess, sys, time
    args = args or []
    cfg = load_cfg()
    web_only = args == ["web"]

    if args and not web_only:
        topic = args[0].lower()
        rest = args[1:]
        if topic in ("time", "tz", "timezone"):
            _setup_time(rest, cfg)
        elif topic in ("tg", "telegram", "bot"):
            _setup_tg(rest, cfg)
        elif topic in ("cloud", "edge", "worker"):
            _setup_cloud(rest, cfg)
        elif topic in ("alert", "threshold", "limit"):
            _setup_alert(rest, cfg)
        elif topic in ("show", "info", "list", "status"):
            _setup_show(cfg)
        else:
            say("Options: time | tg | cloud | alert | show")
        return

    if os.environ.get("UMON_TG") == "1" or not sys.stdin.isatty():
        say("Run this from a terminal: umon setup")
        return

    from . import adminlease, webaccount, webflow
    from .cli_web import _web_pids
    from .web import _target_linux_user
    folder = adminlease.web_state_dir()
    try:
        if not webaccount.exists(folder):
            if not webaccount.prompt(folder, _target_linux_user()):
                return
        elif not web_only and webflow.yes(input, text("Change web account?")):
            if not webaccount.prompt(folder, _target_linux_user()):
                return
        say()
        running = _setup_web(cfg)
        _save_cfg(cfg)
        if not web_only:
            say()
            if webflow.yes(input, text("Set up Telegram?")):
                token = input(text("Bot token: ")).strip()
                chat = input("Chat ID: ").strip()
                if token and chat:
                    _setup_tg([token, chat], cfg)
    except (EOFError, KeyboardInterrupt):
        say("\nCancelled.")
        return
    except OSError as e:
        say("[FAIL] %s" % e)
        return

    for pid in (_web_pids() if running else []):
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            pass
    say("\nSaved.")
    if running or web_only:
        time.sleep(1)
        subprocess.run([sys.executable, "-m", "umon.cli", "web", "on"], stdin=subprocess.DEVNULL)
