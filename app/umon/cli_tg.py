"""`umon tg`, `discover`, `init` commands."""
import json
import os
import re
import subprocess
import sys
import time

from umon_env import UMON_HOME

from . import procfs
from .cli_help import render_adaptive_help
from .util import lazy

secrets = lazy("secrets")
shutil = lazy("shutil")
urllib_parse = lazy("urllib.parse")
urllib_request = lazy("urllib.request")

CFG_PATH = os.environ.get("UMON_CONFIG", str(UMON_HOME / "config" / "config.json"))

APP_DIR = str(UMON_HOME / "app")


from .cli_i18n import say, text


def load_raw_cfg():
    with open(CFG_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def save_raw_cfg(c):
    with open(CFG_PATH, "w", encoding="utf-8") as f:
        json.dump(c, f, indent=2, ensure_ascii=False)
        f.write("\n")


def tg_api(api_base, token, method, params=None, timeout=15):
    url = "%s/bot%s/%s" % (api_base.rstrip("/"), token, method)
    data = urllib_parse.urlencode(params or {}).encode("utf-8")
    req = urllib_request.Request(url, data=data)
    with urllib_request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8"))


def restart_umon_services():
    if not shutil.which("systemctl"):
        return
    c = load_raw_cfg()
    tg = c.get("telegram", {})
    want_ctl = bool(tg.get("enabled") and tg.get("commands", {}).get("enabled"))
    for svc in sorted(os.listdir("/etc/systemd/system")):
        if not svc.endswith(".service"):
            continue
        p = os.path.join("/etc/systemd/system", svc)
        try:
            txt = open(p, "r", encoding="utf-8", errors="ignore").read()
        except OSError:
            continue
        if "umon.collector" in txt:
            subprocess.run(["systemctl", "restart", svc], check=False)
        elif "umon.ctl" in txt:
            if want_ctl:
                subprocess.run(["systemctl", "enable", "--now", svc], check=False)
                subprocess.run(["systemctl", "restart", svc], check=False)
            else:
                subprocess.run(["systemctl", "disable", "--now", svc], check=False)


def pair_chat(api_base, token, mode):
    old = tg_api(api_base, token, "getUpdates", {"timeout": 1})
    offset = old["result"][-1]["update_id"] + 1 if old.get("result") else 0
    code = "PAIR-%s" % secrets.token_hex(3).upper()
    if mode == "dm":
        say("\n==> Open the bot in Telegram and send:  /start %s" % code)
    else:
        say("\n==> Add the bot as Admin in the Channel/Group, then send:  /bind %s" % code)
    say("Waiting for Telegram confirmation (90 s limit)...")

    deadline = time.time() + 90
    while time.time() < deadline:
        try:
            res = tg_api(api_base, token, "getUpdates", {"offset": offset, "timeout": 10}, timeout=15)
            for u in res.get("result", []):
                offset = u["update_id"] + 1
                msg = u.get("message") or u.get("channel_post") or {}
                text = (msg.get("text") or "").strip()
                chat = msg.get("chat", {})
                cid, ctype = chat.get("id"), chat.get("type", "")
                uid = (msg.get("from") or {}).get("id")
                if code in text and cid is not None:
                    if mode == "dm" and ctype == "private":
                        return cid, uid
                    if mode == "channel" and ctype in ("channel", "group", "supergroup"):
                        try:
                            tg_api(api_base, token, "deleteMessage",
                                   {"chat_id": cid, "message_id": msg.get("message_id")}, timeout=5)
                        except Exception:
                            pass
                        return cid, uid
        except KeyboardInterrupt:
            say("\nCancelled.")
            sys.exit(1)
        except Exception:
            time.sleep(2)
    return None, None


def cmd_tg(args):
    sub = args[0].lower() if args else "status"
    if sub in ("help", "-h", "--help"):
        say(render_adaptive_help())
        return
    if sub == "web":
        from . import web
        h, p = "127.0.0.1", 8787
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
    c = load_raw_cfg()
    tg = c.setdefault("telegram", {})
    api_base = tg.get("api_base", "https://api.telegram.org")
    tok_file = tg.get("token_file", str(UMON_HOME / "config" / "tg-token"))

    if sub == "status":
        say("Telegram : %s" % ("ACTIVE" if tg.get("enabled") else "INACTIVE (Full CLI)"))
        say("Chat ID  : %s" % tg.get("chat_id", "-"))
        say("Commands : %s" % ("ACTIVE" if tg.get("commands", {}).get("enabled") else "INACTIVE"))
        return

    if sub == "test":
        os.execvpe(sys.executable, [sys.executable, "-m", "umon.collector", "--config", CFG_PATH, "--test-telegram"],
                   dict(os.environ, PYTHONPATH=APP_DIR))

    if os.geteuid() != 0:
        say("Run with sudo: sudo umon tg %s" % sub)
        sys.exit(1)

    if sub == "disable":
        tg["enabled"] = False
        tg.setdefault("commands", {})["enabled"] = False
        save_raw_cfg(c)
        restart_umon_services()
        say("Telegram disabled. Umon is running in Full CLI mode.")
        return

    if sub in ("enable", "switch"):
        old_tok = open(tok_file).read().strip() if os.path.exists(tok_file) else ""
        if old_tok and sub == "switch":
            token = old_tok
        elif old_tok:
            ans = input(text("Token already saved. Use the existing token? [Y/n]: ")).strip().lower()
            token = old_tok if ans in ("", "y", "yes") else input(text("Enter the new Bot Token: ")).strip()
        else:
            token = input(text("Enter the Bot Token from @BotFather: ")).strip()
        if not token:
            sys.exit(1)

        me = tg_api(api_base, token, "getMe")
        if not me.get("ok"):
            say("Invalid token.")
            sys.exit(1)
        say("Connected to bot: @%s" % me["result"].get("username", "unknown"))
        say("\nChoose the notification target:\n  [1] Private DM\n  [2] Telegram Channel / Group")
        mode = "channel" if input(text("Choice [1/2]: ")).strip() == "2" else "dm"

        cid, uid = pair_chat(api_base, token, mode)
        if cid is None:
            say("Timeout: pairing code not received within 90 seconds.")
            sys.exit(1)

        os.umask(0o077)
        with open(tok_file, "w", encoding="utf-8") as f:
            f.write(token + "\n")
        shutil.chown(tok_file, user="root", group="umon")
        os.chmod(tok_file, 0o640)

        tg["enabled"] = True
        tg["token_file"] = tok_file
        tg["chat_id"] = int(cid) if str(cid).lstrip("-").isdigit() else cid
        cmds = tg.setdefault("commands", {})
        cmds["enabled"] = True
        allowed = set(cmds.get("allowed_user_ids") or [])
        if uid:
            allowed.add(int(uid))
        elif mode == "channel" and not allowed:
            raw_uid = input(text("Optional - your personal Telegram ID for /umon commands (leave empty if not needed): ")).strip()
            if raw_uid.isdigit():
                allowed.add(int(raw_uid))
        cmds["allowed_user_ids"] = sorted(allowed)
        save_raw_cfg(c)

        tg_api(api_base, token, "sendMessage", {
            "chat_id": cid,
            "text": "✅ Umon connected (%s). Type /umon status to check the server." % mode.upper()
        })
        restart_umon_services()
        say("\nSuccess! Telegram is active (Chat ID: %s)." % cid)
        return

    say("Usage: umon tg <enable | switch | disable | test | status>")


def cmd_discover(args):
    from . import cfg as cfgmod
    c = load_raw_cfg()
    run_user = c.get("run_user") or cfgmod.DEFAULTS["run_user"]
    import pwd
    try:
        target_uid = pwd.getpwnam(run_user).pw_uid
    except KeyError:
        target_uid = None

    ignore_comms = {"bash", "sh", "zsh", "fish", "sshd", "systemd", "(sd-pam)", "tmux", "screen", "ps", "python3"}
    procs = procfs.scan()
    found = []
    for pid, info in sorted(procs.items()):
        try:
            st = os.stat("/proc/%d" % pid)
        except OSError:
            continue
        if target_uid is not None and st.st_uid != target_uid:
            continue
        if info["ppid"] in procs and procs[info["ppid"]]["comm"] == info["comm"]:
            continue
        cl = procfs.cmdline(pid) or ""
        if not cl or "umon." in cl:
            continue
        comm = info["comm"]
        if comm in ignore_comms and not any(x in cl for x in (".py", ".js", "bot")):
            continue
        toks = cl.split()
        label = os.path.basename(toks[1]) if comm.startswith("python") and len(toks) > 1 else comm
        label = re.sub(r"[^A-Za-z0-9._-]", "-", label)[:32] or comm
        found.append((pid, label, comm, cl))

    say("Active apps owned by user '%s':" % run_user)
    if not found:
        say("  (no active app processes found)")
        return
    for pid, label, comm, cl in found:
        say("  - PID %-6d | %-18s | %s" % (pid, label, cl[:72]))

    if "--apply" not in args:
        say("\nRun 'sudo umon discover --apply' to register them automatically in %s" % CFG_PATH)
        return
    if os.geteuid() != 0:
        say("sudo required for --apply")
        sys.exit(1)

    existing = {p["name"] for p in c.get("processes", [])}
    added = 0
    for pid, label, comm, cl in found:
        name = label.replace(".py", "").replace(".js", "")
        if name in existing or any(name in p.get("match_contains", []) for p in c.get("processes", [])):
            continue
        existing.add(name)
        c.setdefault("processes", []).append({
            "name": name,
            "display_name": name,
            "comm": comm,
            "match_contains": [cl.split()[0]] if comm not in ("python3", "python", "node") else cl.split()[:2],
            "tls": False
        })
        added += 1
    save_raw_cfg(c)
    restart_umon_services()
    say("Done: %d new services added and Umon restarted." % added)


def cmd_init(args):
    from . import wizard
    cfg_path = os.environ.get("UMON_CONFIG") or (str(UMON_HOME / "config" / "config.json") if os.geteuid() == 0 else os.path.expanduser("~/.config/umon/config.json"))
    wizard.run_init(cfg_path)
