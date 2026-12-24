"""Store Telegram settings the way the daemon and bot read them: the token in telegram.token_file."""
import os


def _lock_down(path):
    """root install: root:umon 0640 (the non-root bot reads it); otherwise owner only."""
    mode = 0o600
    if os.geteuid() == 0:
        try:
            import grp
            os.chown(path, 0, grp.getgrnam("umon").gr_gid)
            mode = 0o640
        except KeyError:
            pass
    os.chmod(path, mode)


def apply(cfg, config_path, token, chat_id=None):
    """Write the token file and update cfg["telegram"] in place (the caller saves cfg).
    Returns True when enabled; without a chat id it stays off (an enabled bot without one is an invalid config)."""
    tg = cfg.get("telegram") or {}
    path = os.path.join(os.path.dirname(os.path.abspath(str(config_path))), "tg-token")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(token.strip() + "\n")
    _lock_down(path)
    for k in ("token", "bot_token"):
        tg.pop(k, None)
    if chat_id not in (None, ""):
        cid = str(chat_id).strip()
        tg["chat_id"] = int(cid) if cid.lstrip("-").isdigit() else cid
    tg["token_file"] = path
    tg["enabled"] = tg.get("chat_id") not in (None, "")
    cfg["telegram"] = tg
    return tg["enabled"]


def restart():
    """Reload the services after a change (root + systemd only)."""
    if os.geteuid() == 0:
        from .cli_tg import restart_umon_services
        restart_umon_services()
    else:
        print("Restart the umon daemon to apply the change.")
