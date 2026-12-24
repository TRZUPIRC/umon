"""Interactive Setup Wizard v1.5.0 — quick 15-second configuration for public users."""
import json
import os
from . import guard


def run_init(cfg_path):
    print("=== UMON v1.5.0 SETUP WIZARD ===")
    node = input(f"1. VPS identity name [{os.uname().nodename}]: ").strip() or os.uname().nodename
    tg_tok = input("2. Telegram Bot token (Enter to skip): ").strip()
    tg_cid = input("3. Admin Telegram chat ID (Enter to skip): ").strip()
    w_url = input("4. Cloudflare Worker / Healthchecks ping URL (Enter to skip): ").strip()

    ports = sorted(guard.listening_ports())
    print(f"   Active local ports detected: {ports if ports else 'none'}")

    cfg = {}
    if os.path.exists(cfg_path):
        try:
            cfg = json.load(open(cfg_path, encoding="utf-8"))
        except Exception:
            cfg = {}

    cfg["node_name"] = node
    cfg.setdefault("heartbeat_seconds", 30)
    cfg.setdefault("vps", {"enabled": True, "disk_path": "/"})
    cfg.setdefault("processes", [])

    if tg_tok and tg_cid.lstrip("-").isdigit():
        from . import tgsave
        cid = int(tg_cid)
        tgsave.apply(cfg, cfg_path, tg_tok, cid)
        cfg["telegram"]["commands"] = {"enabled": True, "allowed_user_ids": [cid], "kill": {"enabled": False}}

    if w_url:
        ccfg = cfg.setdefault("cloud", {})
        if "hc-ping.com" in w_url or "healthchecks" in w_url or "uptime" in w_url:
            ccfg["ping_url"] = w_url
        else:
            ccfg["worker_url"] = w_url

    os.makedirs(os.path.dirname(cfg_path), exist_ok=True)
    with open(cfg_path, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)
    from .tgsave import _lock_down
    _lock_down(cfg_path)
    print(f"[OK] Configuration saved to {cfg_path}. Run: sudo systemctl restart umondb umontg")
