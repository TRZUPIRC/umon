"""Shared config reading for CLI commands."""
from umon_env import UMON_HOME


def load_cfg():
    import json, os
    for p in (os.environ.get("UMON_CONFIG"), str(UMON_HOME / "config" / "config.json"), os.path.expanduser("~/.config/umon/config.json")):
        if p and os.path.exists(p):
            try:
                return json.load(open(p, encoding="utf-8"))
            except Exception:
                pass
    return {}
