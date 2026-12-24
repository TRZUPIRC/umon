"""Used by install.sh: `ask <dir>` asks before installing, `apply <dir>` applies afterwards."""
import json
import os
import sys
from pathlib import Path

from . import webaccount, webflow
from .cli_i18n import say, text


def ask(tmp, owner, account_only=False):
    ans = {"enable": account_only}
    if not account_only:
        ans["enable"] = webflow.yes(input, text("Enable the web admin panel? (the status page is always on)"))
        if ans["enable"]:
            say(webflow.NOTICE)
    if ans["enable"]:
        if account_only:
            print("Web UI now has its own login.")
        if not webaccount.prompt(tmp, owner):
            return 1
        if not account_only:
            print()
            ans["network"] = webflow.ask_network({})
    (Path(tmp) / "answers.json").write_text(json.dumps(ans), encoding="utf-8")
    print()
    return 0


def apply(tmp, owner):
    from . import adminlease
    from .cli_cfg import load_cfg
    from .cli_setup import _save_cfg
    try:
        ans = json.loads((Path(tmp) / "answers.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return 0
    if not ans.get("enable"):
        return 0
    folder = adminlease.web_state_dir()
    webaccount.save(folder, webaccount.load(tmp), owner)
    if "network" in ans:
        cfg = load_cfg()
        wc = cfg.setdefault("web", {})
        webflow.apply_network(wc, ans["network"], folder, owner)
        wc["enabled"] = True
        _save_cfg(cfg)
    return 0


def main(argv):
    step, tmp = argv[0], argv[1]
    owner = os.environ.get("UMON_OWNER") or "root"
    try:
        if step == "ask":
            return ask(tmp, owner, "--account" in argv)
        return apply(tmp, owner)
    except (EOFError, KeyboardInterrupt):
        print("\nCancelled.")
    except OSError as e:
        print("[FAIL] %s" % e)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
