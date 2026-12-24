"""`umon bb` command and evidence chain status."""
import os

from umon_env import UMON_HOME

from .cli_cfg import load_cfg


from .cli_i18n import say


def _bb_dirs():
    """(data_dir, secret_dir) for blackbox dumps; unreadable config (non-root CLI) -> UMON_HOME default."""
    from . import chain
    base = ((load_cfg().get("paths") or {}).get("base")) or str(UMON_HOME / "data")
    return base, chain.secret_dir_for(base)


def _bb_chain_report():
    from . import chain
    d, sd = _bb_dirs()
    return chain.verify(d, sd)


def _bb_print(args=None):
    """umon bb [verify]: blackbox summary + HMAC chain status. Exit code: 0 intact, 1 invalid, 2 attention/unproven."""
    import glob, json
    from pathlib import Path
    from . import blackbox, chain
    args = args or []
    d_dir, _sd = _bb_dirs()
    if args and args[0] in ("export", "export-key", "check"):
        from . import evidence
        return evidence.cli(args, d_dir, _sd, load_cfg(), tg_ctx=os.environ.get("UMON_TG") == "1")
    rep = _bb_chain_report()
    if args and args[0] in ("verify", "v"):
        say("UMON BLACKBOX CHAIN (HMAC-SHA256)")
        say("-" * 38)
        say(f"Files  : {rep['files']} ({rep['chained']} chained, {rep['legacy']} legacy) in {d_dir}")
        say(f"Status : {rep['status']} -- {chain.summary(rep)}")
        for lv, msg in rep["items"]:
            say(f"  [{lv}] {msg}")
        return {"OK": 0, "NONE": 0, "LEGACY": 0, "FAIL": 1}.get(rep["status"], 2)
    psi = blackbox.read_psi()
    dumps = sorted(glob.glob(os.path.join(d_dir, "blackbox-*.json")), reverse=True)
    say("======================================")
    say("UMON FLIGHT RECORDER (BLACKBOX)")
    say("======================================")
    say(f"PSI Pressure : cpu={psi.get('cpu','n/a')} mem={psi.get('memory','n/a')} io={psi.get('io','n/a')}")
    say(f"Crash dumps  : {len(dumps)} files in {d_dir}")
    say(f"HMAC chain   : {chain.summary(rep)}")
    if rep["status"] in ("FAIL", "WARN"):
        say("               details: umon bb verify")
    if dumps:
        try:
            latest = json.loads(Path(dumps[0]).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            say(f"Latest       : {os.path.basename(dumps[0])} (unreadable: {exc.__class__.__name__})")
            return 1 if rep["status"] == "FAIL" else 0
        say(f"Latest       : {os.path.basename(dumps[0])}")
        say(f"Trigger      : {latest.get('trigger','-')}")
        say(f"Baseline     : load={latest.get('baseline',{}).get('load1')} mem={latest.get('baseline',{}).get('mem_pct')}%")
        say(f"Frame        : {len(latest.get('frames') or [])} (backend {latest.get('backend','-')})")
    return 1 if rep["status"] == "FAIL" else 0
