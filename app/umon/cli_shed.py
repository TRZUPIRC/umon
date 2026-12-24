"""`umon shed plan|set|first|never|hold|status`: inspect and steer load shedding.

Choices go to data/shed-overrides.json and data/shed.hold; the running daemon reloads both when they change.
"""
import json
import os
import time

from . import cfg as cfgmod
from . import mute, shed, util
from .cli_cfg import load_cfg

USAGE = ("usage: umon shed plan | status\n"
         "       umon shed set <name> low|medium|high|never|auto|manual|default\n"
         "       umon shed first <name> [off]\n"
         "       umon shed never <name>\n"
         "       umon shed hold <duration>|off      (30m, 2h; max 24h)")


from .cli_i18n import say


def _state(base):
    try:
        with open(os.path.join(base, "shed.state.json"), encoding="utf-8") as f:
            st = json.load(f)
        return st if isinstance(st, dict) else {}
    except (OSError, ValueError):
        return {}


def _hold_left(base):
    try:
        with open(os.path.join(base, "shed.hold"), encoding="utf-8") as f:
            return max(0, int(float(f.read().strip()) - time.time()))
    except (OSError, ValueError, OverflowError):
        return 0


def _status(raw, base):
    st = _state(base)
    mode = ((raw.get("shed") or {}).get("mode") or "off") if raw else st.get("mode", "unknown")
    say("Shed mode: %s" % mode)
    if mode != "off":
        if not st:
            say("No state yet: is the umon daemon running?")
        else:
            say("State: %s (internal modules level %s), last change %s" % (
                st.get("state"), st.get("t2_level"), time.strftime("%d/%m %H:%M", time.localtime(st.get("ts", 0)))))
            say("Stopped by shed: %s" % (", ".join(st.get("shed") or []) or "-"))
            if st.get("manual"):
                say("Waiting for a manual start: %s" % ", ".join(st["manual"]))
    left = _hold_left(base)
    if left:
        say("Hold: nothing will be stopped for %dm more" % ((left + 59) // 60))
    return 0


def run(argv):
    sub = argv[0].lower() if argv else "status"
    args = argv[1:]
    raw = load_cfg()
    full = cfgmod.deep_merge(cfgmod.DEFAULTS, raw)
    base = full["paths"]["base"]
    if sub in ("status", "st") and not args:
        return _status(raw, base)
    if sub not in ("plan", "set", "first", "never", "hold"):
        say(USAGE)
        return 2
    try:
        sc = shed.load_cfg(full.get("shed"))
    except shed.ShedConfigError as exc:
        say("Invalid shed config: %s" % exc)
        return 1

    if sub == "hold":
        minutes = 0 if args == ["off"] else (mute.parse_duration(args[0]) if len(args) == 1 else None)
        if minutes is None:
            say(USAGE)
            return 2
        until = int(time.time()) + minutes * 60 if minutes else 0
        util.atomic_write(os.path.join(base, "shed.hold"), ("%d\n" % until).encode("ascii"), mode=0o644)
        say("Hold set: nothing will be stopped for %d min." % minutes if minutes else "Hold released.")
        return 0

    path = os.path.join(base, "shed-overrides.json")
    ov = shed.load_overrides(path)
    plan = shed.build_plan(sc, full.get("processes"), ov)
    if sub == "plan":
        if args:
            say(USAGE)
            return 2
        say("Shed mode: %s. Stop order (first = stopped first):" % sc["mode"])
        say("\n".join(shed.describe_plan(plan, min_gain_mb=sc["tier1"]["min_gain_mb"])) or "  (no services registered)")
        return 0

    name = args[0] if args else None
    value = args[1].lower() if len(args) > 1 else None
    ok = (sub == "set" and len(args) == 2 and value in ("low", "medium", "high", "never", "auto", "manual", "default")) \
        or (sub == "first" and (len(args) == 1 or (len(args) == 2 and value == "off"))) \
        or (sub == "never" and len(args) == 1)
    if not ok:
        say(USAGE)
        return 2
    names = [t.name for t in plan]
    if name not in names:
        say("Unknown service: %s. Registered: %s" % (name, ", ".join(names) or "none"))
        return 1
    target = plan[names.index(name)]
    # Protected services (sshd, systemd, umon itself) can never be made stoppable.
    protected = shed._hard_never(name, target.unit, target.comm)
    if protected and (sub == "first" and value != "off" or sub == "set" and value in ("low", "medium", "high")):
        say("%s is protected and is never stopped." % name)
        return 1

    if sub == "never":
        sub, value = "set", "never"
    if sub == "first":
        ov["first"] = [n for n in ov["first"] if n != name]
        if value != "off":
            ov["first"].append(name)
            if ov["class"].get(name) == "never":
                del ov["class"][name]
            if shed.build_plan(sc, full.get("processes"), ov)[names.index(name)].cls == "never":
                say("%s is class 'never' in the config; set another class first." % name)
                return 1
    elif value in ("auto", "manual"):
        ov["recover"][name] = value
    elif value == "default":
        ov["class"].pop(name, None)
        ov["recover"].pop(name, None)
        ov["first"] = [n for n in ov["first"] if n != name]
    else:
        ov["class"][name] = value
        ov["first"] = [n for n in ov["first"] if n != name]
    shed.save_overrides(path, ov)
    say("Saved.%s" % (" Shed is off (shed.mode), so nothing is stopped yet." if sc["mode"] == "off" else ""))
    return 0
