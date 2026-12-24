"""Time zone and clock formatting for CLI output."""
from .cli_cfg import load_cfg

_TZ_ALIASES = {
    "utc": "UTC",
    "gmt": "UTC",
}


def _utc_label(dt):
    utcoff = dt.utcoffset()
    if utcoff is None:
        return "UTC"
    tot_m = int(utcoff.total_seconds() // 60)
    if tot_m == 0:
        return "UTC"
    sign = "+" if tot_m > 0 else "-"
    tot_m = abs(tot_m)
    hh, mm = divmod(tot_m, 60)
    return f"UTC{sign}{hh}" if mm == 0 else f"UTC{sign}{hh}:{mm:02d}"


def _parse_tz_spec(spec):
    import datetime, re
    try:
        from zoneinfo import ZoneInfo
    except ImportError:
        from datetime import timezone as _tz, timedelta as _td
        def ZoneInfo(name):
            return _tz(_td(hours=8)) if 'Makassar' in name or 'Asia' in name else _tz.utc

    raw = (spec or "").strip()
    low = raw.lower()
    if low in ("", "auto", "default", "vps", "system", "local"):
        return None, "auto"
    if low in _TZ_ALIASES:
        zi = ZoneInfo(_TZ_ALIASES[low])
        return zi, "UTC"

    m = re.match(r"^(?:utc|gmt)?([+-])(\d{1,2})(?::?(\d{2}))?$", low)
    if m:
        sign = 1 if m.group(1) == "+" else -1
        hh = int(m.group(2))
        mm = int(m.group(3) or 0)
        if hh <= 14 and mm < 60:
            delta = datetime.timedelta(hours=sign * hh, minutes=sign * mm)
            tz_obj = datetime.timezone(delta)
            lbl = _utc_label(datetime.datetime.now(tz_obj))
            return tz_obj, lbl

    zi = ZoneInfo(raw)
    return zi, raw


def _resolve_tz(cfg=None):
    import datetime, os

    cfg = cfg if cfg is not None else load_cfg()
    raw = (os.environ.get("UMON_TZ") or cfg.get("timezone") or "auto").strip()
    try:
        tz_obj, norm = _parse_tz_spec(raw)
        if tz_obj is None:
            now_dt = datetime.datetime.now().astimezone()
            return now_dt.tzinfo, _utc_label(now_dt), "system (auto)"
        now_dt = datetime.datetime.now(tz_obj)
        return tz_obj, _utc_label(now_dt), f"custom ({norm})"
    except Exception:
        now_dt = datetime.datetime.now().astimezone()
        return now_dt.tzinfo, _utc_label(now_dt), "system (auto)"

_DAYS = ("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday")

_MONTHS = ("", "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def _header_time_line(cfg=None):
    import datetime
    tz_obj, utc_lbl, _ = _resolve_tz(cfg)
    now_dt = datetime.datetime.now(tz_obj)
    day = _DAYS[now_dt.weekday()][:3]
    mon = _MONTHS[now_dt.month]
    left_dt = f"{day}, {now_dt.day:02d} {mon} {now_dt.year}"
    right_tm = f"{now_dt.strftime('%H:%M')} ({utc_lbl})"
    gap = max(1, 38 - len(left_dt) - len(right_tm))
    return f"{left_dt}{' ' * gap}{right_tm}"[:38]


def _fmt_ts(ts, fmt="%H:%M", cfg=None):
    import datetime
    tz_obj, _, _ = _resolve_tz(cfg)
    return datetime.datetime.fromtimestamp(float(ts), tz=tz_obj).strftime(fmt)
