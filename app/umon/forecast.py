"""Disk-full forecast (T19): one disk sample per hour for the last 72 h, straight-line fit of used space.

Pure: the caller passes the state dict, the clock, and the sysinfo.disk_free() result. Loaded only when enabled.
"""
STEP_MS = 3600000
KEEP_MS = 72 * STEP_MS
MIN_SPAN_MS = 24 * STEP_MS          # less history than this = no forecast


def update(st, now_ms, disk):
    """Adds a sample (at most one per hour). A big cleanup, a new disk size, or a clock jump back restarts the history."""
    s = st.setdefault("samples", [])
    used, total = disk["usedMb"], disk["totalMb"]
    if s and (total != st.get("total") or now_ms < s[-1][0] or s[-1][1] - used > max(500, total * 0.02)):
        del s[:]
    st["total"] = total
    if s and now_ms - s[-1][0] < STEP_MS:
        return False
    s.append([now_ms, used])
    while s and now_ms - s[0][0] > KEEP_MS:
        s.pop(0)
    return True


def days_left(st, free_mb):
    """Days until free space runs out at the fitted growth rate, or None (too little history, or not growing)."""
    s = st.get("samples") or []
    if len(s) < 12 or s[-1][0] - s[0][0] < MIN_SPAN_MS:
        return None
    n = float(len(s))
    mx = sum(t for t, _ in s) / n
    my = sum(u for _, u in s) / n
    den = sum((t - mx) ** 2 for t, _ in s)
    per_day = sum((t - mx) * (u - my) for t, u in s) / den * 86400000.0 if den else 0.0
    return free_mb / per_day if per_day >= 1.0 else None          # under 1 MB/day counts as flat
