"""Service memory leak detection: the RSS floor of one PID keeps rising over a long window.

Pure: the caller passes the state dict, the clock, the PID and its RSS. Loaded only when enabled.
Comparing the lowest value of each quarter ignores short spikes (caches, garbage collection).
"""
SAMPLES = 36            # per window, so the state stays small whatever the window length


def update(st, now_ms, pid, rss_mb, hours):
    """Adds a sample when due. A restart (new PID) or a clock jump back restarts the history. -> True if changed."""
    s = st.setdefault("samples", [])
    changed = False
    if s and (pid != st.get("pid") or now_ms < s[-1][0]):
        del s[:]
        changed = True
    st["pid"] = pid
    step = hours * 3600000 // SAMPLES
    if not s or now_ms - s[-1][0] >= step:
        s.append([now_ms, round(rss_mb, 1)])
        while now_ms - s[0][0] > hours * 3600000:
            s.pop(0)
        changed = True
    return changed


def growth(st, hours, min_mb, min_percent):
    """-> (first floor, last floor) in MB when the memory looks leaked, otherwise None."""
    s = st.get("samples") or []
    window = hours * 3600000
    if len(s) < SAMPLES // 2 or s[-1][0] - s[0][0] < window - 2 * (window // SAMPLES):
        return None
    span = s[-1][0] - s[0][0]
    quarters = [[], [], [], []]
    for t, v in s:
        quarters[min(3, (t - s[0][0]) * 4 // span)].append(v)
    if not all(quarters):
        return None                     # a long gap in sampling: cannot judge
    low = [min(q) for q in quarters]
    if any(b <= a for a, b in zip(low, low[1:])):
        return None
    grown = low[-1] - low[0]
    return (low[0], low[-1]) if grown >= min_mb and grown >= low[0] * min_percent / 100.0 else None
