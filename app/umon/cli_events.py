"""Reading of the 6-hour history and events, used by `status` and `history`."""

from umon_env import UMON_HOME



def _read_6h_history():
    import json, os, time
    now = time.time()
    cands = [
        str(UMON_HOME / "data" / "history_6h.jsonl"),
        f"/tmp/.umon_state_{os.getuid()}/history_6h.jsonl",
        str(UMON_HOME / "data" / "history_1h.jsonl"),
    ]
    rows = []
    for fp in cands:
        if os.path.exists(fp):
            try:
                with open(fp, encoding="utf-8") as f:
                    for ln in f:
                        try:
                            obj = json.loads(ln)
                            if now - float(obj.get("ts", 0)) <= 21600:
                                rows.append(obj)
                        except Exception:
                            pass
                if rows:
                    break
            except Exception:
                pass
    return rows


def _read_events(hours=6, query=""):
    import json, os, time
    now = time.time()
    cutoff = hours * 3600
    q = (query or "").strip().lower()
    cands = [str(UMON_HOME / "data" / "events_6h.jsonl"), f"/tmp/.umon_state_{os.getuid()}/events_6h.jsonl"]
    seen = set()
    rows = []
    for fp in cands:
        if os.path.exists(fp):
            try:
                with open(fp, encoding="utf-8") as f:
                    for ln in f:
                        try:
                            obj = json.loads(ln)
                            ts = float(obj.get("ts", 0))
                            if now - ts > cutoff:
                                continue
                            sig = (round(ts, 0), obj.get("type"), obj.get("pid"), obj.get("detail"))
                            if sig in seen:
                                continue
                            seen.add(sig)
                            if q:
                                hay = f"{obj.get('type','')} {obj.get('pid','')} {obj.get('comm','')} {obj.get('detail','')}".lower()
                                if q not in hay:
                                    continue
                            rows.append(obj)
                        except Exception:
                            pass
            except Exception:
                pass
    rows.sort(key=lambda x: float(x.get("ts", 0)), reverse=True)
    return rows
