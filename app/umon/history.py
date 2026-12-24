import sys as _s; from pathlib import Path as _P; _s.path.insert(0, str(_P(__file__).resolve().parents[2])); from umon_env import UMON_HOME
"""Search of the umon crash history (read-only, standard library, Python 3.6).

Source: ledger.jsonl (persistent crash records). Writes nothing, never touches services.

Techniques:
  * Structured query language: kind:segfault  sev:critical  process:bot  signal:KILL  module:mymodule  exit:1
    recovered:no  since:2h  until:30m  date:2026-11-06  hour:2-4  downtime>60  attempt>=2  -kind:unknown
  * Free text ranked with BM25F (per-field weights: kind/signal/module > message > hint > traceback/log),
    typo tolerant (prefix + difflib similarity), synonyms (died~stopped~killed, memory~oom~rss,
    stuck~hang), "exact phrase", -excluded word, small bonus for recent events.
  * similar:<id> = find similar incidents (TF-IDF cosine), id:<prefix> = detail of one record.
  * Episodes: repeated crashes of one process (gap <= ledger.loop_gap_seconds) are merged into one
    episode, with the median gap between restarts (crash-loop signature).
  * Patterns: busiest hour, MTBF, dominant kind/signal, trend against the previous equal period.

Usage:  python3 -m umon.history [--config /etc/umon/config.json] [--json] [-n 8] [query ...]
"""
import collections
import difflib
import json
import math
import re
import sys
import time

from . import cfg as cfgmod
from .i18n import HISTORY, lines
from . import redact, util

DAY_MS = 86400000
K1, B = 1.5, 0.75
FIELD_W = (("kind", 3.0), ("signal", 3.0), ("module", 3.0), ("message", 2.0), ("process", 2.0),
           ("rootCauseHint", 1.0), ("traceback", 1.0), ("logExcerpt", 1.0))
SYNONYMS = {
    "died": ("stopped", "killed", "down"), "stopped": ("died", "killed"),
    "memory": ("oom", "rss", "physpages"),
    "stuck": ("hang", "hung", "watchdog"), "hang": ("stuck", "watchdog"), "leak": ("rss",),
    "crash": ("segfault", "abort", "killed", "exit_nonzero"), "restart": ("external_restart",),
    "failed": ("start_failed",), "kill": ("sigkill", "killed"),
    "limit": ("resource_limit", "failcnt", "beancounter"), "segv": ("segfault", "sigsegv"),
    "traceback": ("python_traceback",), "config": ("config_error",),
}
KEYS = {
    "process": "process", "p": "process",
    "kind": "kind", "k": "kind",
    "sev": "sev", "severity": "sev",
    "signal": "signal", "sig": "signal",
    "module": "module",
    "source": "source",
    "exit": "exit",
    "recovered": "recovered",
    "since": "since", "until": "until",
    "date": "date", "hour": "hour",
    "downtime": "downtime", "attempt": "attempt",
    "similar": "similar", "id": "id", "detail": "id",
}
_TOKEN = re.compile(r'(-?)(?:([A-Za-z_]+)(>=|<=|:|>|<)("[^"]*"|[^\s"]+)|"([^"]*)"|([^\s"]+))')
_WORD = re.compile(r"[a-z0-9_]+")
_DUR = re.compile(r"^(\d+(?:\.\d+)?)\s*(s|sec|m|min|h|d|w)$")
_UNIT_S = {"s": 1, "sec": 1, "m": 60, "min": 60, "h": 3600, "d": 86400, "w": 604800}


HELP = (
    "umon history — search crash history\n"
    "examples:\n"
    "  /umon history                       (latest episodes)\n"
    "  /umon history since:2h kind:unknown\n"
    "  /umon history signal:kill memory    (free text, ranked)\n"
    "  /umon history process:bot recovered:no\n"
    "  /umon history similar:<id>  |  id:<id-prefix>\n"
    "filters: process kind sev signal module source exit recovered since until date hour downtime> attempt>=\n"
    "durations: 30m 2h 1d 1w · leading - = exclude · \"exact phrase\" · -n 12 = row count"
)


# ---------------------------------------------------------------- load data
def load_ledger(path):
    """-> list of records (latest version per id), time ascending. Broken lines are ignored."""
    recs = {}
    try:
        with open(path, "rb") as f:
            for raw in f:
                try:
                    r = json.loads(raw.decode("utf-8"))
                    if isinstance(r, dict) and r.get("id") and isinstance(r.get("occurredAt"), int):
                        recs[r["id"]] = r
                except (ValueError, UnicodeDecodeError):
                    continue
    except (IOError, OSError):
        return []
    return sorted(recs.values(), key=lambda r: (r["occurredAt"], r["id"]))


def _tokens(text):
    return _WORD.findall((text or "").lower())


def _doc_tf(r):
    tf = collections.Counter()
    for field, w in FIELD_W:
        v = r.get(field)
        if not v:
            continue
        text = str(v)[:4000]
        for t in _tokens(text):
            tf[t] += w
            if "_" in t:                       # external_restart -> also 'external' and 'restart'
                for p in t.split("_"):
                    if len(p) > 1:
                        tf[p] += w * 0.5
    return tf


class Index(object):
    def __init__(self, recs):
        self.tf, self.len, df = {}, {}, collections.Counter()
        for r in recs:
            tf = _doc_tf(r)
            self.tf[r["id"]] = tf
            self.len[r["id"]] = sum(tf.values()) or 1.0
            df.update(tf.keys())
        self.n = max(1, len(recs))
        self.df = df
        self.avg = (sum(self.len.values()) / len(self.len)) if self.len else 1.0

    def idf(self, t):
        return math.log(1.0 + (self.n - self.df.get(t, 0) + 0.5) / (self.df.get(t, 0) + 0.5))

    def alts(self, word):
        """Corpus term matches for one query word: [(term, factor)] (exact 1.0, synonym .7, prefix .8, similar)."""
        out = {}
        def add(t, f):
            if t in self.df and out.get(t, 0) < f:
                out[t] = f
        add(word, 1.0)
        if len(word) >= 3:
            for t in self.df:
                if t.startswith(word) and t != word:
                    add(t, 0.8)
        if word not in self.df and len(word) >= 4:
            for t in difflib.get_close_matches(word, list(self.df), n=3, cutoff=0.82):
                add(t, 0.6)
        for s in SYNONYMS.get(word, ()):
            add(s, 0.7)
        return out

    def score(self, rid, groups):
        """groups = [{term: factor}], one per query word. BM25F; each word adds its best match."""
        tf, dl = self.tf[rid], self.len[rid]
        total, hit = 0.0, 0
        for alts in groups:
            best = 0.0
            for t, f in alts.items():
                x = tf.get(t, 0.0)
                if x:
                    best = max(best, f * self.idf(t) * x * (K1 + 1) / (x + K1 * (1 - B + B * dl / self.avg)))
            if best:
                hit += 1
            total += best
        if groups and hit == len(groups):
            total *= 1.3                      # all words match
        return total

    def vec(self, rid):
        return dict((t, x * self.idf(t)) for t, x in self.tf[rid].items())


def _cosine(a, b):
    if not a or not b:
        return 0.0
    dot = sum(v * b.get(k, 0.0) for k, v in a.items())
    na = math.sqrt(sum(v * v for v in a.values()))
    nb = math.sqrt(sum(v * v for v in b.values()))
    return dot / (na * nb) if na and nb else 0.0


# ---------------------------------------------------------------- query
class Query(object):
    def __init__(self):
        self.preds = []          # (label, function(rec) -> bool)
        self.words, self.neg_words, self.phrases, self.neg_phrases = [], [], [], []
        self.similar = None
        self.detail = None
        self.limit = None
        self.since_ms = self.until_ms = None
        self.errors = []

    @property
    def free_text(self):
        return bool(self.words or self.phrases)

    @property
    def text_filtered(self):
        return bool(self.words or self.phrases or self.neg_words or self.neg_phrases)


def parse_duration(s):
    m = _DUR.match((s or "").strip().lower())
    return float(m.group(1)) * _UNIT_S[m.group(2)] if m else None


def _midnight(now_ms, back_days=0):
    t = time.localtime(now_ms / 1000.0)
    return int(time.mktime((t.tm_year, t.tm_mon, t.tm_mday - back_days, 0, 0, 0, 0, 0, -1)) * 1000)


def _cmp(op, a, b):
    return {">": a > b, "<": a < b, ">=": a >= b, "<=": a <= b, ":": a == b}[op]


def parse_query(text, now_ms, names=None):
    q = Query()
    names = names or {}
    toks = (text or "").strip()
    m_n = re.search(r"(?:^|\s)-n\s*(\d+)(?=\s|$)", toks)
    if m_n:
        q.limit = max(1, min(int(m_n.group(1)), 50))
        toks = toks[:m_n.start()] + " " + toks[m_n.end():]
    for m in _TOKEN.finditer(toks):
        neg, key, op, val, phrase, word = m.groups()
        neg = bool(neg)
        if key and key.lower() in KEYS:
            _add_filter(q, KEYS[key.lower()], op, val.strip('"'), neg, now_ms, names)
        elif phrase is not None:
            if phrase:
                (q.neg_phrases if neg else q.phrases).append(phrase.lower())
        else:
            w = word if word is not None else (key + op + val)
            for t in _tokens(w):
                (q.neg_words if neg else q.words).append(t)
    return q


def _add_filter(q, key, op, val, neg, now_ms, names):
    v = val.lower()

    def add(label, fn):
        q.preds.append((("-" if neg else "") + label, (lambda r, fn=fn: not fn(r)) if neg else fn))

    if key == "process":
        add("process:" + val, lambda r: v in (r.get("process") or "").lower()
            or v in (names.get(r.get("process")) or "").lower())
    elif key == "kind":
        add("kind:" + val, lambda r: v in (r.get("kind") or "").lower())
    elif key == "sev":
        add("sev:" + val, lambda r: (r.get("severity") or "").lower() == v)
    elif key == "signal":
        s = v.upper().replace("SIG", "")
        add("signal:" + val, lambda r: s in (r.get("signal") or "").upper().replace("SIG", "") and bool(s))
    elif key == "module":
        add("module:" + val, lambda r: v in (r.get("module") or "").lower())
    elif key == "source":
        add("source:" + val, lambda r: v in [str(x).lower() for x in (r.get("sources") or [])] or v == (r.get("source") or ""))
    elif key == "exit":
        try:
            n = int(val)
            add("exit:%d" % n, lambda r: r.get("exitCode") == n)
        except ValueError:
            q.errors.append("exit must be a number")
    elif key == "recovered":
        yes = v in ("yes", "true", "1", "y")
        no = v in ("no", "false", "0", "n")
        if yes or no:
            add("recovered:" + ("yes" if yes else "no"), lambda r: bool(r.get("recovered")) == yes)
        else:
            q.errors.append("recovered: yes|no")
    elif key in ("since", "until"):
        ms = None
        if v == "today":
            ms = now_ms - _midnight(now_ms)
        elif v == "yesterday":
            ms = now_ms - _midnight(now_ms, 1)
        else:
            d = parse_duration(v)
            ms = d * 1000 if d is not None else None
        if ms is None:
            q.errors.append("unknown duration %s (e.g. 30m 2h 1d 1w today yesterday)" % val)
        elif key == "since":
            q.since_ms = now_ms - int(ms)
        else:
            q.until_ms = now_ms - int(ms)
    elif key == "date":
        try:
            t = time.strptime(val, "%Y-%m-%d")
            a = int(time.mktime((t.tm_year, t.tm_mon, t.tm_mday, 0, 0, 0, 0, 0, -1)) * 1000)
            add("date:" + val, lambda r: a <= r["occurredAt"] < a + DAY_MS)
        except ValueError:
            q.errors.append("date: format YYYY-MM-DD")
    elif key == "hour":
        mm = re.match(r"^(\d{1,2})(?:-(\d{1,2}))?$", val)
        if mm:
            a = int(mm.group(1)); b = int(mm.group(2)) if mm.group(2) else a
            def inh(r, a=a, b=b):
                h = time.localtime(r["occurredAt"] / 1000.0).tm_hour
                return (a <= h <= b) if a <= b else (h >= a or h <= b)       # 22-3 wraps past midnight
            add("hour:" + val, inh)
        else:
            q.errors.append("hour: N or N-M (0-23)")
    elif key == "downtime":
        d = parse_duration(val) if not val.isdigit() else float(val)
        if d is None:
            q.errors.append("downtime: seconds or duration (60, 2m)")
        else:
            add("downtime%s%s" % (op, val), lambda r: r.get("downtimeSeconds") is not None and _cmp(op if op != ":" else ">=", r["downtimeSeconds"], d))
    elif key == "attempt":
        try:
            n = int(val)
            add("attempt%s%d" % (op, n), lambda r: _cmp(op if op != ":" else ">=", r.get("restartAttempt") or 1, n))
        except ValueError:
            q.errors.append("attempt must be a number")
    elif key == "similar":
        q.similar = v
    elif key == "id":
        q.detail = v


# ---------------------------------------------------------------- analysis
def episodes(recs, gap_ms):
    """Merge records of the same process with gap <= gap_ms. -> list of episodes, newest first."""
    by = collections.defaultdict(list)
    for r in recs:
        by[r.get("process")].append(r)
    out = []
    for proc, rows in by.items():
        rows.sort(key=lambda r: r["occurredAt"])
        cur = None
        for r in rows:
            if cur is None or r["occurredAt"] - cur["end"] > gap_ms:
                cur = {"process": proc, "start": r["occurredAt"], "end": r["occurredAt"], "recs": []}
                out.append(cur)
            cur["recs"].append(r)
            cur["end"] = r["occurredAt"]
    for e in out:
        ts = [r["occurredAt"] for r in e["recs"]]
        gaps = sorted((b - a) / 1000.0 for a, b in zip(ts, ts[1:]))
        e["n"] = len(ts)
        e["median_gap_s"] = gaps[len(gaps) // 2] if gaps else None
        e["kinds"] = collections.Counter(r.get("kind") or "unknown" for r in e["recs"])
        e["signals"] = collections.Counter(r["signal"] for r in e["recs"] if r.get("signal"))
        e["down_s"] = sum(r.get("downtimeSeconds") or 0 for r in e["recs"])
        e["open"] = any(not r.get("recovered") for r in e["recs"])
        e["best"] = max(e["recs"], key=lambda r: (_hint_len(r), r["occurredAt"]))
    return sorted(out, key=lambda e: e["end"], reverse=True)


def _hint_len(r):
    return len(r.get("rootCauseHint") or "") + (50 if (r.get("kind") or "unknown") != "unknown" else 0)


def patterns(recs, eps, now_ms, since_ms):
    """Pattern sentences from the set of matching records."""
    out = []
    if not recs:
        return out
    kinds = collections.Counter(r.get("kind") or "unknown" for r in recs)
    top, n = kinds.most_common(1)[0]
    out.append("dominant kind: %s (%d of %d)" % (top, n, len(recs)))
    sigs = collections.Counter(r["signal"] for r in recs if r.get("signal"))
    if sigs:
        s, c = sigs.most_common(1)[0]
        out.append("most frequent signal: %s (%d×)" % (s, c))
    loops = [e for e in eps if e["n"] >= 2 and e["median_gap_s"] is not None]
    if loops:
        e = max(loops, key=lambda e: e["n"])
        out.append("crash loop: %d repeated episodes, longest %d× with median gap %s" % (
            len(loops), e["n"], _dur(e["median_gap_s"])))
    hours = collections.Counter(time.localtime(e["start"] / 1000.0).tm_hour for e in eps)    # per episode, not per record
    if len(eps) >= 4:
        h, c = hours.most_common(1)[0]
        if c >= max(3, len(eps) * 0.4):
            out.append("episodes cluster at %02d:00-%02d:59 (%d of %d) — check scheduled cron/backup/restart" % (h, h, c, len(eps)))
    starts = sorted(e["start"] for e in eps)
    if len(starts) >= 3:
        mtbf = sum((b - a) / 1000.0 for a, b in zip(starts, starts[1:])) / (len(starts) - 1)
        out.append("MTBF between episodes: %s" % _dur(mtbf))
    if since_ms:
        a, span = since_ms, now_ms - since_ms
        out.append("period: last %s (%d records)" % (_dur(span / 1000.0), len(recs)))
    unk = kinds.get("unknown", 0)
    if unk and unk * 3 >= len(recs):
        out.append("%d of %d records are still 'unknown': check the ExecStopPost hook and journal permissions (see missing evidence in the detail)" % (unk, len(recs)))
    return out


def _dur(s):
    s = float(s)
    if s < 90:
        return "%d s" % round(s)
    if s < 5400:
        return "%d min" % round(s / 60.0)
    if s < 129600:
        return "%.1f h" % (s / 3600.0)
    return "%.1f d" % (s / 86400.0)


# ---------------------------------------------------------------- run
def search(recs, q, now_ms, names=None, gap_s=600):
    """-> structured result dict (no text formatting)."""
    names = names or {}
    res = {"total": len(recs), "errors": q.errors, "filters": [l for l, _ in q.preds]}
    if q.detail:
        hit = [r for r in recs if r["id"].startswith(q.detail)]
        res.update(mode="detail", matched=hit[:1], ambiguous=len(hit) > 1)
        return res
    pool = [r for r in recs if all(fn(r) for _, fn in q.preds)]
    if q.since_ms is not None:
        pool = [r for r in pool if r["occurredAt"] >= q.since_ms]
    if q.until_ms is not None:
        pool = [r for r in pool if r["occurredAt"] <= q.until_ms]
    index = Index(recs)
    if q.similar:
        ref = [r for r in recs if r["id"].startswith(q.similar)]
        if not ref:
            res.update(mode="ranked", matched=[], scores={}, note="id %s not found" % q.similar)
            return res
        rv = index.vec(ref[0]["id"])
        scored = sorted(((_cosine(rv, index.vec(r["id"])), r) for r in pool if r["id"] != ref[0]["id"]),
                        key=lambda x: (-x[0], -x[1]["occurredAt"]))
        scored = [(s, r) for s, r in scored if s >= 0.15]
        res.update(mode="ranked", matched=[r for _, r in scored], scores=dict((r["id"], s) for s, r in scored),
                   ref=ref[0], note="similar to %s" % ref[0]["id"][:8])
        return res
    if q.text_filtered:
        groups = [index.alts(w) for w in q.words]
        scored = []
        for r in pool:
            low = " ".join(str(r.get(f) or "") for f, _ in FIELD_W).lower()
            if any(p not in low for p in q.phrases) or any(p in low for p in q.neg_phrases):
                continue
            if q.neg_words and any(w in index.tf[r["id"]] for w in q.neg_words):
                continue
            s = index.score(r["id"], groups) if groups else 1.0
            if groups and s <= 0:
                continue
            age_d = max(0.0, (now_ms - r["occurredAt"]) / float(DAY_MS))
            scored.append((s * (1.0 + 0.3 * math.exp(-age_d / 3.0)), r))
        scored.sort(key=lambda x: (-x[0], -x[1]["occurredAt"]))
        res.update(mode="ranked", matched=[r for _, r in scored], scores=dict((r["id"], s) for s, r in scored))
        return res
    eps = episodes(pool, gap_s * 1000)
    res.update(mode="episodes", matched=pool, episodes=eps, patterns=patterns(pool, eps, now_ms, q.since_ms))
    return res


# ---------------------------------------------------------------- text format
def _t(ms):
    return time.strftime("%d %b %H:%M:%S", time.localtime(ms / 1000.0))


def _tt(ms):
    return time.strftime("%H:%M:%S", time.localtime(ms / 1000.0))


def _short(s, n):
    s = " ".join(str(s or "").split())
    return s if len(s) <= n else s[:n - 1] + "\u2026"


def _live(snapshot, names):
    """Current state from the snapshot (if readable)."""
    out = []
    for p in (snapshot or {}).get("processes") or []:
        up = p.get("uptimeSeconds")
        out.append("%s: %s%s" % (p.get("displayName") or names.get(p.get("name")) or p.get("name"),
                                 p.get("state") or ("running" if p.get("running") else "down"),
                                 " (up %s)" % _dur(up) if up is not None and p.get("running") else ""))
    return out


def _cg_line(c):
    """One-line cgroup evidence summary for `umon history <id>`."""
    p = ["%s (sampled %ss before the event)" % (c.get("path"), c.get("ageS", "?"))]
    if c.get("memMaxMb") is not None:
        p.append("memory.max %s MB, used %s%%" % (c["memMaxMb"], c.get("memPct", "?")))
    if c.get("oomKill") is not None:
        p.append("oom_kill unit +%s" % c["oomKill"])
    if c.get("ancOomKill") is not None:
        p.append("oom_kill %s +%s/%ss" % (c.get("ancPath"), c["ancOomKill"], c.get("ancWinS", "?")))
    if c.get("level"):
        p.append("OOM evidence: %s" % c["level"])
    return "; ".join(p)


def render(res, q, now_ms, names=None, snapshot=None, limit=8, max_chars=None, lang="en"):
    from .i18n import hint as tr_hint, phrase
    say = lambda t: tr_hint(lang, phrase(lang, t)) if t else t
    names = names or {}
    nm = lambda r: names.get(r.get("process")) or r.get("process")
    L = []
    mode = res["mode"]
    flt = " ".join(res.get("filters") or []) + (" " + " ".join(q.words) if q.words else "") \
        + (" \"%s\"" % "\" \"".join(q.phrases) if q.phrases else "")
    if mode == "detail":
        if not res["matched"]:
            return "id not found"
        r = res["matched"][0]
        L += ["%s · %s" % (nm(r), r.get("kind") or "unknown"), "id: %s%s" % (r["id"], " (ambiguous prefix: use a longer one)" if res.get("ambiguous") else ""),
              "time: %s" % _t(r["occurredAt"]), say(r.get("message")) or ""]
        if r.get("signal") or r.get("exitCode") is not None:
            L.append("signal/exit: %s %s" % (r.get("signal") or "-", r.get("exitCode") if r.get("exitCode") is not None else ""))
        if r.get("module"):
            L.append("module: %s" % r["module"])
        L.append("recovered: %s" % (("yes, downtime %s" % _dur(r["downtimeSeconds"])) if r.get("recovered") and r.get("downtimeSeconds") is not None
                                else "yes" if r.get("recovered") else "no"))
        if r.get("restartAttempt", 1) > 1:
            L.append("attempt #%d" % r["restartAttempt"])
        L.append("sources: %s" % ", ".join(r.get("sources") or []))
        if r.get("rootCauseHint"):
            L.append("likely cause: %s" % say(r["rootCauseHint"]))
        if r.get("cgroup"):
            L.append("cgroup: %s" % _cg_line(r["cgroup"]))
        ex = [l for l in (r.get("logExcerpt") or "").split("\n") if l.strip()][-6:]
        if ex:
            L.append("log:\n  " + "\n  ".join(_short(l, 160) for l in ex))
        out = "\n".join(l for l in L if l != "")
        return redact.redact(out)[:max_chars] if max_chars else redact.redact(out)

    matched = res["matched"]
    head = "umon history — %d of %d records match" % (len(matched), res["total"])
    if res.get("note"):
        head += " · " + res["note"]
    L.append(head)
    if flt.strip():
        L.append("query: " + flt.strip())
    for e in res["errors"]:
        L.append("⚠ " + e)
    live = _live(snapshot, names)
    if live:
        L.append("now: " + " | ".join(live))
    if not matched:
        L.append("no matching records. " + ("Try looser filters (e.g. since:7d) or type 'help'." if res["total"] else "Ledger is empty."))
    elif mode == "episodes":
        L.append("")
        for i, e in enumerate(res["episodes"][:limit], 1):
            span = _t(e["start"]) if e["n"] == 1 else "%s–%s" % (_t(e["start"]), _tt(e["end"]))
            bits = ["%d×" % e["n"]] if e["n"] > 1 else []
            if e["median_gap_s"] is not None:
                bits.append("median gap %s" % _dur(e["median_gap_s"]))
            bits.append(", ".join("%s×%d" % kv for kv in e["kinds"].most_common(3)))
            if e["signals"]:
                bits.append(", ".join(e["signals"]))
            bits.append("NOT recovered" if e["open"] else ("recovered, down %s" % _dur(e["down_s"]) if e["down_s"] else "recovered"))
            L.append("%d) %s · %s" % (i, names.get(e["process"]) or e["process"], span))
            L.append("   " + " · ".join(bits))
            hint = say(e["best"].get("rootCauseHint") or e["best"].get("message"))
            if hint:
                L.append("   " + _short(hint, 220))
            L.append("   id:%s" % e["best"]["id"][:8])
        if len(res["episodes"]) > limit:
            L.append("… +%d older episodes (narrow with since:/process:/kind: or -n)" % (len(res["episodes"]) - limit))
        if res.get("patterns"):
            L.append("")
            L.append("patterns:")
            L += ["• " + p for p in res["patterns"]]
    else:
        L.append("")
        for r in matched[:limit]:
            sc = res["scores"].get(r["id"])
            L.append("• %s · %s · %s%s%s" % (_t(r["occurredAt"]), nm(r), r.get("kind") or "unknown",
                                          " · " + r["signal"] if r.get("signal") else "",
                                          "  [%.2f]" % sc if sc is not None and (q.words or q.similar) else ""))
            L.append("  " + _short(say(r.get("rootCauseHint") or r.get("message")), 200) + "  id:%s" % r["id"][:8])
        if len(matched) > limit:
            L.append("… +%d more (add filters or -n)" % (len(matched) - limit))
    out = redact.redact("\n".join(L))
    if max_chars and len(out) > max_chars:
        out = out[:max_chars - 40].rsplit("\n", 1)[0] + "\n… (truncated; narrow the query)"
    return out


def answer(conf, text, now_ms=None, max_chars=None, as_json=False, limit=None):
    """Shared entry point of the CLI and the Telegram command. conf = config (already merged with DEFAULTS)."""
    now_ms = now_ms or util.now_ms()
    names = dict((p["name"], p.get("display_name") or p["name"]) for p in conf.get("processes") or [])
    t = (text or "").strip()
    if t.lower() in ("help", "?", "-h", "--help"):
        return HELP
    q = parse_query(t, now_ms, names)
    recs = load_ledger(conf["paths"]["ledger"])
    res = search(recs, q, now_ms, names, conf["ledger"]["loop_gap_seconds"])
    snap = util.read_json(conf["paths"]["snapshot"], None)
    n = limit or q.limit or 8
    if as_json:
        def clean(r):
            return dict((k, v) for k, v in r.items() if not k.startswith("_"))
        out = {"mode": res["mode"], "total": res["total"], "errors": res["errors"], "filters": res["filters"],
               "matched": [clean(r) for r in res["matched"][:50]]}
        if res["mode"] == "episodes":
            out["patterns"] = res["patterns"]
            out["episodes"] = [{"process": e["process"], "start": e["start"], "end": e["end"], "count": e["n"],
                                "medianGapSeconds": e["median_gap_s"], "kinds": dict(e["kinds"]),
                                "signals": dict(e["signals"]), "open": e["open"]} for e in res["episodes"][:n]]
        return json.dumps(out, ensure_ascii=False, indent=2)
    out = lines(conf.get("language", "en"), render(res, q, now_ms, names, snap, n, max_chars, conf.get("language", "en")), HISTORY)
    if not t:                                        # no query: include security events
        from . import secwatch
        sec = secwatch.history_lines(secwatch.events_path(conf))
        if sec:
            out += "\n\n" + redact.redact("\n".join(sec))
            if max_chars:
                out = out[:max_chars]
    return out


def load_config(path):
    raw = util.read_json(path, None)
    if raw is None:
        raise cfgmod.ConfigError("cannot read config: %s" % path)
    return cfgmod.deep_merge(cfgmod.DEFAULTS, raw)


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    path, as_json, words, max_chars = str(UMON_HOME / "config" / "config.json"), False, [], None
    while argv:
        a = argv.pop(0)
        if a == "--config" and argv:
            path = argv.pop(0)
        elif a == "--max-chars" and argv:
            max_chars = max(200, min(int(argv.pop(0)), 4000))
        elif a == "--json":
            as_json = True
        else:
            words.append(a)
    try:
        conf = load_config(path)
    except cfgmod.ConfigError as e:
        sys.stderr.write("%s\n" % e)
        return 2
    out = answer(conf, " ".join(words), as_json=as_json, max_chars=max_chars) + "\n"
    try:
        sys.stdout.buffer.write(out.encode("utf-8"))      # independent of LANG (Python 3.6 + LANG=C = ASCII)
        sys.stdout.buffer.flush()
    except AttributeError:
        sys.stdout.write(out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
