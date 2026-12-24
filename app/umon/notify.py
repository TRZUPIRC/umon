from .fmt38 import format_cli_38 as _fmt38

"""Real-time Telegram notifications from the collector (standard library only, Python 3.6).

- Called by the collector every cycle with the latest snapshot; sending runs in its own thread (the cycle is not blocked).
- Deduplicated through state (crash id, warning key). First cycle = baseline: existing items are not sent again.
- The bot token never appears in logs/messages; errors are logged only as type + HTTP code.
"""
import json
import logging
import os
import queue
import re
import threading
import time

from . import advice
from .i18n import phrase, tr
from .util import lazy

urllib_error = lazy("urllib.error")
urllib_parse = lazy("urllib.parse")
urllib_request = lazy("urllib.request")

log = logging.getLogger("umon.notify")
SEV_RANK = {"warning": 1, "error": 2, "critical": 3}
ICON = {"critical": "\U0001F6A8", "error": "\u26A0\uFE0F", "warning": "\u2139\uFE0F"}
MAX_TEXT = 3500
SEEN_KEEP = 300
DELAY_S = {"PROCESS_DOWN": 60}     # an automatic restart of a few seconds is normal; notify only if it persists
PERMANENT = ("HTTP 400", "HTTP 401", "HTTP 403", "HTTP 404", "rejected")   # retrying is useless (wrong token/chat/topic)
BACKOFF_S = (2, 6, 15, 30, 60)     # retry delays for network/5xx errors; then stays at 60 s
MAX_AGE_S = 6 * 3600               # messages still unsent after this long are dropped (logged)
FLOOD_MAX_WAIT_S = 900             # wait limit when Telegram asks to wait (429, flood control)
SEND_GAP_S = 1.0                   # gap between messages (Telegram allows ~1 message/s per chat)
LATE_NOTE_S = 120                  # messages delayed longer than this are marked "delayed"


def _read_token(path):
    try:
        with open(path, "r") as f:
            return f.read(256).strip()
    except (IOError, OSError):
        return ""


def api_call(base, token, method, params, timeout=8):
    """-> (ok, data|None, info). info = 'HTTP 401' / 'URLError' etc. (no URL, no token)."""
    url = "%s/bot%s/%s" % (base.rstrip("/"), token, method)
    data = urllib_parse.urlencode(params).encode("utf-8")
    try:
        with urllib_request.urlopen(urllib_request.Request(url, data=data), timeout=timeout) as r:
            body = json.loads(r.read(262144).decode("utf-8", "replace"))
        return bool(body.get("ok")), body, "ok" if body.get("ok") else "rejected"
    except urllib_error.HTTPError as e:
        body = None
        try:
            body = json.loads(e.read(65536).decode("utf-8", "replace"))
        except Exception:                        # noqa: BLE001 - empty or non-JSON body
            pass
        return False, body if isinstance(body, dict) else None, "HTTP %s" % e.code
    except Exception as e:                       # noqa: BLE001 - network/TLS/JSON: the type name is enough
        return False, None, type(e).__name__


def send_document(base, token, chat_id, filename, data, caption=None, thread_id=None, reply_to=None, timeout=30):
    """sendDocument (multipart/form-data, standard library). -> (ok, body, info) like api_call."""
    boundary = "umon" + os.urandom(12).hex()
    fname = re.sub(r"[^A-Za-z0-9._-]", "_", filename or "")[:80] or "report.txt"
    fields = [("chat_id", chat_id)]
    if thread_id:
        fields.append(("message_thread_id", thread_id))
    if reply_to:
        fields.append(("reply_to_message_id", reply_to))
    if caption:
        fields.append(("caption", caption[:1000]))
    body = b""
    for k, v in fields:
        body += ("--%s\r\nContent-Disposition: form-data; name=\"%s\"\r\n\r\n%s\r\n" % (boundary, k, v)).encode("utf-8")
    body += ("--%s\r\nContent-Disposition: form-data; name=\"document\"; filename=\"%s\"\r\n"
             "Content-Type: text/plain; charset=utf-8\r\n\r\n" % (boundary, fname)).encode("utf-8")
    body += data + ("\r\n--%s--\r\n" % boundary).encode("utf-8")
    url = "%s/bot%s/sendDocument" % (base.rstrip("/"), token)
    req = urllib_request.Request(url, data=body, headers={"Content-Type": "multipart/form-data; boundary=%s" % boundary})
    try:
        with urllib_request.urlopen(req, timeout=timeout) as r:
            res = json.loads(r.read(262144).decode("utf-8", "replace"))
        return bool(res.get("ok")), res, "ok" if res.get("ok") else "rejected"
    except urllib_error.HTTPError as e:
        res = None
        try:
            res = json.loads(e.read(65536).decode("utf-8", "replace"))
        except Exception:                        # noqa: BLE001
            pass
        return False, res if isinstance(res, dict) else None, "HTTP %s" % e.code
    except Exception as e:                       # noqa: BLE001
        return False, None, type(e).__name__


def download_file(base, token, file_id, limit, timeout=30):
    """getFile + download a document from Telegram (max `limit` bytes). -> (bytes|None, error)."""
    ok, body, info = api_call(base, token, "getFile", {"file_id": file_id}, timeout=10)
    if not ok:
        return None, "getFile failed (%s)" % info
    fp = ((body or {}).get("result") or {}).get("file_path") or ""
    if not re.match(r"^[A-Za-z0-9_./-]{1,200}$", fp) or ".." in fp:
        return None, "invalid file path from Telegram"
    url = "%s/file/bot%s/%s" % (base.rstrip("/"), token, fp)
    try:
        with urllib_request.urlopen(url, timeout=timeout) as r:
            data = r.read(limit + 1)
    except urllib_error.HTTPError as e:
        return None, "download failed (HTTP %s)" % e.code
    except Exception as e:                       # noqa: BLE001
        return None, "download failed (%s)" % type(e).__name__
    if len(data) > limit:
        return None, "file too large"
    return data, None


class Sender(object):
    """Queue + one thread. Order is kept. Network/5xx errors are retried with growing delays (BACKOFF_S) until
    success or the message is older than MAX_AGE_S; 429 (flood control) waits for Telegram's retry_after;
    400/401/403/404 (wrong token/chat/topic) are dropped at once with a log entry. The queue is memory only."""

    def __init__(self, cfg_tg, api=api_call, backoff=BACKOFF_S, max_age=MAX_AGE_S, gap=SEND_GAP_S):
        self.cfg, self.api = cfg_tg, api
        self.backoff, self.max_age, self.gap = tuple(backoff), max_age, gap
        self.q = queue.Queue(maxsize=100)
        self.sent = 0
        self.failed = 0
        self.retries = 0
        self.flood_waits = 0
        self.t = threading.Thread(target=self._run, name="umon-tg", daemon=True)
        self.t.start()

    def put(self, text):
        """text = plain text, or (html, plain text) when already boxed (daily report, v1.24.6). HTML rejected -> plain text."""
        try:
            if isinstance(text, tuple):
                text = (text[0][:MAX_TEXT + 600], text[1][:MAX_TEXT])
            else:
                text = text[:MAX_TEXT]
            self.q.put_nowait((text, time.time()))
        except queue.Full:
            log.warning("telegram queue full; message dropped")

    def _params(self, text):
        p = {"chat_id": self.cfg["chat_id"], "text": _fmt38(text, 38), "disable_web_page_preview": "true"}
        if self.cfg.get("thread_id"):                # group (forum) topic; empty = the General topic
            p["message_thread_id"] = self.cfg["thread_id"]
        return p

    def _deliver(self, text, born):
        """True = sent; False = dropped."""
        attempt = 0
        h = None
        if isinstance(text, tuple):
            h, text = text
        while True:
            age = time.time() - born
            if age > self.max_age:
                log.warning("telegram message dropped: could not be sent for %d minutes", age // 60)
                return False
            token = _read_token(self.cfg["token_file"])
            if not token:
                log.warning("telegram send failed (empty token)")
                return False
            late = "" if age <= LATE_NOTE_S else "\u23F1 delayed %d min\n" % round(age / 60.0)
            if h:
                ok, body, info = self.api(self.cfg["api_base"], token, "sendMessage", dict(self._params(late + h), parse_mode="HTML"))
                if not ok and info in PERMANENT:
                    log.warning("HTML rejected (%s); sending plain text", info)
                    h = None
                    continue
            else:
                ok, body, info = self.api(self.cfg["api_base"], token, "sendMessage", self._params(late + text))
            if ok:
                return True
            if info in PERMANENT:
                log.warning("telegram send failed (%s)", info)
                return False
            if info == "HTTP 429":
                ra = ((body or {}).get("parameters") or {}).get("retry_after")
                try:
                    wait = min(float(ra), FLOOD_MAX_WAIT_S) + 1
                except (TypeError, ValueError):
                    wait = 10
                self.flood_waits += 1
                log.warning("Telegram rate limit (429); waiting %d s", wait)
            else:
                wait = self.backoff[min(attempt, len(self.backoff) - 1)]
                if attempt % 5 == 0:
                    log.warning("telegram send failed (%s); retrying", info)
            self.retries += 1
            attempt += 1
            time.sleep(wait)

    def _run(self):
        while True:
            item = self.q.get()
            if item is None:
                self.q.task_done()
                return
            text, born = item
            if self._deliver(text, born):
                self.sent += 1
            else:
                self.failed += 1
            self.q.task_done()
            if self.q.qsize():
                time.sleep(self.gap)

    def drain(self, timeout=15):
        end = time.time() + timeout
        while self.q.unfinished_tasks and time.time() < end:    # includes the message being sent or retried
            time.sleep(0.05)

    def close(self):
        self.q.put(None)


def _t(ms):
    return time.strftime("%d %b %H:%M:%S", time.localtime(ms / 1000.0)) if ms else "-"


def _tail(text, n=12, limit=900):
    if not text:
        return ""
    lines = [l for l in text.strip().split("\n") if l.strip()][-n:]
    out = "\n".join(lines)
    return out[-limit:]


def _cut(text, n):
    t = " ".join(str(text).split())
    return t if len(t) <= n else t[:n - 1] + "\u2026"


def _compact_advice(advice):
    """Advice -> short labelled lines: [Break] (breaking point) + [Fix] (steps). Narrative and file chain are left out of the alert."""
    if not advice:
        return []
    if isinstance(advice, str):
        out = []
        for ln in advice.split("\n"):
            ln = ln.strip()
            if ln.startswith("\U0001F4CD"):
                out.append("[Break] " + ln[1:].strip())
            elif ln.startswith("\U0001F527"):
                out.append("[Fix] " + ln[1:].strip())
        return out or ["[Advice] " + _cut(advice, 200)]
    return ["[Fix] " + " \u00b7 ".join(advice)]


def _solution(advice):
    """One short solution line (fix steps if present, otherwise the breaking point)."""
    if not advice:
        return ""
    if isinstance(advice, str):
        lines = [ln.strip() for ln in advice.split("\n") if ln.strip()]
        fix = [ln[1:].strip() for ln in lines if ln.startswith("\U0001F527")]
        pt = [ln[1:].strip() for ln in lines if ln.startswith("\U0001F4CD")]
        return _cut((fix or pt or [advice])[0], 150)
    return _cut(" \u00b7 ".join(a.lstrip("- ").strip() for a in advice[:2]), 150)


def fmt_crash(c, names, advice=None, lang="en"):
    """SIMPLE crash alert (v1.24.6): 4 lines. Traceback, analogy and file chain are not sent (see /umon report)."""
    sev = c.get("severity") or "error"
    sig = c.get("signal")
    L = ["%s %s \u00b7 %s%s" % (ICON.get(sev, ""), names.get(c.get("process"), c.get("process")), c.get("kind") or tr(lang, "crash"), " (%s)" % sig if sig else "")]
    meta = [_t(c.get("occurredAt"))]
    if c.get("exitCode") is not None:
        meta.append(tr(lang, "code %s") % c["exitCode"])
    if c.get("module"):
        meta.append(tr(lang, "module %s") % c["module"])
    if c.get("restartAttempt") and c["restartAttempt"] > 1:
        meta.append(tr(lang, "restart #%d in a row") % c["restartAttempt"])
    L.append(" \u00b7 ".join(meta))
    why = c.get("message") or c.get("rootCauseHint")
    if why:
        L.append(tr(lang, "Cause: ") + _cut(phrase(lang, why), 120))
    sol = _solution(advice)
    if sol:
        L.append(tr(lang, "Fix: ") + sol)
    return "\n".join(L)


class Notifier(object):
    def __init__(self, cfg, state, sender=None):
        self.cfg = cfg["telegram"]
        self.lang = cfg.get("language", "en")
        self.state = state
        self.enabled = bool(self.cfg["enabled"])
        self.sender = sender or (Sender(self.cfg) if self.enabled else None)
        self.names = dict((p["name"], p["display_name"]) for p in cfg["processes"])
        self.pcs = dict((p["name"], p) for p in cfg["processes"])
        self.run_user = cfg.get("run_user")
        self.advice_on = bool(self.cfg.get("advice", True))
        d = state.d.setdefault("tg", {})
        d.setdefault("seen", [])
        d.setdefault("open", {})
        d.setdefault("warn", {})
        self.d = d
        a = cfg.get("alerts") or {}
        b = (cfg.get("paths") or {}).get("base")
        self.mute_path = os.path.join(b, "mute.json") if b else None      # maintenance pause (T18); module loaded only if its file exists
        self.engine = self.hook = None
        if a.get("enabled"):
            from . import alerts                      # lazy: only when the alert engine is on
            self.engine = alerts.Engine(a, state.d.setdefault("alerts", {}), self.lang)
            hooks = alerts.Hooks(a, cfg.get("node_name", ""))
            if hooks.all:
                self.hook = hooks

    @property
    def direct(self):
        """Target for urgent messages sent outside the alert engine: Telegram, Discord, ntfy. None = nowhere."""
        sender = self.sender if self.enabled and self.cfg.get("chat_id") not in (None, "") else None
        chat = self.hook.chat if self.hook else []
        if not chat:
            return sender
        from . import alerts
        return alerts.Direct(sender, chat)

    def _unit(self, name):
        pc = self.pcs.get(name) or {}
        return pc.get("unit") or ((name + ".service") if name else None)

    def _advice(self, c):
        if not self.advice_on:
            return None
        return advice.narrative(c, self._unit(c.get("process")), self.lang)

    def _mute(self, out, now):
        mp = self.mute_path
        if not mp or not (self.d.get("mute") or os.path.exists(mp)):
            return out
        from . import mute
        res = mute.apply(self.d.setdefault("mute", {}), mp, out, now)
        if res is not out or self.d["mute"]:
            self.state.dirty = True
        return res

    def _passes(self, sev):
        return SEV_RANK.get(sev or "error", 2) >= SEV_RANK[self.cfg["min_severity"]]

    def _hello(self, snap):
        """First message: every process gets its REAL status (pid found / NOT FOUND), so a wrong match config
        shows at once instead of when a service crashes and nothing is sent."""
        procs = snap.get("processes") or []
        if not procs:
            return tr(self.lang, "\u2705 umon active \u00b7 watching %s") % ", ".join(sorted(self.names.values()))
        ok, bad = [], []
        for p in procs:
            nm = self.names.get(p.get("name"), p.get("name"))
            if p.get("running"):
                ok.append("%s (pid %s)" % (nm, p.get("pid")))
            else:
                bad.append(nm)
        out = tr(self.lang, "\u2705 umon active \u00b7 watching %s") % (", ".join(ok) if ok else tr(self.lang, "nothing"))
        if bad:
            out += tr(self.lang, "\n\u26A0\uFE0F not found: %s \u00b7 check: sudo umon doctor") % ", ".join(bad)
        return out

    def process(self, snap, now_ms, events=()):
        if not (self.enabled or self.hook):
            return 0
        d, msgs, active = self.d, [], set()           # msgs: (key, level, type, text)
        wkeys = d.setdefault("wkey", {})

        def ckey(c):
            return "c:%s:%s" % (c.get("process"), c.get("kind"))
        crashes = snap.get("crashes") or []
        warns = snap.get("warnings") or []
        first = not d.get("init")
        if first:                                        # baseline: do not flood with old history
            d["seen"] = [c["id"] for c in crashes][-SEEN_KEEP:]
            d["warn"] = dict(("%s|%s" % (w.get("key") or w.get("code"), w.get("since")), w.get("key") or w.get("code")) for w in warns)
            d["init"] = True
            self.state.dirty = True
            msgs.append(("hello", "critical", "info", self._hello(snap)))
        else:
            seen = set(d["seen"])
            for c in reversed(crashes):                  # oldest -> newest
                if c["id"] in seen:
                    continue
                d["seen"].append(c["id"])
                if self._passes(c.get("severity")):
                    msgs.append((ckey(c), c.get("severity") or "error", "alert_ok" if c.get("recovered") else "alert",
                                 fmt_crash(c, self.names, self._advice(c), self.lang)))
                    if self.cfg["notify_recovery"] and not c.get("recovered"):
                        d["open"][c["id"]] = c.get("process")
                self.state.dirty = True
            d["seen"] = d["seen"][-SEEN_KEEP:]
            if self.cfg["notify_recovery"]:
                byid = dict((c["id"], c) for c in crashes)
                for cid in list(d["open"]):
                    c = byid.get(cid)
                    if c is None:
                        del d["open"][cid]
                    elif c.get("recovered"):
                        msgs.append((ckey(c), "info", "clear", (tr(self.lang, "\u2705 %s is back up") + "%s") % (
                            self.names.get(c.get("process"), c.get("process")),
                            tr(self.lang, " \u00b7 down %s s") % c["downtimeSeconds"] if c.get("downtimeSeconds") is not None else "")))
                        del d["open"][cid]
                        self.state.dirty = True
            if self.cfg["notify_warnings"]:
                cur = set()
                for w in warns:
                    own = w.get("key")                        # user-defined check: per target, not per process
                    k = "%s|%s" % (own or w.get("code"), w.get("since"))
                    cur.add(k)
                    who = next((n for n in self.names if (w.get("message") or "").startswith(n)), "")
                    key = "w:%s" % own if own else "w:%s:%s" % (w.get("code"), who)
                    active.add(key)
                    if k in d["warn"]:
                        continue
                    delay = DELAY_S.get(w.get("code"), 0) * 1000
                    if delay and now_ms - (w.get("since") or now_ms) < delay:
                        continue                              # not persistent yet; judged again next cycle
                    if own or self._passes("critical" if w.get("level") == "critical" else "warning"):   # explicit check: not filtered by min_severity
                        txt = "%s %s\n%s" % (ICON.get(w.get("level"), "\u2139\uFE0F"), w.get("code"), _cut(phrase(self.lang, w.get("message") or "-"), 200))
                        wu = None if own else next((self._unit(n) for n in self.names if (w.get("message") or "").startswith(n)), None) \
                            or (self._unit(next(iter(self.names))) if len(self.names) == 1 else None)
                        adv = advice.for_warning(w.get("code"), wu, self.lang) if self.advice_on else []
                        txt += "\n" + tr(self.lang, "Fix: ") + _cut(" \u00b7 ".join(a.lstrip("- ").strip() for a in adv[:2]), 150) if adv else ""
                        msgs.append((key, "critical" if w.get("level") == "critical" else "warning", "alert", txt))
                        wkeys[k] = key
                    d["warn"][k] = own or w.get("code")
                    self.state.dirty = True
                for k in list(d["warn"]):
                    if k not in cur:
                        if self.cfg["notify_recovery"]:
                            msgs.append((wkeys.get(k, "w:%s:" % d["warn"][k]), "info", "clear", tr(self.lang, "\u2705 %s resolved") % d["warn"][k]))
                        del d["warn"][k]
                        wkeys.pop(k, None)
                        self.state.dirty = True
        if self.cfg["notify_warnings"]:      # one-time (security) events: deduplicated at the source, no recovery message
            msgs += [(key, sev, "info", text) for key, sev, text in events]
        if self.engine:
            out = self.engine.process(msgs, active, now_ms / 1000.0)
        else:
            out = [(m[0], m[1], m[3]) for m in msgs]
        out = self._mute(out, now_ms / 1000.0)
        if self.engine and (msgs or out):
            self.state.dirty = True
        if self.hook:
            for item in out:
                self.hook.put(*item)
        if self.engine and len(out) > self.cfg["max_per_cycle"]:          # do not cut off the critical ones
            out.sort(key=lambda i: i[1] != "critical")
        msgs = [i[2] for i in out]
        if not self.sender:
            return len(msgs)
        cap = self.cfg["max_per_cycle"]
        extra = len(msgs) - cap
        for m in msgs[:cap]:
            self.sender.put(m)
        if extra > 0:
            self.sender.put(tr(self.lang, "+%d more alerts \u00b7 /umon history") % extra)
        return min(len(msgs), cap)


def send_test(cfg):
    """Used by --test-telegram: send a test message synchronously. -> (ok, info)."""
    tg = cfg["telegram"]
    token = _read_token(tg["token_file"])
    if not token:
        return False, "token empty or unreadable: %s" % tg["token_file"]
    if tg["chat_id"] in (None, ""):
        return False, "telegram.chat_id is empty"
    params = {"chat_id": tg["chat_id"], "text": tr(cfg.get("language", "en"), "umon: notification test OK")}
    if tg.get("thread_id"):
        params["message_thread_id"] = tg["thread_id"]
    ok, _, info = api_call(tg["api_base"], token, "sendMessage", params)
    return ok, info


def find_chat_id(base, token):
    """Get the chat_id from the last message sent to the bot (send /start first). -> (id|None, info)."""
    ok, body, info = api_call(base, token, "getUpdates", {"limit": 20})
    if not ok:
        return None, info
    for u in reversed(body.get("result") or []):
        m = u.get("message") or u.get("channel_post") or u.get("my_chat_member") or {}
        chat = m.get("chat") or {}
        if "id" in chat:
            return chat["id"], "ok"
    return None, "no message to the bot yet (send /start to the bot first)"
