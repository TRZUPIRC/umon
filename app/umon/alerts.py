"""Alert engine: dedup, anti-flapping, quiet hours, webhook, summaries. Off by default (alerts.enabled)."""
import json, logging, queue, threading, time

from . import redact
from .i18n import tr

log = logging.getLogger("umon.alerts")
RANK = {"info": 0, "warning": 1, "error": 2, "critical": 3}
LOCAL = ("127.0.0.1", "localhost", "::1")


def url_ok(url):
    """https to anywhere; http only to loopback."""
    from urllib.parse import urlsplit
    try:
        u = urlsplit(url)
        return bool(u.hostname) and (u.scheme == "https" or (u.scheme == "http" and u.hostname in LOCAL))
    except (ValueError, TypeError, AttributeError):
        return False


def _minutes(hhmm):
    h, m = hhmm.split(":")
    return int(h) * 60 + int(m)


class Engine(object):
    def __init__(self, cfg, state, lang="en"):
        self.c = cfg
        self.lang = lang
        self.keys = state.setdefault("keys", {})
        self.held = state.setdefault("held", [])
        self.st = state
        state.setdefault("acc", {})

    def quiet(self, now):
        q = self.c["quiet"]
        if not q["from"]:
            return False
        lt = time.localtime(now)
        t, a, b = lt.tm_hour * 60 + lt.tm_min, _minutes(q["from"]), _minutes(q["to"])
        return a <= t < b if a <= b else (t >= a or t < b)

    def _count(self, name):
        acc = self.st["acc"]
        acc[name] = acc.get(name, 0) + 1

    def process(self, events, active, now):
        """events: (key, severity, type, text); type = alert | alert_ok (recovered) | clear | info.
        active: keys of warnings still present. Returns a list of (key, severity, text) to send."""
        c, out = self.c, []
        stable = c["stable_minutes"] * 60
        for key, sev, kind, text in events:
            k = self.keys.get(key)
            if kind == "info":
                out.append((key, sev, text))
            elif kind == "clear":
                if k and k["open"]:
                    k["clear"] = [now + stable, text]
            else:
                if k and k["clear"]:
                    k["clear"] = [now + stable, k["clear"][1]] if kind == "alert_ok" else None
                if (k is None or RANK[sev] > RANK[k["sev"]] or now - k["last"] >= c["dedup_minutes"] * 60
                        or now - k["sent"] >= c["repeat_hours"] * 3600):
                    if k and k["n"]:
                        text += tr(self.lang, "\n(+%d repeats since the last notice)") % k["n"]
                    self.keys[key] = {"sev": sev, "sent": now, "last": now, "n": 0, "open": True,
                                      "clear": k["clear"] if k else None}
                    self._count(sev)
                    out.append((key, sev, text))
                else:
                    k["last"], k["n"] = now, k["n"] + 1
                    self._count("ditekan")
        for key, k in list(self.keys.items()):
            if key in active:
                k["clear"] = None
            if k["clear"] and k["clear"][0] <= now:
                out.append((key, k["sev"], k["clear"][1]))
                k.update(open=False, clear=None, last=0)      # now stable: the next event is reported again
            elif now - k["last"] > 7 * 86400 and key not in active:
                del self.keys[key]
        s = self._summary(now)
        if s:
            out.append(("ringkasan", "warning", s))
        if self.quiet(now):
            for item in out:
                if item[1] != "critical":
                    self.held.append(list(item))
            del self.held[:-50]
            return [i for i in out if i[1] == "critical"]
        if self.held:
            sev = max((h[1] for h in self.held), key=RANK.get)
            lines = ["- " + h[2].split("\n")[0] for h in self.held[:15]]
            if len(self.held) > 15:
                lines.append(tr(self.lang, "(+%d more)") % (len(self.held) - 15))
            out.insert(0, ("quiet-hours", sev, tr(self.lang, "Held during quiet hours (%d):\n%s") % (len(self.held), "\n".join(lines))))
            del self.held[:]
        return out

    def _summary(self, now):
        mode = self.c["summary"]
        if mode == "off":
            return None
        lt = time.localtime(now)
        today = time.strftime("%Y-%m-%d", lt)
        if (self.st.get("summary") == today or lt.tm_hour * 60 + lt.tm_min < _minutes(self.c["summary_at"])
                or (mode == "weekly" and lt.tm_wday != 0)):
            return None
        self.st["summary"] = today
        a, self.st["acc"] = self.st["acc"], {}
        text = "%s summary: %%d critical, %%d error, %%d warning, %%d repeats suppressed" % ("Weekly" if mode == "weekly" else "Daily")
        return tr(self.lang, text) % (a.get("critical", 0), a.get("error", 0), a.get("warning", 0), a.get("ditekan", 0))


class Webhook(object):
    """POST JSON in its own thread; 3 attempts; redirects rejected; the URL never goes into the log."""

    def __init__(self, url, node="", backoff=(2, 10)):
        self.url, self.node, self.backoff = url, node, backoff
        self.q = queue.Queue(maxsize=100)
        threading.Thread(target=self._run, name="umon-hook", daemon=True).start()

    def put(self, key, sev, text):
        try:
            self.q.put_nowait({"node": self.node, "severity": sev, "key": key, "text": redact.redact(text), "ts": int(time.time())})
        except queue.Full:
            log.warning("webhook queue full; message dropped")

    def _encode(self, item):
        """-> (body bytes, headers) for one queued message."""
        return json.dumps(item).encode("utf-8"), {"Content-Type": "application/json"}

    def _post(self, body, headers=None):
        import urllib.request as ur

        class NoRedirect(ur.HTTPRedirectHandler):
            def redirect_request(self, *a):
                return None

        req = ur.Request(self.url, data=body, headers=dict(headers or {"Content-Type": "application/json"}, **{"User-Agent": "umon"}))
        ur.build_opener(NoRedirect).open(req, timeout=8).close()

    def _run(self):
        while True:
            item = self.q.get()
            for delay in tuple(self.backoff) + (None,):
                try:
                    self._post(*self._encode(item))
                    break
                except Exception as e:                  # noqa: BLE001
                    if delay is None:
                        log.warning("webhook failed: %s", type(e).__name__)
                    else:
                        time.sleep(delay)
            self.q.task_done()

    def drain(self, timeout=5):
        end = time.time() + timeout
        while self.q.unfinished_tasks and time.time() < end:
            time.sleep(0.05)


class Discord(Webhook):
    """Discord channel webhook. Mentions are disabled: alert text can contain log lines written by others."""

    def _encode(self, item):
        text = "[%s] %s" % (item["node"], item["text"]) if item["node"] else item["text"]
        return super(Discord, self)._encode({"content": text[:2000], "allowed_mentions": {"parse": []}})


class Ntfy(Webhook):
    """ntfy topic URL (ntfy.sh or self-hosted): plain-text body, title and priority in headers."""
    PRIORITY = {"critical": "5", "error": "4"}

    def _encode(self, item):
        title = ("umon " + item["node"]).encode("ascii", "replace").decode("ascii")
        body = item["text"].encode("utf-8")[:4000].decode("utf-8", "ignore").encode("utf-8")   # ntfy limit: 4096 bytes
        return body, {"Content-Type": "text/plain; charset=utf-8", "Title": " ".join(title.split()),
                      "Priority": self.PRIORITY.get(item["severity"], "3")}


CHANNELS = (("webhook_url", Webhook), ("discord_url", Discord), ("ntfy_url", Ntfy))


class Hooks(object):
    """Every configured push channel, used as one."""

    def __init__(self, cfg, node=""):
        self.all = [cls(cfg[k], node) for k, cls in CHANNELS if cfg.get(k) and url_ok(cfg[k])]
        self.chat = [h for h in self.all if isinstance(h, (Discord, Ntfy))]     # these show text to a person

    def put(self, key, sev, text):
        for h in self.all:
            h.put(key, sev, text)

    def drain(self, timeout=5):
        end = time.time() + timeout
        for h in self.all:
            h.drain(max(0, end - time.time()))


class Direct(object):
    """put(text) for messages that skip the alert engine (guard, auto-heal, shedding, blocker, admin watch)."""

    def __init__(self, sender, chat):
        self.sender, self.chat = sender, chat

    def put(self, text):
        if self.sender:
            self.sender.put(text)
        for h in self.chat:
            h.put("direct", "critical", text[1] if isinstance(text, tuple) else text)
