"""ZQ-4 (v1.22.3): outbound heartbeat from the VPS.

umon and the services it watches live on the same VPS; if the VPS/umon dies, nobody reports it. This module sends periodic
HTTP GET pings to an external monitor URL (e.g. healthchecks.io) from the COLLECTOR (umon-col, always running).
The external monitor raises the alarm when the pings stop.

Rules:
- OFF by default (heartbeat.enabled=false). No other data: only a plain GET to that URL.
- A ping is sent only while the last collector cycle is still fresh (fresh_fn); stuck collector = pings stop = external monitor alerts.
- Own daemon thread: network failures never raise and never delay the collector cycle.
- The full URL contains a unique code: it is NEVER written to logs/status/messages; only the host (and the error class name).
"""
import logging
import threading
import time
from urllib.parse import urlsplit
from .util import lazy

urllib_request = lazy("urllib.request")

log = logging.getLogger("umon.heartbeat")

DEFAULTS = {"enabled": False, "url": None, "interval_seconds": 300, "timeout_seconds": 5}
FIRST_DELAY_S = 30          # delay before the first ping: give the collector time to finish its first cycle
HOST_W = 18                 # host width in the status line (38-column box)


def host_of(url):
    """Only the host name from the URL (safe to log). Never raises."""
    try:
        return (urlsplit(url).hostname or "?")[:60]
    except Exception:                                    # noqa: BLE001
        return "?"


def valid_url(url):
    """True if the url is https://host/... without spaces/control characters, <= 300 chars."""
    if not isinstance(url, str) or not url.startswith("https://") or len(url) > 300:
        return False
    if any(c.isspace() or ord(c) < 32 for c in url):
        return False
    try:
        return bool(urlsplit(url).hostname)
    except ValueError:
        return False


def err_label(e):
    """Short error label WITHOUT the message text (urllib messages can contain the URL)."""
    code = getattr(e, "code", None)
    if isinstance(code, int):
        return "HTTP %d" % code
    reason = getattr(e, "reason", None)
    if reason is not None:
        return reason.__class__.__name__
    return e.__class__.__name__


class Heartbeat(object):
    def __init__(self, hb_cfg, fresh_fn, urlopen=None, clock=time.time):
        self.url = hb_cfg["url"]
        self.host = host_of(self.url)
        self.interval = float(hb_cfg["interval_seconds"])
        self.timeout = float(hb_cfg["timeout_seconds"])
        self.fresh_fn = fresh_fn
        self._urlopen = urlopen or urllib_request.urlopen
        self._clock = clock
        self.stop = threading.Event()
        self.thread = None
        self.ok_at = None             # epoch of the last successful ping
        self.fail_streak = 0
        self.last_err = None
        self.sent = 0
        self.skipped = False          # the last tick was skipped because collector data was stale

    # ---- one ping
    def ping(self):
        """One GET. -> (ok, error_label). Never raises."""
        try:
            req = urllib_request.Request(self.url, headers={"User-Agent": "umon-heartbeat"})
            r = self._urlopen(req, timeout=self.timeout)
            try:
                r.read(64)
                code = r.getcode()
            finally:
                r.close()
            if isinstance(code, int) and 200 <= code < 300:
                return True, None
            return False, "HTTP %s" % code
        except Exception as e:                           # noqa: BLE001 - the network may fail at any time
            return False, err_label(e)

    def tick(self):
        """One round: skip if the data is stale, otherwise ping and record the result (log only on change)."""
        try:
            fresh = bool(self.fresh_fn())
        except Exception:                                # noqa: BLE001
            fresh = False
        if not fresh:
            if not self.skipped:
                log.warning("heartbeat skipped: collector cycle is stale (the external monitor will alert if this continues)")
            self.skipped = True
            return
        self.skipped = False
        ok, label = self.ping()
        if ok:
            if self.fail_streak:
                log.info("heartbeat recovered (%s) after %d failures", self.host, self.fail_streak)
            self.fail_streak, self.last_err = 0, None
            self.ok_at = self._clock()
            self.sent += 1
        else:
            self.fail_streak += 1
            self.last_err = label
            if self.fail_streak == 1 or self.fail_streak % 10 == 0:
                log.warning("heartbeat failed (%s): %s [%dx in a row]", self.host, label, self.fail_streak)

    # ---- thread
    def _run(self):
        if self.stop.wait(min(FIRST_DELAY_S, self.interval)):
            return
        while not self.stop.is_set():
            try:
                self.tick()
            except Exception:                            # noqa: BLE001 - the thread must not die
                log.exception("heartbeat: unexpected error (host %s)", self.host)
            if self.stop.wait(self.interval):
                break

    def start(self):
        if self.thread is None:
            self.thread = threading.Thread(target=self._run, name="umon-heartbeat", daemon=True)
            self.thread.start()
            log.info("heartbeat active: ping every %ds to %s", int(self.interval), self.host)

    def close(self):
        self.stop.set()

    # ---- for the snapshot (read by umon-ctl for /umon status)
    def status(self):
        return {"host": self.host, "intervalSeconds": int(self.interval),
                "okAt": int(self.ok_at * 1000) if self.ok_at else None,
                "failStreak": self.fail_streak, "lastErr": self.last_err,
                "skipped": self.skipped}


def _ago(sec):
    sec = max(0, int(sec))
    if sec < 90:
        return "%ds" % sec
    if sec < 5400:
        return "%dm" % round(sec / 60.0)
    return "%dh" % round(sec / 3600.0)


def status_line(hb_cfg, snap, now_ms):
    """One `[Heartbeat] <icon> value` line for /umon status (<= 38 columns; short label + value). None if heartbeat is off.
    Pure; never raises."""
    def one(icon, val):
        return ("[Heartbeat] %s %s" % (icon, val))[:38]
    try:
        s = ((snap or {}).get("collector") or {}).get("heartbeat")
        if not isinstance(s, dict):          # the snapshot (written by the collector) is the reference: umon-ctl need not be restarted after enabling heartbeat
            return one("\u26a0\ufe0f", "restart collector") if (hb_cfg or {}).get("enabled") else None
        if s.get("failStreak"):
            return one("\U0001F534", "failed %dx %s" % (int(s["failStreak"]), str(s.get("lastErr") or "?")[:12]))
        ok_at = s.get("okAt")
        if not ok_at:
            return one("\u23f3", "waiting")
        age = _ago((now_ms - int(ok_at)) / 1000.0)
        if s.get("skipped"):
            return one("\u26a0\ufe0f", "skipped %s" % age)
        return one("\u2705", age)
    except Exception:                                    # noqa: BLE001
        return None
