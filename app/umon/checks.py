"""Your own service checks (T7): port, TLS, URL, domain expiry, backups, inode, security updates. Off by default (checks.enabled).
Runs in background threads so the collector cycle is not held up; every check has a timeout."""
import calendar, fnmatch, json, os, shutil, stat, subprocess, tempfile, threading, time

from .redact import one_line, redact
from .util import lazy

socket = lazy("socket")
ssl = lazy("ssl")
httpc = lazy("http.client")

SEC_EVERY_S = 12 * 3600
SEC_TIMEOUT_S = 60
RDAP_URL = "https://rdap.org/domain/"     # redirects to the registry that owns the TLD
RDAP_OK_S = 12 * 3600                     # public service: ask rarely
RDAP_RETRY_S = 3600
_RDAP = {}                                # domain -> (asked_at, expiry epoch|None, error|None)


# ---------------------------------------------------------------- single check
def _ctx(verify):
    if verify:
        return ssl.create_default_context()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def cert_days(der, now=None):
    """Days left on a DER certificate (also self-signed); None if unreadable."""
    if not der:
        return None
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".pem") as f:
            f.write(ssl.DER_cert_to_PEM_cert(der))
            f.flush()
            end = ssl.cert_time_to_seconds(ssl._ssl._test_decode_cert(f.name)["notAfter"])
        return int((end - (time.time() if now is None else now)) // 86400)
    except (OSError, ValueError, KeyError, AttributeError):
        return None


def rdap_expiry(domain, timeout):
    """Expiry (epoch) from the registry's RDAP record; ValueError with a readable reason otherwise."""
    from urllib.error import HTTPError
    from urllib.request import Request, urlopen
    try:
        with urlopen(Request(RDAP_URL + domain, headers={"User-Agent": "umon", "Accept": "application/rdap+json"}),
                     timeout=timeout) as r:
            data = json.loads(r.read(262144).decode("utf-8", "replace"))
    except HTTPError as e:
        raise ValueError("no RDAP record (HTTP %d); check the name or set \"expires\"" % e.code if e.code == 404
                         else "RDAP HTTP %d" % e.code)
    for ev in data.get("events") or []:
        if ev.get("eventAction") == "expiration":
            return calendar.timegm(time.strptime(str(ev.get("eventDate"))[:10], "%Y-%m-%d"))
    raise ValueError("registry publishes no expiry date; set \"expires\"")


def domain_expiry(t, timeout, now):
    """-> (expiry epoch|None, error|None). A date set by hand needs no network; lookups are cached."""
    if t.get("expires"):
        return calendar.timegm(time.strptime(t["expires"], "%Y-%m-%d")), None
    d = t["domain"].lower()
    old = _RDAP.get(d)
    if old and now - old[0] < (RDAP_RETRY_S if old[2] else RDAP_OK_S):
        return old[1], old[2]
    try:
        end, err = rdap_expiry(d, timeout), None
    except Exception as e:                                   # noqa: BLE001
        end = old[1] if old else None                        # keep the last known date during an outage
        err = None if end else str(e) if isinstance(e, ValueError) else type(e).__name__
    _RDAP[d] = (now, end, err)
    return end, err


def unit_failure(unit, timeout):
    """None if the systemd unit's last run succeeded (or it is running now), otherwise the reason."""
    r = subprocess.run(["systemctl", "show", "-p", "LoadState", "-p", "Result", unit], stdout=subprocess.PIPE,
                       stderr=subprocess.DEVNULL, timeout=timeout, universal_newlines=True)
    p = dict(l.split("=", 1) for l in (r.stdout or "").splitlines() if "=" in l)
    if r.returncode or p.get("LoadState") != "loaded":
        return "unit %s not found" % unit
    return None if p.get("Result", "success") == "success" else "unit %s failed (%s)" % (unit, p["Result"])


def backup_problem(t, timeout, now=None):
    """None = healthy. The newest matching file must be recent and big enough; the unit (if set) must not have failed."""
    if t.get("unit"):
        why = unit_failure(t["unit"], timeout)
        if why:
            return why
    path = t.get("path")
    if not path:
        return None
    folder, pattern = (path, "*") if os.path.isdir(path) else os.path.split(path)
    best = None                                              # (mtime, size)
    try:
        for name in os.listdir(folder):                      # not glob: it hides "permission denied"
            if not fnmatch.fnmatchcase(name, pattern) or (name.startswith(".") and not pattern.startswith(".")):
                continue
            try:
                s = os.stat(os.path.join(folder, name))
            except FileNotFoundError:                        # rotated away meanwhile
                continue
            if stat.S_ISREG(s.st_mode) and (best is None or s.st_mtime > best[0]):
                best = (s.st_mtime, s.st_size)
    except OSError as e:
        return "cannot read %s: %s" % (folder, e.strerror)
    if best is None:
        return "no backup file found"
    age = ((time.time() if now is None else now) - best[0]) / 3600.0
    if age > t.get("max_age_hours", 26):
        return "stale: newest file is %d hours old" % age
    if best[1] < t.get("min_size_kb", 1) * 1024:
        return "newest file is too small (%d bytes)" % best[1]
    return None


def _why(e):
    name = type(e).__name__
    if name == "SSLCertVerificationError":
        return "certificate rejected: %s" % getattr(e, "verify_message", "invalid")
    if isinstance(e, socket.timeout):
        return "timed out"
    return getattr(e, "strerror", None) or name


def probe(t, timeout):
    """-> {"ok": bool, "err": str|None, "days": int|None}. Never raises."""
    res = {"ok": False, "err": None, "days": None}
    conn = sock = None
    try:
        if t["type"] == "domain":
            now = time.time()
            end, err = domain_expiry(t, timeout, now)
            if end is None:
                res["err"] = one_line(err, 120)
            else:
                res["ok"], res["days"] = True, int((end - now) // 86400)
        elif t["type"] == "backup":
            res["err"] = backup_problem(t, timeout)
            res["ok"] = res["err"] is None
            if res["err"]:
                res["err"] = one_line(res["err"], 160)
        elif t["type"] == "url":
            from urllib.parse import urlsplit
            u = urlsplit(t["url"])
            path = (u.path or "/") + ("?" + u.query if u.query else "")
            if u.scheme == "https":
                conn = httpc.HTTPSConnection(u.hostname, u.port or 443, timeout=timeout, context=_ctx(t.get("verify", True)))
            else:
                conn = httpc.HTTPConnection(u.hostname, u.port or 80, timeout=timeout)
            conn.connect()
            if u.scheme == "https":
                res["days"] = cert_days(conn.sock.getpeercert(True))
            conn.request("GET", path, headers={"User-Agent": "umon", "Connection": "close"})
            code = conn.getresponse().status                 # the body is not read; redirects are not followed
            want = t.get("status")
            res["ok"] = code == want if want else 200 <= code < 400
            if not res["ok"]:
                res["err"] = "HTTP %d" % code
        else:
            sock = socket.create_connection((t["host"], t["port"]), timeout)
            if t["type"] == "tls":
                sock = _ctx(t.get("verify", False)).wrap_socket(sock, server_hostname=t["host"])
                res["days"] = cert_days(sock.getpeercert(True))
            res["ok"] = True
    except Exception as e:                                   # noqa: BLE001 - failed check = unhealthy service
        res["err"] = one_line(redact(str(_why(e))), 120)
    finally:
        for c in (conn, sock):
            if c is not None:
                try:
                    c.close()
                except OSError:
                    pass
    return res


def inode_percent(path):
    try:
        s = os.statvfs(path)
    except OSError:
        return None
    return round(100.0 * (s.f_files - s.f_ffree) / s.f_files, 1) if s.f_files else None


def security_updates(os_release="/etc/os-release"):
    """-> (count|None, note). None = cannot be assessed (do not treat as 0)."""
    env = dict(os.environ, LC_ALL="C")
    try:
        with open(os_release) as f:
            centos = any(l.strip().replace('"', "") == "ID=centos" for l in f)
    except OSError:
        centos = False
    if shutil.which("apt-get"):
        cmd = ["apt-get", "-s", "-o", "Debug::NoLocking=true", "upgrade"]
        count = lambda out: sum(1 for l in out.splitlines() if l.startswith("Inst ") and "-security" in l.lower())
    elif shutil.which("dnf") and not centos:
        cmd = ["dnf", "-q", "updateinfo", "list", "--security", "--updates"]
        count = lambda out: len([l for l in out.splitlines() if len(l.split()) >= 3])
    else:
        return None, "not supported on this distro (CentOS does not publish security errata data)"
    try:
        r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=SEC_TIMEOUT_S,
                           universal_newlines=True, env=env)
    except (OSError, subprocess.SubprocessError) as e:
        return None, type(e).__name__
    if r.returncode != 0:
        return None, "%s exited %d" % (cmd[0], r.returncode)
    return count(r.stdout or ""), "ok"


def where(t):
    """Target for messages: without URL path/query (may contain a token)."""
    if t["type"] == "domain":
        return "domain %s" % t["domain"]
    if t["type"] == "backup":
        return "backup %s" % (t.get("path") or t["unit"])
    if t["type"] == "url":
        from urllib.parse import urlsplit
        u = urlsplit(t["url"])
        return "%s://%s%s" % (u.scheme, u.hostname, ":%d" % u.port if u.port else "")
    return "%s %s:%d" % (t["type"], t["host"], t["port"])


# ---------------------------------------------------------------- runner + warnings
class Runner(object):
    def __init__(self, cfg, cert_default):
        self.c, self.cert_default = cfg, cert_default
        self.thread = self.done = None
        self.last = 0.0
        self.stuck = {}                        # name -> check thread not yet finished (e.g. stuck DNS)

    def round(self, with_security):
        """One round of all checks; synchronous, parallel per target, bounded by a shared deadline."""
        to, out, jobs = self.c["timeout_seconds"], {}, []
        for t in self.c["targets"]:
            old = self.stuck.get(t["name"])
            if old is not None and old.is_alive():
                continue
            box = {}
            th = threading.Thread(target=lambda t=t, box=box: box.update(probe(t, to)), daemon=True)
            th.start()
            jobs.append((t["name"], th, box))
        end = time.monotonic() + to * 3
        for name, th, box in jobs:
            th.join(max(0.0, end - time.monotonic()))
            if th.is_alive():
                self.stuck[name] = th
            else:
                out[name] = dict(box)
                self.stuck.pop(name, None)
        for t in self.c["targets"]:
            out.setdefault(t["name"], {"ok": False, "err": "timed out", "days": None})
        res = {"t": out, "inode": dict((p, inode_percent(p)) for p in self.c["inode_paths"]) if self.c["inode_percent"] else {}}
        if with_security:
            res["sec"] = security_updates()
        return res

    def poll(self, st, now):
        """Called every cycle: merge finished round results into st, start a new round when due.
        st is only modified in the caller thread. -> True if st changed."""
        changed = False
        if self.done is not None:
            res, self.done = self.done, None
            self._merge(st, res, now)
            changed = True
        if (self.thread is None or not self.thread.is_alive()) and now - self.last >= self.c["every_seconds"]:
            self.last = now
            sec = bool(self.c["security_updates"]) and now - st.get("sec_ts", 0) >= SEC_EVERY_S

            def work():
                self.done = self.round(sec)
            self.thread = threading.Thread(target=work, name="umon-checks", daemon=True)
            self.thread.start()
        return changed

    def _merge(self, st, res, now):
        old, new = st.get("t", {}), {}
        for name, r in res["t"].items():
            o = old.get(name, {})
            new[name] = {"streak": 0 if r.get("ok") else o.get("streak", 0) + 1, "err": r.get("err"),
                         "days": o.get("days") if r.get("days") is None else r["days"]}     # disconnected != certificate recovered
        st["t"], st["inode"] = new, res["inode"]
        if "sec" in res:
            st["sec_ts"] = now
            if res["sec"][0] is not None:
                st["sec"] = res["sec"][0]

    def warnings(self, st):
        """-> [(level, code, message, active, identity)]."""
        c, out = self.c, []
        for t in c["targets"]:
            name, s = t["name"], st.get("t", {}).get(t["name"], {})
            out.append(("critical", "CHECK_BACKUP" if t["type"] == "backup" else "CHECK_FAILED", "%s: %s failed (%s)" % (name, where(t), s.get("err")),
                        s.get("streak", 0) >= c["fail_after"], "CHECK_FAILED:" + name))
            if t["type"] == "domain":
                days = s.get("days")
                out.append(("critical" if days is not None and days < 7 else "warning", "CHECK_DOMAIN",
                            "%s: %s %s" % (name, where(t), "HAS EXPIRED" if days is not None and days < 0
                                           else "expires in %s days" % days),
                            days is not None and days < t.get("days", 30), "CHECK_DOMAIN:" + name))
                continue
            limit, days = t.get("cert_days", self.cert_default), s.get("days")
            out.append(("critical" if days is not None and days < 3 else "warning", "CHECK_CERT",
                        "%s: certificate %s %s" % (name, where(t), "HAS EXPIRED" if days is not None and days < 0
                                                  else "expires in %s days" % days),
                        bool(limit) and days is not None and days < limit, "CHECK_CERT:" + name))
        for p in c["inode_paths"]:
            v = st.get("inode", {}).get(p)
            out.append(("warning", "INODE_FULL", "inode %s usage %s%%" % (p, v),
                        bool(c["inode_percent"]) and v is not None and v >= c["inode_percent"], "INODE_FULL:" + p))
        n = st.get("sec", 0)
        out.append(("warning", "SEC_UPDATES", "%d security updates pending" % n,
                    bool(c["security_updates"]) and n > 0, "SEC_UPDATES"))
        return out


def cli(cfg, cert_default):
    """`umon check`: run all checks once and show the results (without sending alerts)."""
    r = Runner(cfg, cert_default)
    res, bad = r.round(cfg["security_updates"]), 0
    print("Service checks (daemon: %s)" % ("ON" if cfg["enabled"] else "OFF"))
    for t in cfg["targets"]:
        dom = t["type"] == "domain"
        x, limit = res["t"][t["name"]], t.get("days", 30) if dom else t.get("cert_days", cert_default)
        low = bool(limit) and x.get("days") is not None and x["days"] < limit
        bad += not x["ok"] or low
        print("  [%s] %-12s %s%s%s" % ("FAIL" if not x["ok"] else "WARN" if low else "OK", t["name"], where(t),
                                       "" if x["ok"] else " - %s" % x["err"],
                                       "" if x.get("days") is None else " (%s %d days)" % ("expires in" if dom else "certificate", x["days"])))
    for p, v in res["inode"].items():
        high = v is not None and v >= cfg["inode_percent"]
        bad += high
        print("  [%s] inode %s: %s" % ("WARN" if high else "OK", p, "-" if v is None else "%s%%" % v))
    if "sec" in res:
        n, info = res["sec"]
        bad += bool(n)
        print("  [%s] security updates: %s" % ("SKIP" if n is None else "WARN" if n else "OK", info if n is None else n))
    if not cfg["targets"]:
        print("  (checks.targets is empty)")
    return 1 if bad else 0
