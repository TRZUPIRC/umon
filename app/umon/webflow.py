"""The same Web UI questions for install.sh, `umon web on` and `umon setup`. Enter = current value."""
from . import portslot, websetup, webtls
from .cli_i18n import say, text

NOTICE = """
Web UI will be reachable from
your network or the internet.
+ Monitor from phone/browser
- Login page is exposed
- Without TLS, password can be
  sniffed
Stay safe: use a strong
password, then run
"umon web 2fa on".
Turn off: umon web off
"""


def yes(ask, question, default=False):
    while True:
        a = ask("%s [%s]: " % (question, "Y/n" if default else "y/N")).strip().lower()
        if not a:
            return default
        if a in ("y", "yes", "n", "no"):
            return a[0] == "y"
        say("Please answer y or n.")


def ask_network(wc, ask=input, running=False, **kw):
    """-> {"port", "tunnel", "tls"}; changes nothing yet except the detected port slot."""
    _, port = portslot.pick(wc, str(wc.get("host") or "127.0.0.1"), int(wc.get("port") or 8787), running, **kw)
    while True:
        a = ask(text("Web port [%d]: " % port)).strip()
        if not a:
            break
        if a.isdigit() and 1024 <= int(a) <= 65535:
            port = int(a)
            break
        say("Enter a number from 1024 to 65535.")
    before = wc["trust_proxy"] if "trust_proxy" in wc else websetup.tunnel_running()
    tunnel = yes(ask, text("Use tunnel/proxy?"), bool(before))
    tls = False
    if not tunnel:
        tls = yes(ask, text("Enable TLS (HTTPS)?"), True)
        if tls and not webtls.paths(wc):
            say("(self-signed: browser may warn\n or refuse)")
    return {"port": port, "tunnel": tunnel, "tls": tls}


def apply_network(wc, ans, folder, owner=None):
    """Write the answers to the web config. -> (host, port); OSError if the certificate cannot be created."""
    host, port = "127.0.0.1" if ans["tunnel"] else "0.0.0.0", ans["port"]
    wc.update({"host": host, "port": port, "trust_proxy": ans["tunnel"]})
    if wc.get("port_range"):
        lo, hi = portslot._range(wc["port_range"]) or (port, port)
        if not lo <= port <= hi:
            wc["port_range"] = "%d-%d" % (port, port)
    if ans["tls"] or ans["tunnel"]:
        wc.pop("allow_http", None)
    else:
        wc["allow_http"] = True      # explicit answer: plain HTTP on a public address
    if not ans["tls"]:
        wc.pop("tls_cert", None)
        wc.pop("tls_key", None)
    elif not webtls.paths(wc):      # keep the cert from `umon web tls`
        name = wc.get("public_host") or portslot.socket.getfqdn()
        wc["tls_cert"], wc["tls_key"] = webtls.selfsigned(str(folder), name, owner)
    return host, port


def secure_default(wc, host, folder, owner=None):
    """Public address without TLS, proxy or an explicit opt-out -> create a self-signed certificate.
    OSError if that fails (the web must not fall back to HTTP by itself)."""
    if host in ("127.0.0.1", "::1", "localhost") or wc.get("trust_proxy") or wc.get("allow_http") or webtls.paths(wc):
        return False
    name = wc.get("public_host") or portslot.socket.getfqdn()
    wc["tls_cert"], wc["tls_key"] = webtls.selfsigned(str(folder), name, owner)
    return True
