"""Optional HTTPS: `umon web tls <cert> <key>|off|status`. Certificate from any source (PEM).
Configured but failing to load -> the web does not run (never silently falls back to HTTP)."""
import hashlib
import os
import pwd
import ssl
import subprocess
import sys

from . import webaccount

USAGE = "Usage: umon web tls <fullchain.pem> <key.pem> | off | status"


from .cli_i18n import say

def paths(wc):
    """-> (cert, key) or None."""
    c, k = wc.get("tls_cert"), wc.get("tls_key")
    return (c, k) if c or k else None


def selfsigned(folder, name, owner=None):
    """Use or create a self-signed certificate in `folder`. -> (cert, key); OSError on failure."""
    cert, key = os.path.join(folder, "tls.crt"), os.path.join(folder, "tls.key")
    try:
        context(cert, key)
        return cert, key
    except (OSError, ValueError):
        pass
    os.makedirs(folder, exist_ok=True)
    old = os.umask(0o077)
    try:
        subprocess.check_output(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "3650",
                                 "-subj", "/CN=%s" % name[:64], "-keyout", key, "-out", cert],
                                stderr=subprocess.DEVNULL, timeout=60)
    except subprocess.SubprocessError as e:
        raise OSError("openssl failed: %s" % e)
    finally:
        os.umask(old)
    if owner and os.geteuid() == 0:
        u = pwd.getpwnam(webaccount.sys_user(owner))
        for p in (folder, cert, key):
            os.chown(p, u.pw_uid, u.pw_gid)
    return cert, key


def fingerprint(cert):
    with open(cert) as f:
        first = f.read().split("-----END CERTIFICATE-----")[0] + "-----END CERTIFICATE-----\n"
    h = hashlib.sha256(ssl.PEM_cert_to_DER_cert(first[first.index("-----BEGIN"):])).hexdigest().upper()
    return ":".join(h[i:i + 2] for i in range(0, len(h), 2))


def context(cert, key):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.options |= ssl.OP_NO_TLSv1 | ssl.OP_NO_TLSv1_1
    # empty password: a passphrase-protected key fails at once instead of waiting for input
    ctx.load_cert_chain(cert, key, password=lambda: "")
    return ctx


def prepare(wc):
    """Load the certificate while read access is still held. -> SSLContext or None."""
    p = paths(wc)
    return context(*p) if p else None


def wrap(srv, ctx):
    if ctx:   # handshake in a per-connection thread so a slow client does not block accept()
        default = srv.handle_error

        def handle_error(request, addr):   # wrong protocol or certificate rejected by the client: do not flood the log
            if not isinstance(sys.exc_info()[1], ssl.SSLError):
                default(request, addr)

        srv.handle_error = handle_error
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True, do_handshake_on_connect=False)


def scheme(wc):
    return "https" if paths(wc) else "http"


def cli(args, wc, save):
    if not args or args == ["status"]:
        p = paths(wc)
        say("TLS: ON\n  cert: %s\n  key : %s" % p if p else "TLS: OFF")
        return 0
    if args == ["off"]:
        wc.pop("tls_cert", None)
        wc.pop("tls_key", None)
        wc["allow_http"] = True          # explicit choice, 'web on' will not create a certificate again
    elif len(args) == 2:
        cert, key = (os.path.abspath(os.path.expanduser(a)) for a in args)
        try:
            context(cert, key)
        except (OSError, ValueError) as e:
            say("[FAIL] Cannot load cert/key: %s" % e)
            return 1
        wc["tls_cert"], wc["tls_key"] = cert, key
        wc.pop("allow_http", None)
    else:
        say(USAGE)
        return 1
    save()
    say("[OK] TLS %s. Apply: umon web off; umon web on" % ("ON" if paths(wc) else "OFF"))
    return 0
