"""Service port health checks. All with timeouts; never raises."""
import socket
import time
from .util import lazy

ssl = lazy("ssl")


def tcp_check(host, port, timeout=2.0):
    t0 = time.time()
    s = None
    try:
        s = socket.create_connection((host, port), timeout)
        return True, int((time.time() - t0) * 1000)
    except (OSError, socket.timeout):
        return False, None
    finally:
        if s is not None:
            try:
                s.close()
            except OSError:
                pass


def tls_check(host, port, timeout=3.0):
    """TLS handshake without verification (service certificates are usually self-signed). -> (ok, ms)."""
    t0 = time.time()
    s = None
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_SSLv23)
        ctx.options |= getattr(ssl, "OP_NO_SSLv2", 0) | getattr(ssl, "OP_NO_SSLv3", 0)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        raw = socket.create_connection((host, port), timeout)
        s = ctx.wrap_socket(raw, server_hostname=None)
        return True, int((time.time() - t0) * 1000)
    except (OSError, socket.timeout):        # ssl.SSLError is a subclass of OSError
        return False, None
    finally:
        if s is not None:
            try:
                s.close()
            except OSError:
                pass
