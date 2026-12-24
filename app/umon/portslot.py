"""`umon web on` on shell accounts: port slot from config/motd for quota accounts."""
import grp
import os
import re
import socket
from pathlib import Path

from . import websetup

_MOTD = ("/etc/motd", "/etc/motd.template", "/var/run/motd")
_SLOT = re.compile(r"slot:\s*([\d.]+)\s+ports\s+(\d+)\s*-\s*(\d+)", re.I)


def _range(text):
    m = re.match(r"\s*(\d+)\s*-\s*(\d+)\s*$", str(text or ""))
    if m and 1024 <= int(m.group(1)) <= int(m.group(2)) <= 65535:
        return int(m.group(1)), int(m.group(2))
    return None


def limited():
    """True if not root and not a member of the sudo/wheel/admin group."""
    if os.geteuid() == 0:
        return False
    for gid in set(os.getgroups()) | {os.getgid()}:
        try:
            if grp.getgrgid(gid).gr_name in ("sudo", "wheel", "admin"):
                return False
        except KeyError:
            pass
    return True


def _public(host):
    return "0.0.0.0" if host == "127.0.0.1" else host


def manual(wc, host, port, files=_MOTD):
    """`umon web on <port>`: self-chosen port. -> (host, port)"""
    slot = detect(wc, files)
    if slot and not slot[0] <= port <= slot[1]:
        wc.pop("port_range", None)
        wc["port_range"] = "%d-%d" % (port, port)
    return (_public(host) if slot or limited() else host), port


def detect(wc, files=_MOTD):
    """-> (lo, hi) or None. Order: config, then motd."""
    found = _range(wc.get("port_range"))
    if found:
        return found
    for f in files:
        try:
            m = _SLOT.search(Path(f).read_text(errors="replace"))
        except OSError:
            continue
        if m:
            found = _range("%s-%s" % (m.group(2), m.group(3)))
            if found:
                wc["public_host"] = m.group(1)
                wc["port_range"] = "%d-%d" % found
                return found
    return None


def pick(wc, host, port, running, **kw):
    """-> (host, port) for `web on` without arguments."""
    slot = detect(wc, **kw)
    if not slot:
        return host, port
    host = "0.0.0.0" if host == "127.0.0.1" and not wc.get("trust_proxy") else host
    lo, hi = slot
    if not (running and lo <= port <= hi):
        order = ([port] if lo <= port <= hi else []) + list(range(lo, hi + 1))
        port = next((p for p in order if websetup.port_free(host, p)), lo)
    return host, port
