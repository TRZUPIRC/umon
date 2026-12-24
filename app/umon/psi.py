"""UMON v2.4.5 kernel-based PSI triggers (poll POLLPRI) -- stall detection without polling.

Writes a threshold to /proc/pressure/<res> once, keeps the fd open, and the kernel wakes poll() when
total stall time crosses the threshold within the window. Needs root/CAP_SYS_RESOURCE; if refused or PSI is absent
(old containers), the failure is logged ONCE and monitoring falls back to normal periodic sampling.
"""
import errno
import logging
import os
import select
import time

log = logging.getLogger("umon.psi")

# (resource, threshold): 'some' = at least one task stalled. 150 ms per 1 s window (memory), 300 ms (io).
# IMPORTANT: the kernel overwrites the LAST BYTE of the write buffer with NUL (psi_write: buf[buf_size-1] = 0), so the spec
# must end with "\n" like `echo`. Without it the window figure is cut (1000000 -> 100000 < min 500 ms) -> EINVAL.
DEFAULT_TRIGGERS = (("memory", b"some 150000 1000000\n"), ("io", b"some 300000 1000000\n"))
COOLDOWN_S = 15.0           # fd is removed from poll for this long after an event -> busy loop impossible


class PsiWatcher:
    def __init__(self, triggers=DEFAULT_TRIGGERS, root="/proc/pressure"):
        self.triggers, self.root = triggers, root
        self._fds = {}            # fd -> name
        self._rearm = {}          # fd -> re-register time
        self._poller = None

    def arm(self):
        """Installs all triggers. Returns the list of active names (may be empty)."""
        active = []
        for name, spec in self.triggers:
            path = os.path.join(self.root, name)
            try:
                fd = os.open(path, os.O_RDWR | os.O_NONBLOCK | os.O_CLOEXEC)
            except OSError as exc:
                log.info("PSI trigger %s inactive: open %s: %s", name, path, exc)
                continue
            try:
                os.write(fd, spec)
            except OSError as exc:
                os.close(fd)
                hint = " (needs root/CAP_SYS_RESOURCE)" if exc.errno in (errno.EPERM, errno.EACCES) else ""
                log.info("PSI trigger %s inactive: threshold write: %s%s", name, exc, hint)
                continue
            self._fds[fd] = name
            active.append(name)
        return active

    def register(self, poller):
        self._poller = poller
        for fd in self._fds:
            poller.register(fd, select.POLLPRI)

    def handle(self, fd, ev, now=None):
        """Handles one poll event for our fd. Returns the resource name if there is a new stall, otherwise None."""
        name = self._fds.get(fd)
        if name is None:
            return None
        now = time.time() if now is None else now
        if ev & (select.POLLERR | select.POLLHUP | select.POLLNVAL):
            log.warning("PSI trigger %s disabled by the kernel (ev=0x%x); falling back to periodic sampling", name, ev)
            self._drop(fd)
            return None
        if ev & select.POLLPRI:
            try:
                self._poller.unregister(fd)
            except (KeyError, ValueError):
                pass
            self._rearm[fd] = now + COOLDOWN_S
            return name
        return None

    def rearm_due(self, now=None):
        now = time.time() if now is None else now
        for fd, at in list(self._rearm.items()):
            if now >= at:
                del self._rearm[fd]
                if fd in self._fds and self._poller is not None:
                    self._poller.register(fd, select.POLLPRI)

    def next_rearm_in(self, now=None):
        now = time.time() if now is None else now
        return min((at - now for at in self._rearm.values()), default=None)

    def _drop(self, fd):
        self._rearm.pop(fd, None)
        try:
            self._poller.unregister(fd)
        except (KeyError, ValueError):
            pass
        self._fds.pop(fd, None)
        try:
            os.close(fd)
        except OSError as exc:
            log.warning("closing PSI fd failed: %s", exc)

    @property
    def active(self):
        return sorted(self._fds.values())

    def close(self):
        for fd in list(self._fds):
            if self._poller is not None:
                self._drop(fd)
            else:
                os.close(fd)
        self._fds.clear()
        self._rearm.clear()
