"""Unexpected reboot detection (T25): boot_id changed without a clean-shutdown marker. Off by default (reboot.enabled)."""
import os, time

BOOT_ID = "/proc/sys/kernel/random/boot_id"
PSTORE = ("/sys/fs/pstore", "/var/lib/systemd/pstore")


def _boot_id():
    try:
        with open(BOOT_ID) as f:
            return f.read(64).strip()
    except (IOError, OSError):
        return ""


def _panic_dump(since):
    """-> name of a pstore dmesg file newer than `since`, or ""."""
    for top in PSTORE:
        for d, _, names in os.walk(top):
            for n in names:
                try:
                    if n.startswith("dmesg") and os.stat(os.path.join(d, n)).st_mtime >= since:
                        return os.path.join(d, n)
                except OSError:
                    continue
    return ""


def check(state, snapshot_path):
    """Called once when the daemon starts. -> [(time, level, code, text)]; marks this boot as "not cleanly shut down yet"."""
    boot = _boot_id()
    old = state.get("id")
    clean = state.get("clean")
    if not boot:
        return []
    state["id"], state["clean"] = boot, False
    if not old or old == boot or clean:
        return []
    try:
        last = os.stat(snapshot_path).st_mtime          # last cycle write before going down
    except OSError:
        last = 0
    dump = _panic_dump(last - 60) if last else ""
    cause = "kernel panic/oops (evidence: %s)" % dump if dump else "cause not recorded (possibly power loss, forced reset, or panic)"
    seen = " last seen alive %s;" % time.strftime("%d %b %H:%M:%S", time.localtime(last)) if last else ""
    return [(time.time(), "critical", "UNEXPECTED_REBOOT", "server rebooted without a clean shutdown;%s %s" % (seen, cause))]
