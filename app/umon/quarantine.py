import sys as _s; from pathlib import Path as _P; _s.path.insert(0, str(_P(__file__).resolve().parents[2])); from umon_env import UMON_HOME
"""Modern Quarantine Vault v1.5.0 — isolates dangerous binaries + SHA-256 forensics."""
import json
import os
import signal
import time
from . import procfs
from .util import lazy

hashlib = lazy("hashlib")      # lazy: hashlib loads OpenSSL (+3 MB RSS), only used for quarantine
shutil = lazy("shutil")


def vault_dir():
    base = os.environ.get("UMON_VAR_DIR") or ("/var/lib/umon" if os.geteuid() == 0 else os.path.expanduser("~/.local/state/umon"))
    qdir = os.path.join(base, "quarantine")
    os.makedirs(qdir, mode=0o700, exist_ok=True)
    return qdir


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


_SAFE_Q = {"systemd", "init", "sshd", "cloudflared", "dbus-daemon", "agetty", "login"}
def quarantine_pid(pid, reason="MANUAL_QUARANTINE"):
    pid = int(pid)
    if pid <= 2 or pid == os.getpid():
        raise PermissionError("System PID is protected")
    procs = procfs.scan()
    info = procs.get(pid, {})
    comm = info.get("comm") or f"pid{pid}"
    if comm in _SAFE_Q:
        raise PermissionError(f"Vital process '{comm}' is protected")
    cmd = procfs.cmdline(pid) or comm
    exe_proc = f"/proc/{pid}/exe"
    try:
        orig_path = os.readlink(exe_proc).replace(" (deleted)", "")
    except OSError:
        orig_path = ""

    qdir = vault_dir()
    ts = int(time.time())
    digest = "none"
    qid = f"{ts}_{pid}_{comm}"

    if os.path.exists(exe_proc):
        try:
            digest = _sha256(exe_proc)
            qid = f"{ts}_{comm}_{digest[:10]}"
            bin_dst = os.path.join(qdir, f"{qid}.bin")
            with open(exe_proc, "rb") as src, open(bin_dst, "wb") as dst:
                shutil.copyfileobj(src, dst)
            os.chmod(bin_dst, 0o000)
        except OSError:
            pass

    meta = {
        "id": qid,
        "ts": ts,
        "pid": pid,
        "comm": comm,
        "cmd": cmd[:200],
        "orig_path": orig_path,
        "sha256": digest,
        "reason": reason,
    }
    meta_dst = os.path.join(qdir, f"{qid}.json")
    with open(meta_dst, "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=2)
    os.chmod(meta_dst, 0o600)

    try:
        os.kill(pid, signal.SIGKILL)
    except OSError:
        pass

    if orig_path.startswith(("/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/")) and os.path.isfile(orig_path):
        try:
            os.remove(orig_path)
        except OSError:
            pass
    prune_vault()
    return meta


def list_vault():
    qdir = vault_dir()
    items = []
    for fn in sorted(os.listdir(qdir)):
        if fn.endswith(".json"):
            try:
                with open(os.path.join(qdir, fn), "r", encoding="utf-8") as f:
                    items.append(json.load(f))
            except OSError:
                pass
    return items


def restore_item(qid):
    qdir = vault_dir()
    meta_path = os.path.join(qdir, f"{qid}.json")
    bin_path = os.path.join(qdir, f"{qid}.bin")
    if not os.path.exists(meta_path):
        return False, "Quarantine ID not found."
    with open(meta_path, "r", encoding="utf-8") as f:
        meta = json.load(f)
    orig = meta.get("orig_path")
    if not orig or not os.path.exists(bin_path):
        return False, "Binary file or original path unavailable."
    if os.path.exists(orig):
        return False, "Target file already exists; restore cancelled for safety."
    os.chmod(bin_path, 0o755)
    shutil.move(bin_path, orig)
    os.remove(meta_path)
    return True, f"Restored to {orig}"


def purge_vault():
    qdir = vault_dir()
    cnt = 0
    for fn in os.listdir(qdir):
        fp = os.path.join(qdir, fn)
        try:
            os.chmod(fp, 0o600)
            os.remove(fp)
            cnt += 1
        except OSError:
            pass
    return cnt


def prune_vault(max_files=50, max_mb=50):
    qdir = vault_dir()
    jsons = sorted(fn for fn in os.listdir(qdir) if fn.endswith(".json"))
    while len(jsons) > max_files:
        old = jsons.pop(0)[:-5]
        for ext in (".json", ".bin"):
            fp = os.path.join(qdir, old + ext)
            if os.path.exists(fp):
                try:
                    os.chmod(fp, 0o600)
                    os.remove(fp)
                except OSError:
                    pass
    total = sum(os.path.getsize(os.path.join(qdir, f)) for f in os.listdir(qdir) if os.path.isfile(os.path.join(qdir, f)))
    while total > max_mb * 1024 * 1024 and jsons:
        old = jsons.pop(0)[:-5]
        for ext in (".json", ".bin"):
            fp = os.path.join(qdir, old + ext)
            if os.path.exists(fp):
                try:
                    sz = os.path.getsize(fp)
                    os.chmod(fp, 0o600)
                    os.remove(fp)
                    total -= sz
                except OSError:
                    pass
