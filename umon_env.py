import os, pwd
from pathlib import Path

def get_umon_home() -> Path:
    if os.environ.get("UMON_HOME"):
        return Path(os.environ["UMON_HOME"]).expanduser().resolve()
    su = os.environ.get("SUDO_USER")
    if os.geteuid() == 0 and su and su != "root":
        return Path(pwd.getpwnam(su).pw_dir) / "umon"
    return Path(pwd.getpwuid(os.geteuid()).pw_dir) / "umon"

UMON_HOME = get_umon_home()
