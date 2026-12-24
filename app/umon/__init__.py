"""UMON v2.4.87 — Hardened Flight-Recorder & System Telemetry Monitor."""
import sys as _sys
if _sys.platform.startswith("freebsd"):
    from . import bsdproc
    bsdproc.install()   # must run before other modules: virtual /proc
from . import compat  # noqa: F401  (Python 3.6 / locale ASCII)
VERSION = "2.4.87"
__version__ = "2.4.87"
SCHEMA_VERSION = 2
