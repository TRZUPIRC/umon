"""`umon upgrade <file>` (T10b): install a new version from a local file after the checksum matches.
Downloads nothing and only from a terminal. The file is first copied to a private folder: what is checked = what is installed."""
import hashlib, os, re, stat, subprocess, sys, tarfile, tempfile, zipfile
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from umon_env import UMON_HOME          # noqa: E402

from . import VERSION                   # noqa: E402

MAX_PKG = 20 << 20
MAX_UNPACKED = 50 << 20
USAGE = "usage: umon upgrade <package.deb|.tar.gz|.zip> [--sha256 HEX] [--yes] [--allow-downgrade]"


from .cli_i18n import say


class Refused(Exception):
    pass


def vtuple(v):
    if not re.match(r"^\d+(\.\d+){1,3}$", v or ""):
        raise Refused("unrecognized version: %r" % v)
    return tuple(int(x) for x in v.split("."))


def copy_private(src, dstdir):
    try:
        fd = os.open(src, os.O_RDONLY | os.O_NONBLOCK)
    except OSError as e:
        raise Refused("cannot open %s: %s" % (src, e.strerror))
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_PKG:
            raise Refused("not a regular file or larger than %d MB" % (MAX_PKG >> 20))
        dst = os.path.join(dstdir, os.path.basename(src))
        with open(dst, "wb") as out:
            out.write(f.read(MAX_PKG))
    return dst


def expected_hash(src, given):
    """From --sha256, or the <src>.sha256 file. Without both: refuse."""
    text = given
    if text is None:
        try:
            with open(src + ".sha256") as f:
                text = (f.read(4096).split() or [""])[0]
        except (IOError, OSError):
            raise Refused("no checksum: give --sha256 HEX or place %s.sha256" % os.path.basename(src))
    text = text.strip().lower()
    if not re.match(r"^[0-9a-f]{64}$", text):
        raise Refused("the checksum must be SHA-256 (64 hex characters)")
    return text


def _members(path):
    """-> (name, size, reader) for regular files only; links and special files are skipped."""
    if path.endswith(".zip"):
        with zipfile.ZipFile(path) as z:
            for i in z.infolist():
                if not i.filename.endswith("/") and not stat.S_ISLNK(i.external_attr >> 16):
                    yield i.filename, i.file_size, lambda i=i: z.read(i)
    else:
        with tarfile.open(path, "r:gz") as t:
            for m in t:
                if m.isfile():
                    yield m.name, m.size, lambda m=m: t.extractfile(m).read()


def unpack(path, dest):
    """Extract safely. -> source folder (containing app/umon)."""
    total = 0
    try:
        for name, size, read in _members(path):
            parts = [p for p in name.split("/") if p not in ("", ".")]
            if name.startswith("/") or ".." in parts or not parts:
                raise Refused("dangerous archive content: %r" % name)
            total += size
            if total > MAX_UNPACKED:
                raise Refused("archive content too large")
            full = os.path.join(dest, *parts)
            os.makedirs(os.path.dirname(full), exist_ok=True)
            with open(full, "wb") as f:
                f.write(read())
    except (OSError, zipfile.BadZipFile, tarfile.TarError, EOFError, RuntimeError) as e:
        raise Refused("archive corrupt or unreadable: %s" % type(e).__name__)
    for root in [dest] + [os.path.join(dest, n) for n in sorted(os.listdir(dest))]:
        if os.path.isfile(os.path.join(root, "app", "umon", "__init__.py")) \
                and os.path.isfile(os.path.join(root, "deploy", "install.sh")):
            return root
    raise Refused("not an umon source (app/umon and deploy/install.sh are missing)")


def source_version(root):
    with open(os.path.join(root, "app", "umon", "__init__.py"), encoding="utf-8") as f:
        m = re.search(r'^VERSION = "([^"]+)"', f.read(), re.M)
    return m.group(1) if m else ""


def _out(cmd):
    try:
        r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return None
    return r.stdout.strip() if r.returncode == 0 else None


def deb_installed():
    return "ok installed" in (_out(["dpkg-query", "-W", "-f=${Status}", "umon"]) or "")


def deb_field(path, field):
    return _out(["dpkg-deb", "-f", path, field])


def install_source(root, home, run):
    env = dict(os.environ, UMON_HOME=str(home))
    systemd = os.geteuid() == 0 and os.path.isdir("/run/systemd/system")
    tg = systemd and run(["systemctl", "is-enabled", "--quiet", "umontg.service"]) == 0
    if not systemd:                       # user-local mode: stop the old collector so there is no duplicate
        run(["pkill", "-f", "[u]mon.collector --config %s/" % home])
    rc = run(["bash", os.path.join(root, "deploy", "install.sh")], env=env)
    if rc == 0 and systemd:
        rc = run(["systemctl", "try-restart", "umondb.service"])
        if tg:                            # install.sh stops the bot; restore it
            run(["systemctl", "enable", "--now", "umontg.service"])
            run(["systemctl", "try-restart", "umontg.service"])
    return rc


def upgrade(argv, run=subprocess.call, ask=None, is_deb=deb_installed, home=UMON_HOME, current=VERSION):
    args, given, yes, down = list(argv), None, False, False
    files = []
    while args:
        a = args.pop(0)
        if a == "--sha256" and args:
            given = args.pop(0)
        elif a == "--yes":
            yes = True
        elif a == "--allow-downgrade":
            down = True
        elif a.startswith("-"):
            raise Refused(USAGE)
        else:
            files.append(a)
    if len(files) != 1:
        raise Refused(USAGE)
    src = files[0]
    deb = src.endswith(".deb")
    if not (deb or src.endswith((".tar.gz", ".tgz", ".zip"))):
        raise Refused(USAGE)
    want = expected_hash(src, given)
    with tempfile.TemporaryDirectory(prefix="umon-up-") as tmp:
        pkg = copy_private(src, tmp)
        with open(pkg, "rb") as f:
            got = hashlib.sha256(f.read()).hexdigest()
        if got != want:
            raise Refused("checksum does NOT match\n  expected %s\n  got      %s" % (want, got))
        installed_deb = is_deb()
        if deb:
            if not installed_deb:
                raise Refused("this install is not from a .deb; switch once with: sudo apt install ./%s" % os.path.basename(src))
            if deb_field(pkg, "Package") != "umon":
                raise Refused("not an umon package")
            new = deb_field(pkg, "Version") or ""
        else:
            if installed_deb:
                raise Refused("umon is installed from a .deb; use the .deb package so the dpkg records stay intact")
            root = unpack(pkg, os.path.join(tmp, "src"))
            new = source_version(root)
        if vtuple(new) < vtuple(current) and not down:
            raise Refused("version %s is older than %s (use --allow-downgrade if intentional)" % (new, current))
        say("checksum matches. umon %s -> %s" % (current, new))
        if not yes:
            if ask is None:
                if not sys.stdin.isatty():
                    raise Refused("no terminal: add --yes")
                ask = input
            if ask("Continue? [y/N] ").strip().lower() not in ("y", "yes"):
                raise Refused("cancelled")
        rc = run(["dpkg", "-i", pkg]) if deb else install_source(root, home, run)
        if rc != 0:
            raise Refused("installation failed (code %d); check the output above, then: umon doctor" % rc)
    say("done: umon %s. If the Web UI is running: umon web off && umon web on" % new)
    return 0


def main(argv):
    if os.environ.get("UMON_TG") == "1":
        say("upgrade is only possible from the server terminal")
        return 1
    try:
        return upgrade(argv)
    except Refused as e:
        say("upgrade refused: %s" % e)
        return 1
