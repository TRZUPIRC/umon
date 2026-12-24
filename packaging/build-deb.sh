#!/usr/bin/env bash
# Build the .deb package from this source: bash packaging/build-deb.sh [output_folder]
set -euo pipefail
SRC="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/.." && pwd)"
OUT="$(mkdir -p "${1:-$SRC/dist}" && cd "${1:-$SRC/dist}" && pwd)"
VER="$(sed -n 's/^VERSION = "\(.*\)"/\1/p' "$SRC/app/umon/__init__.py")"
[ -n "$VER" ] || { echo "version unreadable" >&2; exit 1; }
ST="$(mktemp -d)"; trap 'rm -rf "$ST"' EXIT
umask 022
mkdir -p "$ST/DEBIAN" "$ST/opt/umon/app/umon" "$ST/opt/umon/deploy" "$ST/usr/share/man/man1"
cp "$SRC"/app/umon/*.py "$ST/opt/umon/app/umon/"
cp "$SRC/deploy/install.sh" "$SRC/deploy/uninstall.sh" "$ST/opt/umon/deploy/"
cp "$SRC/umon_env.py" "$SRC/umon_shield.py" "$SRC/config.example.json" "$SRC/README.md" "$SRC/LICENSE" "$ST/opt/umon/"
gzip -9 -n -c "$SRC/packaging/umon.1" > "$ST/usr/share/man/man1/umon.1.gz"
for f in postinst prerm postrm; do install -m 0755 "$SRC/packaging/debian/$f" "$ST/DEBIAN/$f"; done
cat > "$ST/DEBIAN/control" <<CTL
Package: umon
Version: $VER
Architecture: all
Maintainer: umon <root@localhost>
Depends: bash, python3 (>= 3.6)
Section: admin
Priority: optional
Description: black box and caretaker for one Linux server
 Monitors health, records incident evidence, and explains why services die.
CTL
chmod -R u=rwX,go=rX "$ST"
DEB="umon_${VER}_all.deb"
dpkg-deb --root-owner-group --build "$ST" "$OUT/$DEB" >/dev/null
(cd "$OUT" && sha256sum "$DEB" > "$DEB.sha256")
echo "$OUT/$DEB"
