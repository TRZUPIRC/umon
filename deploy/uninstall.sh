#!/usr/bin/env bash
set -euo pipefail

# a .deb install must be removed with apt so the dpkg records stay intact
if command -v dpkg-query >/dev/null 2>&1 \
   && dpkg-query -W -f='${Status}' umon 2>/dev/null | grep -q "ok installed"; then
  echo "umon was installed from a .deb package. Remove it with: sudo apt remove umon (keeps config & data) or sudo apt purge umon (everything)."
  exit 1
fi

TARGET_USER="${SUDO_USER:-$(id -un)}"
TARGET_HOME="$(getent passwd "$TARGET_USER" 2>/dev/null | cut -d: -f6 || echo "$HOME")"
UMON_DIR="${UMON_HOME:-$TARGET_HOME/umon}"

# installed with sudo -> must be removed with sudo. Stop before touching anything.
if [ "$(id -u)" -ne 0 ] && [ -d /opt/umon/app ] && [ ! -f "$UMON_DIR/config/install_meta.json" -o "$UMON_DIR" = /opt/umon ]; then
  echo "[FAIL] UMON was installed with sudo. Uninstall it with sudo too:" >&2
  echo "         sudo umon uninstall      (or: sudo ./uninstall.sh)" >&2
  exit 1
fi

echo "======================================"
VER="$(sed -n 's/^VERSION = "\(.*\)"/\1/p' "$UMON_DIR/app/umon/__init__.py" 2>/dev/null || true)"
echo " UMON ${VER:+v$VER }Clean Uninstaller"
echo "======================================"

if [ "$(id -u)" -eq 0 ]; then      # remove the IP blocking rules
  for t in iptables ip6tables; do
    command -v "$t" >/dev/null 2>&1 || continue
    "$t" -D INPUT -j UMON_BLOCK 2>/dev/null; "$t" -F UMON_BLOCK 2>/dev/null; "$t" -X UMON_BLOCK 2>/dev/null
  done || true
fi

if [ "$(id -u)" -eq 0 ] && command -v systemctl >/dev/null 2>&1; then
  for unit in /etc/systemd/system/umon*.socket /etc/systemd/system/umon*.service /lib/systemd/system/umon*.service; do
    [ -e "$unit" ] || continue
    bn="$(basename "$unit")"
    systemctl stop "$bn" 2>/dev/null || true
    systemctl disable "$bn" 2>/dev/null || true
    rm -f "$unit"
    echo "[OK] Removed system unit: $bn"
  done
  systemctl daemon-reload 2>/dev/null || true
  userdel umon-status 2>/dev/null || true
  userdel umon-panel 2>/dev/null || true
fi
if command -v systemctl >/dev/null 2>&1; then
  if [ -d "$TARGET_HOME/.config/systemd/user" ]; then
    for uunit in "$TARGET_HOME/.config/systemd/user"/umon*.service; do
      [ -e "$uunit" ] || continue
      ubn="$(basename "$uunit")"
      if [ "$(id -u)" -eq 0 ] && [ "$TARGET_USER" != "root" ]; then
        su - "$TARGET_USER" -c "systemctl --user stop '$ubn'; systemctl --user disable '$ubn'" 2>/dev/null || true
      else
        systemctl --user stop "$ubn" 2>/dev/null || true
        systemctl --user disable "$ubn" 2>/dev/null || true
      fi
      rm -f "$uunit"
      echo "[OK] Removed user unit: $ubn"
    done
    systemctl --user daemon-reload 2>/dev/null || true
  fi
fi

# web ports are recorded BEFORE processes and config are removed: from running processes, then from config
PORTS="$( { ps -axww -o command 2>/dev/null | sed -n 's/.*[u]mon\.cli web [^ ]* \([0-9][0-9]*\).*/\1/p'
  tr -d '\n' 2>/dev/null < "$UMON_DIR/config/config.json" | sed -n 's/.*"web"[^}]*"port": *\([0-9][0-9]*\).*/\1/p'; echo; } | grep . | sort -u || true)"

pkill -9 -f "[u]mon\.(cli|collector|ctl|helper)" 2>/dev/null || true
pkill -9 -f "[u]montg" 2>/dev/null || true
pkill -9 -f "[u]mon_shield" 2>/dev/null || true
echo "[OK] Stopped all UMON processes"

if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
  for p in $PORTS; do
    if ufw status | grep -qE "\b$p(/tcp)?\b"; then
      ufw delete allow "$p/tcp" >/dev/null 2>&1 || ufw delete allow "$p" >/dev/null 2>&1 || true
      echo "[OK] Closed UFW rule for port $p"
    fi
  done
fi

for bin in /usr/local/bin/umon /usr/local/bin/umontg "$TARGET_HOME/.local/bin/umon" "$TARGET_HOME/.local/bin/umontg"; do
  if [ -e "$bin" ] || [ -L "$bin" ]; then
    if rm -f "$bin" 2>/dev/null; then echo "[OK] Removed binary: $bin"; else echo "[WARN] cannot remove $bin (needs sudo)"; fi
  fi
done

(crontab -l 2>/dev/null | grep -v -E 'umon|umontg' || true) | crontab - 2>/dev/null || true
if [ "$(id -u)" -eq 0 ] && [ "$TARGET_USER" != "root" ]; then
  su - "$TARGET_USER" -c "(crontab -l 2>/dev/null | grep -v -E 'umon|umontg' || true) | crontab -" 2>/dev/null || true
fi

rm -f /etc/sudoers.d/umon /etc/sudoers.d/umon* 2>/dev/null || true
for dir in "$UMON_DIR" /opt/umon /etc/umon /var/lib/umon /var/lib/umon-web; do
  # a downloaded source folder or git clone is not an installation: keep it
  if [ "$dir" = "$UMON_DIR" ] && [ ! -f "$dir/config/install_meta.json" ]; then continue; fi
  if [ -d "$dir" ]; then
    if rm -rf "$dir" 2>/dev/null; then echo "[OK] Cleaned directory: $dir"; else echo "[WARN] cannot remove $dir (needs sudo)"; fi
  fi
done

sleep 1
for p in $PORTS; do
  # bash built-in /dev/tcp: works on FreeBSD (no ss) and Linux
  if (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null; then
    echo "[WARN] Port $p is still bound by another process."
  else
    echo "[OK] Port $p verified CLOSED."
  fi
done

echo "======================================"
echo " UMON completely uninstalled."
echo "======================================"
