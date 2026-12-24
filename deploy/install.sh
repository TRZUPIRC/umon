#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"
SRC_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
IS_ROOT=0; [ "$(id -u)" -eq 0 ] && IS_ROOT=1

if [ "$IS_ROOT" -eq 1 ] && [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ]; then
  TARGET_USER="$SUDO_USER"
elif [ "$IS_ROOT" -eq 1 ]; then
  TARGET_USER="root"
else
  TARGET_USER="$(id -un)"
fi

VER="$(sed -n 's/^VERSION = "\(.*\)"/\1/p' "$SRC_ROOT/app/umon/__init__.py" 2>/dev/null | head -n1)"; VER="${VER:-dev}"

# Priority: local without sudo. BUT if this account has sudo (group sudo/wheel/admin) and there is a TTY -> move up to a system
# install (sudo password asked ONCE here). Not a sudoer / no TTY / UMON_LOCAL=1 -> stay user-local, without calling sudo.
if [ "$IS_ROOT" -eq 0 ] && [ "${UMON_LOCAL:-0}" != "1" ] && [ "${UMON_ESC:-0}" != "1" ] && [ -t 0 ] && command -v sudo >/dev/null 2>&1 \
   && id -nG 2>/dev/null | tr ' ' '\n' | grep -qxE 'sudo|wheel|admin'; then
  echo "[umon] account '$(id -un)' has sudo -> system-wide install (force local: UMON_LOCAL=1 ./install.sh)"
  if sudo -v; then UMON_ESC=1 exec sudo -E bash "${BASH_SOURCE[0]}" "$@"; fi
  echo "[umon] sudo refused -> continuing user-local"
fi

# Fresh installs straight from a root login are refused: the Telegram bot would also run as root.
# Existing installs keep upgrading. Override: UMON_ALLOW_ROOT=1
if [ "$TARGET_USER" = "root" ] && [ ! -f "${UMON_HOME:-/opt/umon}/config/config.json" ]; then
  if [ "${UMON_ALLOW_ROOT:-0}" != "1" ]; then
    echo "[FAIL] Do not install UMON from the root account. Create a sudo user, then install from it:" >&2
    echo "         adduser umonadmin && usermod -aG sudo umonadmin   (use 'wheel' on RHEL/Fedora)" >&2
    echo "         su - umonadmin" >&2
    echo "       Root-only server? Set UMON_ALLOW_ROOT=1 to install anyway." >&2
    exit 1
  fi
  echo "[WARN] Installing as root: the Telegram bot will run with full root privileges." >&2
fi

TARGET_HOME="$(getent passwd "$TARGET_USER" 2>/dev/null | cut -d: -f6 || echo "$HOME")"
if [ "$IS_ROOT" -eq 1 ]; then
  MODE="system-sudo"; BIN_DIR="/usr/local/bin"; UMON_DIR="${UMON_HOME:-/opt/umon}"
else
  MODE="user-local"; BIN_DIR="$TARGET_HOME/.local/bin"; UMON_DIR="${UMON_HOME:-$TARGET_HOME/umon}"
fi

# FreeBSD etc.: the interpreter may be named only python3.11, without a "python3" link
PY=""
for c in python3 python3.13 python3.12 python3.11 python3.10 python3.9; do
  PY="$(command -v "$c" 2>/dev/null || true)"; [ -n "$PY" ] && break
done
if [ -z "$PY" ]; then
  echo "[FAIL] Python 3 is not installed. Ask root/admin to run: pkg install python3  then run ./install.sh again" >&2
  exit 1
fi

echo "=== UMON v$VER Installer | User: $TARGET_USER | Mode: $MODE ==="

# all questions are asked first, then the install. Upgrade: old settings are kept, nothing is asked.
ANS=""
if [ -t 0 ] && [ -t 1 ]; then
  ASK=""
  if [ ! -f "$UMON_DIR/config/config.json" ]; then ASK="new"
  elif grep -A8 '"web"' "$UMON_DIR/config/config.json" 2>/dev/null | grep -q '"enabled": *true'; then
    STATE="$UMON_DIR/web-state"; [ "$UMON_DIR" = /opt/umon ] && STATE=/var/lib/umon-web
    grep -qs '"hash"' "$STATE/web_auth.json" || ASK="--account"
  fi
  if [ -n "$ASK" ]; then
    ANS="$(mktemp -d)"; trap 'rm -rf "$ANS"' EXIT
    EXTRA=""; [ "$ASK" = "--account" ] && EXTRA="--account"
    UMON_HOME="$UMON_DIR" UMON_OWNER="$TARGET_USER" PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$SRC_ROOT/app:$SRC_ROOT" \
      "$PY" -m umon.onboard ask "$ANS" $EXTRA || exit 1
  fi
fi
echo "Installing..."
mkdir -p "$UMON_DIR"/{app,config,data,logs,run,deploy,secret}
chmod 0700 "$UMON_DIR/secret"   # blackbox HMAC chain key (Stage D): daemon owner only; NOT in config/ (group umon) nor data/

if [ "$SRC_ROOT" = "$UMON_DIR" ]; then
  [ -d "$UMON_DIR/umon" ] && rm -rf "$UMON_DIR/app/umon" && mv "$UMON_DIR/umon" "$UMON_DIR/app/umon"
else
  if [ -d "$SRC_ROOT/app/umon" ]; then rm -rf "$UMON_DIR/app/umon" && cp -a "$SRC_ROOT/app/umon" "$UMON_DIR/app/umon"; elif [ -d "$SRC_ROOT/umon" ]; then rm -rf "$UMON_DIR/app/umon" && cp -a "$SRC_ROOT/umon" "$UMON_DIR/app/umon"; fi
  for f in umon_env.py umon_shield.py config.example.json README.md; do
    [ -f "$SRC_ROOT/$f" ] && cp -f "$SRC_ROOT/$f" "$UMON_DIR/$f"
  done
  for s in install.sh uninstall.sh; do
    [ -f "$SRC_ROOT/deploy/$s" ] && cp -f "$SRC_ROOT/deploy/$s" "$UMON_DIR/deploy/$s"
  done
fi

chmod +x "$UMON_DIR/deploy/install.sh" "$UMON_DIR/deploy/uninstall.sh" 2>/dev/null || true
# T15: units run with PYTHONDONTWRITEBYTECODE=1, so without this every umon process compiles the source at start (RSS about 4 MB bigger).
# checked-hash: Python ignores a stale .pyc (source changed). Failure = still runs from source.
( umask 022; { "$PY" -m compileall -q -f --invalidation-mode checked-hash "$UMON_DIR/app/umon" "$UMON_DIR/umon_env.py" "$UMON_DIR/umon_shield.py" || "$PY" -m compileall -q -f "$UMON_DIR/app/umon" "$UMON_DIR/umon_env.py" "$UMON_DIR/umon_shield.py"; } >/dev/null 2>&1 ) || echo "umon: .pyc compilation skipped (umon still runs, slightly more RAM)"

ln -sf deploy/install.sh "$UMON_DIR/install.sh"
ln -sf deploy/uninstall.sh "$UMON_DIR/uninstall.sh"

UMON_VER="$VER" PYTHONDONTWRITEBYTECODE=1 "$PY" -c '
import json, sys, time
from pathlib import Path
ud, tu, th, md, bp, ir = Path(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5], sys.argv[6]=="1"
cf, ex = ud/"config/config.json", ud/"config.example.json"
if not cf.exists():
    d = json.loads(ex.read_text()) if ex.exists() else {}
    d.update({"version": __import__("os").environ["UMON_VER"], "run_user": tu, "web": {"enabled": False, "host": "127.0.0.1", "port": 8787}, "telegram": {"enabled": False, "bot_token": "", "chat_id": "", "allowed_users": []}})
    d.setdefault("paths", {})["disk_path"] = th
    d.setdefault("vps", {}).setdefault("status", {})["top_root"] = th
    cf.write_text(json.dumps(d, indent=2) + "\n")
(ud/"config/install_meta.json").write_text(json.dumps({"version": __import__("os").environ["UMON_VER"], "mode": md, "installed_by": tu, "daemon_owner": "root" if ir else tu, "bin_path": bp, "installed_at": time.strftime("%Y-%m-%d %H:%M:%S %Z")}, indent=2) + "\n")
' "$UMON_DIR" "$TARGET_USER" "$TARGET_HOME" "$MODE" "$BIN_DIR/umon" "$IS_ROOT"

mkdir -p "$BIN_DIR"
printf '#!/usr/bin/env bash\nexport UMON_HOME="%s"\nexport PYTHONDONTWRITEBYTECODE=1\nexport PYTHONPATH="%s/app:%s${PYTHONPATH:+:$PYTHONPATH}"\nexec "%s" -m umon.cli "$@"\n' "$UMON_DIR" "$UMON_DIR" "$UMON_DIR" "$PY" > "$BIN_DIR/umon"
chmod 0755 "$BIN_DIR/umon"
if [ "$IS_ROOT" -eq 1 ]; then chown -R root:root "$UMON_DIR" && chmod 0755 "$UMON_DIR" && chmod 0750 "$UMON_DIR/config" 2>/dev/null || true; fi

if [ "$IS_ROOT" -eq 1 ] && command -v systemctl >/dev/null 2>&1; then
  # group "umon": only so the bot can read config/token (SupplementaryGroups=), NOT for operators
  getent group umon >/dev/null 2>&1 || groupadd --system umon
  chgrp -R umon "$UMON_DIR/config" && chmod 0750 "$UMON_DIR/config" && find "$UMON_DIR/config" -type f -exec chmod 0640 {} +
  chown -R "$TARGET_USER":"$TARGET_USER" "$UMON_DIR/data" "$UMON_DIR/logs" "$UMON_DIR/run" 2>/dev/null || true
  # OpenVZ/LXC often reject OOMScoreAdjust=/Memory*=: skip them in containers
  RES_LIMITS="OOMScoreAdjust=-900\nMemoryHigh=40M\nMemoryMax=64M\n"
  case "$(systemd-detect-virt -c 2>/dev/null || true)" in openvz|lxc|lxc-libvirt) RES_LIMITS="" ;; esac
  RW="ReadWritePaths=-$UMON_DIR/data -$UMON_DIR/logs -$UMON_DIR/run"
  RWC="$RW -$UMON_DIR/secret"   # only the collector (root) writes the chain key/head; the bot and helper do not
  {
    printf '[Unit]\nDescription=UMON Core Collector\nAfter=network.target\n\n[Service]\n'
    printf 'Type=notify\nNotifyAccess=main\nWatchdogSec=120\nUser=root\n'
    printf '%b' "$RES_LIMITS"
    printf 'NoNewPrivileges=yes\nProtectSystem=strict\nPrivateTmp=yes\n%s /dev/shm\n' "$RWC"
    printf 'ReadWritePaths=-/run\n'
    printf 'Environment=UMON_HOME=%s\nEnvironment=PYTHONDONTWRITEBYTECODE=1\nEnvironment=PYTHONPATH=%s/app:%s\n' "$UMON_DIR" "$UMON_DIR" "$UMON_DIR"
    printf 'ExecStart=/usr/bin/python3 -m umon.collector --config %s/config/config.json\nRestart=always\nRestartSec=3\n\n' "$UMON_DIR"
    printf '[Install]\nWantedBy=multi-user.target\n'
  } > /etc/systemd/system/umondb.service
  {
    printf '[Unit]\nDescription=UMON Telegram Bot (Non-Root)\nAfter=network-online.target umondb.service\n\n[Service]\n'
    printf 'Type=simple\nUser=%s\nSupplementaryGroups=umon\n' "$TARGET_USER"
    printf 'NoNewPrivileges=yes\nProtectSystem=strict\nPrivateTmp=yes\n%s\n' "$RW"
    printf 'Environment=UMON_HOME=%s\nEnvironment=PYTHONDONTWRITEBYTECODE=1\nEnvironment=PYTHONPATH=%s/app:%s\n' "$UMON_DIR" "$UMON_DIR" "$UMON_DIR"
    printf 'ExecStart=/usr/bin/python3 -m umon.ctl --config %s/config/config.json\nRestart=always\nRestartSec=5\n\n' "$UMON_DIR"
    printf '[Install]\nWantedBy=multi-user.target\n'
  } > /etc/systemd/system/umontg.service
  {
    printf '[Unit]\nDescription=UMON Helper socket (SO_PEERCRED, allowlist)\n\n[Socket]\n'
    printf 'ListenStream=/run/umon/helper.sock\nSocketMode=0660\nSocketUser=root\nSocketGroup=umon\nDirectoryMode=0755\n\n'
    printf '[Install]\nWantedBy=sockets.target\n'
  } > /etc/systemd/system/umon-helper.socket
  {
    printf '[Unit]\nDescription=UMON Helper (root actions for the non-root bot)\nRequires=umon-helper.socket\n\n[Service]\n'
    printf 'Type=simple\nUser=root\nNoNewPrivileges=yes\nProtectSystem=strict\nProtectHome=yes\nPrivateTmp=yes\nRestrictAddressFamilies=AF_UNIX\nMemoryMax=32M\n'
    printf 'Environment=UMON_HOME=%s\nEnvironment=PYTHONDONTWRITEBYTECODE=1\nEnvironment=PYTHONPATH=%s/app:%s\n' "$UMON_DIR" "$UMON_DIR" "$UMON_DIR"
    printf 'ExecStart=/usr/bin/python3 -m umon.helper --config %s/config/config.json\n' "$UMON_DIR"
  } > /etc/systemd/system/umon-helper.service
  {
    printf '[Unit]\nDescription=UMON Web (status page and panel)\nPartOf=umondb.service\nAfter=network.target umondb.service\nStartLimitIntervalSec=0\n\n'
    printf '[Service]\nType=simple\n'    # starts as root for TLS/config, then drops to umon-panel
    printf 'Environment=UMON_HOME=%s\nEnvironment=PYTHONDONTWRITEBYTECODE=1\nEnvironment=PYTHONPATH=%s/app:%s\n' "$UMON_DIR" "$UMON_DIR" "$UMON_DIR"
    printf 'NoNewPrivileges=yes\nProtectSystem=full\nProtectHome=yes\nPrivateTmp=yes\n'
    printf 'InaccessiblePaths=-%s/secret -%s/config/tg-token\n' "$UMON_DIR" "$UMON_DIR"
    printf 'ExecStart=/usr/bin/python3 -m umon.cli web\nRestart=always\nRestartSec=3\n\n'
    printf '[Install]\nWantedBy=multi-user.target umondb.service\n'
  } > /etc/systemd/system/umonweb.service
  # layer 2: the panel runs as its own account without sudo; root actions only through umon-helper
  getent passwd umon-panel >/dev/null 2>&1 || useradd --system --user-group --no-create-home --home-dir /var/lib/umon-web --shell "$(command -v nologin || echo /bin/false)" umon-panel
  usermod -aG "umon,$(id -gn "$TARGET_USER")" umon-panel
  PSTATE="$UMON_DIR/web-state"; [ "$UMON_DIR" = /opt/umon ] && PSTATE=/var/lib/umon-web
  mkdir -p "$PSTATE" && chown -R umon-panel:umon-panel "$PSTATE" && chmod 0700 "$PSTATE"
  # layer 1: public status page in its own process, as a user that owns nothing and can read only the page
  getent passwd umon-status >/dev/null 2>&1 || useradd --system --user-group --no-create-home --shell "$(command -v nologin || echo /bin/false)" umon-status
  mkdir -p "$UMON_DIR/data/public" && chown "$TARGET_USER":"$TARGET_USER" "$UMON_DIR/data/public"
  chmod 0755 "$UMON_DIR/app" "$UMON_DIR/app/umon" "$UMON_DIR/data" "$UMON_DIR/data/public" && chmod 0644 "$UMON_DIR/app/umon/pubweb.py"
  {
    printf '[Unit]\nDescription=UMON Public Status Page (isolated, read only)\nAfter=network.target\n\n[Service]\n'
    printf 'Type=simple\nUser=umon-status\nGroup=umon-status\nNoNewPrivileges=yes\nCapabilityBoundingSet=\n'
    printf 'ProtectSystem=strict\nProtectHome=yes\nPrivateTmp=yes\nPrivateDevices=yes\nMemoryMax=32M\nTasksMax=48\n'
    printf 'InaccessiblePaths=-%s/config -%s/secret -%s/logs\n' "$UMON_DIR" "$UMON_DIR" "$UMON_DIR"
    printf 'ExecStart=/usr/bin/python3 -I -B %s/app/umon/pubweb.py %s/data/public/index.html 8788\nRestart=always\nRestartSec=3\n\n' "$UMON_DIR" "$UMON_DIR"
    printf '[Install]\nWantedBy=multi-user.target\n'
  } > /etc/systemd/system/umonstatus.service
  systemctl daemon-reload
  systemctl enable umonstatus.service
  systemctl restart umonstatus.service
  systemctl stop umon-helper.service umon-helper.socket >/dev/null 2>&1 || true
  systemctl enable --now umon-helper.socket
  systemctl enable umondb.service
  systemctl restart umondb.service     # an upgrade must not keep the old code running
  pkill -f '[u]mon\.cli web' 2>/dev/null || true    # web server started by an older version
  systemctl enable umonweb.service
  systemctl restart umonweb.service
  rm -f /etc/sudoers.d/umon /etc/sudoers.d/umon* 2>/dev/null || true
  systemctl disable --now umontg.service >/dev/null 2>&1 || true
else
  pkill -f "[u]mon.cli daemon" 2>/dev/null || true
  # update: stop the old collector & web (old code is still in memory), then start the web again if it was on
  WEB_WAS=0; pgrep -u "$(id -u)" -f '[u]mon\.cli web ' >/dev/null 2>&1 && WEB_WAS=1
  pkill -u "$(id -u)" -f '[u]mon\.collector' 2>/dev/null || true
  pkill -u "$(id -u)" -f '[u]mon\.cli web ' 2>/dev/null || true
  sleep 1
  UMON_HOME="$UMON_DIR" PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$UMON_DIR/app:$UMON_DIR" nohup $PY -m umon.collector --config $UMON_DIR/config/config.json > "$UMON_DIR/logs/daemon.log" 2>&1 &
  (crontab -l 2>/dev/null | grep -v 'umon.collector' || true; echo "@reboot UMON_HOME=$UMON_DIR PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=$UMON_DIR/app:$UMON_DIR nohup $PY -m umon.collector --config $UMON_DIR/config/config.json > $UMON_DIR/logs/daemon.log 2>&1 &") 2>/dev/null | crontab - >/dev/null 2>&1 || true
fi

if [ -n "$ANS" ]; then
  UMON_HOME="$UMON_DIR" UMON_OWNER="$TARGET_USER" PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$UMON_DIR/app:$UMON_DIR" \
    "$PY" -m umon.onboard apply "$ANS" || echo "[umon] web not configured yet, run: umon web on"
  grep -qs '"enable": true' "$ANS/answers.json" && WEB_WAS=1
fi
[ "${WEB_WAS:-0}" = "1" ] && { sleep 1; "$BIN_DIR/umon" web on </dev/null || true; }
if [ "$IS_ROOT" -eq 0 ]; then
  case ":$PATH:" in *":$BIN_DIR:"*) ;; *)
    RC="$TARGET_HOME/.profile"
    for f in .bash_profile .bash_login; do [ -f "$TARGET_HOME/$f" ] && { RC="$TARGET_HOME/$f"; break; }; done
    grep -qs '# umon-path' "$RC" || echo "export PATH=\"$BIN_DIR:\$PATH\"  # umon-path" >> "$RC"
    echo "[umon] PATH added to $RC -> log out and log in again" ;;
  esac
fi
echo "[OK] Installed at $UMON_DIR | Binary: $BIN_DIR/umon | Panel: $([ "${WEB_WAS:-0}" = "1" ] && echo ON || echo OFF)"
