<div align="center">

# 🛰️ Umon

**Your Linux server's flight recorder.**<br>
Know what failed, why, and what to do next.

[![CI](https://github.com/TRZUPIRC/umon/actions/workflows/ci.yml/badge.svg)](https://github.com/TRZUPIRC/umon/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/TRZUPIRC/umon)](https://github.com/TRZUPIRC/umon/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Python 3.6+](https://img.shields.io/badge/python-3.6%2B-3776AB?logo=python&logoColor=white)
![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen)

[Quick start](#-quick-start) · [Features](#-features) · [Status page](#-public-status-page) · [Security](SECURITY.md) · [Changelog](CHANGELOG.md)

</div>

---

Umon is a lightweight, self-hosted monitor for a single Linux server. It tells you that a service stopped, why it most likely stopped, and what to try next.

## 🐧 Supported systems

| System | Support |
|---|---|
| Ubuntu 22.04 and 24.04 | Officially supported; every release must pass the tests on both |
| Other Linux with Python 3.6+ (including CentOS 7) | Best effort, no guarantee |

## 🚀 Quick start

Requires Python 3.6+.

One line installs the latest release after checking its SHA-256 (needs `curl`, `tar`, `python3`; `UMON_VERIFY_SIG=1` also checks the signature with `gh`):

```
curl -fsSL https://raw.githubusercontent.com/TRZUPIRC/umon/main/get.sh | bash
```

Install from a normal account, not from the root login:

| Account | Result |
|---|---|
| User with sudo (recommended) | System install; the bot runs as your user |
| User without sudo | Local install in your home; root-only features are limited |
| Root login | Refused for new installs |

If your server only has root, add `UMON_ALLOW_ROOT=1` before `bash`. The `.deb` package allows it.

Or from a clone:

```
./install.sh
umon setup
umon doctor
```

## ✨ Features

<table>
<tr>
<td width="50%" valign="top">

### 🔍 Diagnosis

- Trace why a service stopped
- Automatic crash classification
- Evidence from system logs
- Copy-ready fix suggestions

</td>
<td width="50%" valign="top">

### 🔔 Alerts

- Telegram, Discord, ntfy and webhook notifications
- Daily status report
- Disk-full forecast
- Domain expiry reminders
- Failed or stale backup alerts
- Service memory leak detection
- Unexpected reboot and clock drift alerts
- Server-down detection through an outgoing heartbeat
- CPU steal and IO wait alerts
- Anti-spam, quiet hours and maintenance pause

</td>
</tr>
<tr>
<td width="50%" valign="top">

### 🛡️ Security

- New SSH login detection
- Protection against repeated failed attempts
- Suspicious process guard and binary quarantine
- New listening port detection
- Account and key file watching
- Automatic secret redaction

</td>
<td width="50%" valign="top">

### 🎮 Control

- Interactive Telegram bot
- Web dashboard with login, 2FA and IP allowlist
- Installable, app-like mobile dashboard
- Dark and light theme
- Temporary web terminal and file manager
- Web activity log
- Automatic process recovery
- Emergency load shedding
- Handy command line

</td>
</tr>
<tr>
<td width="50%" valign="top">

### 📊 Monitoring

- Real-time server status
- 30-day trend graphs
- Container, port, TLS and custom service checks
- Searchable incident history
- Printable 30-day report (save as PDF from the browser)
- Prometheus metrics
- Public status page with uptime per service and an incident timeline

</td>
<td width="50%" valign="top">

### 📦 Incident evidence

- Server black box recorder
- Tamper-evident records
- Signed evidence bundle export

</td>
</tr>
<tr>
<td width="50%" valign="top">

### ⚙️ Setup and maintenance

- One-line install and setup wizard
- Install with or without root privileges
- Lean mode for small servers
- Checksum-verified upgrades
- Built-in self-check (`umon doctor`)
- Debian package

</td>
</tr>
</table>

## 🌐 Public status page

On by default, with nothing to configure. It is the front page of the web server (port 8787 by default): current state, 30-day uptime bars and an incident timeline. It shows CPU, memory, disk, server uptime and service names, never addresses or process lists. It refreshes itself and pops up a notice when the status changes. The lock button opens the login as a pop-up.

Two settings in `config.json` control what the public sees (restart Umon afterwards):

```
"status_page": {"enabled": true, "show_names": true}
```

`show_names: false` lists services as "Service 1", "Service 2". `enabled: false` publishes no status data; the login button stays when the panel is on.

The admin panel behind the **Login** button is optional:

```
umon web on      # enable the panel
umon web off     # panel disabled; the status page stays online
umon web status
```

Monitored processes appear as separate services. With none configured, the page shows the server itself.

On a systemd install the page also has its own server on port **8788** (`umonstatus.service`), run by the `umon-status` user with no login, API or access to the config. Publish port 8788 only, and keep the panel port (8787) closed to the internet. Port 8788 is plain HTTP; put a reverse proxy in front for HTTPS.

## 🔒 Security

### TLS and passwords

`umon web on` on a public address creates a self-signed certificate unless a proxy is used, a certificate is set, or plain HTTP was chosen (`umon web tls off`). New passwords must be 8-15 characters, and common words are refused. Turning on 2FA (`umon web 2fa on`) is recommended. Passwords are stored with scrypt (PBKDF2 where OpenSSL lacks it).

### Web sessions

A login lasts until 1 hour without activity, at most 12 hours, and is tied to your IP address. At most 8 sessions exist at once; a ninth login ends the least recently used one. `umon web sessions` lists them and `umon web sessions end <id|all>` ends them; `umon web off` ends all. Why these limits: this is a single-administrator panel with optional 2FA, so the idle limit matches the NIST SP 800-63B AAL2 ceiling of 1 hour and the 12 hour total is stricter than its 24 hours. Logout ends it on the server; changing the password or 2FA ends every session. Behind a proxy, umon trusts only the last `X-Forwarded-For` entry, so the proxy must append the client address.

### Automatic IP blocking (off by default)

```
sudo umon block on          # 5 failed SSH logins in 10 min = blocked 24 h
sudo umon block on strict   # 3 failed SSH logins in 1 h = blocked until removed
sudo umon block list
sudo umon block del <ip>
sudo umon block off         # removes every UMON firewall rule
```

Turning it on asks you to type `I UNDERSTAND`. It blocks single addresses only, never ranges, and does not exempt yours, so keep your provider's console at hand. Needs a system install and iptables.

### Verifying a release

Pushing a `v*` tag runs the tests, then publishes the archive, its SHA-256, a CycloneDX SBOM and a signed build provenance attestation. Check a download before installing it (needs the GitHub CLI):

```
gh attestation verify umon-VERSION.tar.gz --repo TRZUPIRC/umon
umon upgrade umon-VERSION.tar.gz --sha256 HEX
```

Found a vulnerability? See [SECURITY.md](SECURITY.md).

## 🗣️ Language

English (default) and Indonesian:

```
umon lang id     # or: umon lang en
```

Restart the Umon service afterwards. Raw output, `--json`, short column labels, quoted log lines and some detail messages stay in English.

## 🗑️ Uninstall

Use the same privileges as the install:

```
sudo umon uninstall   # installed with sudo
umon uninstall        # installed without sudo
```

## 🤝 Contributing

Ideas and pull requests are welcome.

## 📄 License

[MIT](LICENSE)
