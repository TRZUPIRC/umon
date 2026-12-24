# Changelog

## 2.4.87
- Status page: security features are shown in tabs, each tile with a value from this server (30-day counts, Active or Ready).

## 2.4.86
- Fixed `umon doctor` and `umon guard test` on systems where `sleep` is a multi-call binary (uutils, busybox).
- Lighter daemon: OpenSSL is no longer loaded for blackbox signing, or when Telegram is off. Budget stays 25 MB.

## 2.4.84
- New web passwords are 8-15 characters (minimum was 15 without 2FA). Existing longer passwords still work.

## 2.4.83
- New responsive status page layout with a live heartbeat animation.

## 2.4.82
- Ubuntu 22.04 and 24.04 are the officially supported systems; other distributions are best effort.

## 2.4.81
- Install command points to `TRZUPIRC/umon`; new README layout.

## 2.4.80
- Indonesian cause sentences in `history` and `why`, and labels in the `procs all` file.

## 2.4.79
- New `status_page.enabled` and `status_page.show_names` settings.
- CI runs the tests on Python 3.6 and CentOS 7.
- Added `SECURITY.md` and this changelog.

## 2.4.78
- Indonesian headings for copyable Telegram commands.

## 2.4.77
- Indonesian Telegram usage hints, refusals, kill results and per-project kill lines.
