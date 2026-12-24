#!/usr/bin/env bash
# Shortcut: the real script is deploy/uninstall.sh
exec bash "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/deploy/uninstall.sh" "$@"
