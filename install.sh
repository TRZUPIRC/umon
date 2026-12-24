#!/usr/bin/env bash
# Shortcut: the real script is deploy/install.sh
exec bash "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/deploy/install.sh" "$@"
