#!/usr/bin/env bash
# One-line installer: downloads UMON from GitHub and runs deploy/install.sh.
# Installs the latest release. Overrides: UMON_REPO=owner/name  UMON_VERIFY_SIG=1  UMON_REF=branch (unverified)
set -euo pipefail

fetch() { curl -fsSL --proto '=https' "$1" -o "$2"; }

# latest release archive; refused unless its SHA-256 matches. UMON_VERIFY_SIG=1 also checks the signature (needs gh).
fetch_release() {
  local repo="$1" dir="$2" url tag name
  url="$(curl -fsSL --proto '=https' -o /dev/null -w '%{url_effective}' "https://github.com/$repo/releases/latest")"
  tag="${url##*/}"
  [[ "$tag" =~ ^v[0-9]+(\.[0-9]+){1,3}$ ]] || { echo "[FAIL] No release found for $repo (UMON_REF=main installs unverified source)" >&2; return 1; }
  name="umon-${tag#v}.tar.gz"
  echo "[umon] downloading $repo $tag"
  fetch "https://github.com/$repo/releases/download/$tag/$name" "$dir/umon.tar.gz"
  fetch "https://github.com/$repo/releases/download/$tag/$name.sha256" "$dir/sum"
  python3 -c 'import hashlib,sys; w=open(sys.argv[2]).read().split()[:1]; sys.exit(w!=[hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest()])' \
    "$dir/umon.tar.gz" "$dir/sum" || { echo "[FAIL] Checksum mismatch: nothing installed" >&2; return 1; }
  if [ "${UMON_VERIFY_SIG:-0}" = "1" ]; then
    cp "$dir/umon.tar.gz" "$dir/$name"
    gh attestation verify "$dir/$name" --repo "$repo" || { echo "[FAIL] Signature not verified: nothing installed" >&2; return 1; }
  fi
}

main() {
  local repo="${UMON_REPO:-TRZUPIRC/umon}" ref="${UMON_REF:-}" tool
  for tool in curl tar python3; do
    command -v "$tool" >/dev/null 2>&1 || { echo "[FAIL] '$tool' is required" >&2; return 1; }
  done
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  if [ -n "$ref" ]; then
    echo "[WARN] UMON_REF=$ref: installing source WITHOUT verification" >&2
    fetch "https://github.com/$repo/archive/$ref.tar.gz" "$tmp/umon.tar.gz"
  else
    fetch_release "$repo" "$tmp"
  fi
  mkdir "$tmp/src"
  tar -xzf "$tmp/umon.tar.gz" -C "$tmp/src" --strip-components=1
  # "curl | bash" takes over stdin, so give the setup wizard the terminal back
  if (: </dev/tty) 2>/dev/null; then
    bash "$tmp/src/deploy/install.sh" </dev/tty
  else
    bash "$tmp/src/deploy/install.sh"
  fi
}

main "$@"   # last line: a partly downloaded script runs nothing
