#!/bin/bash
# Secure Desktop Stream universal CLI bootstrapper (macOS & Linux).
# Supports verified release archives and building directly from source (unsigned/ad-hoc).
set -euo pipefail
umask 077

script_dir=$(cd "$(dirname "$0")" && pwd)
release_base=""
from_source=0
has_archive=0
forward_args=()

while [ "$#" -gt 0 ]; do
  case "$1" in
    --from-source)
      from_source=1
      forward_args+=("$1")
      shift
      ;;
    --release-base)
      [ "$#" -ge 2 ] || { printf '%s\n' '--release-base requires an https:// URL.' >&2; exit 2; }
      release_base=$2
      forward_args+=("--release-base=$2")
      shift 2
      ;;
    --release-base=*)
      release_base=${1#--release-base=}
      forward_args+=("$1")
      shift
      ;;
    --archive)
      [ "$#" -ge 2 ] || { printf '%s\n' '--archive requires a file path.' >&2; exit 2; }
      has_archive=1
      forward_args+=("--archive=$2")
      shift 2
      ;;
    --archive=*)
      has_archive=1
      forward_args+=("$1")
      shift
      ;;
    --help|-h)
      printf '%s\n' \
        'Usage: bash get.sh [--from-source | --release-base=https://... | --archive=PATH --sha256=HEX] [--auto-deps] [--scope user|system] [--allow-unnotarized] [--no-gui] [--dry-run]' \
        'Installs or builds sds-installer and launches the native GUI (or Ratatui TUI on headless Linux/SSH).' \
        'No paid Apple/Microsoft code-signing certs required; Gatekeeper stays enabled unless --allow-unnotarized opts in for this app only.'
      exit 0
      ;;
    *)
      forward_args+=("$1")
      shift
      ;;
  esac
done

case "$(uname -s)" in
  Darwin) target_script=install-macos.sh ;;
  Linux) target_script=install-linux.sh ;;
  *)
    printf '%s\n' 'Unsupported OS for get.sh. On Windows run bootstrap/install-windows.ps1.' >&2
    exit 1
    ;;
esac

# Default to --from-source automatically when invoked inside a checkout without --release-base or --archive.
if [ "$from_source" = 0 ] && [ -z "$release_base" ] && [ "${has_archive:-0}" = 0 ] && [ -f "$script_dir/../Cargo.toml" ]; then
  forward_args+=(--from-source)
fi

if [ -f "$script_dir/$target_script" ]; then
  if [ "$target_script" = install-macos.sh ]; then
    exec bash "$script_dir/$target_script" "${forward_args[@]+"${forward_args[@]}"}"
  else
    exec /bin/sh "$script_dir/$target_script" "${forward_args[@]+"${forward_args[@]}"}"
  fi
fi

[ -n "$release_base" ] || {
  printf '%s\n' 'Provide --release-base=https://... when running get.sh outside the repository checkout.' >&2
  exit 2
}
case "$release_base" in
  https://*) ;;
  *) printf '%s\n' '--release-base must start with https://' >&2; exit 2 ;;
esac

work=$(mktemp -d "${TMPDIR:-/tmp}/sds-bootstrap.XXXXXXXX")
trap 'rm -rf "$work"' EXIT

select_curl_bin() {
  for candidate in /opt/homebrew/opt/curl/bin/curl /usr/local/opt/curl/bin/curl; do
    if [ -x "$candidate" ]; then
      printf '%s\n' "$candidate"
      return 0
    fi
  done
  command -v curl
}

curl_bin=$(select_curl_bin)
tls_flag=--tlsv1.3
if [ "$(uname -s)" = Darwin ] && "$curl_bin" --version 2>/dev/null | grep -qiE 'LibreSSL|SecureTransport'; then
  # macOS system /usr/bin/curl uses LibreSSL SecureTransport and fails with exit 4 on --tlsv1.3.
  tls_flag=--tlsv1.2
fi

if ! "$curl_bin" --fail --silent --show-error --location --proto '=https' --proto-redir '=https' "$tls_flag" \
  --connect-timeout 10 --max-time 60 "${release_base%/}/$target_script" -o "$work/$target_script"; then
  printf '%s\n' \
    "Failed to download bootstrap script from ${release_base%/}/$target_script." \
    'If prebuilt releases are not published yet, clone the repository and build from source:' \
    '  git clone --recursive https://github.com/dst0/secure-desktop-stream.git && cd secure-desktop-stream' \
    '  bash installer/bootstrap/get.sh --from-source --auto-deps' >&2
  exit 1
fi

if [ "$target_script" = install-macos.sh ]; then
  bash "$work/$target_script" "${forward_args[@]+"${forward_args[@]}"}"
else
  /bin/sh "$work/$target_script" "${forward_args[@]+"${forward_args[@]}"}"
fi
