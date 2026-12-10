#!/usr/bin/env bash
# Build isolated microphone tests with fake capture; never requests microphone access.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
SRC=$(cd "${1:?usage: $0 <moonlight-qt-worktree>}" && pwd)
shift
OUT="$ROOT/build/$(basename "$SRC")/tests-mic"
if [[ "${SDS_MIC_BUILD_PHASE:-}" != 1 ]]; then
    if [[ "${SDS_MAC_BUILD_LOCKED:-}" != "1" ]]; then
        mkdir -p "$ROOT/build"
        env SDS_MIC_BUILD_PHASE=1 SDS_MAC_BUILD_LOCKED=1 /usr/bin/lockf -k "$ROOT/build/.mac-build.lock" "$0" "$SRC"
    else
        SDS_MIC_BUILD_PHASE=1 "$0" "$SRC"
    fi
    cd "$OUT"
    exec ./moonlight-mic-tests ${@+"$@"}
fi
avail_mb=$(( $(df -k "$ROOT" | awk 'NR==2 {print $4}') / 1024 ))
(( avail_mb >= 2048 )) || { echo "Insufficient build space" >&2; exit 3; }
"$ROOT/tools/ensure-mac-deps.sh" "$SRC"
QMAKE_BIN="${QMAKE:-$(command -v qmake6 || true)}"
if [[ -z "$QMAKE_BIN" ]]; then
    for dir in /opt/homebrew/bin /usr/local/bin; do
        if [[ -x "$dir/qmake6" ]]; then
            QMAKE_BIN="$dir/qmake6"
            break
        fi
    done
fi
[[ -n "$QMAKE_BIN" ]] || { echo "error: qmake6 not found (brew install qtbase)" >&2; exit 2; }
OPENSSL_PKGCONFIG="/opt/homebrew/opt/openssl/lib/pkgconfig"
if [[ ! -d "$OPENSSL_PKGCONFIG" && -d "/usr/local/opt/openssl/lib/pkgconfig" ]]; then
    OPENSSL_PKGCONFIG="/usr/local/opt/openssl/lib/pkgconfig"
fi
export PKG_CONFIG_PATH="${OPENSSL_PKGCONFIG}${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
# Match Homebrew bottle deployment target to eliminate macOS version mismatch ld warnings.
MAC_DEPLOYMENT_TARGET="${SDS_MACOSX_DEPLOYMENT_TARGET:-$(sw_vers -productVersion | cut -d. -f1).0}"
mkdir -p "$OUT"
cd "$OUT"
"$QMAKE_BIN" "$SRC/tests/mic/mic.pro" CONFIG+=release \
    "QMAKE_MACOSX_DEPLOYMENT_TARGET=$MAC_DEPLOYMENT_TARGET" \
    -after "CONFIG-=force_debug_info"
make -j"${MAKE_JOBS:-3}"
