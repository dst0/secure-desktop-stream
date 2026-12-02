#!/usr/bin/env bash
# Startup smoke test of the macOS bundle built by tools/build-client-mac.sh for a worktree.
#
# usage: tools/run-client-smoke-test.sh <moonlight-qt-worktree>
#
# Runs <worktree>/tests/smoke/macos-bundle-smoke.sh against build/<worktree-name>/app/Moonlight.app
# (or $SDS_CLIENT_BUILD_DIR/app/Moonlight.app).
# The app runs in portable mode from a temporary folder, so the user's real settings and
# Keychain identity are never used; the test identity is deleted afterwards.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
SRC=$(cd "${1:?usage: $0 <moonlight-qt-worktree>}" && pwd)
# SDS_CLIENT_BUILD_DIR: the same build folder override as tools/build-client-mac.sh
APP="${SDS_CLIENT_BUILD_DIR:-$ROOT/build/$(basename "$SRC")}/app/Moonlight.app"
[[ -d "$APP" ]] || { echo "error: $APP not found; run tools/build-client-mac.sh first" >&2; exit 2; }
exec bash "$SRC/tests/smoke/macos-bundle-smoke.sh" "$APP"
