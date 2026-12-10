#!/usr/bin/env bash
# Unified workspace status & single-pass batch verification runner.
#
# Purpose:
#   Avoid repeating heavy compilations/tests across parallel sessions. Check all
#   repositories in one view, then verify integrated changes in a single pass.
#
# Usage:
#   tools/batch-verify.sh [options]
#
# Options:
#   --status              Show git/worktree status across all repos and exit
#   --fetch               Run `git fetch origin --quiet` before checking ahead/behind
#   --fast                Run fast checks (installer fmt/test/clippy, python, common-c, sunshine static/Rust) [default]
#   --client              Run moonlight-qt unit, SDS, and mic suites once (requires clean/synced client unless --allow-dirty-client)
#   --app                 Also build Moonlight.app once via tools/build-client-mac.sh (implies --client)
#   --all                 Equivalent to --fetch --fast --client --app
#   --allow-dirty-client  Allow running --client/--app when moonlight-qt is dirty or behind origin/main
#   --client-wt <path>    Path to moonlight-qt checkout/worktree (default: moonlight-qt)
#   -h, --help            Show this help
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
CLIENT_REL="moonlight-qt"

DO_STATUS_ONLY=0
DO_FETCH=0
DO_FAST=0
DO_CLIENT=0
DO_APP=0
ALLOW_DIRTY_CLIENT=0
EXPLICIT_RUN_FLAG=0

while (($# > 0)); do
  case "$1" in
    --status)
      DO_STATUS_ONLY=1
      ;;
    --fetch)
      DO_FETCH=1
      ;;
    --fast)
      DO_FAST=1
      EXPLICIT_RUN_FLAG=1
      ;;
    --client)
      DO_CLIENT=1
      EXPLICIT_RUN_FLAG=1
      ;;
    --app)
      DO_APP=1
      DO_CLIENT=1
      EXPLICIT_RUN_FLAG=1
      ;;
    --all)
      DO_FETCH=1
      DO_FAST=1
      DO_CLIENT=1
      DO_APP=1
      EXPLICIT_RUN_FLAG=1
      ;;
    --allow-dirty-client)
      ALLOW_DIRTY_CLIENT=1
      ;;
    --client-wt)
      shift
      [[ $# -gt 0 ]] || { echo "error: --client-wt requires a path" >&2; exit 2; }
      CLIENT_REL="$1"
      ;;
    -h|--help)
      sed -n '2,20p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      echo "error: unknown option: $1" >&2
      exit 2
      ;;
  esac
  shift
done

if [[ "$DO_STATUS_ONLY" == "0" && "$EXPLICIT_RUN_FLAG" == "0" ]]; then
  DO_FAST=1
fi

if [[ "$CLIENT_REL" == /* ]]; then
  CLIENT_DIR="$CLIENT_REL"
else
  CLIENT_DIR="$ROOT/$CLIENT_REL"
fi

STEP_NAMES=()
STEP_STATUS=()
STEP_SECS=()
FAIL_COUNT=0

record_step() {
  local name=$1 status=$2 secs=$3
  STEP_NAMES+=("$name")
  STEP_STATUS+=("$status")
  STEP_SECS+=("$secs")
  if [[ "$status" == "FAIL" ]]; then
    FAIL_COUNT=$((FAIL_COUNT + 1))
  fi
}

run_step() {
  local name=$1
  shift
  echo
  echo "==> [$name]"
  local t0 t1 elapsed
  t0=$(date +%s)
  if "$@"; then
    t1=$(date +%s)
    elapsed=$((t1 - t0))
    echo "<== [$name] PASS (${elapsed}s)"
    record_step "$name" "PASS" "$elapsed"
  else
    t1=$(date +%s)
    elapsed=$((t1 - t0))
    echo "<== [$name] FAIL (${elapsed}s)" >&2
    record_step "$name" "FAIL" "$elapsed"
  fi
}

repo_status_line() {
  local label=$1 path=$2
  if [[ ! -d "$path/.git" && ! -f "$path/.git" ]]; then
    printf "%-20s MISSING (%s)\n" "$label" "$path"
    return 0
  fi
  if [[ "$DO_FETCH" == "1" ]]; then
    git -C "$path" fetch origin --quiet 2>/dev/null || true
  fi
  local branch dirty ahead_behind
  branch=$(git -C "$path" rev-parse --abbrev-ref HEAD 2>/dev/null || echo "DETACHED")
  dirty=$(git -C "$path" status --porcelain 2>/dev/null | wc -l | tr -d ' ')
  ahead_behind="no-origin"
  if git -C "$path" rev-parse --verify origin/main >/dev/null 2>&1; then
    local counts behind ahead
    counts=$(git -C "$path" rev-list --left-right --count origin/main...HEAD 2>/dev/null || echo "0 0")
    behind=$(awk '{print $1}' <<<"$counts")
    ahead=$(awk '{print $2}' <<<"$counts")
    ahead_behind="ahead=${ahead},behind=${behind} vs origin/main"
  fi
  printf "%-20s branch=%-16s dirty=%-3s (%s)\n" "$label" "$branch" "$dirty" "$ahead_behind"
}

echo "=== Workspace Repository Status ==="
repo_status_line "root" "$ROOT"
repo_status_line "sunshine" "$ROOT/sunshine"
repo_status_line "moonlight-qt" "$CLIENT_DIR"
repo_status_line "moonlight-common-c" "$ROOT/moonlight-common-c"

echo
echo "=== Worktree Check ==="
for repo in "$ROOT/sunshine" "$CLIENT_DIR" "$ROOT/moonlight-common-c"; do
  [[ -d "$repo/.git" || -f "$repo/.git" ]] || continue
  prunable=$(git -C "$repo" worktree list --porcelain | grep -c '^prunable' || true)
  total=$(git -C "$repo" worktree list --porcelain | grep -c '^worktree ' || true)
  printf "%-20s worktrees=%s prunable=%s\n" "$(basename "$repo")" "$total" "$prunable"
done

if [[ "$DO_STATUS_ONLY" == "1" ]]; then
  exit 0
fi

run_common_c_tests() {
  local src_dir="$ROOT/moonlight-common-c"
  local build_dir="$ROOT/build/moonlight-common-c-verify"
  if [[ ! -f "$src_dir/enet/CMakeLists.txt" || ! -f "$src_dir/nanors/rs.c" ]]; then
    git -C "$src_dir" submodule sync --recursive
    git -C "$src_dir" -c protocol.file.allow=always submodule update --init --recursive
  fi
  local cmake_args=(
    -S "$src_dir"
    -B "$build_dir"
    -DCMAKE_BUILD_TYPE=Release
    -DMOONLIGHT_COMMON_C_BUILD_SDS_TESTS=ON
    -DCMAKE_C_FLAGS="-g0"
  )
  if [[ -z "${OPENSSL_ROOT_DIR:-}" ]]; then
    local ossl_cand
    for ossl_cand in \
      /opt/homebrew/opt/openssl \
      /opt/homebrew/opt/openssl@3 \
      /usr/local/opt/openssl \
      /usr/local/opt/openssl@3; do
      if [[ -d "$ossl_cand" ]]; then
        cmake_args+=(-DOPENSSL_ROOT_DIR="$ossl_cand")
        break
      fi
    done
  fi
  cmake "${cmake_args[@]}"
  cmake --build "$build_dir" --parallel "${MAKE_JOBS:-4}"
  ctest --test-dir "$build_dir" --output-on-failure
}

if [[ "$DO_FAST" == "1" ]]; then
  run_step "installer:fmt" cargo fmt --manifest-path "$ROOT/installer/Cargo.toml" --check
  run_step "installer:test" cargo test --manifest-path "$ROOT/installer/Cargo.toml" --no-fail-fast
  run_step "installer:clippy" cargo clippy --manifest-path "$ROOT/installer/Cargo.toml" --all-targets -- -D warnings
  run_step "root:python-tests" python3 -I -m unittest discover -s "$ROOT/tests"
  run_step "tools:python-tests" python3 -I -m unittest discover -s "$ROOT/tools" -p "test_*.py" -v
  run_step "tools:windows-builder-tests" python3 -I -m unittest discover -s "$ROOT/tools/builder-sunshine-windows" -p "test_*.py" -v
  run_step "common-c:tests" run_common_c_tests
  run_step "sunshine:no-external-urls" "$ROOT/sunshine/scripts/check-no-external-urls.sh" "$ROOT/sunshine"
  run_step "sunshine:sds-http-rs" cargo test --manifest-path "$ROOT/sunshine/third-party/sds-http-rs/Cargo.toml"
fi

if [[ "$DO_CLIENT" == "1" ]]; then
  client_dirty=$(git -C "$CLIENT_DIR" status --porcelain 2>/dev/null | wc -l | tr -d ' ')
  client_behind=0
  if git -C "$CLIENT_DIR" rev-parse --verify origin/main >/dev/null 2>&1; then
    client_behind=$(git -C "$CLIENT_DIR" rev-list --count HEAD..origin/main 2>/dev/null || echo 0)
  fi

  if [[ "$ALLOW_DIRTY_CLIENT" != "1" && ( "$client_dirty" != "0" || "$client_behind" != "0" ) ]]; then
    echo
    echo "SKIPPING client tests/build: $CLIENT_DIR has dirty=$client_dirty, behind_origin_main=$client_behind."
    echo "Finish/pull active client changes first, or pass --allow-dirty-client to test as-is."
    record_step "client:guard" "SKIP" "0"
  else
    run_step "client:unit" "$ROOT/tools/run-client-tests.sh" "$CLIENT_DIR"
    run_step "client:sds" "$ROOT/tools/run-client-sds-tests.sh" "$CLIENT_DIR"
    run_step "client:mic" "$ROOT/tools/run-client-mic-tests.sh" "$CLIENT_DIR"
    if [[ "$DO_APP" == "1" ]]; then
      run_step "client:mac-app" "$ROOT/tools/build-client-mac.sh" "$CLIENT_DIR"
    fi
  fi
fi

echo
echo "=== Batch Verification Summary ==="
i=0
while ((i < ${#STEP_NAMES[@]})); do
  printf "%-26s %-6s %4ss\n" "${STEP_NAMES[$i]}" "${STEP_STATUS[$i]}" "${STEP_SECS[$i]}"
  i=$((i + 1))
done

if ((FAIL_COUNT > 0)); then
  echo "Batch verification FAILED ($FAIL_COUNT step(s) failed)." >&2
  exit 1
fi
echo "Batch verification PASSED."
