#!/usr/bin/env bash
# Build a Sunshine worktree from a workstation on a remote Linux build host (set SDS_BUILD_HOST=user@linux-builder)
# inside the sds-sunshine-deps:26.04 container. Incremental: each worktree gets its own source copy and
# build dir on the host, serialized with flock and CPU/memory capped.
#
# Usage: SDS_BUILD_HOST=user@linux-builder tools/remote-build-sunshine.sh <sunshine-worktree> [--tests[=FILTER]] [--web-tests] [--package] [--stage-release] [--reconfigure] [--rebuild] [--cpus=N]
#   --tests[=FILTER]  build and run test_sunshine (gtest filter optional, e.g. --tests='Sds*')
#   --web-tests       run the Web UI vitest suite and build the Web UI bundle (checks it has no eval);
#                     node_modules is copied from sunshine-base (same package-lock.json), nothing is downloaded
#   --package         also produce the .deb (copied back to <worktree>/../out/)
#   --stage-release   run cmake --install build into build/stage-release for deployment
#   --reconfigure     rerun the CMake configure step
#   --rebuild         clean Ninja build artifacts before compiling
set -euo pipefail
if (( $# < 1 )); then
  echo "Usage: SDS_BUILD_HOST=user@linux-builder $0 <sunshine-worktree> [--tests[=FILTER]] [--web-tests] [--package] [--stage-release] [--reconfigure] [--rebuild] [--cpus=N]" >&2
  exit 2
fi
WT=$(cd "$1" && pwd); shift
ROOT=$(cd "$(dirname "$0")/.." && pwd)
HOST=${SDS_BUILD_HOST:-}
if [[ -z "$HOST" ]]; then
  echo "error: SDS_BUILD_HOST is required (e.g. SDS_BUILD_HOST=user@linux-builder)" >&2
  exit 2
fi
CPUS=${CPUS:-2}; MEM=${MEM:-6g}; TESTS=""; WEB_TESTS=0; PACKAGE=0; STAGE_REL=0; RECONF=0; REBUILD=0
AUTO_DEPS=${SDS_AUTO_INSTALL_DEPS:-1}
CPM_MCC_SRC=${SDS_CPM_MOONLIGHT_COMMON_C_SOURCE:-}
VERSION=${BUILD_VERSION:-2026.1120.205658}
BRANCH=${BRANCH:-main}
SDS_COMMIT=${SDS_BUILD_COMMIT:-$(git -C "$WT" rev-parse HEAD 2>/dev/null || true)}
if [[ -n "${SDS_BUILD_VERSION:-}" ]]; then
  SDS_VER=$SDS_BUILD_VERSION
elif [[ -f "$WT/VERSION.txt" ]]; then
  raw_wt_ver=$(tr -d '\r' < "$WT/VERSION.txt")
  raw_wt_ver=${raw_wt_ver#"${raw_wt_ver%%[![:space:]]*}"}
  raw_wt_ver=${raw_wt_ver%"${raw_wt_ver##*[![:space:]]}"}
  if [[ $raw_wt_ver =~ ^v?([0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?)$ ]]; then
    SDS_VER=${BASH_REMATCH[1]}
  else
    echo "invalid SemVer in $WT/VERSION.txt: $raw_wt_ver" >&2
    exit 2
  fi
else
  SDS_VER=$(git -C "$WT" show -s --format=%cd --date=format:%Y.%m%d.%H%M%S HEAD 2>/dev/null || printf '%s' "$VERSION")
fi
for a in "$@"; do
  case $a in
    --tests) TESTS="*" ;;
    --tests=*) TESTS="${a#--tests=}" ;;
    --web-tests) WEB_TESTS=1 ;;
    --package) PACKAGE=1 ;;
    --stage-release) STAGE_REL=1 ;;
    --reconfigure) RECONF=1 ;;
    --rebuild) REBUILD=1 ;;
    --cpus=*) CPUS="${a#--cpus=}" ;;
    *) echo "unknown arg $a" >&2; exit 2 ;;
  esac
done
NAME=$(basename -- "$WT")
[[ $HOST =~ ^[A-Za-z0-9][A-Za-z0-9._-]*(@[A-Za-z0-9][A-Za-z0-9._-]*)?$ ]] || { echo "invalid host: $HOST" >&2; exit 2; }
[[ $NAME =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ && $NAME != "." && $NAME != ".." ]] || { echo "invalid worktree name: $NAME" >&2; exit 2; }
[[ $CPUS =~ ^[1-9][0-9]*$ ]] || { echo "invalid cpu count: $CPUS" >&2; exit 2; }
[[ $MEM =~ ^[1-9][0-9]*[kmgKMG]?$ ]] || { echo "invalid memory limit: $MEM" >&2; exit 2; }
[[ -z $TESTS || $TESTS =~ ^[A-Za-z0-9_.*?:/=,-]+$ ]] || { echo "invalid gtest filter: $TESTS" >&2; exit 2; }
[[ $VERSION =~ ^[A-Za-z0-9][A-Za-z0-9.+_-]*$ ]] || { echo "invalid build version: $VERSION" >&2; exit 2; }
[[ $BRANCH =~ ^[A-Za-z0-9][A-Za-z0-9._/-]*$ && $BRANCH != *..* ]] || { echo "invalid branch: $BRANCH" >&2; exit 2; }
[[ -z $SDS_COMMIT || $SDS_COMMIT =~ ^[0-9a-fA-F]{7,64}$ ]] || { echo "invalid commit: $SDS_COMMIT" >&2; exit 2; }
[[ -z $SDS_VER || $SDS_VER =~ ^[A-Za-z0-9][A-Za-z0-9.+_-]{0,63}$ ]] || { echo "invalid sds version: $SDS_VER" >&2; exit 2; }
SDS_COMMIT=$(printf '%s' "$SDS_COMMIT" | tr '[:upper:]' '[:lower:]')
[[ $AUTO_DEPS == 0 || $AUTO_DEPS == 1 ]] || { echo "invalid SDS_AUTO_INSTALL_DEPS: $AUTO_DEPS" >&2; exit 2; }
if [[ -n "$CPM_MCC_SRC" ]]; then
  CPM_MCC_SRC=$(cd -- "$CPM_MCC_SRC" && pwd -P)
  [[ -f "$CPM_MCC_SRC/src/Limelight.h" && -d "$CPM_MCC_SRC/enet" && -d "$CPM_MCC_SRC/nanors" ]] || {
    echo "error: SDS_CPM_MOONLIGHT_COMMON_C_SOURCE ($CPM_MCC_SRC) must contain src/Limelight.h, enet/, and nanors/" >&2
    exit 2
  }
fi

SSH_OPTS=(
  -o BatchMode=yes
  -o StrictHostKeyChecking=yes
  -o IdentitiesOnly=yes
  -o ForwardAgent=no
  -o KexAlgorithms=mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,sntrup761x25519-sha512
)
printf -v RSH '%s ' ssh "${SSH_OPTS[@]}"

REMOTE_BASE='build/sds/src'
REMOTE="$REMOTE_BASE/$NAME"
REMOTE_CPM_CACHE='build/sds/cache/cpm'
REMOTE_CPM_MCC_OVERRIDE="build/sds/cache/cpm-overrides/$NAME/moonlight-common-c"
printf -v q_base '%q' "$REMOTE_BASE"
printf -v q_name '%q' "$NAME"
printf -v q_remote '%q' "$REMOTE"
printf -v q_cpus '%q' "$CPUS"
printf -v q_mem '%q' "$MEM"
printf -v q_tests '%q' "$TESTS"
printf -v q_reconf '%q' "$RECONF"
printf -v q_rebuild '%q' "$REBUILD"
printf -v q_web_tests '%q' "$WEB_TESTS"
printf -v q_package '%q' "$PACKAGE"
printf -v q_stage_rel '%q' "$STAGE_REL"
printf -v q_version '%q' "$VERSION"
printf -v q_branch '%q' "$BRANCH"
printf -v q_sds_commit '%q' "$SDS_COMMIT"
printf -v q_sds_ver '%q' "$SDS_VER"
printf -v q_cpm_cache '%q' "$REMOTE_CPM_CACHE"
printf -v q_cpm_mcc '%q' "$REMOTE_CPM_MCC_OVERRIDE"
USE_CPM_MCC=0
[[ -n "$CPM_MCC_SRC" ]] && USE_CPM_MCC=1

# 0. Ensure third-party/moonlight-common-c (and nested enet/nanors) is initialized in $WT.
if git -C "$WT" ls-files --stage third-party/moonlight-common-c | grep -q '^160000 '; then
  mcc_ready=1
  [[ -f "$WT/third-party/moonlight-common-c/src/Limelight.h" ]] || mcc_ready=0
  [[ -n "$(ls -A "$WT/third-party/moonlight-common-c/enet" 2>/dev/null || true)" ]] || mcc_ready=0
  [[ -n "$(ls -A "$WT/third-party/moonlight-common-c/nanors" 2>/dev/null || true)" ]] || mcc_ready=0
  if [[ "$mcc_ready" != 1 ]]; then
    if [[ "$AUTO_DEPS" == 1 ]]; then
      MCC_URL=$(git -C "$WT" config -f .gitmodules --get submodule.third-party/moonlight-common-c.url)
      [[ -n "$MCC_URL" ]] || { echo "error: missing URL for third-party/moonlight-common-c in $WT/.gitmodules" >&2; exit 1; }
      MCC_REF=""
      for cand in "$ROOT/moonlight-common-c" "$ROOT/sunshine/third-party/moonlight-common-c"; do
        if git -C "$cand" rev-parse --git-dir >/dev/null 2>&1; then
          MCC_REF="$cand"
          break
        fi
      done
      if [[ ! -f "$WT/third-party/moonlight-common-c/src/Limelight.h" ]]; then
        echo "-- initializing third-party/moonlight-common-c submodule in $WT"
        if [[ -n "$MCC_REF" ]]; then
          git -C "$WT" -c protocol.file.allow=always -c "submodule.third-party/moonlight-common-c.url=$MCC_URL" \
            submodule update --init --reference "$MCC_REF" third-party/moonlight-common-c || \
          git -C "$WT" -c protocol.file.allow=always -c "submodule.third-party/moonlight-common-c.url=$MCC_URL" \
            submodule update --init third-party/moonlight-common-c
        else
          git -C "$WT" -c protocol.file.allow=always -c "submodule.third-party/moonlight-common-c.url=$MCC_URL" \
            submodule update --init third-party/moonlight-common-c
        fi
      fi
      for sub in enet nanors; do
        if [[ -z "$(ls -A "$WT/third-party/moonlight-common-c/$sub" 2>/dev/null || true)" ]]; then
          echo "-- initializing nested $sub submodule in $WT/third-party/moonlight-common-c"
          if [[ -n "$MCC_REF" ]] && git -C "$MCC_REF/$sub" rev-parse --git-dir >/dev/null 2>&1; then
            git -C "$WT/third-party/moonlight-common-c" -c protocol.file.allow=always \
              submodule update --init --reference "$MCC_REF/$sub" "$sub" || \
            git -C "$WT/third-party/moonlight-common-c" submodule update --init "$sub"
          else
            git -C "$WT/third-party/moonlight-common-c" submodule update --init "$sub"
          fi
        fi
      done
    else
      echo "error: third-party/moonlight-common-c (or nested enet/nanors) is uninitialized in $WT and SDS_AUTO_INSTALL_DEPS=0" >&2
      exit 1
    fi
  fi
fi

# 1. Hold remote .build.lock across Steps 1/2/2b (prep, prune, sync, node_modules copy) + build,
#    then ensure Docker base image, container-visible Rust toolchain, and hard-linked source copy.
LOCK_TMP=$(mktemp -d "${TMPDIR:-/tmp}/sds-remote-lock.XXXXXX")
LOCK_IN="$LOCK_TMP/in.fifo"
LOCK_OUT="$LOCK_TMP/out.fifo"
mkfifo "$LOCK_IN" "$LOCK_OUT"
LOCK_PID=""
LOCK_CLEANED=0
cleanup_remote_lock() {
  local rc=$?
  if [[ "$LOCK_CLEANED" == "1" ]]; then
    return 0
  fi
  LOCK_CLEANED=1
  trap - EXIT INT TERM
  exec 3>&- 2>/dev/null || true
  exec 4<&- 2>/dev/null || true
  if [[ -n "${LOCK_PID:-}" ]]; then
    kill "$LOCK_PID" 2>/dev/null || true
    wait "$LOCK_PID" 2>/dev/null || true
  fi
  rm -rf -- "$LOCK_TMP"
  return "$rc"
}
trap cleanup_remote_lock EXIT
trap 'cleanup_remote_lock; exit 130' INT
trap 'cleanup_remote_lock; exit 143' TERM

ssh "${SSH_OPTS[@]}" -o ServerAliveInterval=15 -o ServerAliveCountMax=3 -T -- "$HOST" "set -e
  mkdir -p -- ~/build/sds
  exec 9>~/build/sds/.build.lock
  flock 9
  printf 'SDS_LOCK_ACQUIRED\n'
  read -r _ || true
" <"$LOCK_IN" >"$LOCK_OUT" 2>"$LOCK_TMP/err.log" &
LOCK_PID=$!
exec 3>"$LOCK_IN"
exec 4<"$LOCK_OUT"
LOCK_MSG=""
IFS= read -r LOCK_MSG <&4 || true
if [[ "$LOCK_MSG" != "SDS_LOCK_ACQUIRED" ]]; then
  cat "$LOCK_TMP/err.log" >&2 || true
  echo "error: failed acquiring remote .build.lock on $HOST" >&2
  exit 1
fi

ssh "${SSH_OPTS[@]}" -- "$HOST" "set -e
export PATH=\"\$HOME/.cargo/bin:\$PATH\"
command -v docker >/dev/null 2>&1 || { echo 'docker is missing on $HOST' >&2; exit 1; }
docker image inspect sds-sunshine-deps:26.04 >/dev/null 2>&1 || { echo 'sds-sunshine-deps:26.04 image is missing on $HOST' >&2; exit 1; }
if docker run --rm --entrypoint bash sds-sunshine-deps:26.04 -c 'cargo --version >/dev/null 2>&1 && rustc --version >/dev/null 2>&1'; then
  :
elif [ -d \"\$HOME/.rustup\" ] && [ -d \"\$HOME/.cargo\" ] && \"\$HOME/.cargo/bin/cargo\" --version >/dev/null 2>&1 && \"\$HOME/.cargo/bin/rustc\" --version >/dev/null 2>&1; then
  if [ -x \"\$HOME/.cargo/bin/rustup\" ] && ! \"\$HOME/.cargo/bin/rustup\" target list --installed | grep -Fxq x86_64-unknown-linux-gnu; then
    if [ '$AUTO_DEPS' = 1 ]; then
      \"\$HOME/.cargo/bin/rustup\" target add x86_64-unknown-linux-gnu
    else
      echo 'missing Rust target x86_64-unknown-linux-gnu on $HOST and SDS_AUTO_INSTALL_DEPS=0' >&2; exit 1
    fi
  fi
elif [ '$AUTO_DEPS' = 1 ]; then
  if ! command -v rustup >/dev/null 2>&1; then
    sudo -n apt-get update -qq && sudo -n apt-get install -y --no-install-recommends rustup
  fi
  rustup toolchain install stable --profile minimal --target x86_64-unknown-linux-gnu
  rustup default stable
else
  echo 'Container-visible Rust toolchain (cargo/rustc) is missing on $HOST and SDS_AUTO_INSTALL_DEPS=0' >&2; exit 1
fi
mkdir -p -- \"\$HOME/\"$q_base
cd -- \"\$HOME/\"$q_base
if [ ! -d $q_name ]; then
  mkdir -p -- $q_name && rsync -a --exclude=/.git --exclude=/build --exclude=/node_modules --link-dest=\"\$HOME/\"$q_base/sunshine-base/ -- sunshine-base/ $q_name/
fi"

# 2. Prune stale files/dirs no longer tracked in $WT (preserving build caches, node_modules, .git,
#    Cargo target, and uninitialized submodules inherited from sunshine-base), then sync tracked files.
PRUNE_B64=$(python3 -I "$ROOT/tools/remote_source_prune.py" remote-script-b64)
python3 -I "$ROOT/tools/remote_source_prune.py" manifest "$WT" | \
  ssh "${SSH_OPTS[@]}" -- "$HOST" "python3 -I -c 'import base64,sys; exec(base64.b64decode(sys.argv.pop(1)))' '$PRUNE_B64' \"\$HOME/\"$q_remote"
( cd -- "$WT" && git ls-files --recurse-submodules -z ) | \
  rsync -a -e "${RSH% }" --from0 --files-from=- -- "$WT"/ "$HOST:$REMOTE/"
if [[ -d "$WT/third-party/moonlight-common-c" ]] && git -C "$WT" ls-files --stage third-party/moonlight-common-c | grep -q '^160000 '; then
  rsync -a --delete --exclude=.git -e "${RSH% }" -- "$WT/third-party/moonlight-common-c/" "$HOST:$REMOTE/third-party/moonlight-common-c/"
fi
ssh "${SSH_OPTS[@]}" -- "$HOST" "mkdir -p -- \"\$HOME/\"$q_cpm_cache"
if [[ "$USE_CPM_MCC" == 1 ]]; then
  ssh "${SSH_OPTS[@]}" -- "$HOST" "mkdir -p -- \"\$HOME/\"$q_cpm_mcc"
  rsync -a --delete --exclude=.git -e "${RSH% }" -- "$CPM_MCC_SRC/" "$HOST:$REMOTE_CPM_MCC_OVERRIDE/"
fi

# 2b. Web tests need node_modules: copy sunshine-base's when the lockfile is identical (its files are
#     root-owned, so hard links are refused by fs.protected_hardlinks).
if [ "$WEB_TESTS" = 1 ] || [ "$STAGE_REL" = 1 ]; then
  ssh "${SSH_OPTS[@]}" -- "$HOST" "set -e; cd -- \"\$HOME/\"$q_base; if [ ! -f $q_name/node_modules/.package-lock.json ]; then cmp -s -- sunshine-base/package-lock.json $q_name/package-lock.json || { echo 'package-lock.json differs from sunshine-base; cannot reuse node_modules' >&2; exit 1; }; rm -rf -- $q_name/node_modules.tmp; cp -a -- sunshine-base/node_modules $q_name/node_modules.tmp; rm -rf -- $q_name/node_modules; mv -T -- $q_name/node_modules.tmp $q_name/node_modules; fi"
fi

# 3. Build (serialized).
inner_script='
  set -e
  export PATH="/cargo/bin:$PATH"
  if [ "$SDS_RECONF" = 1 ] || [ ! -f build/build.ninja ]; then
    ./scripts/linux_build.sh --step=cmake --skip-cuda --sudo-off --num-processors="$SDS_CPUS" \
      --publisher-name=secure-desktop-stream --publisher-website=https://localhost.invalid --publisher-issue-url=https://localhost.invalid >/tmp/cmake.log 2>&1 || { tail -50 /tmp/cmake.log; exit 1; }
  fi
  if [ -n "$SDS_BUILD_COMMIT" ] || [ -n "$SDS_BUILD_VERSION" ]; then
    mkdir -p build/generated
    new_hdr=$(printf "#pragma once\n#define SDS_BUILD_COMMIT \"%s\"\n#define SDS_BUILD_VERSION \"%s\"\n" "$SDS_BUILD_COMMIT" "$SDS_BUILD_VERSION")
    old_hdr=$(cat build/generated/sds_build_info.h 2>/dev/null || true)
    if [ "$new_hdr" != "$old_hdr" ]; then
      printf "%s\n" "$new_hdr" > build/generated/sds_build_info.h.tmp
      mv -f build/generated/sds_build_info.h.tmp build/generated/sds_build_info.h
    fi
  fi
  if [ "$SDS_REBUILD" = 1 ]; then
    ninja -C build -t clean
  fi
  report_warnings() {
    local label="$1" logf="$2"
    local count
    count=$(grep -c "warning:" "$logf" || true)
    echo "-- ${label} warning count: ${count}"
    if [ "$count" -gt 0 ]; then
      grep -E "warning:" "$logf" | sed -E "s#/src/(build/)?##g" | sort -u | awk "NR <= 150"
    fi
  }
  set -o pipefail
  set +e
  ninja -C build -j"$SDS_CPUS" sunshine 2>&1 | tee /tmp/ninja-sunshine.log | grep -E "error|FAILED|^ninja: build stopped" -A5 | head -150
  ninja_rc=${PIPESTATUS[0]}
  set -e
  test "$ninja_rc" -eq 0
  report_warnings "sunshine" /tmp/ninja-sunshine.log
  if [ -n "$SDS_TESTS" ]; then
    set +e
    ninja -C build -j"$SDS_CPUS" test_sunshine 2>&1 | tee /tmp/ninja-tests.log | grep -E "error|FAILED" -A5 | head -100
    ninja_rc=${PIPESTATUS[0]}
    set -e
    test "$ninja_rc" -eq 0
    report_warnings "test_sunshine" /tmp/ninja-tests.log
    find build -name "*.gcda" -delete
    cd build/tests && xvfb-run -a ./test_sunshine --gtest_filter="$SDS_TESTS" --gtest_brief=1 2>&1 | tail -60; test ${PIPESTATUS[0]} -eq 0; cd /src
  fi
  if [ "$SDS_WEB_TESTS" = 1 ]; then
    npx vitest run 2>&1 | tail -60; test ${PIPESTATUS[0]} -eq 0
    npm run build >/tmp/webui-build.log 2>&1 || { tail -40 /tmp/webui-build.log; exit 1; }
    if grep -lE "(^|[^A-Za-z0-9_.\$])Function\\(" build/assets/web/assets/*.js; then echo "web bundle contains a Function constructor (needs unsafe-eval)"; exit 1; fi
    if grep -iE "<script[^>]*>[^<]+</script>" build/assets/web/index.html; then echo "web bundle has inline scripts"; exit 1; fi
    echo SDS_WEB_TESTS_OK
  fi
  if [ "$SDS_PACKAGE" = 1 ]; then
    ./scripts/linux_build.sh --step=package --skip-cuda --sudo-off >/tmp/pkg.log 2>&1 || { tail -40 /tmp/pkg.log; exit 1; }
    ls -la build/cpack_artifacts/*.deb
  fi
  if [ "$SDS_STAGE_REL" = 1 ]; then
    if [ "$SDS_WEB_TESTS" != 1 ] && [ -d node_modules ]; then
      npm run build >/tmp/webui-build.log 2>&1 || { tail -40 /tmp/webui-build.log; exit 1; }
    fi
    rm -rf -- build/stage-release
    DESTDIR=/src/build/stage-release cmake --install build --prefix /usr >/tmp/stage-install.log 2>&1 || { tail -40 /tmp/stage-install.log; exit 1; }
    ls -la -- build/stage-release/usr/bin/sunshine
  fi
  echo SDS_REMOTE_BUILD_OK
'
printf -v q_inner '%q' "$inner_script"

kill -0 "$LOCK_PID" 2>/dev/null || { echo "error: remote .build.lock connection dropped before build" >&2; exit 1; }

ssh "${SSH_OPTS[@]}" -- "$HOST" "cd -- ~/build/sds && {
  RUST_ARGS=()
  if [ -d \"\$HOME/.rustup\" ] && [ -d \"\$HOME/.cargo\" ]; then
    RUST_ARGS+=(-e RUSTUP_HOME=/rustup -e CARGO_HOME=/cargo -v \"\$HOME/.rustup:/rustup:ro\" -v \"\$HOME/.cargo:/cargo\")
  fi
  CPM_ARGS=(-e CPM_SOURCE_CACHE=/cache/cpm -v \"\$HOME/\"$q_cpm_cache:/cache/cpm)
  if [ '$USE_CPM_MCC' = 1 ]; then
    CPM_ARGS+=(-e CPM_moonlight-common-c_SOURCE=/cpm-overrides/moonlight-common-c -v \"\$HOME/\"$q_cpm_mcc:/cpm-overrides/moonlight-common-c:ro)
  fi
  docker run --rm --user \"\$(id -u):\$(id -g)\" --cap-drop=ALL --security-opt=no-new-privileges --cpus=$q_cpus --memory=$q_mem --pids-limit=512 --cpu-shares=256 \
    -e HOME=/tmp -e BUILD_VERSION=$q_version -e BRANCH=$q_branch -e DEBIAN_PACKAGE_RELEASE=1+sds+ubuntu26.04 \
    -e SDS_BUILD_COMMIT=$q_sds_commit -e SDS_BUILD_VERSION=$q_sds_ver \
    -e SDS_CPUS=$q_cpus -e CARGO_BUILD_JOBS=$q_cpus -e SDS_RECONF=$q_reconf -e SDS_REBUILD=$q_rebuild -e SDS_TESTS=$q_tests -e SDS_WEB_TESTS=$q_web_tests -e SDS_PACKAGE=$q_package -e SDS_STAGE_REL=$q_stage_rel \
    \"\${RUST_ARGS[@]}\" \"\${CPM_ARGS[@]}\" \
    -v \"\$HOME/\"$q_remote:/src -w /src sds-sunshine-deps:26.04 bash -c $q_inner
}"
if [ "$PACKAGE" = 1 ]; then
  OUT="$(cd -- "$(dirname -- "$0")/.." && pwd)/out/$NAME"; mkdir -p -- "$OUT"
  scp "${SSH_OPTS[@]}" -q -- "$HOST:$REMOTE/build/cpack_artifacts/*.deb" "$OUT/"; ls -la -- "$OUT"
fi
