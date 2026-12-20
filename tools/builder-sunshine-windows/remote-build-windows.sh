#!/usr/bin/env bash
# Cross-build a Sunshine checkout for Windows x64 on a remote Linux build host
# (set SDS_BUILD_HOST=user@linux-builder) inside the sds-sunshine-windows-cross image.
# Each worktree gets its own hard-linked source copy and build dir on the host,
# serialized with the shared flock and CPU/memory capped.
#
# Usage: SDS_BUILD_HOST=user@linux-builder tools/builder-sunshine-windows/remote-build-windows.sh <sunshine-worktree> [options]
#   --package          cpack ZIP + NSIS installer and check DLL imports (default: build only)
#   --tests            also build tests/test_sunshine.exe (runs only on Windows)
#   --reconfigure      rerun the CMake configure step
#   --fetch            copy the packages back to <repo>/out/windows/ (mind free disk space)
#   --image=TAG        image tag (default: newest sds-sunshine-windows-cross tag on the host)
#   --cpus=N           CPU cap (default 2)
# Artifacts stay on the host in ~/build/sds/out/windows/<worktree-name>/.
set -euo pipefail
if (( $# < 1 )); then
  echo "Usage: SDS_BUILD_HOST=user@linux-builder $0 <sunshine-worktree> [options]" >&2
  exit 2
fi
WT=$(cd "$1" && pwd); shift
BUILDER_DIR=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$BUILDER_DIR/../.." && pwd)
HOST=${SDS_BUILD_HOST:-}
if [[ -z "$HOST" ]]; then
  echo "error: SDS_BUILD_HOST is required (e.g. SDS_BUILD_HOST=user@linux-builder)" >&2
  exit 2
fi
CPUS=${CPUS:-2}; MEM=${MEM:-5g}; TAG=""; FETCH=0; ARGS=()
AUTO_DEPS=${SDS_AUTO_INSTALL_DEPS:-1}
CPM_MCC_SRC=${SDS_CPM_MOONLIGHT_COMMON_C_SOURCE:-}
for a in "$@"; do
  case $a in
    --package|--portable-package|--tests|--reconfigure) ARGS+=("$a") ;;
    --fetch) FETCH=1 ;;
    --image=*) TAG="${a#--image=}" ;;
    --cpus=*) CPUS="${a#--cpus=}" ;;
    *) echo "unknown arg $a" >&2; exit 2 ;;
  esac
done
NAME=$(basename -- "$WT")
REMOTE_BASE='build/sds/src'
REMOTE="$REMOTE_BASE/$NAME"
OUT_REMOTE="build/sds/out/windows/$NAME"
REMOTE_CPM_CACHE="build/sds/cache/cpm"
REMOTE_CPM_MCC_OVERRIDE="build/sds/cache/cpm-overrides/$NAME/moonlight-common-c"
BRANCH=$(git -C "$WT" rev-parse --abbrev-ref HEAD)
COMMIT=$(git -C "$WT" rev-parse HEAD)
COMMIT=$(printf '%s' "$COMMIT" | tr '[:upper:]' '[:lower:]')
VERSION=${BUILD_VERSION:-$(git -C "$WT" describe --tags --abbrev=0 2>/dev/null | sed 's/^v//' || true)}
SDS_COMMIT=${SDS_BUILD_COMMIT:-$COMMIT}
SDS_COMMIT=$(printf '%s' "$SDS_COMMIT" | tr '[:upper:]' '[:lower:]')
SDS_VER=${SDS_BUILD_VERSION:-$(git -C "$WT" show -s --format=%cd --date=format:%Y.%m%d.%H%M%S HEAD 2>/dev/null || printf '%s' "$VERSION")}

[[ $HOST =~ ^[A-Za-z0-9][A-Za-z0-9._-]*(@[A-Za-z0-9][A-Za-z0-9._-]*)?$ ]] || { echo "invalid host: $HOST" >&2; exit 2; }
[[ $NAME =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ && $NAME != "." && $NAME != ".." ]] || { echo "invalid worktree name: $NAME" >&2; exit 2; }
[[ $CPUS =~ ^[1-9][0-9]*$ ]] || { echo "invalid cpu count: $CPUS" >&2; exit 2; }
[[ $MEM =~ ^[1-9][0-9]*[kmgKMG]?$ ]] || { echo "invalid memory limit: $MEM" >&2; exit 2; }
[[ $BRANCH =~ ^[A-Za-z0-9][A-Za-z0-9._/-]*$ && $BRANCH != *..* ]] || { echo "invalid branch: $BRANCH" >&2; exit 2; }
[[ $COMMIT =~ ^[0-9a-f]{40}$ ]] || { echo "invalid commit: $COMMIT" >&2; exit 2; }
[[ -z $VERSION || $VERSION =~ ^[A-Za-z0-9][A-Za-z0-9.+_-]*$ ]] || { echo "invalid build version: $VERSION" >&2; exit 2; }
[[ -z $SDS_COMMIT || $SDS_COMMIT =~ ^[0-9a-f]{7,64}$ ]] || { echo "invalid sds build commit: $SDS_COMMIT" >&2; exit 2; }
[[ -z $SDS_VER || $SDS_VER =~ ^[A-Za-z0-9][A-Za-z0-9.+_-]{0,63}$ ]] || { echo "invalid sds build version: $SDS_VER" >&2; exit 2; }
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

if [ -z "$TAG" ]; then
  TAG=$(ssh "${SSH_OPTS[@]}" -- "$HOST" "docker images sds-sunshine-windows-cross --format '{{.CreatedAt}}\t{{.Tag}}' | LC_ALL=C sort -r | head -1 | cut -f2-")
  if [ -z "$TAG" ]; then
    if [ "$AUTO_DEPS" = 1 ]; then
      ssh "${SSH_OPTS[@]}" -- "$HOST" "mkdir -p ~/build/sds/win-cross/builder-auto"
      rsync -a -e "${RSH% }" "$BUILDER_DIR/" "$HOST:build/sds/win-cross/builder-auto/"
      ssh "${SSH_OPTS[@]}" -- "$HOST" "CPUS='$CPUS' MEM='$MEM' bash ~/build/sds/win-cross/builder-auto/build-image.sh"
      TAG=$(ssh "${SSH_OPTS[@]}" -- "$HOST" "docker images sds-sunshine-windows-cross --format '{{.CreatedAt}}\t{{.Tag}}' | LC_ALL=C sort -r | head -1 | cut -f2-")
    fi
    [ -n "$TAG" ] || { echo "no sds-sunshine-windows-cross image on $HOST; run build-image.sh there first" >&2; exit 1; }
  fi
fi
[[ $TAG =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || { echo "invalid image tag: $TAG" >&2; exit 2; }

SDS_HELPER_FILES=(
  toolchain-mingw-ucrt64.cmake
  qt-host-moc.cmake
  case-aliases.py
  build-sunshine-windows.sh
  check-windows-deps.sh
  export-native-tests.py
  collect-native-fixtures.py
  prepare-ffmpeg.py
  verify-qt-static.sh
)
LOCAL_HELPERS_SHA=$(cd "$BUILDER_DIR" && cat "${SDS_HELPER_FILES[@]}" | shasum -a 256 | awk '{print $1}')
IMAGE_STATE=$(ssh "${SSH_OPTS[@]}" -- "$HOST" "docker run --rm --entrypoint bash sds-sunshine-windows-cross:$TAG -c 'cc_ok=0; [ -x /usr/bin/cc ] && cc_ok=1; h=\$(cd /opt/sds && cat ${SDS_HELPER_FILES[*]} 2>/dev/null | sha256sum | cut -d\" \" -f1 || true); printf \"%s %s\\n\" \"\$cc_ok\" \"\$h\"'")
IMAGE_CC_OK=${IMAGE_STATE%% *}
IMAGE_SCRIPT_SHA=${IMAGE_STATE#* }
if [ "$IMAGE_CC_OK" != "1" ] || [ "$IMAGE_SCRIPT_SHA" != "$LOCAL_HELPERS_SHA" ]; then
  if [ "$AUTO_DEPS" != 1 ]; then
    echo "image sds-sunshine-windows-cross:$TAG lacks /usr/bin/cc or has stale /opt/sds helpers (SDS_AUTO_INSTALL_DEPS=0)" >&2
    exit 1
  fi
  DERIVED_TAG="${TAG%-rusthost}-rusthost"
  printf -v q_derived_tag '%q' "$DERIVED_TAG"
  ssh "${SSH_OPTS[@]}" -- "$HOST" "mkdir -p ~/build/sds/win-cross/rusthost-ctx"
  (cd "$BUILDER_DIR" && rsync -a -e "${RSH% }" "${SDS_HELPER_FILES[@]}" "$HOST:build/sds/win-cross/rusthost-ctx/")
  ssh "${SSH_OPTS[@]}" -- "$HOST" "set -e
    cd ~/build/sds/win-cross/rusthost-ctx
    cat > Dockerfile <<EOF
FROM sds-sunshine-windows-cross:$TAG
USER root
RUN if [ ! -x /usr/bin/cc ]; then apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev && rm -rf /var/lib/apt/lists/*; fi
COPY ${SDS_HELPER_FILES[*]} /opt/sds/
RUN chmod 0755 /opt/sds/*.sh /opt/sds/*.py
EOF
    flock ~/build/sds/.build.lock env DOCKER_BUILDKIT=0 docker build --force-rm \
      --cpu-period=100000 --cpu-quota=$((CPUS * 100000)) --memory='$MEM' --memory-swap='$MEM' \
      -t sds-sunshine-windows-cross:$q_derived_tag .
  "
  TAG="$DERIVED_TAG"
fi

# Ensure container-visible Rust + Windows GNU target exist on $HOST.
ssh "${SSH_OPTS[@]}" -- "$HOST" "set -e
export PATH=\"\$HOME/.cargo/bin:\$PATH\"
if docker run --rm --entrypoint bash sds-sunshine-windows-cross:$TAG -c 'cargo --version >/dev/null 2>&1 && rustc --version >/dev/null 2>&1'; then
  :
elif [ -d \"\$HOME/.rustup\" ] && [ -d \"\$HOME/.cargo\" ] && \"\$HOME/.cargo/bin/cargo\" --version >/dev/null 2>&1 && \"\$HOME/.cargo/bin/rustc\" --version >/dev/null 2>&1; then
  if [ -x \"\$HOME/.cargo/bin/rustup\" ] && ! \"\$HOME/.cargo/bin/rustup\" target list --installed | grep -Fxq x86_64-pc-windows-gnu; then
    if [ '$AUTO_DEPS' = 1 ]; then
      \"\$HOME/.cargo/bin/rustup\" target add x86_64-pc-windows-gnu
    else
      echo 'Rust target x86_64-pc-windows-gnu missing on $HOST and SDS_AUTO_INSTALL_DEPS=0' >&2; exit 1
    fi
  fi
elif [ '$AUTO_DEPS' = 1 ]; then
  if ! command -v rustup >/dev/null 2>&1; then
    sudo -n apt-get update -qq && sudo -n apt-get install -y --no-install-recommends rustup
  fi
  rustup toolchain install stable --profile minimal --target x86_64-pc-windows-gnu
  rustup default stable
else
  echo 'Container-visible Rust toolchain missing on $HOST and SDS_AUTO_INSTALL_DEPS=0' >&2; exit 1
fi
"

# Ensure third-party/moonlight-common-c (and nested enet/nanors) is initialized in $WT.
if [[ -f "$WT/third-party/moonlight-common-c/.git" ]] || git -C "$WT" ls-files --stage third-party/moonlight-common-c | grep -q '^160000 '; then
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

printf -v q_base '%q' "$REMOTE_BASE"
printf -v q_name '%q' "$NAME"
printf -v q_remote '%q' "$REMOTE"
printf -v q_out_remote '%q' "$OUT_REMOTE"
printf -v q_cpus '%q' "$CPUS"
printf -v q_mem '%q' "$MEM"
printf -v q_version '%q' "$VERSION"
printf -v q_branch '%q' "$BRANCH"
printf -v q_commit '%q' "$COMMIT"
printf -v q_sds_commit '%q' "$SDS_COMMIT"
printf -v q_sds_ver '%q' "$SDS_VER"
printf -v q_tag '%q' "$TAG"
printf -v q_cpm_cache '%q' "$REMOTE_CPM_CACHE"
printf -v q_cpm_mcc '%q' "$REMOTE_CPM_MCC_OVERRIDE"
USE_CPM_MCC=0
[[ -n "$CPM_MCC_SRC" ]] && USE_CPM_MCC=1
q_args=""
if ((${#ARGS[@]})); then
  for arg in "${ARGS[@]}"; do
    printf -v q_arg '%q' "$arg"
    q_args+=" $q_arg"
  done
fi

# 1. Hard-linked source copy from the pristine upstream clone (all submodules), prune stale files
#    no longer tracked in $WT (preserving build caches, node_modules, .git, Cargo target, and
#    uninitialized submodules inherited from sunshine-base), then overlay tracked files.
ssh "${SSH_OPTS[@]}" -- "$HOST" "set -e; cd -- \"\$HOME/\"$q_base; if [ ! -d $q_name ]; then mkdir -p -- $q_name && rsync -a --exclude=/.git --exclude=/build --exclude=/node_modules --link-dest=\"\$HOME/\"$q_base/sunshine-base/ -- sunshine-base/ $q_name/; fi"
PRUNE_B64=$(python3 -I "$ROOT/tools/remote_source_prune.py" remote-script-b64)
python3 -I "$ROOT/tools/remote_source_prune.py" manifest "$WT" | \
  ssh "${SSH_OPTS[@]}" -- "$HOST" "python3 -I -c 'import base64,sys; exec(base64.b64decode(sys.argv.pop(1)))' '$PRUNE_B64' \"\$HOME/\"$q_remote"
( cd -- "$WT" && git ls-files --recurse-submodules -z ) | rsync -a -e "${RSH% }" --from0 --files-from=- -- "$WT"/ "$HOST:$REMOTE/"
if [[ -d "$WT/third-party/moonlight-common-c" ]]; then
  rsync -a --delete --exclude=.git -e "${RSH% }" -- "$WT/third-party/moonlight-common-c/" "$HOST:$REMOTE/third-party/moonlight-common-c/"
fi
ssh "${SSH_OPTS[@]}" -- "$HOST" "mkdir -p -- \"\$HOME/\"$q_cpm_cache"
if [[ "$USE_CPM_MCC" == 1 ]]; then
  ssh "${SSH_OPTS[@]}" -- "$HOST" "mkdir -p -- \"\$HOME/\"$q_cpm_mcc"
  rsync -a --delete --exclude=.git -e "${RSH% }" -- "$CPM_MCC_SRC/" "$HOST:$REMOTE_CPM_MCC_OVERRIDE/"
fi

# 2. Build (serialized with the other SDS builds).
ssh "${SSH_OPTS[@]}" -- "$HOST" "mkdir -p -- \"\$HOME/\"$q_out_remote ~/build/sds/win-cross/cache/npm && cd -- ~/build/sds && {
  RUST_ARGS=()
  if [ -d \"\$HOME/.rustup\" ] && [ -d \"\$HOME/.cargo\" ]; then
    RUST_ARGS+=(-e RUSTUP_HOME=/rustup -e CARGO_HOME=/cargo -v \"\$HOME/.rustup:/rustup:ro\" -v \"\$HOME/.cargo:/cargo\")
  fi
  CPM_ARGS=()
  if [ '$USE_CPM_MCC' = 1 ]; then
    CPM_ARGS+=(-e CPM_moonlight-common-c_SOURCE=/cpm-overrides/moonlight-common-c -v \"\$HOME/\"$q_cpm_mcc:/cpm-overrides/moonlight-common-c:ro)
  fi
  flock .build.lock \
    docker run --rm --user \"\$(id -u):\$(id -g)\" --cap-drop=ALL --security-opt=no-new-privileges --cpus=$q_cpus --memory=$q_mem --pids-limit=512 --cpu-shares=256 \
      -e HOME=/tmp -e npm_config_cache=/cache/npm \
      -e BUILD_VERSION=$q_version -e BRANCH=$q_branch -e COMMIT=$q_commit \
      -e SDS_BUILD_COMMIT=$q_sds_commit -e SDS_BUILD_VERSION=$q_sds_ver -e CARGO_BUILD_JOBS=$q_cpus \
      -e CPM_SOURCE_CACHE=/cache/cpm -v \"\$HOME/\"$q_cpm_cache:/cache/cpm \
      \"\${RUST_ARGS[@]}\" \"\${CPM_ARGS[@]}\" \
      -v \"\$HOME/\"$q_remote:/src -v \"\$HOME/\"$q_out_remote:/out -v \"\$HOME/build/sds/win-cross/cache/npm:/cache/npm\" \
      sds-sunshine-windows-cross:$q_tag \
      /opt/sds/build-sunshine-windows.sh --jobs=$q_cpus --out=/out$q_args
}"

echo "artifacts on $HOST:~/$OUT_REMOTE"
ssh "${SSH_OPTS[@]}" -- "$HOST" "ls -la -- \"\$HOME/\"$q_out_remote"
if [ "$FETCH" = 1 ]; then
  OUT="$(cd -- "$(dirname -- "$0")/../.." && pwd)/out/windows"; mkdir -p -- "$OUT"
  scp "${SSH_OPTS[@]}" -q -- "$HOST:$OUT_REMOTE/Sunshine-Windows-AMD64-*" "$HOST:$OUT_REMOTE/SHA256SUMS" "$OUT/"
  (cd -- "$OUT" && shasum -a 256 -c SHA256SUMS)
  ls -la -- "$OUT"
fi
