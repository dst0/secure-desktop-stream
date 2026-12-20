#!/usr/bin/env bash
# Runs ON a Linux build host. Builds Sunshine + .deb inside the
# sds-sunshine-deps:26.04 image with a CPU cap so other host services stay responsive.
# Usage: builder-sunshine-linux.sh <src-dir> <cpus> [extra linux_build.sh args...]
set -euo pipefail
if (( $# < 2 )); then
  echo "Usage: $0 <src-dir> <cpus> [extra linux_build.sh args...]" >&2
  exit 2
fi
SRC=${1:?source dir}; CPUS=${2:?cpus}; shift 2
[[ -d $SRC ]] || { echo "missing source dir: $SRC" >&2; exit 2; }
SRC=$(cd -- "$SRC" && pwd -P)
[[ $CPUS =~ ^[1-9][0-9]*$ ]] || { echo "invalid cpu count: $CPUS" >&2; exit 2; }
MEM=${MEM:-6g}
[[ $MEM =~ ^[1-9][0-9]*[kmgKMG]?$ ]] || { echo "invalid memory limit: $MEM" >&2; exit 2; }
VERSION=${BUILD_VERSION:-}
BRANCH=${BRANCH:-main}
COMMIT=${COMMIT:-$(git -C "$SRC" rev-parse HEAD 2>/dev/null || true)}
COMMIT=$(printf '%s' "$COMMIT" | tr '[:upper:]' '[:lower:]')
SDS_BUILD_COMMIT=${SDS_BUILD_COMMIT:-$COMMIT}
SDS_BUILD_COMMIT=$(printf '%s' "$SDS_BUILD_COMMIT" | tr '[:upper:]' '[:lower:]')
SDS_BUILD_VERSION=${SDS_BUILD_VERSION:-$(git -C "$SRC" show -s --format=%cd --date=format:%Y.%m%d.%H%M%S HEAD 2>/dev/null || printf '%s' "$VERSION")}
[[ -z $VERSION || $VERSION =~ ^[A-Za-z0-9][A-Za-z0-9.+_-]*$ ]] || { echo "invalid build version: $VERSION" >&2; exit 2; }
[[ $BRANCH =~ ^[A-Za-z0-9][A-Za-z0-9._/-]*$ && $BRANCH != *..* ]] || { echo "invalid branch: $BRANCH" >&2; exit 2; }
[[ -z $COMMIT || $COMMIT =~ ^[0-9a-f]{7,64}$ ]] || { echo "invalid commit: $COMMIT" >&2; exit 2; }
[[ -z $SDS_BUILD_COMMIT || $SDS_BUILD_COMMIT =~ ^[0-9a-f]{7,64}$ ]] || { echo "invalid sds build commit: $SDS_BUILD_COMMIT" >&2; exit 2; }
[[ -z $SDS_BUILD_VERSION || $SDS_BUILD_VERSION =~ ^[A-Za-z0-9][A-Za-z0-9.+_-]{0,63}$ ]] || { echo "invalid sds build version: $SDS_BUILD_VERSION" >&2; exit 2; }

NAME=${NAME:-sds-build-sunshine}
[[ $NAME =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || { echo "invalid container name: $NAME" >&2; exit 2; }
AUTO_DEPS=${SDS_AUTO_INSTALL_DEPS:-1}
export PATH="$PATH:$HOME/.cargo/bin"
if docker run --rm --entrypoint bash sds-sunshine-deps:26.04 -c 'cargo --version >/dev/null 2>&1 && rustc --version >/dev/null 2>&1'; then
  :
elif [[ -d ${HOME:-}/.rustup && -d ${HOME:-}/.cargo ]] && "$HOME/.cargo/bin/cargo" --version >/dev/null 2>&1 && "$HOME/.cargo/bin/rustc" --version >/dev/null 2>&1; then
  if [[ -x "$HOME/.cargo/bin/rustup" ]] && ! "$HOME/.cargo/bin/rustup" target list --installed | grep -Fxq x86_64-unknown-linux-gnu; then
    if [[ $AUTO_DEPS == 1 ]]; then
      "$HOME/.cargo/bin/rustup" target add x86_64-unknown-linux-gnu
    else
      echo "Rust target x86_64-unknown-linux-gnu is missing and SDS_AUTO_INSTALL_DEPS=0" >&2
      exit 1
    fi
  fi
elif [[ $AUTO_DEPS == 1 ]]; then
  if ! command -v rustup >/dev/null 2>&1; then
    sudo -n apt-get update -qq && sudo -n apt-get install -y --no-install-recommends rustup
  fi
  rustup toolchain install stable --profile minimal --target x86_64-unknown-linux-gnu
  rustup default stable
else
  echo "Container-visible Rust toolchain (cargo/rustc) is missing and SDS_AUTO_INSTALL_DEPS=0" >&2
  exit 1
fi
CPM_CACHE_DIR=${CPM_CACHE_DIR:-$HOME/build/sds/cache/cpm}
mkdir -p -- "$CPM_CACHE_DIR"
CPM_DOCKER_ARGS=(-e CPM_SOURCE_CACHE=/cache/cpm -v "$CPM_CACHE_DIR:/cache/cpm")
if [[ -n "${SDS_CPM_MOONLIGHT_COMMON_C_SOURCE:-}" ]]; then
  CPM_MCC_SRC=$(cd -- "$SDS_CPM_MOONLIGHT_COMMON_C_SOURCE" && pwd -P)
  [[ -f "$CPM_MCC_SRC/src/Limelight.h" && -d "$CPM_MCC_SRC/enet" && -d "$CPM_MCC_SRC/nanors" ]] || {
    echo "error: SDS_CPM_MOONLIGHT_COMMON_C_SOURCE ($CPM_MCC_SRC) must contain src/Limelight.h, enet/, and nanors/" >&2
    exit 2
  }
  CPM_DOCKER_ARGS+=(-e CPM_moonlight-common-c_SOURCE=/cpm-overrides/moonlight-common-c -v "$CPM_MCC_SRC:/cpm-overrides/moonlight-common-c:ro")
fi
LOCK_FILE=${SDS_BUILD_LOCK:-$HOME/build/sds/.build.lock}
mkdir -p -- "$(dirname -- "$LOCK_FILE")"
touch -- "$LOCK_FILE"
docker rm -f "$NAME" >/dev/null 2>&1 || true
RUST_DOCKER_ARGS=()
if [[ -d ${HOME:-}/.rustup && -d ${HOME:-}/.cargo ]]; then
  RUST_DOCKER_ARGS+=(
    -v "$HOME/.rustup:/rustup:ro"
    -v "$HOME/.cargo:/cargo"
    -e RUSTUP_HOME=/rustup
    -e CARGO_HOME=/cargo
  )
fi
docker run -d --name "$NAME" --user "$(id -u):$(id -g)" --cap-drop=ALL --security-opt=no-new-privileges \
  --cpus="$CPUS" --memory="$MEM" --pids-limit=512 --cpu-shares=256 \
  -e HOME=/tmp -e BUILD_VERSION="$VERSION" -e BRANCH="$BRANCH" -e COMMIT="$COMMIT" \
  -e SDS_BUILD_COMMIT="$SDS_BUILD_COMMIT" -e SDS_BUILD_VERSION="$SDS_BUILD_VERSION" \
  -e DEBIAN_PACKAGE_RELEASE="1+sds+ubuntu26.04" -e SDS_CPUS="$CPUS" -e CARGO_BUILD_JOBS="$CPUS" \
  "${RUST_DOCKER_ARGS[@]}" "${CPM_DOCKER_ARGS[@]}" \
  -v "$LOCK_FILE:/tmp/.build.lock" \
  -v "$SRC":/src -w /src sds-sunshine-deps:26.04 flock /tmp/.build.lock bash -c '
    set -euo pipefail
    export PATH="/cargo/bin:$PATH"
    if [ -n "${SDS_BUILD_COMMIT:-}" ] || [ -n "${SDS_BUILD_VERSION:-}" ]; then
      mkdir -p -- build/generated
      new_hdr=$(printf "#pragma once\n#define SDS_BUILD_COMMIT \"%s\"\n#define SDS_BUILD_VERSION \"%s\"\n" "${SDS_BUILD_COMMIT:-}" "${SDS_BUILD_VERSION:-}")
      old_hdr=$(cat -- build/generated/sds_build_info.h 2>/dev/null || true)
      if [ "$new_hdr" != "$old_hdr" ]; then
        printf "%s\n" "$new_hdr" > build/generated/sds_build_info.h.tmp
        mv -f -- build/generated/sds_build_info.h.tmp build/generated/sds_build_info.h
      fi
    fi
    for s in cmake build package; do
      ./scripts/linux_build.sh --step="$s" --skip-cuda --sudo-off --num-processors="$SDS_CPUS" \
        --publisher-name="secure-desktop-stream fork" --publisher-website="https://localhost.invalid" \
        --publisher-issue-url="https://localhost.invalid" "$@"
    done
    echo SDS_BUILD_OK' _ "$@"
echo "started container $NAME"
