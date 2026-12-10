#!/usr/bin/env bash
# Verify and (when SDS_AUTO_INSTALL_DEPS=1) automatically install macOS build/test
# dependencies, optional Rust toolchain, and initialize moonlight-qt submodules.
#
# Usage: tools/ensure-mac-deps.sh [--with-rust] [moonlight-qt-worktree]
set -euo pipefail

WITH_RUST=0
SRC=""
for arg in "$@"; do
    case "$arg" in
        --with-rust) WITH_RUST=1 ;;
        -h|--help)
            echo "Usage: $0 [--with-rust] [moonlight-qt-worktree]"
            exit 0
            ;;
        -*)
            echo "error: unknown flag: $arg" >&2
            exit 2
            ;;
        *)
            if [[ -n "$SRC" ]]; then
                echo "error: unexpected extra positional argument: $arg" >&2
                exit 2
            fi
            SRC="$arg"
            ;;
    esac
done
AUTO=${SDS_AUTO_INSTALL_DEPS:-1}

if ! xcode-select -p >/dev/null 2>&1; then
    echo "error: Apple Command Line Tools are not installed; run: xcode-select --install" >&2
    exit 2
fi

if [[ -x /opt/homebrew/bin/brew ]]; then
    BREW=/opt/homebrew/bin/brew
elif [[ -x /usr/local/bin/brew ]]; then
    BREW=/usr/local/bin/brew
else
    BREW=$(command -v brew || true)
fi
if [[ -z "$BREW" ]]; then
    echo "error: Homebrew is required on macOS (install from Homebrew before building)" >&2
    exit 2
fi
BREW_DIR=$(dirname -- "$BREW")
if [[ "$PATH" != "$BREW_DIR" && "$PATH" != "$BREW_DIR:"* ]]; then
    export PATH="$BREW_DIR:$PATH"
fi
BREW_PREFIX=$("$BREW" --prefix)

FORMULAS=(
    cmake
    qtbase
    qtdeclarative
    qtsvg
    sdl2
    sdl2_ttf
    sdl3
    ffmpeg
    opus
    openssl
    pkg-config
)

MISSING=()
for pkg in "${FORMULAS[@]}"; do
    if [[ ! -e "$BREW_PREFIX/opt/$pkg" ]] && ! "$BREW" list --formula -- "$pkg" >/dev/null 2>&1; then
        MISSING+=("$pkg")
    fi
done

NEED_PYTHON3=0
if ! command -v python3 >/dev/null 2>&1; then
    NEED_PYTHON3=1
elif ! python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' >/dev/null 2>&1; then
    NEED_PYTHON3=1
fi
if [[ "$NEED_PYTHON3" == "1" ]]; then
    if [[ ! -e "$BREW_PREFIX/opt/python3" ]] && ! "$BREW" list --formula -- python3 >/dev/null 2>&1; then
        MISSING+=(python3)
    fi
fi

if (( ${#MISSING[@]} > 0 )); then
    if [[ "$AUTO" == "1" ]]; then
        echo "-- installing missing macOS Homebrew dependencies: ${MISSING[*]}"
        "$BREW" install -- "${MISSING[@]}"
    else
        echo "error: missing macOS Homebrew dependencies: ${MISSING[*]}" >&2
        exit 2
    fi
fi

if [[ "$WITH_RUST" == "1" ]]; then
    for rdir in "$BREW_PREFIX/opt/rustup/bin" "$HOME/.cargo/bin"; do
        if [[ -d "$rdir" && ":$PATH:" != *":$rdir:"* ]]; then
            export PATH="$PATH:$rdir"
        fi
    done
    if ! (cargo --version >/dev/null 2>&1 && rustc --version >/dev/null 2>&1); then
        if [[ "$AUTO" == "1" ]]; then
            if ! command -v rustup-init >/dev/null 2>&1 && ! command -v rustup >/dev/null 2>&1; then
                echo "-- installing rustup via Homebrew"
                "$BREW" install -- rustup
            fi
            if [[ -d "$BREW_PREFIX/opt/rustup/bin" && ":$PATH:" != *":$BREW_PREFIX/opt/rustup/bin:"* ]]; then
                export PATH="$PATH:$BREW_PREFIX/opt/rustup/bin"
            fi
            if command -v rustup-init >/dev/null 2>&1 && ! (cargo --version >/dev/null 2>&1 && rustc --version >/dev/null 2>&1); then
                echo "-- initializing Rust stable toolchain via rustup-init"
                rustup-init -y --no-modify-path --profile minimal --default-toolchain stable
            elif command -v rustup >/dev/null 2>&1; then
                echo "-- installing Rust stable toolchain via rustup"
                rustup toolchain install stable --profile minimal
                rustup default stable
            fi
            cargo --version >/dev/null 2>&1 && rustc --version >/dev/null 2>&1 || {
                echo "error: failed to configure working cargo/rustc toolchain on macOS" >&2
                exit 2
            }
        else
            echo "error: Rust toolchain (cargo/rustc) is missing and SDS_AUTO_INSTALL_DEPS=0" >&2
            exit 2
        fi
    fi
fi

if [[ -n "$SRC" ]]; then
    [[ -d "$SRC" ]] || { echo "error: $SRC does not exist" >&2; exit 2; }
    SUBMODULES=(
        "moonlight-common-c/moonlight-common-c:moonlight-common-c/moonlight-common-c/src/Limelight.h"
        "moonlight-common-c/moonlight-common-c:moonlight-common-c/moonlight-common-c/enet/LICENSE"
        "moonlight-common-c/moonlight-common-c:moonlight-common-c/moonlight-common-c/nanors/rs.h"
        "qmdnsengine/qmdnsengine:qmdnsengine/qmdnsengine/CMakeLists.txt"
        "app/SDL_GameControllerDB:app/SDL_GameControllerDB/gamecontrollerdb.txt"
    )
    for entry in "${SUBMODULES[@]}"; do
        sub_path=${entry%%:*}
        sentinel=${entry#*:}
        if [[ ! -f "$SRC/$sentinel" ]]; then
            if [[ "$AUTO" == "1" ]]; then
                echo "-- initializing $sub_path submodule in $SRC"
                git -C "$SRC" submodule sync --recursive -- "$sub_path"
                git -C "$SRC" -c protocol.file.allow=always submodule update --init --recursive -- "$sub_path"
            else
                echo "error: submodule $sub_path is not checked out in $SRC and SDS_AUTO_INSTALL_DEPS=0" >&2
                exit 2
            fi
        fi
    done
fi
