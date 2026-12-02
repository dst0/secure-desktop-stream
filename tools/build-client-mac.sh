#!/usr/bin/env bash
# Build a moonlight-qt worktree for macOS with Homebrew Qt 6, bundle Qt and the Homebrew
# libraries into the .app with macdeployqt, normalize/audit Mach-O load paths, and sign it.
#
# usage: tools/build-client-mac.sh <moonlight-qt-worktree> [--clean]
#
# Output: build/<worktree-name>/app/Moonlight.app (out of tree, release, no debug info), or
# $SDS_CLIENT_BUILD_DIR/app/Moonlight.app when that variable is set.
# Requires: Command Line Tools, Homebrew qtbase/qtdeclarative/qtsvg, sdl2, sdl2_ttf, ffmpeg,
# opus, openssl, pkg-config. Set MAKE_JOBS to change the parallelism (default 6).
# Set MAC_CODESIGN_IDENTITY to override signing identity (defaults to the first valid
# "* Local Signing" identity in the keychain if present, else ad-hoc "-").
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
# Serialize Mac client builds across agents/sessions: the disk is small and builds are heavy.
if [[ -z "${SDS_MAC_BUILD_LOCKED:-}" ]]; then
    mkdir -p "$ROOT/build"
    exec env SDS_MAC_BUILD_LOCKED=1 /usr/bin/lockf -k "$ROOT/build/.mac-build.lock" "$0" "$@"
fi
SRC=${1:?usage: $0 <moonlight-qt-worktree> [--clean]}
SRC=$(cd "$SRC" && pwd)
NAME=$(basename "$SRC")
# SDS_CLIENT_BUILD_DIR builds elsewhere, e.g. while the app in build/<worktree-name> is running
OUT=${SDS_CLIENT_BUILD_DIR:-$ROOT/build/$NAME}
[[ "$OUT" == /* ]] || { echo "error: SDS_CLIENT_BUILD_DIR must be an absolute path" >&2; exit 2; }
JOBS=${MAKE_JOBS:-6}
MIN_FREE_MB=2048

# Pinned SDL3 and sdl2-compat sources (see "SDL3 and sdl2-compat without their dynamic APIs"
# below). Versions match the Homebrew packages the app is compiled against; the SHA-256 values
# are the source checksums in those Homebrew packages' SBOMs (sbom.spdx.json).
SDL3_VERSION=3.4.16
SDL3_SHA256=7322236cd12090c3eb40b9728be4d49c76f66ad17d04369584d4ecad5cf77c68
SDL3_URL="https://github.com/libsdl-org/SDL/releases/download/release-$SDL3_VERSION/SDL3-$SDL3_VERSION.tar.gz"
SDL2COMPAT_VERSION=2.32.72
SDL2COMPAT_SHA256=a14d2f78dad8e83ef1039b6534ace4d14f11f5b11d023af989affd70ac1bb35e
SDL2COMPAT_URL="https://github.com/libsdl-org/sdl2-compat/releases/download/release-$SDL2COMPAT_VERSION/sdl2-compat-$SDL2COMPAT_VERSION.tar.gz"
DEPS="$ROOT/build/deps"
SDL3_TARBALL="$DEPS/SDL3-$SDL3_VERSION.tar.gz"
SDL3_PREFIX="$DEPS/sdl3-$SDL3_VERSION-nodynapi"
SDL3_BUILT="$SDL3_PREFIX/lib/libSDL3.0.dylib"
SDL3_RECIPE="$SDL3_SHA256 dynapi=0"
SDL2COMPAT_TARBALL="$DEPS/sdl2-compat-$SDL2COMPAT_VERSION.tar.gz"
SDL2COMPAT_PREFIX="$DEPS/sdl2-compat-$SDL2COMPAT_VERSION-nodynapi"
SDL2COMPAT_BUILT="$SDL2COMPAT_PREFIX/lib/libSDL2-2.0.0.dylib"
SDL2COMPAT_RECIPE="$SDL2COMPAT_SHA256 dynapi=0 sdl3=@loader_path-only headers=$SDL3_SHA256"

QMAKE=${QMAKE:-/opt/homebrew/bin/qmake6}
MACDEPLOYQT=${MACDEPLOYQT:-/opt/homebrew/bin/macdeployqt}

check_space() {
    local avail_mb
    avail_mb=$(( $(df -k "$HOME" | awk 'NR==2 {print $4}') / 1024 ))
    if (( avail_mb < MIN_FREE_MB )); then
        echo "error: only ${avail_mb} MB free on the data volume (need ${MIN_FREE_MB} MB); stopping before: $1" >&2
        exit 3
    fi
    echo "-- ${avail_mb} MB free before: $1"
}

[[ -f "$SRC/moonlight-qt.pro" ]] || { echo "error: $SRC is not a moonlight-qt checkout" >&2; exit 2; }
missing_dep_source() { # <tarball> <url> <sha256>
    echo "error: $1 is missing. Download $2 (SHA-256 $3)" >&2
    echo "       into build/deps/, or rerun with SDS_FETCH_DEPS=1 to fetch it" >&2
    echo "       (SDS_ALLOW_HOMEBREW_SDL3=1 builds a development bundle without this protection)." >&2
    exit 7
}
# Fail before the long build if a pinned SDL source is neither cached, fetchable nor waived
if [[ "${SDS_FETCH_DEPS:-0}" != "1" && "${SDS_ALLOW_HOMEBREW_SDL3:-0}" != "1" ]]; then
    [[ -f "$SDL3_TARBALL" ]] || missing_dep_source "$SDL3_TARBALL" "$SDL3_URL" "$SDL3_SHA256"
    [[ -f "$SDL2COMPAT_TARBALL" ]] || missing_dep_source "$SDL2COMPAT_TARBALL" "$SDL2COMPAT_URL" "$SDL2COMPAT_SHA256"
fi
"$ROOT/tools/ensure-mac-deps.sh" "$SRC"
[[ -f "$SRC/moonlight-common-c/moonlight-common-c/src/Limelight.h" ]] || {
    echo "error: moonlight-common-c submodule is not checked out in $SRC" >&2; exit 2; }

if [[ "${2:-}" == "--clean" ]]; then
    rm -rf "$OUT"
fi

OPENSSL_PKGCONFIG="/opt/homebrew/opt/openssl/lib/pkgconfig"
if [[ ! -d "$OPENSSL_PKGCONFIG" && -d "/usr/local/opt/openssl/lib/pkgconfig" ]]; then
    OPENSSL_PKGCONFIG="/usr/local/opt/openssl/lib/pkgconfig"
fi
export PKG_CONFIG_PATH="${OPENSSL_PKGCONFIG}${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"

check_space "qmake"
# app.pro copies Info.plist into its output directory while qmake runs, so it must exist
mkdir -p "$OUT/app"
cd "$OUT"

# globaldefs.pri forces debug info (CONFIG += force_debug_info); remove it after the
# project files are read, and empty the *_WITH_DEBUGINFO flags as a second guard.
"$QMAKE" -r "$SRC/moonlight-qt.pro" \
    CONFIG+=disable-prebuilts CONFIG+=disable-x11 CONFIG+=disable-wayland CONFIG+=release \
    "QMAKE_CFLAGS_RELEASE_WITH_DEBUGINFO=-O2" "QMAKE_CXXFLAGS_RELEASE_WITH_DEBUGINFO=-O2" \
    "QMAKE_LFLAGS_RELEASE_WITH_DEBUGINFO=" \
    -after "CONFIG-=force_debug_info"

# Refuse to build with debug info: it does not fit on this machine's disk. Only the release
# Makefiles matter (Makefile.Debug is generated by debug_and_release but never built).
GFLAG_RE='^(CFLAGS|CXXFLAGS|OBJECTIVE_CFLAGS)[[:space:]]*=.*[[:space:]]-g([[:space:]]|$)'
[[ -n "$(find . -name Makefile.Release -print -quit)" ]] || { echo "error: no Makefile.Release generated" >&2; exit 4; }
if grep -rqsE "$GFLAG_RE" --include='Makefile.Release' .; then
    echo "error: generated release Makefiles still contain -g:" >&2
    grep -rnsE "$GFLAG_RE" --include='Makefile.Release' . | head >&2
    exit 4
fi

check_space "make"
# A build from the launcher experiment (round 6) moved the real binary to Moonlight-bin and
# put a launcher at Contents/MacOS/Moonlight. Restore the real binary so make relinks it.
if [[ -f "$OUT/app/Moonlight.app/Contents/MacOS/Moonlight-bin" ]]; then
    mv -f "$OUT/app/Moonlight.app/Contents/MacOS/Moonlight-bin" "$OUT/app/Moonlight.app/Contents/MacOS/Moonlight"
fi
make -j"$JOBS" release

APP="$OUT/app/Moonlight.app"
[[ -d "$APP" ]] || { echo "error: $APP was not produced" >&2; exit 5; }

check_space "macdeployqt"
"$MACDEPLOYQT" "$APP" -qmldir="$SRC/app/gui" -always-overwrite

# SDL3 and sdl2-compat without their dynamic APIs.
#   - SDL3: sdl2-compat's constructor calls into SDL3 before main(); SDL3's dynamic API then reads
#     SDL3_DYNAMIC_API and dlopens the library it names. The bundle needs
#     disable-library-validation (no Team ID), so that library would load, and the app's
#     in-process environment scrub comes too late.
#   - sdl2-compat carries SDL2's dynamic API as well: the first SDL2 call reads SDL_DYNAMIC_API
#     and dlopens the library it names. The scrub runs before the app's first SDL2 call, but the
#     loader is removed too. sdl2-compat also searched for SDL3 in
#     ~/Library/Frameworks/SDL3.framework (HOME as fallback), /Library/Frameworks and the dyld
#     default paths whenever the SDL3 next to it failed to load; it now opens only
#     @loader_path/libSDL3.dylib (Contents/Frameworks) and fails otherwise.
# Both are built from the pinned upstream release tarballs (SHA-256 checked) with
# SDL_DYNAMIC_API set to 0; SDL only allows that by editing src/dynapi/SDL_dynapi.h, and
# neither project has a CMake option for it. Builds are cached under build/deps/.
#   - Put the tarballs into build/deps/, or set SDS_FETCH_DEPS=1 to download them.
#   - SDS_ALLOW_HOMEBREW_SDL3=1 bundles Homebrew's SDL3 and sdl2-compat instead (keeps both
#     loaders; for development only; the smoke test fails on such a bundle).

# fetch_pinned <url> <tarball> <sha256>: returns 1 when the tarball is missing and fetching is off
fetch_pinned() {
    local url=$1 tarball=$2 sha=$3
    mkdir -p "$DEPS"
    if [[ ! -f "$tarball" ]]; then
        [[ "${SDS_FETCH_DEPS:-0}" == "1" ]] || return 1
        curl -fL --proto '=https' --proto-redir '=https' --tlsv1.2 -o "$tarball.part" "$url" ||
            { rm -f "$tarball.part"; echo "error: download of $url failed" >&2; exit 7; }
        if ! echo "$sha  $tarball.part" | shasum -a 256 -c - >/dev/null; then
            rm -f "$tarball.part"
            echo "error: $url does not match the pinned SHA-256 $sha" >&2
            exit 7
        fi
        mv -f "$tarball.part" "$tarball"
    fi
    if ! echo "$sha  $tarball" | shasum -a 256 -c - >/dev/null; then
        echo "error: $tarball does not match the pinned SHA-256 $sha" >&2
        exit 7
    fi
}

# step <description> <command...>: run a dependency build step and stop the whole build if it
# fails. The build functions run inside an `if` condition, where `set -e` does not apply.
step() {
    local what=$1; shift
    "$@" || { echo "error: $what failed; stopping (nothing was cached)" >&2; exit 7; }
}

# no_dynapi <dylib>: refuse a library that still contains a dynamic-API environment lookup
no_dynapi() {
    if strings - "$1" | grep -qE 'SDL3?_DYNAMIC_API'; then
        echo "error: $1 still contains a dynamic-API lookup; refusing to cache it" >&2
        exit 7
    fi
}

# recipe_for <base> <function...>: cache key covering the pins, patch code and CMake options
recipe_for() {
    local base=$1; shift
    printf '%s cmake=%s code=%s\n' "$base" \
        "$(printf '%s ' "${DEP_CMAKE_ARGS[@]}" | shasum -a 256 | cut -c1-16)" \
        "$(declare -f "$@" | shasum -a 256 | cut -c1-16)"
}

# patch_exact <file> <old> <new>: replace text that must occur exactly once
patch_exact() {
    python3 -I -c '
import sys

path, old, new = sys.argv[1:4]
text = open(path).read()
if text.count(old) != 1:
    sys.exit(f"error: unexpected layout of {path}; refusing to patch")
open(path, "w").write(text.replace(old, new))
' "$@"
}

DEP_ARCHS=$(lipo -archs "$APP/Contents/MacOS/Moonlight" | tr ' ' ';')
DEP_MINOS=$(otool -l "$APP/Contents/MacOS/Moonlight" | awk '/LC_BUILD_VERSION/ {b=1} b && $1 == "minos" {print $2; exit}')
DEP_CMAKE_ARGS=(-DCMAKE_BUILD_TYPE=Release -DCMAKE_OSX_ARCHITECTURES="$DEP_ARCHS"
    -DCMAKE_OSX_DEPLOYMENT_TARGET="${DEP_MINOS:-14.0}")

build_sdl3_nodynapi() {
    fetch_pinned "$SDL3_URL" "$SDL3_TARBALL" "$SDL3_SHA256" || return 1
    local recipe
    recipe=$(recipe_for "$SDL3_RECIPE" build_sdl3_nodynapi patch_exact step)
    if [[ -f "$SDL3_BUILT" && "$(cat "$SDL3_PREFIX/.sds-recipe" 2>/dev/null)" == "$recipe" ]]; then
        return 0
    fi
    check_space "SDL3 build"
    local work="$DEPS/sdl3-$SDL3_VERSION-src"
    rm -rf "$work" "$SDL3_PREFIX"
    mkdir -p "$work"
    step "SDL3 extract" tar -xzf "$SDL3_TARBALL" -C "$work" --strip-components=1
    step "SDL3 patch" patch_exact "$work/src/dynapi/SDL_dynapi.h" "#define SDL_DYNAMIC_API 1" \
        "#define SDL_DYNAMIC_API 0 /* secure-desktop-stream: compiled out */"
    step "SDL3 configure" cmake -S "$work" -B "$work/build" "${DEP_CMAKE_ARGS[@]}" \
        -DSDL_SHARED=ON -DSDL_STATIC=OFF -DSDL_TEST_LIBRARY=OFF -DSDL_TESTS=OFF -DSDL_EXAMPLES=OFF \
        -DSDL_HIDAPI_LIBUSB=OFF -DSDL_X11=OFF -DCMAKE_INSTALL_PREFIX="$SDL3_PREFIX"
    step "SDL3 build" cmake --build "$work/build" -j"$JOBS"
    step "SDL3 install" cmake --install "$work/build"
    [[ -f "$SDL3_BUILT" ]] || { echo "error: the SDL3 build produced no $SDL3_BUILT" >&2; exit 7; }
    no_dynapi "$SDL3_BUILT"
    echo "$recipe" > "$SDL3_PREFIX/.sds-recipe"
    rm -rf "$work"
}

build_sdl2compat_nodynapi() {
    fetch_pinned "$SDL2COMPAT_URL" "$SDL2COMPAT_TARBALL" "$SDL2COMPAT_SHA256" || return 1
    local recipe
    recipe=$(recipe_for "$SDL2COMPAT_RECIPE" build_sdl2compat_nodynapi patch_exact step)
    if [[ -f "$SDL2COMPAT_BUILT" && "$(cat "$SDL2COMPAT_PREFIX/.sds-recipe" 2>/dev/null)" == "$recipe" ]]; then
        return 0
    fi
    check_space "sdl2-compat build"
    local work="$DEPS/sdl2-compat-$SDL2COMPAT_VERSION-src"
    rm -rf "$work" "$SDL2COMPAT_PREFIX"
    mkdir -p "$work"
    step "sdl2-compat extract" tar -xzf "$SDL2COMPAT_TARBALL" -C "$work" --strip-components=1
    step "sdl2-compat dynapi patch" patch_exact "$work/src/dynapi/SDL_dynapi.h" "#define SDL_DYNAMIC_API 1" \
        "#define SDL_DYNAMIC_API 0 /* secure-desktop-stream: compiled out */"
    # Replace the macOS SDL3 search (bundle, ~/Library/Frameworks, /Library/Frameworks, dyld
    # default paths) with the one SDL3 next to libSDL2 in Contents/Frameworks
    python3 -I - "$work/src/sdl2_compat.c" <<'PYEOF' || { echo "error: sdl2-compat loader patch failed; stopping" >&2; exit 7; }
import sys

path = sys.argv[1]
text = open(path).read()
start_marker = "    static bool LoadSDL3Library(void) {\n"
end_marker = "        return false; /* didn't find it anywhere reasonable. :( */\n    }\n"
if text.count(start_marker) != 1 or text.count(end_marker) != 1:
    sys.exit("error: unexpected sdl2_compat.c layout; refusing to patch")
start = text.index(start_marker)
end = text.index(end_marker, start) + len(end_marker)
replacement = (
    start_marker
    + "        /* secure-desktop-stream: only the SDL3 next to this library (Contents/Frameworks) */\n"
    + '        Loaded_SDL3 = dlopen("@loader_path/" SDL3_LIBNAME, RTLD_LOCAL|RTLD_NOW);\n'
    + "        return Loaded_SDL3 != NULL;\n"
    + "    }\n"
)
open(path, "w").write(text[:start] + replacement + text[end:])
PYEOF
    step "sdl2-compat configure" cmake -S "$work" -B "$work/build" "${DEP_CMAKE_ARGS[@]}" \
        -DSDL2COMPAT_TESTS=OFF -DSDL2COMPAT_STATIC=OFF -DSDL2COMPAT_X11=OFF \
        -DSDL2COMPAT_INSTALL=ON -DSDL2COMPAT_INSTALL_CPACK=OFF \
        -DSDL3_DIR="$SDL3_PREFIX/lib/cmake/SDL3" -DCMAKE_INSTALL_PREFIX="$SDL2COMPAT_PREFIX"
    step "sdl2-compat build" cmake --build "$work/build" -j"$JOBS"
    step "sdl2-compat install" cmake --install "$work/build"
    [[ -f "$SDL2COMPAT_BUILT" ]] || { echo "error: the sdl2-compat build produced no $SDL2COMPAT_BUILT" >&2; exit 7; }
    no_dynapi "$SDL2COMPAT_BUILT"
    echo "$recipe" > "$SDL2COMPAT_PREFIX/.sds-recipe"
    rm -rf "$work"
}

# The pins should follow the Homebrew packages the app is compiled against
for pin in "sdl3 $SDL3_VERSION" "sdl2-compat $SDL2COMPAT_VERSION"; do
    read -r pkg version <<<"$pin"
    have=$(cd "$(brew --prefix "$pkg" 2>/dev/null)" 2>/dev/null && basename "$(pwd -P)" || true)
    [[ -z "$have" || "$have" == "$version" ]] ||
        echo "warning: Homebrew has $pkg $have but the bundle pins $version; update the pins in $0" >&2
done

SDL_ARGS=()
SDL_FROM_SOURCE=0
if build_sdl3_nodynapi && build_sdl2compat_nodynapi; then
    SDL_FROM_SOURCE=1
    SDL_ARGS=(--sdl3 "$SDL3_BUILT" --sdl3-source-url "$SDL3_URL" --sdl3-source-sha256 "$SDL3_SHA256"
        --sdl2-compat "$SDL2COMPAT_BUILT" --sdl2-compat-source-url "$SDL2COMPAT_URL"
        --sdl2-compat-source-sha256 "$SDL2COMPAT_SHA256")
elif [[ "${SDS_ALLOW_HOMEBREW_SDL3:-0}" == "1" ]]; then
    echo "warning: bundling Homebrew's SDL3 and sdl2-compat with their dynamic APIs (SDL3_DYNAMIC_API is read before main())" >&2
elif [[ ! -f "$SDL3_TARBALL" ]]; then
    missing_dep_source "$SDL3_TARBALL" "$SDL3_URL" "$SDL3_SHA256"
else
    missing_dep_source "$SDL2COMPAT_TARBALL" "$SDL2COMPAT_URL" "$SDL2COMPAT_SHA256"
fi

# SDL2-compat opens SDL3 with dlopen(), so macdeployqt cannot discover that runtime through
# Mach-O load commands. Stage it (and replace macdeployqt's Homebrew sdl2-compat with the
# source-built one) before deployment stamping and signing.
python3 -I "$ROOT/tools/bundle-sdl-runtime.py" "$APP" ${SDL_ARGS[@]+"${SDL_ARGS[@]}"}
if [[ "$SDL_FROM_SOURCE" == "1" ]]; then
    SDL3_BUNDLED="$APP/Contents/Frameworks/libSDL3.dylib"
    SDL2_BUNDLED="$APP/Contents/Frameworks/libSDL2-2.0.0.dylib"
    if strings -a "$SDL3_BUNDLED" | grep -x 'SDL3_DYNAMIC_API' >/dev/null; then
        echo "error: the bundled SDL3 still reads SDL3_DYNAMIC_API" >&2
        exit 7
    fi
    if strings -a "$SDL2_BUNDLED" | grep -x 'SDL_DYNAMIC_API' >/dev/null; then
        echo "error: the bundled sdl2-compat still reads SDL_DYNAMIC_API" >&2
        exit 7
    fi
    # sdl2-compat names exactly one SDL3: the one next to it
    SDL3_REFS=$(strings -a "$SDL2_BUNDLED" | grep -E 'libSDL3|SDL3\.framework' | sort -u || true)
    if [[ "$SDL3_REFS" != "@loader_path/libSDL3.dylib" ]]; then
        echo "error: the bundled sdl2-compat may load SDL3 from elsewhere:" >&2
        printf '  %s\n' "$SDL3_REFS" >&2
        exit 7
    fi
    otool -D "$SDL3_BUNDLED" | tail -n +2 | grep -qx '@rpath/libSDL3.dylib' ||
        { echo "error: unexpected install name of $SDL3_BUNDLED" >&2; exit 7; }
fi

# macdeployqt can deploy a QML module's plugin (symlinked from PlugIns/quick) without its
# qmldir (seen for QtQuick.Templates, whose qmldir "prefer"s qrc). Without a local qmldir Qt
# cannot resolve the plugin inside the bundle; before qt.conf it silently fell back to the Qt
# install outside the bundle. Copy the missing qmldir files from the Qt install so every QML
# plugin resolves inside the bundle, and fail if one cannot be found.
QT_QML_SRC=$("$QMAKE" -query QT_INSTALL_QML)
QML_DST="$APP/Contents/Resources/qml"
while IFS= read -r -d '' plugin; do
    module_dir=$(dirname "$plugin")
    [[ -f "$module_dir/qmldir" ]] && continue
    rel=${module_dir#"$QML_DST"/}
    if [[ ! -f "$QT_QML_SRC/$rel/qmldir" ]]; then
        echo "error: no qmldir for bundled QML plugin $rel" >&2
        exit 5
    fi
    cp "$QT_QML_SRC/$rel/qmldir" "$module_dir/qmldir"
    [[ -f "$module_dir/plugins.qmltypes" || ! -f "$QT_QML_SRC/$rel/plugins.qmltypes" ]] ||
        cp "$QT_QML_SRC/$rel/plugins.qmltypes" "$module_dir/plugins.qmltypes"
    echo "-- added missing qmldir for QML module $rel"
done < <(find "$QML_DST" -name 'lib*.dylib' -print0)

# Keep Qt's prefix inside the bundle. Without qt.conf Qt derives its prefix from the folder two
# levels above the .app and adds <prefix>/share/qt/plugins (user-writable next to a build
# folder or in ~/Downloads) to the plugin path; the bundle is signed with
# disable-library-validation, so any dylib found there would load. Relative paths resolve
# against Contents/.
QT_CONF="$APP/Contents/Resources/qt.conf"
cat > "$QT_CONF" <<'QTCONF'
[Paths]
Prefix = .
Libraries = Frameworks
LibraryExecutables = MacOS
Binaries = MacOS
Plugins = PlugIns
Imports = Resources/qml
Qml2Imports = Resources/qml
QmlImports = Resources/qml
ArchData = .
Data = Resources
Translations = Resources/translations
QTCONF
grep -qx 'Plugins = PlugIns' "$QT_CONF" && grep -qx 'QmlImports = Resources/qml' "$QT_CONF" || {
    echo "error: $QT_CONF was not written correctly" >&2; exit 5; }

STAMP_ARGS=()
if [[ "${SDS_REQUIRE_CLEAN_SOURCE:-0}" == "1" ]]; then
    STAMP_ARGS+=(--require-clean)
fi
python3 -I "$ROOT/tools/stamp-client-bundle.py" "$SRC" "$APP" ${STAMP_ARGS[@]+"${STAMP_ARGS[@]}"}

# Normalize external LC_ID_DYLIBs, strip external/bundle-escaping LC_RPATHs, and enforce a
# strict pre-signing Mach-O audit across all architectures.
python3 -I - "$APP" <<'PYEOF'
import os
import subprocess
import sys
from pathlib import Path

app = Path(sys.argv[1]).resolve(strict=True)
thin_magics = {b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xce"}
fat_magics = {
    b"\xca\xfe\xba\xbe": "big",
    b"\xbe\xba\xfe\xca": "little",
    b"\xca\xfe\xba\xbf": "big",
    b"\xbf\xba\xfe\xca": "little",
}


def is_macho(path: Path) -> bool:
    if path.is_symlink() or not path.is_file():
        return False
    with path.open("rb") as f:
        hdr = f.read(8)
    if len(hdr) < 4:
        return False
    magic = hdr[:4]
    if magic in thin_magics:
        return True
    endian = fat_magics.get(magic)
    if endian and len(hdr) == 8:
        nfat = int.from_bytes(hdr[4:8], endian)
        return 0 < nfat < 20
    return False


def parse_macho(path: Path):
    out = subprocess.check_output(["otool", "-l", "-arch", "all", str(path)], text=True)
    lines = out.splitlines()
    ids, loads, rpaths = [], [], []
    cmds = {
        "cmd LC_ID_DYLIB",
        "cmd LC_LOAD_DYLIB",
        "cmd LC_LOAD_WEAK_DYLIB",
        "cmd LC_REEXPORT_DYLIB",
        "cmd LC_RPATH",
    }
    i = 0
    while i < len(lines):
        s = lines[i].strip()
        if s in cmds:
            cmd = s.split()[1]
            val = None
            for j in range(i + 1, min(i + 12, len(lines))):
                lj = lines[j].strip()
                if lj.startswith(("cmd ", "Load command ", "Mach header")):
                    break
                if lj.startswith(("name ", "path ")):
                    val = lj[5:].rsplit(" (offset ", 1)[0]
                    break
            if val is not None:
                if cmd == "LC_ID_DYLIB":
                    ids.append(val)
                elif cmd == "LC_RPATH":
                    rpaths.append(val)
                else:
                    loads.append((cmd, val))
        i += 1
    return ids, loads, rpaths


def resolve_at_path(image: Path, val: str) -> Path | None:
    if val == "@loader_path" or val.startswith("@loader_path/"):
        base = image.parent
        rel = val[len("@loader_path"):].lstrip("/")
    elif val == "@executable_path" or val.startswith("@executable_path/"):
        base = app / "Contents/MacOS"
        rel = val[len("@executable_path"):].lstrip("/")
    else:
        return None
    return Path(os.path.normpath(base / rel))


def is_in_bundle(target: Path | None) -> bool:
    return target is not None and (target == app or target.is_relative_to(app))


def ensure_writable(path: Path) -> None:
    if not os.access(path, os.W_OK):
        os.chmod(path, path.stat().st_mode | 0o200)


machos = [p for p in sorted(app.rglob("*")) if is_macho(p)]
if not machos:
    print("error: no Mach-O binaries found in bundle", file=sys.stderr)
    sys.exit(6)

for image in machos:
    ids, _, rpaths = parse_macho(image)
    for id_val in dict.fromkeys(ids):
        if not id_val.startswith("@"):
            ensure_writable(image)
            rel = image.relative_to(app)
            if rel.parts[:2] == ("Contents", "Frameworks"):
                new_id = "@executable_path/../Frameworks/" + "/".join(rel.parts[2:])
            else:
                new_id = "@loader_path/" + image.name
            subprocess.run(["install_name_tool", "-id", new_id, str(image)], check=True)
            break

    for rp in dict.fromkeys(rpaths):
        if not (rp.startswith(("@executable_path/", "@loader_path/")) and is_in_bundle(resolve_at_path(image, rp))):
            ensure_writable(image)
            while True:
                _, _, current_rpaths = parse_macho(image)
                if rp not in current_rpaths:
                    break
                subprocess.run(["install_name_tool", "-delete_rpath", rp, str(image)], check=True)

allowed_load_prefixes = ("@executable_path/", "@loader_path/", "@rpath/", "/System/Library/", "/usr/lib/")
allowed_id_prefixes = ("@executable_path/", "@loader_path/", "@rpath/")
main_exec = app / "Contents/MacOS/Moonlight"
_, _, main_rpaths = parse_macho(main_exec) if main_exec.is_file() else ([], [], [])
main_resolved_rpaths = [p for rp in main_rpaths if (p := resolve_at_path(main_exec, rp)) and is_in_bundle(p)]

failures = []
for image in machos:
    rel = image.relative_to(app)
    ids, loads, rpaths = parse_macho(image)
    resolved_rpaths = [p for rp in rpaths if (p := resolve_at_path(image, rp)) and is_in_bundle(p)]
    search_rpaths = list(dict.fromkeys(resolved_rpaths + main_resolved_rpaths + [app / "Contents/Frameworks"]))

    for id_val in ids:
        if not id_val.startswith(allowed_id_prefixes):
            failures.append(f"{rel}: LC_ID_DYLIB outside bundle namespace -> {id_val}")

    for rp in rpaths:
        if not rp.startswith(("@executable_path/", "@loader_path/")):
            failures.append(f"{rel}: LC_RPATH points outside bundle -> {rp}")
        elif not is_in_bundle(resolve_at_path(image, rp)):
            failures.append(f"{rel}: LC_RPATH escapes bundle -> {rp}")

    for cmd, val in loads:
        if not val.startswith(allowed_load_prefixes):
            failures.append(f"{rel}: {cmd} points outside allowed prefixes -> {val}")
        elif val.startswith(("@executable_path/", "@loader_path/")):
            target = resolve_at_path(image, val)
            if not is_in_bundle(target):
                failures.append(f"{rel}: {cmd} escapes bundle -> {val}")
            elif cmd != "LC_LOAD_WEAK_DYLIB" and not target.exists():
                failures.append(f"{rel}: {cmd} missing target inside bundle -> {val}")
        elif val.startswith("@rpath/") and cmd != "LC_LOAD_WEAK_DYLIB":
            sub = val[len("@rpath/"):]
            if not any((rp_dir / sub).exists() for rp_dir in search_rpaths):
                failures.append(f"{rel}: {cmd} unresolved inside bundle -> {val}")

if failures:
    print("error: pre-signing Mach-O audit failed:", file=sys.stderr)
    for item in failures:
        print("  " + item, file=sys.stderr)
    sys.exit(6)
PYEOF

ENTITLEMENTS=""
for candidate in "$SRC/app/Moonlight.entitlements" "$SRC/app/deploy/mac/Moonlight.entitlements"; do
    if [[ -f "$candidate" ]]; then
        ENTITLEMENTS="$candidate"
        break
    fi
done
[[ -n "$ENTITLEMENTS" ]] || { echo "error: Moonlight.entitlements not found under $SRC/app" >&2; exit 5; }

if [[ -n "${MAC_CODESIGN_IDENTITY:-}" ]]; then
    SIGN_IDENTITY="$MAC_CODESIGN_IDENTITY"
else
    LOCAL_MATCHES=$(security find-identity -v -p codesigning 2>/dev/null | grep -E '"[^"]+ Local Signing"' || true)
    LOCAL_COUNT=$(printf '%s\n' "$LOCAL_MATCHES" | sed '/^$/d' | wc -l | tr -d ' ')
    if [[ "$LOCAL_COUNT" -ge 1 ]]; then
        SIGN_IDENTITY=$(printf '%s\n' "$LOCAL_MATCHES" | awk '{print $2; exit}')
    else
        SIGN_IDENTITY="-"
    fi
fi
echo "-- signing with identity: $SIGN_IDENTITY"

# Inside-out Hardened Runtime signing: deepest nested Mach-Os and bundles first, then $APP.
while IFS= read -r -d '' item; do
    codesign --force --options runtime -s "$SIGN_IDENTITY" "$item"
done < <(python3 -I - "$APP" <<'PYEOF'
import sys
from pathlib import Path

app = Path(sys.argv[1]).resolve(strict=True)
contents = app / "Contents"
bundle_suffixes = {".framework", ".app", ".xpc", ".plugin", ".bundle"}
thin_magics = {b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xce"}
fat_magics = {
    b"\xca\xfe\xba\xbe": "big",
    b"\xbe\xba\xfe\xca": "little",
    b"\xca\xfe\xba\xbf": "big",
    b"\xbf\xba\xfe\xca": "little",
}


def is_macho(path: Path) -> bool:
    if path.is_symlink() or not path.is_file():
        return False
    with path.open("rb") as f:
        hdr = f.read(8)
    if len(hdr) < 4:
        return False
    magic = hdr[:4]
    if magic in thin_magics:
        return True
    endian = fat_magics.get(magic)
    if endian and len(hdr) == 8:
        nfat = int.from_bytes(hdr[4:8], endian)
        return 0 < nfat < 20
    return False


def is_bundle_primary_binary(path: Path) -> bool:
    if path == contents / "MacOS/Moonlight":
        return True
    # <Name>.framework/Versions/<V>/<Name>
    if (
        len(path.parts) >= 4
        and path.parent.parent.name == "Versions"
        and path.parent.parent.parent.name == f"{path.name}.framework"
    ):
        return True
    # <Helper>.(app|xpc|plugin|bundle)/Contents/MacOS/<Name>
    if (
        len(path.parts) >= 4
        and path.parent.name == "MacOS"
        and path.parent.parent.name == "Contents"
        and path.parent.parent.parent.suffix in (bundle_suffixes - {".framework"})
    ):
        return True
    return False


targets = []
for path in contents.rglob("*"):
    if path.is_symlink():
        continue
    if path.is_dir() and path.suffix in bundle_suffixes:
        targets.append(path)
    elif is_macho(path) and not is_bundle_primary_binary(path):
        targets.append(path)

targets.sort(key=lambda p: (-len(p.parts), 0 if p.is_file() else 1, str(p)))
for target in targets:
    sys.stdout.buffer.write(str(target).encode("utf-8") + b"\0")
PYEOF
)

codesign --force --options runtime --entitlements "$ENTITLEMENTS" -s "$SIGN_IDENTITY" "$APP"
SIGN_INFO=$(codesign -dv "$APP" 2>&1)
if grep -Fq "TeamIdentifier=not set" <<<"$SIGN_INFO"; then
    # Local self-signed certs and ad-hoc ("-") carry no Apple Team ID,
    # so Hardened Runtime Library Validation blocks loading bundled dylibs unless disabled.
    TMP_ENTITLEMENTS=$(mktemp "$OUT/.entitlements.XXXXXX")
    trap 'rm -f "$TMP_ENTITLEMENTS"' EXIT
    python3 -I - "$ENTITLEMENTS" "$TMP_ENTITLEMENTS" <<'PYEOF'
import plistlib
import sys

with open(sys.argv[1], "rb") as f:
    plist = plistlib.load(f)
plist["com.apple.security.cs.disable-library-validation"] = True
with open(sys.argv[2], "wb") as f:
    plistlib.dump(plist, f)
PYEOF
    codesign --force --options runtime --entitlements "$TMP_ENTITLEMENTS" -s "$SIGN_IDENTITY" "$APP"
    rm -f "$TMP_ENTITLEMENTS"
    trap - EXIT
fi

codesign --verify --deep --strict "$APP"
# Informational only: a local identity gives "identifier ... and certificate leaf = ...", an
# ad-hoc signature ("-") a cdhash; both are valid here.
codesign -d -r- "$APP" 2>&1 | grep -E 'designated' | sed 's/^/-- /' || true
shasum -a 256 "$APP/Contents/MacOS/Moonlight" > "$OUT/Moonlight-executable.sha256"

du -sh "$APP"
df -h "$HOME" | tail -1
echo "Built $APP"
