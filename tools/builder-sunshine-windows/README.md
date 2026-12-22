# builder-sunshine-windows

Cross-compiles the Sunshine fork for **Windows x64 (UCRT)** on a Linux build host,
without needing a Windows machine. Output: `sunshine.exe` and tools, the portable ZIP (`cpack -G ZIP`) and
the NSIS installer (`cpack -G NSIS`), and optionally native test bundles (`test_sunshine.exe`).

Verify the built runtime on Windows before treating any package as an installation candidate.

## Approach

The upstream Windows CI (`.github/workflows/ci-windows.yml`) builds natively in MSYS2 UCRT64 with
MinGW GCC and MSYS2's packages (boost, curl-winssl, openssl, opus, miniupnpc, libvpl, MinHook,
qt6-static, ...). Mixing MSYS2's C++ libraries with a different compiler is an ABI risk (Ubuntu's
`g++-mingw-w64` is GCC 13, MSYS2 is GCC 16.2), so the image reproduces the MSYS2 toolchain on Linux:

| Piece | Source |
| --- | --- |
| Headers, CRT import libs, winpthreads, **libgcc / libstdc++ / crtbegin**, C++ headers, all libraries | MSYS2 UCRT64 binary packages (`packages.lock`), extracted to `/ucrt64` |
| Cross **binutils 2.47** + **GCC 16.2.0** (compiler proper only: `all-gcc`, lto-plugin) | GNU release tarballs (sha256 pinned, GPG-checked once), MSYS2's codegen/path patches (`patches/`), MSYS2's configure options |
| FFmpeg (static, incl. x264/x265/SVT-AV1) | `LizardByte/build-deps` release `v2026.1017.131201`, `Windows-AMD64-ffmpeg.tar.gz` (sha256 pinned) |
| Qt `moc` for the tray's AUTOMOC | Ubuntu `qt6-base-dev-tools` 6.10.2 (moc output revision 69 = Qt 6.12's) via `qt-host-moc.cmake` |
| Node.js for the web UI | nodejs.org v26.13.1 LTS (sha256 pinned) |
| Installer | Ubuntu `nsis` 3.10 (`makensis`) through CPack's NSIS generator |

The cross GCC is configured exactly like MSYS2's (`--prefix=/ucrt64 --with-sysroot=/ucrt64
--with-native-system-header-dir=/include`, posix threads, SEH, `--with-arch=nocona`, ...) and the
MSYS2 tree lives at `/ucrt64` in the container, so `.pc` files and CMake package configs from MSYS2
work unmodified and the driver links MSYS2's own `libgcc.a`/`libstdc++.a`.

Trust chain: `lock-packages.sh` verifies `ucrt64.db` with the MSYS2 keyring (signing key must be a
master key or certified by >= 2 master keys and not revoked) and records each package's SHA-256 from
that database; `fetch-msys2.sh` checks every download against the lock. GCC/binutils tarball
checksums equal the ones in MSYS2's PKGBUILDs; vendored patches are listed in `patches/SHA256SUMS`
and match the PKGBUILD checksums.

The keyring download is pinned to reviewed commit
`5d249077a0cfeec9dbf51515e5e01da413d28859` and per-file SHA-256 values. Master
certifications are counted by distinct signing-key ID. The Ubuntu base is pinned
by digest; apt dependencies still come from Ubuntu repositories at image build
time, so retain the completed image ID with every candidate.

WiX/MSI packaging (what CI publishes as the installer) needs the WiX .NET tool, which runs only on
Windows; it is skipped (CMake prints "Dotnet executable not found"). NSIS is what this builder makes.

## Files

| File | Purpose |
| --- | --- |
| `Dockerfile` | image `sds-sunshine-windows-cross:<date>` (stages: sysroot, toolchain, final) |
| `build-image.sh` | Builds the Docker image on the Linux build host with the classic builder (CPU/memory caps apply to every step), under the shared build lock |
| `build-toolchain.sh` | cross binutils + GCC build (runs inside the Dockerfile toolchain stage) |
| `packages.in` / `packages.lock` | MSYS2 package roots / pinned closure (filename + sha256) |
| `lock-packages.sh`, `msys2-resolve.py` | regenerate `packages.lock` from the signature-verified repo db |
| `fetch-msys2.sh` | download + verify + extract the locked packages |
| `extract-msys2.py` | reject unsafe archive paths/types/links and extract only validated `ucrt64` payload; accept metadata-only packages |
| `test_extract_msys2.py` | real zstd package extraction/confinement regressions |
| `prepare-ffmpeg.py` | verify pinned Windows FFmpeg archive SHA-256 and validate every extracted file/header/library against the archive |
| `test_prepare_ffmpeg.py` | FFmpeg archive/cache tamper, extra-file, symlink, and hash mismatch regressions |
| `export-native-tests.py` | manifest-admitted portable Windows test bundle and payload hashes |
| `test_export_native_tests.py` | archive completeness, confinement, provenance, PowerShell syntax and extraction regressions |
| `collect-native-fixtures.py` | SHA-pinned Windows COPYONLY/locale completeness and sealed-source fixture admission |
| `test_collect_native_fixtures.py` | missing fixture, source drift, confinement, immutable output and CLI regressions |
| `verify-qt-static.sh` | actual static Qt Widgets/Svg PE link and import smoke before image acceptance |
| `toolchain-mingw-ucrt64.cmake` | CMake toolchain file (`CMAKE_SYSTEM_PROCESSOR=AMD64` like native Windows) |
| `qt-host-moc.cmake` | injected with `CMAKE_PROJECT_INCLUDE`; points AUTOMOC targets at the Linux moc |
| `build-sunshine-windows.sh` | in-container configure/build/package/check |
| `check-windows-deps.sh` | `objdump -p` DLL import check (cross equivalent of CI's "Check Windows linkage") |
| `case-aliases.py` | generates lowercase/mixed-case Win32 header aliases for case-sensitive Linux cross-compilation |
| `remote-build-windows.sh` | Remote wrapper: sync worktree to `SDS_BUILD_HOST`, build under `flock`, keep artifacts on the host (or copy with `--fetch`) |

## Usage

```bash
# 1. Build the cross-compiler image once (~1 h on 2 CPUs, mostly GCC)
rsync -a tools/builder-sunshine-windows/ user@linux-builder:build/sds/win-cross/builder/
ssh user@linux-builder 'cd ~/build/sds/win-cross/builder && ./build-image.sh'

# 2. Remote cross-build a checkout (artifacts stay on user@linux-builder:~/build/sds/out/windows/<checkout>/)
SDS_BUILD_HOST=user@linux-builder tools/builder-sunshine-windows/remote-build-windows.sh ./sunshine --package
SDS_BUILD_HOST=user@linux-builder tools/builder-sunshine-windows/remote-build-windows.sh ./sunshine --package --tests
# add --fetch to copy the ZIP/installer to out/windows/ locally (check `df -h` first)
```

Inside the image directly:

```bash
docker run --rm --cpus=2 --memory=5g --user "$(id -u):$(id -g)" -e HOME=/tmp \
  -v "$PWD":/src sds-sunshine-windows-cross:20261121 \
  /opt/sds/build-sunshine-windows.sh --package --out=/src/cmake-build-windows-cross/out
```

Defaults differ from CI in two places: `CMAKE_BUILD_TYPE=Release` (CI: `RelWithDebInfo`; the
packaged binaries are stripped either way, `--build-type=RelWithDebInfo` restores CI's) and
`BUILD_WERROR=OFF`.

## Tests

Run extractor checks without network or privileged writes:

```bash
python3 tools/builder-sunshine-windows/test_extract_msys2.py
python3 tools/builder-sunshine-windows/test_prepare_ffmpeg.py
python3 tools/builder-sunshine-windows/test_export_native_tests.py
python3 tools/builder-sunshine-windows/test_collect_native_fixtures.py
```

For a native test bundle, invoke the reviewed tooling snapshot's
`build-sunshine-windows.sh` with
`--native-test-bundle=/inputs/windows-fixtures.sha256 --out=/out`. Pass the exact
`SDS_SOURCE_DIGEST` and immutable `SDS_IMAGE_ID` as environment values. The tool
configures test fixtures as `../source` and runtime assets as `.`; the launcher
always runs from the bundle's `tests` directory. If the compiler image predates
these packaging scripts, mount a separately hashed tooling snapshot read-only
and invoke its entrypoint; record both that tooling digest and the image ID.

The input is an admitted standard sha256sum list with paths beginning `source/`
or `tests/`. Source entries resolve under the reviewed source snapshot; tests
entries resolve under the generated test directory. All generated runtime
fixtures (including every locale and tray asset) must be listed. Missing,
changed, duplicate, escaping or symlinked fixtures fail before publication. Only
compiler internals (`CMakeFiles`, `googletest`, generated CMake metadata) are
excluded; they remain in the retained build tree for coverage processing.
The exporter checks all present runtime files against that list. The collector
below is additionally required for the independent expected-set check; a raw
caller-supplied manifest alone cannot prove that a generated file was not removed.

After compilation, derive that scoped allowlist from the sealed snapshot's
canonical standard sha256sum inventory, rather than hashing arbitrary output
files into a new trust root:

```bash
python3 /reviewed-tools/collect-native-fixtures.py \
  --source-root=/src --test-root=/src/cmake-build-windows-cross/tests \
  --source-inventory=/inputs/source-files.sha256 \
  --output=/out/windows-fixtures.sha256
python3 /reviewed-tools/export-native-tests.py \
  --source-root=/src --test-root=/src/cmake-build-windows-cross/tests \
  --fixture-manifest=/out/windows-fixtures.sha256 \
  --dll=/ucrt64/bin/zlib1.dll \
  --dependency-checker=/reviewed-tools/check-windows-deps.sh \
  --source-digest="$SDS_SOURCE_DIGEST" --image-id="$SDS_IMAGE_ID" \
  --output=/out/Sunshine-Windows-AMD64-tests.zip
```

The collector checks all generated runtime fixtures against their exact
reviewed source bytes. Four in-tree tray icon COPYONLY renames have explicit
origin mappings, while `logo-libvirtualhid.svg` is pinned to the reviewed
`LIBVIRTUALHID_COMMIT` in `package-lock.cmake` and its SHA-256 (after the CPM
migration). The reviewed `tests/CMakeLists.txt` SHA pins the independent
28-path Windows COPYONLY contract and optional COPR fixture; every locale and
DirectX shader in the sealed source inventory must be present. Generator drift
requires explicit review of that contract. It rejects unknown generated files,
and preserves the executable bytes already built. The exact compiler archive
`libsunshine_tray_test_helpers.a` is excluded with compiler metadata.
The supplied source digest is caller metadata, not proof by itself. The candidate
runner must independently verify the sealed source inventory before and after
building, bind it to the committed trees, and retain that proof with the bundle.

The exporter adds the AMD64 test executable, reviewed `zlib1.dll`, a checksum
manifest and `run-tests.ps1`. It runs the existing MSYS2 dependency check before
publishing the ZIP, then verifies the complete ZIP. Unknown Windows imports still
require a native loader check. The ZIP uses Deflate because Windows'
`Expand-Archive` supports it without installing an archive tool; closed logs use
Brotli Q6 after collection. Each launcher invocation keeps a separate receipt,
stdout/stderr and coverage-data directory, with an exclusive per-bundle kernel
file handle to prevent concurrent tests. No installer or service is run.
The default launcher requires nonzero completed GoogleTest cases, all selected
cases completed, and twelve explicitly named security/large-payload cases.
It clears and records inherited GoogleTest sharding and skip controls, then
restores the caller's process environment. A zero native exit with missing,
empty, failed or all-skipped XML is a failed launcher result. Custom filters
are explicitly recorded as a narrower scope.

`--tests` builds `cmake-build-windows-cross/tests/test_sunshine.exe`. It cannot run on Linux (it
needs D3D11/DXGI, WASAPI, the tray, a Windows desktop). Copy the whole `tests` directory of the build
tree to a Windows machine (it is a static exe; `zlib1.dll` from the package must sit next to it)
and run `test_sunshine.exe --gtest_color=yes`, as CI's "Run tests" step does.
That raw executable copy is insufficient for the full suite when it retains
Linux build paths. Prefer the manifest-admitted portable bundle described above.

For isolated Windows acceptance, pass `--portable-package --out=/out` with
an empty output directory. The portable route builds the ZIP, inspects its
DLL imports and records its hash. It does not need NSIS, a service registration
or a system installer. `--package` additionally builds the NSIS installer.
Sunshine's AMD64 installer template uses `LogSet`, which requires a build of
NSIS that has logging support enabled. The stock compiler in the current
builder image cannot create that installer.

The builder retains the SHA-256-pinned Windows FFmpeg archive beside the
extracted cache. Before CMake uses that cache, every header, library, and
other file is compared with the pinned archive. A missing or extra file,
symbolic link, or changed content stops the build. Use a fresh build directory
if an old cache fails this check; the builder leaves it available for inspection.

## Updating

* MSYS2 packages: `./lock-packages.sh` (needs curl, gpg, python3, tar+zstd), review the diff of
  `packages.lock`. If MSYS2's GCC version changes, update `GCC_VERSION`/`GCC_SHA256` in the
  Dockerfile and re-check `patches/gcc` against MSYS2's `mingw-w64-gcc/PKGBUILD` (the target
  libraries must come from the same GCC release as the cross compiler).
* FFmpeg: `FFMPEG_TAG`/`FFMPEG_SHA256` in `build-sunshine-windows.sh` follow the
  `third-party/build-deps` submodule commit (`git ls-remote --tags https://github.com/LizardByte/build-deps.git | grep <commit>`).
