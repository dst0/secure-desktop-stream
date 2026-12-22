#!/usr/bin/env bash
# Builds Sunshine inside the dependency image, with the source tree mounted at /src, and
# leaves the staged install in /src/build/stage-release. Shared by Fleet Update
# (installer/src/fleet.rs) and tools/build-sunshine-host-release.sh.
# Needs: SDS_CPUS, SDS_BUILD_COMMIT, SDS_BUILD_VERSION, SDS_RUN_TESTS (0 or 1).
set -euo pipefail
export PATH="/cargo/bin:$PATH"
if [ -x scripts/check-no-external-urls.sh ]; then
  ./scripts/check-no-external-urls.sh
fi
if [ ! -f build/build.ninja ]; then
  ./scripts/linux_build.sh --step=cmake --skip-cuda --sudo-off --num-processors="$SDS_CPUS" \
    --publisher-name=secure-desktop-stream --publisher-website=https://localhost.invalid --publisher-issue-url=https://localhost.invalid >/tmp/cmake.log 2>&1 || { tail -60 /tmp/cmake.log; exit 1; }
fi
mkdir -p build/generated
new_hdr=$(printf '#pragma once\n#define SDS_BUILD_COMMIT "%s"\n#define SDS_BUILD_VERSION "%s"\n' "$SDS_BUILD_COMMIT" "$SDS_BUILD_VERSION")
old_hdr=$(cat build/generated/sds_build_info.h 2>/dev/null || true)
if [ "$new_hdr" != "$old_hdr" ]; then
  printf '%s\n' "$new_hdr" > build/generated/sds_build_info.h.tmp
  mv -f build/generated/sds_build_info.h.tmp build/generated/sds_build_info.h
fi
ninja -C build -j"$SDS_CPUS" sunshine
if [ "$SDS_RUN_TESTS" = 1 ]; then
  ninja -C build -j"$SDS_CPUS" test_sunshine
  find build -name "*.gcda" -delete
  (cd build/tests && xvfb-run -a ./test_sunshine --gtest_filter='Sds*' --gtest_brief=1)
  npx vitest run
fi
if [ -f package.json ]; then
  [ -d node_modules ] || { echo "Missing node_modules while package.json exists" >&2; exit 1; }
  npm run build >/tmp/webui-build.log 2>&1 || { tail -40 /tmp/webui-build.log; exit 1; }
fi
rm -rf build/stage-release
DESTDIR=/src/build/stage-release cmake --install build --prefix /usr >/tmp/install.log 2>&1 || { tail -40 /tmp/install.log; exit 1; }
if [ -f package.json ] || [ -d build/stage-release/usr/share/sunshine/web ]; then
  [ -d build/stage-release/usr/share/sunshine/web ] || { echo "Missing staged Web UI assets" >&2; exit 1; }
  if grep -lE '(^|[^A-Za-z0-9_.$])Function\(' build/stage-release/usr/share/sunshine/web/assets/*.js 2>/dev/null; then
    echo "Refusing Web UI Function constructor (needs unsafe-eval)" >&2; exit 1
  fi
  if grep -iE '<script[^>]*>[^<]+</script>' build/stage-release/usr/share/sunshine/web/*.html 2>/dev/null; then
    echo "Refusing Web UI inline script violation" >&2; exit 1
  fi
fi
echo SDS_CONTAINER_STAGE_OK
