#!/usr/bin/env bash
# End-to-end bootstrapper, uninstaller, packager, syntax, and frontend static security tests.
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
installer_root=$(cd "$script_dir/.." && pwd)

echo "-- 1. Shell syntax checks"
bash -n "$installer_root/bootstrap/get.sh"
bash -n "$installer_root/bootstrap/install-macos.sh"
bash -n "$installer_root/bootstrap/uninstall.sh"
bash -n "$installer_root/packaging/package-release.sh"
bash -n "$installer_root/tests/test-bootstraps.sh"
sh -n "$installer_root/bootstrap/install-linux.sh"

# Space-separated --release-base must be validated as insecure URL, not silently treated as --from-source
if get_err=$(bash "$installer_root/bootstrap/get.sh" --release-base http://insecure.example --dry-run 2>&1); then
  echo "ERROR: expected insecure --release-base to fail" >&2
  exit 1
fi
printf '%s' "$get_err" | grep -Fq 'https://' || {
  echo "ERROR: unexpected error for space-separated --release-base: $get_err" >&2
  exit 1
}

# Windows bootstrapper must detect dangling reparse points without Test-Path and upgrade legacy ACLs in-place
grep -Fq 'Get-Item -LiteralPath $current -Force -ErrorAction SilentlyContinue' "$installer_root/bootstrap/install-windows.ps1"
grep -Fq 'Get-Item -LiteralPath $TargetDir -Force -ErrorAction SilentlyContinue' "$installer_root/bootstrap/install-windows.ps1"
grep -Fq 'SetSecurityDescriptorSddlForm("D:P(A;OICI;FA;;;$CurrentSid)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")' "$installer_root/bootstrap/install-windows.ps1"

echo "-- 2. Native-only asset, zero-WebView/HTML & zero-GPU/WebGPU dependency verification"
if [ -d "$installer_root/assets" ]; then
  echo "ERROR: legacy installer/assets directory should not exist" >&2
  exit 1
fi
if [ -f "$installer_root/src/web_gui.rs" ]; then
  echo "ERROR: legacy src/web_gui.rs should not exist" >&2
  exit 1
fi
if find "$installer_root" -not -path '*/target/*' \( -name '*.html' -o -name '*.css' -o -name '*.js' \) | grep -q .; then
  echo "ERROR: unexpected HTML/CSS/JS asset found in native-only installer/" >&2
  find "$installer_root" -not -path '*/target/*' \( -name '*.html' -o -name '*.css' -o -name '*.js' \) >&2
  exit 1
fi
if grep -rnE 'start_web_gui|try_open_browser|web_gui' "$installer_root/src/" "$installer_root/tests/integration_tests.rs"; then
  echo "ERROR: legacy web_gui reference found in Rust source/tests" >&2
  exit 1
fi
if cargo tree --manifest-path "$installer_root/Cargo.toml" | grep -iE 'wgpu|naga|floem|webview|webkit|axum'; then
  echo "ERROR: forbidden GPU/WebView/HTTP dependency detected in installer/Cargo.toml" >&2
  exit 1
fi

echo "-- 3. Uninstaller CLI help & isolated dry-run checks"
tmp_home=$(mktemp -d "${TMPDIR:-/tmp}/sds-boot-home.XXXXXXXX")
trap 'rm -rf "$tmp_home"' EXIT
HOME="$tmp_home" bash "$installer_root/bootstrap/uninstall.sh" --help | grep -q 'purge-config'
HOME="$tmp_home" bash "$installer_root/bootstrap/uninstall.sh" --component all --user-only --dry-run >/dev/null
HOME="$tmp_home" bash "$installer_root/bootstrap/install-macos.sh" --help | grep -q 'auto-deps'
HOME="$tmp_home" sh "$installer_root/bootstrap/install-linux.sh" --help | grep -q 'auto-deps'

echo "-- 4. PowerShell static security & zip-slip checks"
grep -q 'ConvertStringSecurityDescriptorToSecurityDescriptorW' "$installer_root/bootstrap/install-windows.ps1"
grep -q 'OpenRead' "$installer_root/bootstrap/install-windows.ps1"
grep -q 'FullName' "$installer_root/bootstrap/install-windows.ps1"
grep -q 'ReparsePoint' "$installer_root/bootstrap/uninstall.ps1"
grep -q 'SDS-\*' "$installer_root/bootstrap/uninstall.ps1"
grep -q 'configure-windows-host.ps1' "$installer_root/bootstrap/uninstall.ps1"
grep -q 'PROCESSOR_ARCHITEW6432' "$installer_root/packaging/package-release.ps1"

if [ "$(uname -s)" = Darwin ] && command -v cargo >/dev/null 2>&1; then
  echo "-- 5. Package & verify macOS release artifact + isolated bootstrap & uninstall"
  work="$tmp_home/mac-work"
  mkdir -p "$work"

  version=$(sed -n 's/^version = "\(.*\)"/\1/p' "$installer_root/Cargo.toml" | head -n1)
  (cd "$installer_root" && cargo build --release --locked)
  bin="$installer_root/target/release/sds-installer"
  bash "$installer_root/packaging/package-release.sh" --version "$version" --binary "$bin" --out "$work/dist"
  arch=$(uname -m)
  zip_file=$(ls "$work/dist"/sds-installer-*-macos-"$arch".zip)
  sha=$(awk '{print $1}' "$work/dist/SHA256SUMS")

  # Dry-run archive verification
  HOME="$work/home1" bash "$installer_root/bootstrap/install-macos.sh" \
    --archive "$zip_file" --sha256 "$sha" --user --dry-run

  # Isolated real install under temporary HOME (never touches real /Applications or ~/Applications)
  mkdir -p "$work/home2/Applications" "$work/home2/.local/bin"
  HOME="$work/home2" bash "$installer_root/bootstrap/install-macos.sh" \
    --archive "$zip_file" --sha256 "$sha" --user --allow-unnotarized --no-gui

  installed_app="$work/home2/Applications/Secure Desktop Stream Installer.app"
  [ -x "$installed_app/Contents/MacOS/sds-installer" ]
  /usr/bin/codesign --verify --deep --strict "$installed_app"
  "$installed_app/Contents/MacOS/sds-installer" --version | grep -q 'sds-installer '
  deps_rc=0
  deps_out=$(HOME="$work/home2" "$installed_app/Contents/MacOS/sds-installer" deps check --role client --json) || deps_rc=$?
  [ "$deps_rc" -eq 0 ] || [ "$deps_rc" -eq 10 ]
  printf '%s' "$deps_out" | grep -q '"role"'

  # Dry-run + real clean uninstall inside isolated HOME
  HOME="$work/home2" bash "$installer_root/bootstrap/uninstall.sh" --component installer --user-only --dry-run
  HOME="$work/home2" bash "$installer_root/bootstrap/uninstall.sh" --component installer --user-only
  [ ! -e "$installed_app" ]

  # Symlink destination rejection test
  mkdir -p "$work/home3/Applications"
  ln -s /tmp "$work/home3/Applications/Secure Desktop Stream Installer.app"
  if HOME="$work/home3" bash "$installer_root/bootstrap/install-macos.sh" \
    --archive "$zip_file" --sha256 "$sha" --user --no-gui 2>/dev/null; then
    echo "ERROR: expected symlink destination rejection" >&2
    exit 1
  fi

  # Symlinked $HOME/Applications directory rejection test
  mkdir -p "$work/home_sym_apps" "$work/sym_apps_target"
  ln -s "$work/sym_apps_target" "$work/home_sym_apps/Applications"
  if HOME="$work/home_sym_apps" bash "$installer_root/bootstrap/install-macos.sh" \
    --archive "$zip_file" --sha256 "$sha" --user --no-gui 2>/dev/null; then
    echo "ERROR: expected symlinked ~/Applications directory rejection" >&2
    exit 1
  fi

  # Symlinked $HOME/.local/bin directory rejection test
  mkdir -p "$work/home_sym_bin/Applications" "$work/home_sym_bin/.local" "$work/sym_bin_target"
  ln -s "$work/sym_bin_target" "$work/home_sym_bin/.local/bin"
  if HOME="$work/home_sym_bin" bash "$installer_root/bootstrap/install-macos.sh" \
    --archive "$zip_file" --sha256 "$sha" --user --no-gui 2>/dev/null; then
    echo "ERROR: expected symlinked ~/.local/bin directory rejection" >&2
    exit 1
  fi

  # ln -sfh must replace a symlink-to-directory in-place rather than following it
  mkdir -p "$work/home_sfh/Applications" "$work/home_sfh/.local/bin" "$work/trap_dir"
  ln -s "$work/trap_dir" "$work/home_sfh/.local/bin/sds-installer"
  HOME="$work/home_sfh" bash "$installer_root/bootstrap/install-macos.sh" \
    --archive "$zip_file" --sha256 "$sha" --user --allow-unnotarized --no-gui
  [ ! -e "$work/trap_dir/sds-installer" ] || {
    echo "ERROR: ln followed symlink-to-directory instead of replacing it (-h)" >&2
    exit 1
  }

  # Checksum mismatch rejection test
  bad_sha=$(printf '%064d' 0)
  if HOME="$work/home4" bash "$installer_root/bootstrap/install-macos.sh" \
    --archive "$zip_file" --sha256 "$bad_sha" --user --no-gui 2>/dev/null; then
    echo "ERROR: expected checksum mismatch rejection" >&2
    exit 1
  fi
fi

echo "PASS: all bootstrap, uninstaller, packager, and static security checks succeeded."
