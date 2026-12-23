# Fleet Update Rebuild & Cache Reuse Criteria

This document defines the exact conditions under which `sds-installer fleet-update` (and Moonlight's in-app Fleet Updates flow) **skips** work, **reuses cached artifacts**, or **rebuilds from source**, as well as the local controller state files it reads and writes.

All rules below are derived directly from `installer/src/fleet.rs`, `installer/src/signing.rs`, `tools/build-client-mac.sh`, `tools/builder-sunshine-linux.sh`, `tools/remote-build-sunshine.sh`, and `moonlight-qt/app/backend/updatemanager.cpp`.

---

## 1. Preconditions & Target Resolution

Before evaluating caches or hosts, `fleet-update` resolves target commits and versions:

1. **Reviewed `origin/main` only:** `allow_unreviewed` is always rejected; both host (`sunshine`) and client (`moonlight-qt`) targets must come from clean `origin/main` commits.
2. **Git fetch:** Unless `--no-fetch` is passed, `fleet-update` fetches `origin/main` in `sunshine/`, `moonlight-qt/`, and `moonlight-common-c/`.
3. **Target versions:**
   - **Sunshine:** Resolved from `sunshine` `origin/main:VERSION.txt` (leading `v`/`V` stripped), falling back to the commit's `%Y.%m%d.%H%M%S` date if `VERSION.txt` is absent.
   - **Moonlight client:** Resolved from `moonlight-qt` `origin/main:app/version.txt`, with target protocol commit taken from `origin/main`'s `moonlight-common-c/moonlight-common-c` gitlink.

---

## 2. Host Skip vs Deploy Checklist (`should_skip_up_to_date_host`)

During inspection (`inspect_single_host`), each Linux host is checked over PQ-SSH (`BUILD-INFO.txt` + live binary SHA-256 + `systemctl --user` state) and PQ-TLS (`probe_host`).

### Host is **skipped as `up_to_date`** (no host deploy, and no host build if all hosts skip) when **all** of the following are true:

- [ ] `--force` is **not** set (`force == false`).
  - *UI note:* In Moonlight's Fleet Updates dialog, clicking Update when no selected target reports `updateAvailable` automatically passes `--force`.
- [ ] `version_and_commit_match` returns `true`:
  - Host `commit` (from `/opt/secure-desktop-stream-*/BUILD-INFO.txt`, or `current_commit_hint` fallback) matches `sunshine` `origin/main` commit, **and**
  - If a target Sunshine version is resolved, host `build_version` matches it (after trimming whitespace and optional leading `v`/`V`).
- [ ] Host is reachable over PQ-SSH (`reachable == true`).
- [ ] PQ-TLS probe succeeded and pinned certificate matches (`pq_tls_ok == true`).
- [ ] Inspection produced no errors (`error.is_none()`).

### Host build/deploy is **also skipped** for:

- [ ] **Non-Linux hosts** (`host_os` set to a non-`linux` value such as `windows` or `macos`): automated Linux SSH deployment is skipped (`up_to_date` or `skipped`).
- [ ] **Hosts that take only signed releases** (`REQUIRE-ATTESTED-RELEASE` in the install directory): reported as `skipped` with the reason, also with `--force`. They are updated with `fleet-install-release`; see [SUNSHINE-HOST-RELEASE.md](SUNSHINE-HOST-RELEASE.md).
- [ ] **Unreachable / missing-SSH hosts:** marked failed for that host; if no reachable Linux hosts remain in `hosts_needing_update`, no Sunshine build is started.

---

## 3. Sunshine Host Build: Cache Reuse vs Rebuild (`build_sunshine_release_once`)

When at least one reachable Linux host needs an update (or `--force` is set), Fleet Update checks **three cache layers** in order.

### Layer A: Remote Signed Release Cache (`~/build/sds/release-<short8>/` on `build_ssh`)

**Reuses cached release (0s build)** only when **all** of the following pass under `~/build/sds/.build.lock`:

- [ ] `should_reuse_cached_release(run_host_tests, force)` is `true`:
  - `--run-host-tests` is **not** set (`run_host_tests == false`), **and**
  - `--force` is **not** set (`force == false`).
- [ ] All cached release files exist on `build_ssh` and are regular non-symlinks (`assets/` must also contain zero symlinks):
  - `~/build/sds/release-<short8>/RELEASE-MANIFEST.json`
  - `~/build/sds/release-<short8>/RELEASE-MANIFEST.json.sig`
  - `~/build/sds/release-<short8>/sunshine`
  - `~/build/sds/release-<short8>/assets/`
  - `~/build/sds/release-<short8>.tar.gz`
- [ ] Ed25519 signature (`RELEASE-MANIFEST.json.sig`) verifies against the controller's local `release-signing.pub` / `release-signing.pkcs8`, and `manifest.signer_pubkey_hex` matches it.
- [ ] `manifest.commit` equals the target `sunshine` `origin/main` full commit hex.
- [ ] Live `sha256sum` of `sunshine`, deterministic `assets/` manifest SHA-256, and `release-<short8>.tar.gz` SHA-256 all match the signed manifest fields.

**Rebuilds on `build_ssh`** whenever **any** of the above fails — specifically when:

- [ ] `--force` is set, **or**
- [ ] `--run-host-tests` is set (runs `test_sunshine --gtest_filter='Sds*'` and `npx vitest run` inside `sds-sunshine-deps:26.04`), **or**
- [ ] `release-<short8>/` or `release-<short8>.tar.gz` is missing, incomplete, or contains symlinks, **or**
- [ ] The controller's Ed25519 signing keypair changed or signature verification fails, **or**
- [ ] Any binary, assets-manifest, archive SHA-256, or commit in `RELEASE-MANIFEST.json` mismatches.

### Layer B: Remote Incremental Build Cache (`~/build/sds/src/sunshine-main/` on `build_ssh`)

When Layer A misses and a rebuild runs on `build_ssh`, Fleet Update still **reuses warm build caches** inside `~/build/sds/src/sunshine-main/`:

- **What is pruned vs preserved:** Before `rsync`, `build_remote_source_prune_cmd` removes untracked/stale source files from `sunshine-main/`, while strictly preserving:
  - `build/`, `build-*`, `cmake-build-*` (Ninja objects & CMake cache)
  - `node_modules/` (Web UI dependencies; copied from `~/build/sds/src/sunshine-base/node_modules` if missing, failing if `package-lock.json` differs from `sunshine-base`)
  - `third-party/sds-http-rs/target/` (Cargo/Rust incremental target cache)
  - `.git/` and uninitialized submodules
- **Inside container `sds-sunshine-deps:26.04`:**
  - **CMake configure** (`./scripts/linux_build.sh --step=cmake ...`) runs **only if** `build/build.ninja` is missing; otherwise the existing Ninja build graph is reused.
  - **`build/generated/sds_build_info.h`** is rewritten **only if** `SDS_BUILD_COMMIT` or `SDS_BUILD_VERSION` changed, keeping Ninja object caches warm across rebuilds of the same commit.
  - **`ninja -C build sunshine`**, Web UI build (`npm run build`), and `cmake --install` into `build/stage-release` then run incrementally and package a new `release-<short8>.tar.gz` + Ed25519-signed manifest.
- **Standalone builder scripts (`tools/remote-build-sunshine.sh`, `tools/builder-sunshine-linux.sh`):** Follow the same incremental model; CMake reconfigures only when `build/build.ninja` is missing or `--reconfigure` is passed, and Ninja cleans objects only when `--rebuild` is passed.

### Layer C: Controller-Local Archive Cache (`release-cache/` on controller)

Used only when deploying to at least one Linux host whose SSH endpoint differs from `build_ssh` (`need_local_archive == true`):

- **Path:** `~/Library/Application Support/SecureDesktopStream/release-cache/release-<short8>.tar.gz` on macOS (or `$XDG_CONFIG_HOME/sds-installer/release-cache/release-<short8>.tar.gz` on Linux).
- **Reused without `scp` download** when `--force` is `false`, the cached file is a regular non-symlink, its SHA-256 matches `manifest.archive_sha256`, and `validate_release_tarball_entries` succeeds.
- **Re-downloaded via `scp`** from `build_ssh` when `--force` is `true`, missing, or checksum/tarball validation fails. Old cached archives are pruned to keep at most 1 previous archive alongside the current one.

---

## 4. macOS Moonlight Client Rebuild vs Skip (`should_build_client`)

Client inspection (`read_installed_client_status`) checks the installed `Moonlight Secure Desktop.app` (in `~/Applications`, `/Applications`, or `--dest-app`) via `Contents/Resources/sds-build.json` and `Contents/Info.plist` (`CFBundleShortVersionString`).

### Client build is **skipped** when:

- [ ] `--include-client` is **not** set (`include_client == false`; in the CLI, client updates are opt-in via `--include-client`, whereas the macOS GUI enables them when checked), **or**
- [ ] `--force` is **not** set **and** `update_available == false`, meaning **all** of:
  - `Moonlight Secure Desktop.app` exists and `Contents/Resources/sds-build.json` parses cleanly
  - `client_dirty == false`
  - `client_commit` matches `moonlight-qt` `origin/main`
  - `protocol_commit` matches `origin/main`'s `moonlight-common-c/moonlight-common-c` gitlink (when non-empty)
  - `CFBundleShortVersionString` (or `sds-build.json` `client_version`) matches `moonlight-qt` `origin/main:app/version.txt` (when non-empty)

### Client **rebuilds locally** (`build_mac_client_worktree`) when `include_client == true` and **any** of:

- [ ] `--force` is set, **or**
- [ ] `Moonlight Secure Desktop.app` or `Contents/Resources/sds-build.json` is missing or invalid, **or**
- [ ] `client_dirty == true` (unclean local build), **or**
- [ ] `client_commit`, `protocol_commit`, or `client_version` / `CFBundleShortVersionString` differs from `origin/main`.

### Incremental build vs `.app` packaging in `tools/build-client-mac.sh`:

- Unlike Sunshine host builds, there is **no** separate signed pre-built `.app` release cache: whenever `should_build_client` is `true`, `fleet-update` checks out clean detached worktree `wt/sds-release-moonlight` and runs `tools/build-client-mac.sh` **without** `--clean` (with `SDS_REQUIRE_CLEAN_SOURCE=1`) under `build/.mac-build.lock`.
- Omitting `--clean` keeps compiled object files warm in `build/sds-release-moonlight/` for incremental `qmake6` + `make release`, while always re-running `macdeployqt -always-overwrite`, `tools/bundle-sdl-runtime.py`, `tools/stamp-client-bundle.py`, Mach-O load-path audit, and inside-out Hardened Runtime `codesign`.
- After verification (`verify_macos_app_bundle`), `apply-client-swap` runs **only if all host updates succeeded without errors**; it swaps atomically, keeps 1 backup under `.sds-client-backups/`, relaunches, and rolls back automatically if Moonlight exits within 6 seconds.

---

## 5. Local State Used by `fleet-update`

All controller-local state lives outside the repository and contains no committed secrets or host inventory:

| State / File | Platform Path | Purpose & Precedence |
| --- | --- | --- |
| **SSH client config** | `~/.ssh/config` | Parsed (`parse_ssh_config_text`) to map paired host IPs to SSH aliases (`resolve_ssh_target_from_config`) and resolve `SDS_FLEET_HOSTS` entries. Ignores `Match` blocks and wildcard patterns (`*`, `?`, `!`); prefers named aliases over raw IPs, non-`-build` aliases over `*-build` aliases, and entries without `IdentityAgent none`. Overridden by `--hosts-file`/`--hosts-stdin` `ssh_target` or `fleet-hosts.json`. |
| **Moonlight preferences** | macOS: `~/Library/Preferences/local.secure-desktop-stream.Moonlight.plist`<br>Linux: `~/.config/Secure Desktop Stream/Moonlight.conf` | Managed via Qt `QSettings` (`OrganizationName = "Secure Desktop Stream"`, `OrganizationDomain = "secure-desktop-stream.local"`, `ApplicationName = "Moonlight"`). Stores paired host records (UUID, display name, IP/addresses, HTTPS port, pinned server certificate, and cached `<sdsBuildCommit>` / `<sdsBuildVersion>` / `hostOs`). When Fleet Updates is run from Moonlight, `UpdateManager` exports paired hosts from `ComputerManager::sdsFleetHosts()` to `sds-installer` via `--hosts-stdin`. |
| **Fleet hosts & workspace overrides** | macOS: `~/Library/Application Support/SecureDesktopStream/fleet-hosts.json`<br>Linux: `$XDG_CONFIG_HOME/sds-installer/fleet-hosts.json` (fallback `~/.config/sds-installer/fleet-hosts.json`) | Stores optional `repo_root` (fallback checkout path when launched from `/Applications`), optional `build_host_ssh` (default Linux build host), and per-host overrides keyed by `by_uuid` and `by_ip` (`host_ip`, `ssh_target`, `install_dir`, `service_name`). Updated atomically by `sds-installer fleet-save-host` and Moonlight's host SSH editor. |
| **Ed25519 release-signing keypair** | macOS: `~/Library/Application Support/SecureDesktopStream/release-signing.pkcs8` & `release-signing.pub`<br>Linux: `$XDG_CONFIG_HOME/sds-installer/release-signing.{pkcs8,pub}` | Owner-only (`0600` private key inside `0700` non-symlinked directory; auto-generated atomically on first host build if absent). Signs `RELEASE-MANIFEST.json` -> `RELEASE-MANIFEST.json.sig` during Sunshine builds and verifies cached releases on `build_ssh` before reuse or host deployment. |
| **Controller archive cache & receipts** | `~/Library/Application Support/SecureDesktopStream/release-cache/`<br>`~/Library/Application Support/SecureDesktopStream/client-receipt.json`<br>`~/.local/state/sds-installer/client-swap.log` | `release-cache/` caches `release-<short8>.tar.gz` (current + at most 1 prior) when copying builds from `build_ssh` to other hosts. `client-receipt.json` records the installed macOS `Moonlight` binary SHA-256 after `apply-client-swap`; `client-swap.log` records detached swap/rollback output. |
