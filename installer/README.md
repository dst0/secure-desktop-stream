# Secure Desktop Stream — Installer & Orchestrator (`sds-installer`)

A hardened cross-platform **pure native Rust** installer, dependency manager, cryptographic PQ verifier, fleet orchestrator, and uninstaller for **Secure Desktop Stream** (Client + Host + `1 -> N` PQ-SSH Deployment).

Designed explicitly for **unsigned / ad-hoc / self-compiled distributions** — no paid Apple Developer ID or Windows Authenticode certificates are required.

---

## Architecture

1. **CLI Bootstrappers (`bootstrap/`):**
   - `get.sh` — universal macOS/Linux entrypoint. Defaults to `--from-source` inside a repository checkout, or downloads & verifies release manifests/archives (`--release-base=https://...` / `--archive=... --sha256=...`). Supports `--auto-deps`.
   - `install-macos.sh` — builds or verifies `Secure Desktop Stream Installer.app`, enforces symlink/running-process checks, supports optional owner-only local signing config (`~/Library/Application Support/SecureDesktopStream/code-signing.json`), keeps global Gatekeeper enabled (quarantine removal only with explicit `--allow-unnotarized`), supports `--auto-deps`, swaps atomically with rollback, and launches the GUI (or `tui` over SSH).
   - `install-linux.sh` — POSIX `sh` installer (zero Python/jq required for release verification), checks 6-line `linux-latest.txt`, archive paths/sizes/symlinks, 64-bit ELF architecture (`x86_64` / `aarch64`), `--version` execution, `/proc/[0-9]*/exe` + `cmdline`, supports `--auto-deps`, atomic swap + `.desktop` entry, and auto-detects headless/SSH sessions (`sds-installer tui`).
   - `install-windows.ps1` — PowerShell 5.1/7+ installer using pre-extraction zip-slip/entry/size/symlink validation (`System.IO.Compression.ZipFile`), Win32 P/Invoke `ConvertStringSecurityDescriptorToSecurityDescriptorW` + `CreateDirectoryW` for private SDDL DACLs, reparse-point checks, PE header validation (`0x8664` / `0xAA64`), immutable `versions\<tag>\` + atomic `current` directory junction swap, Start Menu `.lnk`, `-AutoDeps`, and explicit `-AllowUnsigned` `Unblock-File` (never disabling SmartScreen/Defender).
   - `uninstall.sh` & `uninstall.ps1` — standalone uninstallers (delegate to `sds-installer uninstall` if present, or perform allowlisted fallback cleanup cleanly including Wayland/X11 systemd units and Windows Sunshine payloads).
2. **Pure Native UI (`sds-installer gui` & `sds-installer tui`):**
   - **Desktop GUI (`iced` + `tiny-skia` software rendering, zero `wgpu`):** Runs completely on CPU (`softbuffer` + `tiny-skia`) with **zero `wgpu`, zero GPU driver dependency, zero WebView, zero HTML/CSS/JS, and zero local HTTP server** — lightweight, instant startup, and safe on GPU-less VNC/Xorg or RDP sessions.
   - **Terminal UI (`ratatui` + `crossterm`):** Automatic fallback for headless Linux and SSH sessions (`sds-installer tui` when attached to a TTY), sharing the same headless-testable form validation and confirmation model (`ui_state`).
   - Bilingual RU/EN (`F2` in TUI, top-bar toggle in GUI), Light/Dark theme (`UiTheme` toggle in GUI), real-time operation logs, and explicit confirmation prompts before mutating client, host, or remote systems.
   - **Automatic Dependency Management (`deps`) & 1-Click Elevation:** Inspects and installs allowlisted runtime & build dependencies for `client`, `client-build`, `host-virtual-wayland`, `host-virtual`, `host-physical`, `host-windows`, `host-build`, `installer-build`, or `all` (locally or remotely over PQ SSH) via Homebrew, `apt`/`dnf`/`pacman`/`zypper`, or `winget`/`choco`, plus `--auto-deps` on install commands and `--with-storage-tools` (`smartmontools`, `nvme-cli`). Elevation runs with zero copy-pasting: tries `sudo -n` -> OS GUI elevation (`pkexec` on Linux, UAC on Windows, AppleScript admin prompt for macOS `/Applications`) -> inline masked `sudo -S` modal (buffer zeroized on submit/cancel) or a 1-click **Run Script in Terminal** launcher (`.command` / `.sh` / `.ps1`).
3. **Cryptographic Host Probe & Guided Pairing (`probe` / Tab 4):**
   - Probes `47984/tcp` with `rustls` + `aws-lc-rs`: verifies **TLS 1.3 + `X25519MLKEM768`**, verifies **classical KEX (`X25519`/`P-256`) and TLS 1.2 are rejected**, confirms `47990/tcp` Web UI is closed externally, checks `47989/tcp`, and optionally compares the TLS certificate SHA-256 against `cacert.pem` read out-of-band over PQ SSH (`PQ_SSH_KEX_ALGS`: `mlkem768x25519-sha256`, `sntrup761x25519-sha512@openssh.com`, and `sntrup761x25519-sha512` by default; `StrictHostKeyChecking=accept-new` TOFU by default, `--strict-ssh-host-key` for `yes`, `--no-require-pq-ssh` to drop the forced PQ KEX constraint, and `--cert-path` to point at an explicit PEM).
   - Guides pairing via a temporary `47989/tcp` rule + loopback PQ-SSH tunnel (`127.0.0.1:<ephemeral> -> 127.0.0.1:47990`) over pinned PQ TLS 1.3, submits `/api/pin` and `/api/clients/permissions`, then closes `47989/tcp` and re-verifies hardening.
4. **Hardened Host Profiles (`config_gen`) & Safe Uninstaller (`uninstall`):**
   - `linux-virtual-wayland` (**GUI/TUI default** virtual Linux profile — CLI `gen-config`/`install-host`/`deploy-ssh` require explicit `--profile <PROFILE>`: headless `labwc` + `wlr` DMA-BUF capture + `zwlr_output_manager_v1` dynamic resolution + `zwlr_data_control_v1` clipboard/file-clipboard + `zwlr_virtual_pointer_v1` / `zwp_virtual_keyboard_v1` private input without `/dev/uinput`, LXQt, private PipeWire/WirePlumber, and **Install both Wayland & X11** enabled by default so Moonlight can switch between Wayland default and X11 on the next launch).
   - `linux-virtual-x11` (rootless Xorg `dummy` + Openbox + LXQt + private PipeWire/WirePlumber + XTEST). Both virtual Linux profiles support the GUI/TUI dual-display toggle and CLI `--dual-display` / `--no-dual-display` flags, plus configurable privilege posture via `--desktop-privileges allow-sudo|no-new-privileges` (defaulting to `allow-sudo` so interactive `sudo` works while keeping `NoNewPrivileges=true` on Sunshine & PipeWire).
   - `linux-physical-x11` (X11 session launcher + `/dev/uinput` udev rule + mic priority rule).
   - `windows-host` (hardened `sunshine.conf` + `profiles/windows-host/configure-windows-host.ps1` with strict LAN validation, multi-controller `-ControllerIp`, `-OpenPairing`/`-ClosePairing`/`-Uninstall`, inbound non-controller blocks `SDS-Block-NonController-{TCP,UDP}` & `SDS-Block-Sunshine-NonController-In`, outbound non-LAN block `SDS-Block-Sunshine-NonLAN-Out`, ancestor reparse-point checks, and protected SDDL DACLs on Sunshine `config` plus `Downloads\Moonlight` & `Downloads\Moonlight\Outbox`; Linux profiles create mode-`0700` `~/Downloads/Moonlight` & `~/Downloads/Moonlight/Outbox`).
   - Supports `ufw`, `firewalld`, `nftables` (with setup & `remove_firewall` rules), and Windows Firewall.
   - Manifest-tracked uninstall with strict allowlist path validation (`is_safe_sds_removal_path`) and optional `--purge-config`.

---

## Quick Usage

### 1. Interactive Bootstrap & GUI
```bash
# Option A: Install verified prebuilt release archive (macOS & Linux)
curl -fsSL https://github.com/dst0/secure-desktop-stream/releases/latest/download/get.sh -o get.sh
bash get.sh --release-base=https://github.com/dst0/secure-desktop-stream/releases/latest/download --auto-deps

# Option B: Build from checkout and launch native GUI (desktop) or TUI (SSH / headless TTY)
bash installer/bootstrap/get.sh --from-source --auto-deps
```

### 2. CLI Subcommands & Exit Codes

When invoked with no subcommand, `sds-installer` launches `gui` on desktop sessions, `tui` on SSH or headless Linux TTYs, or exits `2` with usage help when non-interactive. Exit codes: `0` success (`ReadyHardened` for `probe`), `1` runtime or parameter validation errors, `2` CLI argument syntax/confirmation/non-interactive errors or `probe` `InsecureConfiguration`/`HostNotInstalledOrUnreachable`, `10` `ReadyNeedsPairingLockdown` (`47989/tcp` still open on `probe`) or missing required dependencies on `deps check`.

```bash
# Launch desktop CPU GUI or terminal UI explicitly
sds-installer gui
sds-installer tui

# Inspect local hardware, PQ SSH, toolchain & existing installs
sds-installer preflight --json

# Check & install dependencies
sds-installer deps check --role all
sds-installer deps install --role client-build --execute-sudo

# Probe a host for PQ TLS 1.3 (X25519MLKEM768), classical/TLS1.2 rejection & firewall exposure
# (add --strict-ssh-host-key to require pre-known SSH host key, --cert-path <PEM>, or --no-require-pq-ssh)
sds-installer probe --host 192.168.10.50 --ssh user@linux-host

# Generate host configs & firewall commands cleanly (--profile is required on CLI; linux-virtual-wayland defaults to dual Wayland+X11 unless --no-dual-display is passed)
sds-installer gen-config --profile linux-virtual-wayland --controller-ip 192.168.10.20 --desktop-privileges allow-sudo --out ./out-config

# Dry-run client install from source (auto-checking deps)
sds-installer install-client --from-source --auto-deps --scope user --allow-unnotarized --dry-run

# Local Linux/Windows host installation (add --dual-display / --no-dual-display, --with-storage-tools, --auto-deps, --execute-sudo, or --sudo-stdin)
sds-installer install-host --profile linux-virtual-wayland --controller-ip 192.168.10.20 --dry-run

# Dry-run remote PQ-SSH fleet deployment (add --dual-display / --no-dual-display, --with-storage-tools, --auto-deps; --sudo-stdin or --execute-sudo for elevation)
sds-installer deploy-ssh --ssh user@linux-host --host 192.168.10.50 --controller-ip 192.168.10.20 --profile linux-virtual-wayland --dry-run

# Clean uninstall (with optional config purge)
sds-installer uninstall --component all --dry-run
sds-installer uninstall --component all --yes

# Verify a release archive against its SHA-256 and Mach-O/ELF/PE binary header
sds-installer verify-archive --archive ./sds-installer-macos.zip --sha256 <64-hex> --platform macos

# One-click signed fleet update orchestration (targets reviewed origin/main commits)
sds-installer fleet-status --json
sds-installer fleet-update --cpus 2 --ndjson [--include-client] [--run-host-tests] [--dry-run]
sds-installer fleet-save-host --uuid <UUID> --host-ip <IP> --ssh <user@host>
sds-installer apply-client-swap --staged-app <path.app> --dest-app <path.app> [--wait-pid <pid>] [--relaunch]

# Build deterministic macOS/Linux release archive & manifest (latest.json / linux-latest.txt; install-windows.ps1 consumes windows-latest.json)
bash installer/packaging/package-release.sh [--out DIR] [--binary PATH] [--version VER]
```

Ed25519 release manifests (`signing.rs`) sign staged Sunshine tarballs built once from clean `origin/main` worktrees (`wt/`), verify paired `<sdsBuildCommit>`/`<sdsBuildVersion>` provenance against remote PQ-SSH state before deployment, roll back atomically on health-probe failure, and coordinate detached macOS `.app` swaps with crash rollback (`fleet.rs`).

### 3. Build & Test
```bash
cd installer
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --locked --all-targets
bash tests/test-bootstraps.sh
```
