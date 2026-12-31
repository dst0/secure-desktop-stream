# Secure Desktop Stream

Post-quantum hardened remote desktop streaming umbrella monorepo combining a security-hardened **Sunshine** host, **Moonlight** desktop client, **moonlight-common-c** protocol core, universal host profiles, and a cross-platform Rust installer, dependency manager, and uninstaller (`sds-installer`).

## Architecture: 1 Controller -> N Managed Hosts

```text
+-----------------------------------+          47984/tcp (PQ mTLS 1.3: MLKEM1024/768)
|      Controller (Client)          | <==============================================> +-----------------------------------+
|  Moonlight Secure Desktop (Qt6)   |  Control, Capabilities, Clipboard, File Xfer     |     Managed Host (Server)         |
|  - Strict TLS cert pinning        |                                                  |     Hardened Sunshine             |
|  - Keychain / OS secret storage   |  48010/tcp (rtspenc://) + 47998-48002/udp        |     - Linux Virtual Wayland       |
|  - Hardware Metal / YCoCg-R 4:4:4 | <==============================================> |     - Linux Virtual / Physical    |
|  - Mic passthrough (48002/udp)    |  AES-256-GCM Video, Audio, Input, Mic            |     - Windows Host                |
+-----------------------------------+                                                  +-----------------------------------+
                  |                                                                                      ^
                  +------ PQ SSH Tunnel (127.0.0.1:ephemeral -> 127.0.0.1:47990) ------------------------+
                          Web Admin UI stays loopback-only; 47989/tcp closed under default /pair-v2
```

## Key Capabilities & Hardening

- **Post-Quantum Transport & Fail-Closed Security:**
  - Enforces **TLS 1.3 with `MLKEM1024` or `X25519MLKEM768`** and the single cipher suite `TLS_AES_256_GCM_SHA384` for paired HTTPS (`47984/tcp`), rejecting TLS 1.2, classical-only key exchange, AES-128-GCM and ChaCha20-Poly1305.
  - Fail-closed **`rtspenc://`** control negotiation and mandatory encrypted streams (`ENCFLG_ALL`, `lan_encryption_mode = 2`, `wan_encryption_mode = 2`) with **AES-256-GCM**, 32-byte session keys, 22-byte GCM AAD (`sdsGcmAad=1`), and per-channel HKDF-SHA384 keys (`sdsChannelKdf=1`) across RTSP, control, video, audio, and 32-byte microphone streams (CNSA 2.0). Strict CNSA 2.0 mode (`require_cnsa2 = enabled`) is **on by default**: pairing runs over TLS 1.3 `/pair-v2`, legacy RSA/SHA-256 certs rotate automatically to ECDSA P-384 / SHA-384, and clients/hosts running OpenSSL 3.5+ additionally authenticate `/serverinfo?sdsPqcManifest=1` (**ML-DSA-87 + Ed25519** and **SLH-DSA-SHA2-256f** signed manifest) and encapsulate a per-session hybrid **ML-KEM-1024 + X25519** KEM (`sdsKemCt` / `<sdsKem>1</sdsKem>`). See [SECURITY.md](SECURITY.md#cryptography-cnsa-20).
  - Removes STUN/NAT64 probes (`ipv4only.arpa`), disables UPnP and mDNS advertisement, binds the Sunshine Web UI strictly to `127.0.0.1:47990` with CSRF enforcement, and closes `47989/tcp` after pairing.
  - Strict client certificate pinning without plaintext HTTP fallback, UUID/SHA-256 path containment, `0700` staging, and non-synchronizable Keychain secrets on macOS.
- **Memory-Safe Rust HTTP/TLS Layer (`sds-http-rs`) & Rust Installer (`sds-installer`):**
  - Replaces legacy C++ `Simple-Web-Server` with an in-tree `tokio` + `rustls`/`aws-lc-rs` (`MLKEM1024`/`X25519MLKEM768`, `TLS_AES_256_GCM_SHA384`) + `httparse` backend (`sunshine/third-party/sds-http-rs`, see [Branch Sync Guide](docs/SYNCING-BRANCHES.md)).
- **High-Fidelity Streaming & Color:**
  - Supports **hardware-packed `YCoCg-R` 4:4:4 over 10-bit `P010` HEVC Main10** (VAAPI on AMD/Intel Linux -> Apple M4 VideoToolbox + Metal unpack, avoiding 4:2:0 subpixel chroma smear), **true bit-exact SDLL v1 lossless video mode** (delta-tile + GPU/CPU lossless transport over TLS 1.3 with Metal/Vulkan/D3D11/SDL decoders and UDP/HTTPS stats telemetry), **per-PC adaptive dirty-tile lossless QOI refinement** (high-FPS hardware 4:2:0 video paired with lossless RGB refinement of settled UI/text tiles over mTLS), **host GPU/encoder selection** (`<sdsAdapters>`, `<sdsEncoders>`, `software` 4:4:4 fallback), and **dynamic native host resolution** (`XRandR` + rootless `Xorg + dummy` up to `4096x4096`).
- **Interactive Desktop Features (Opt-In Per Client):**
  - Bidirectional text & PNG clipboard (`CLIPBOARD`), chunked inbox/outbox file transfer, unified lazy file clipboard (`Cmd/Ctrl+C/V`) + X11 `XDND` drag-and-drop, and encrypted UDP microphone passthrough (`48002/udp`).
  - Default paired client permissions are **empty**; grant `clipboard_read`, `clipboard_write`, `file_upload`, `file_download`, and `mic` explicitly per paired client.
- **Hardened Host Profiles (`profiles/`):**
  - **Linux Virtual Wayland (Default Virtual Linux):** Headless `labwc` + `wlr-randr` + LXQt (`GVFS_DISABLE_FUSE=1`) + zero-copy `wlr` DMA-BUF capture (`SDLL`/`SDCU`) + private `zwlr_virtual_pointer_v1`/`zwp_virtual_keyboard_v1` input (no `/dev/uinput`) + private PipeWire/WirePlumber graph, with optional dual Wayland+X11 switching (`--dual-display`) and configurable `--desktop-privileges`.
  - **Linux Virtual X11:** Rootless `Xorg + dummy` + Openbox + LXQt (`QuickExec=true`) + private PipeWire/WirePlumber graph. Keeps `NoNewPrivileges=true` on Sunshine & PipeWire services while omitting it on the display service by default so interactive `sudo` works inside the streamed desktop.
  - **Linux Physical X11:** Captures the active X11 display with `/dev/uinput` udev rules and `picom` configured on `backend = "xrender"` (avoiding `glx` compositor freezes under `x11grab`).
  - **Linux Physical GNOME Wayland:** Captures the active unlocked GNOME Wayland session (physical monitor via `portal` or virtual display via `portal-virtual`) with `xdg-desktop-portal-gnome`, persisted `restore_token`, `/dev/uinput` `uaccess` udev rule, and session PipeWire audio.
  - **Windows Host** *(built in CI, not verified live — see [docs/windows-acceptance.md](docs/windows-acceptance.md))*: Protected SDDL DACLs on staging/config directories and `RemoteAddress`-scoped Windows Defender Firewall rules (with `-TargetUserSid`/`-TargetUserProfile`, `-OpenPairing`/`-ClosePairing`, and `-Uninstall`).

## Repository Layout

| Path | Description |
| --- | --- |
| `sunshine/` | Public Sunshine fork submodule (`dst0/Sunshine`) |
| `moonlight-qt/` | Public Moonlight desktop client submodule (`dst0/moonlight-qt`) |
| `moonlight-common-c/` | Public protocol library submodule (`dst0/moonlight-common-c`) |
| `installer/` | Cross-platform pure-CPU native Rust GUI (`iced 0.13` + `tiny-skia` + `softbuffer`) + `ratatui` TUI + CLI installer, dependency checker/auto-installer (`deps`), PQ probe, SSH fleet deployer & signed `1 -> N` updater (`fleet-*`), and manifest-backed uninstaller (`uninstall`) |
| `profiles/` | Generic, parameterized configuration & systemd/PowerShell templates for all 5 host profiles (`linux-virtual-wayland`, `linux-virtual-x11`, `linux-physical-x11`, `linux-physical-gnome`, `windows-host`) |
| `tools/` | Single-pass `batch-verify.sh`, hardened macOS/Linux client builders (`bundle-sdl-runtime.py` + tests), Docker Linux/Windows Sunshine builders (`remote_source_prune.py` + tests), signed host release build (`build-sunshine-host-release.sh`), PII auditor (`audit-pii.py`), fork sync helper (`sync-forks.sh`), and acceptance fixtures |
| `docs/` | System architecture ([ARCHITECTURE.md](docs/ARCHITECTURE.md)), protocol contract ([DESIGN.md](docs/DESIGN.md)), Linux Wayland troubleshooting ([LINUX-WAYLAND-TROUBLESHOOTING.md](docs/LINUX-WAYLAND-TROUBLESHOOTING.md)), acceptance status ([E2E-ACCEPTANCE.md](docs/E2E-ACCEPTANCE.md), [windows-acceptance.md](docs/windows-acceptance.md)), signed Sunshine host release ([SUNSHINE-HOST-RELEASE.md](docs/SUNSHINE-HOST-RELEASE.md)), file clipboard spec, transport budget, and branch sync instructions |
| `tests/` | Automated PII audit regression tests and UDP relay tests |

## Quick Start

> **Note on settings:** Runtime streaming preferences (codec, 4:4:4 mode, adaptive dirty-tile refinement, host encoder/GPU/capture GPU, host resolution matching, bitrate, and per-PC overrides) live directly in the **Moonlight client** (`<PC> Settings` & `Global Settings` with OS-following Light/Dark theme) and **Sunshine Web UI** rather than being duplicated in the installer. The installer handles dependency checking/installation, clean builds or verified archive installs, host profiles, firewall scoping, guided PQ pairing, and uninstallation.

### 1. Option A — Install Prebuilt Release (Recommended)

#### macOS & Linux
```bash
curl -fsSL https://github.com/dst0/secure-desktop-stream/releases/latest/download/get.sh -o get.sh
bash get.sh --release-base=https://github.com/dst0/secure-desktop-stream/releases/latest/download --auto-deps
```

#### Windows (PowerShell 5.1 / 7+)
```powershell
Invoke-WebRequest -Uri https://github.com/dst0/secure-desktop-stream/releases/latest/download/install-windows.ps1 -OutFile install-windows.ps1
powershell -ExecutionPolicy Bypass -File .\install-windows.ps1 -ReleaseBase https://github.com/dst0/secure-desktop-stream/releases/latest/download -AutoDeps -AllowUnsigned
```

### 2. Option B — Build From Source Checkout

```bash
git clone --recursive https://github.com/dst0/secure-desktop-stream.git
cd secure-desktop-stream
bash installer/bootstrap/get.sh --from-source --auto-deps
```

On Windows from a checkout:

```powershell
powershell -ExecutionPolicy Bypass -File installer\bootstrap\install-windows.ps1 -FromSource -AutoDeps -AllowUnsigned
```

Or run the CLI directly after building `sds-installer`:

```bash
cd installer
cargo build --release --locked

# Inspect platform, toolchain & missing dependencies (and optionally auto-install them)
./target/release/sds-installer deps check --role all
./target/release/sds-installer deps install --role client-build --execute-sudo

# Launch the native Rust GUI wizard (RU / EN, tiny-skia software renderer) or headless TUI
./target/release/sds-installer gui
./target/release/sds-installer tui
```

### 3. Clean Uninstall

Every installed artifact (client app, host binaries/systemd units, installer binary, and optionally firewall rules + config/certs with `--purge-config`) can be cleanly removed:

```bash
# Via sds-installer CLI (or Tab 5 in the Native GUI / TUI)
sds-installer uninstall --component all --dry-run
sds-installer uninstall --component all --yes

# Or standalone scripts if sds-installer is already gone (macOS / Linux):
bash installer/bootstrap/uninstall.sh --component all --dry-run
bash installer/bootstrap/uninstall.sh --component all
```

On Windows:
```powershell
powershell -ExecutionPolicy Bypass -File installer\bootstrap\uninstall.ps1 -Component All -DryRun
```

## Verification & Open-Source Hygiene

```bash
# Rust installer fmt, clippy, unit/integration tests, and bootstrap checks
cd installer
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --locked --all-targets
bash tests/test-bootstraps.sh

# Repository-wide PII, path, IP, and secret audit + Python tests
cd ..
python3 tools/audit-pii.py --strict --check-git-history --check-submodule-deltas
python3 -m unittest discover -s tests -v
python3 -m unittest discover -s tools -p 'test_*.py' -v
python3 -m unittest discover -s tools/builder-sunshine-windows -p 'test_*.py' -v
# Or run integrated verification across submodules & installer in one pass:
bash tools/batch-verify.sh --fast
```
