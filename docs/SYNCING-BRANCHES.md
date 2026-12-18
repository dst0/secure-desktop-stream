# Syncing Fork `main` Commits Into the Monorepo

This umbrella monorepo pins the clean, verified `main` commits of the three public forks (`sunshine/`, `moonlight-qt/`, `moonlight-common-c/`).

All custom fork changes on top of the upstream bases have been squashed with open-source author metadata (`dst0 <2117299+dst0@users.noreply.github.com>`), scrubbed of personal/host-specific literals, and pinned to `main`:

## Integrated Components on `main`

| Component | Upstream Base | Key Additions Included on `main` | Pinned `main` SHA |
| --- | --- | --- | --- |
| `dst0/Sunshine` | `v2026.1120.205658` (`de1e671e`) + upstream sync (`2026-12-18`) | Memory-safe Rust `sds-http-rs` (`tokio` + `rustls`/`aws-lc-rs` `MLKEM1024`/`X25519MLKEM768`, TLS 1.3 `AES-256-GCM-SHA384` + two-stage fair-share admission + IPv6 grouping), OpenGL/VAAPI/D3D11 `YCoCg-R` `P010` 4:4:4 & HDR-to-SDR white-level normalization, bit-exact SDLL v1 lossless video encoders (`/sds/v1/lossless-stream` + Wayland DMA-BUF zero-copy Vulkan + D3D11 zero-copy + `ext-image-copy-capture-v1` / D3D11 `SDCU` hardware cursor offload + `VK_EXT_physical_device_drm` pinning), adaptive dirty-tile QOI refinement (`/sds/v1/tile-refinement`), private Wayland (`zwlr_virtual_pointer_v1`/`zwp_virtual_keyboard_v1`/`zwlr_data_control_v1`) & X11 integrations, PipeWire/WASAPI mic, `/sds/v1/metrics`, paired `<sdsBuildCommit>`/`<sdsBuildVersion>` telemetry, Linux headless display backend fix, and CNSA 2.0 host crypto (P-384 TLS identity, ML-KEM-1024 + X25519 `sdsKem` session encapsulation, ML-DSA-87/SLH-DSA signed manifest, AES-256-GCM streams, optional `require_cnsa2`) | `ee959c25584c67f7d919f5d5a364c406a8ae30f4` |
| `dst0/moonlight-qt` | `master` @ `2dc63d1f` + upstream sync (`2026-12-18`) | Strict PQ TLS 1.3 client & cert pinning across all 5 HTTPS paths, `StartupHardening` + `QmlNetworkPolicy`, Metal `YCoCg-R` `P010` 4:4:4 unpack, bit-exact SDLL v1 lossless decoders (Metal/Vulkan/D3D11/SDL) & bounded dynamic resize + `128 pt` window-only `SDCU` cursor, adaptive dirty-tile refinement (`VTMetalRenderer`), process-isolated multi-window streaming (`StreamSessionManager` + `FOCUS`), idiomatic shortcut translation, Linux `Display Backend` toggle, lazy file clipboard, resilient macOS `AVAudioEngine` mic, in-app `FleetUpdateDialog`/`UpdateManager` + offline host sorting, `/pair-v2` PIN-cancel abort, CLI pairing success checkmark icon, and CNSA 2.0 (P-384 identity, 32-byte session keys, `/serverinfo?sdsPqcManifest=1` signature verification + `sdsKemCt` encapsulation, TLS 1.3 AES-256-GCM only) | `9e1a6cdff9970c5e778eee78c9804efd21d32c9a` |
| `dst0/moonlight-common-c` | `master` @ `94c65fd` + upstream sync (`2026-12-18`) | LAN-only `AI_NUMERICHOST` hardening, fail-closed `rtspenc://` & `ENCFLG_ALL` encryption, `SdsMic` encrypted microphone stream, `sdsLosslessVideo` timeout/stray-UDP handling, jumbo control framing, HKDF-SHA384 channel keys, and CNSA 2.0 AES-256-GCM defaults with a monotonic 64-bit audio nonce, replay window and fail-closed `requireCnsa2` | `ddc1afb45333d82cb680843ae01223d2aa8a8316` |

## Updating Pinned Submodule SHAs Here

Whenever upstream forks (`dst0/{Sunshine,moonlight-qt,moonlight-common-c}` `main`) receive verified, PII-clean commits, bump the pins and verify both root history and submodule deltas:

```bash
bash tools/sync-forks.sh
git diff --submodule
python3 tools/audit-pii.py --strict --check-git-history --check-submodule-deltas
```
