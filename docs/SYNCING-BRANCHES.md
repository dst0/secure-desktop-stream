# Syncing Fork `main` Commits Into the Monorepo

This umbrella monorepo pins the clean, verified `main` commits of the three public forks (`sunshine/`, `moonlight-qt/`, `moonlight-common-c/`).

All custom fork changes on top of the upstream bases have been squashed with open-source author metadata (`dst0 <2117299+dst0@users.noreply.github.com>`), scrubbed of personal/host-specific literals, and pinned to `main`:

## Integrated Components on `main`

| Component | Upstream Base | Key Additions Included on `main` | Pinned `main` SHA |
| --- | --- | --- | --- |
| `dst0/Sunshine` | `v2026.1120.205658` (`de1e671e`) | Memory-safe Rust `sds-http-rs` (`tokio` + `rustls`/`aws-lc-rs` `MLKEM1024`/`X25519MLKEM768`, TLS 1.3 `AES-256-GCM-SHA384` + two-stage fair-share admission + IPv6 grouping), OpenGL/VAAPI `YCoCg-R` `P010` 4:4:4, bit-exact SDLL v1 lossless video encoders (`/sds/v1/lossless-stream` + Wayland DMA-BUF zero-copy Vulkan + `ext-image-copy-capture-v1` `SDCU` cursor + `VK_EXT_physical_device_drm` pinning), adaptive dirty-tile QOI refinement (`/sds/v1/tile-refinement`), private Wayland (`zwlr_virtual_pointer_v1`/`zwp_virtual_keyboard_v1`/`zwlr_data_control_v1`) & X11 integrations, PipeWire/WASAPI mic, `/sds/v1/metrics`, paired `<sdsBuildCommit>`/`<sdsBuildVersion>` telemetry, and CNSA 2.0 host crypto (P-384 TLS identity, ML-KEM-1024 + X25519 session KEM, ML-DSA-87/SLH-DSA signed manifest, AES-256-GCM streams, optional `require_cnsa2`) | `22128da9e834d753598a28dcbb5d027415f5419c` |
| `dst0/moonlight-qt` | `master` @ `2dc63d1f` | Strict PQ TLS 1.3 client & cert pinning across all 5 HTTPS paths, `StartupHardening` + `QmlNetworkPolicy`, Metal `YCoCg-R` `P010` 4:4:4 unpack, bit-exact SDLL v1 lossless decoders (Metal/Vulkan/D3D11/SDL) & bounded dynamic resize + `128 pt` window-only `SDCU` cursor, adaptive dirty-tile refinement (`VTMetalRenderer`), process-isolated multi-window streaming (`StreamSessionManager` + `FOCUS`), idiomatic shortcut translation, Linux `Display Backend` toggle, lazy file clipboard, resilient macOS `AVAudioEngine` mic, in-app `FleetUpdateDialog`/`UpdateManager`, and CNSA 2.0 (P-384 identity, 32-byte session keys, TLS 1.3 AES-256-GCM only) | `441fe6ea9a195e06c51d07bb88853ba4c660d05d` |
| `dst0/moonlight-common-c` | `master` @ `94c65fd` | LAN-only `AI_NUMERICHOST` hardening, fail-closed `rtspenc://` & `ENCFLG_ALL` encryption, `SdsMic` encrypted microphone stream, `sdsLosslessVideo` timeout/stray-UDP handling, and CNSA 2.0 AES-256-GCM streams with a monotonic 64-bit audio nonce, replay window and fail-closed `requireCnsa2` | `4de0a5eb48dc9743318ca1ee4f8bb83583c9780c` |

## Updating Pinned Submodule SHAs Here

Whenever upstream forks (`dst0/{Sunshine,moonlight-qt,moonlight-common-c}` `main`) receive verified, PII-clean commits, bump the pins and verify both root history and submodule deltas:

```bash
bash tools/sync-forks.sh
git diff --submodule
python3 tools/audit-pii.py --strict --check-git-history --check-submodule-deltas
```
