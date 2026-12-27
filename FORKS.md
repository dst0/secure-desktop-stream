# Fork Bases

| Submodule / Component | Public `origin` (`main`) | Upstream | Base | Current Pinned SHA |
| --- | --- | --- | --- | --- |
| `sunshine/` | https://github.com/dst0/Sunshine | https://github.com/LizardByte/Sunshine | tag `v2026.1120.205658` (`de1e671e`) + upstream sync (`2026-12-18`) | `20754ecc3c74ed6ae10fde2773d1b0f443fccf16` |
| `moonlight-qt/` | https://github.com/dst0/moonlight-qt | https://github.com/moonlight-stream/moonlight-qt | `master` @ `2dc63d1f` (v6.2.0-79) + upstream sync (`2026-12-18`) | `331705997364393e0e054b0d4b50fbd7fca3b29f` |
| `moonlight-common-c/` | https://github.com/dst0/moonlight-common-c | https://github.com/moonlight-stream/moonlight-common-c | `master` @ `94c65fd` + upstream sync (`2026-12-18`) | `8bf9e288dd769a00b97f2ef7ea2ffa79f4d76857` |

`moonlight-qt` tracks `master` rather than the `v6.2.0` tag because `master` pins the same `moonlight-common-c` commit (`94c65fd`) as the Sunshine release, keeping host and client on one shared protocol fork.

> **Retired Fork:** `Simple-Web-Server` is superseded by the in-tree memory-safe Rust HTTP/TLS crate (`sds-http-rs` using `tokio` + `rustls`/`aws-lc-rs` with `MLKEM1024`/`X25519MLKEM768`, TLS 1.3 `AES-256-GCM-SHA384` + `httparse`), now integrated directly on `dst0/Sunshine` `main` (`ee959c25584c67f7d919f5d5a364c406a8ae30f4`). See [Branch Sync Guide](docs/SYNCING-BRANCHES.md) for syncing updated `main` SHAs with [sync-forks.sh](tools/sync-forks.sh).
