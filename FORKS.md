# Fork Bases

| Submodule / Component | Public `origin` (`main`) | Upstream | Base | Current Pinned SHA |
| --- | --- | --- | --- | --- |
| `sunshine/` | https://github.com/dst0/Sunshine | https://github.com/LizardByte/Sunshine | tag `v2026.1120.205658` (`de1e671e`) | `22128da9e834d753598a28dcbb5d027415f5419c` |
| `moonlight-qt/` | https://github.com/dst0/moonlight-qt | https://github.com/moonlight-stream/moonlight-qt | `master` @ `2dc63d1f` (v6.2.0-79) | `441fe6ea9a195e06c51d07bb88853ba4c660d05d` |
| `moonlight-common-c/` | https://github.com/dst0/moonlight-common-c | https://github.com/moonlight-stream/moonlight-common-c | `master` @ `94c65fd` | `4de0a5eb48dc9743318ca1ee4f8bb83583c9780c` |

`moonlight-qt` tracks `master` rather than the `v6.2.0` tag because `master` pins the same `moonlight-common-c` commit (`94c65fd`) as the Sunshine release, keeping host and client on one shared protocol fork.

> **Retired Fork:** `Simple-Web-Server` is superseded by the in-tree memory-safe Rust HTTP/TLS crate (`sds-http-rs` using `tokio` + `rustls`/`aws-lc-rs` with `MLKEM1024`/`X25519MLKEM768`, TLS 1.3 `AES-256-GCM-SHA384` + `httparse`), now integrated directly on `dst0/Sunshine` `main` (`22128da9e834d753598a28dcbb5d027415f5419c`). See [Branch Sync Guide](docs/SYNCING-BRANCHES.md) for syncing updated `main` SHAs with [sync-forks.sh](tools/sync-forks.sh).
