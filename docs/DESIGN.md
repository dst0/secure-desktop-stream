# secure-desktop-stream: protocol and security specification

Status: v1 (current, updated `2026-12-17`). This document is the wire-protocol and security
contract across the host fork (`sunshine/` + `sunshine/third-party/sds-http-rs/`), the protocol
library fork (`moonlight-common-c/`), and the client fork (`moonlight-qt/`). For the high-level
system overview and deployment/test topology, see [ARCHITECTURE.md](ARCHITECTURE.md).

## 1. Goals and non-goals

Goals:
* Shared clipboard (`text/plain;charset=utf-8` and `image/png`, both directions) and opt-in
  native/lazy file clipboard (`file_clipboard` / `lazy_clipboard`, Copy metadata -> Paste pull).
* In-stream file transfer in both directions (resumable chunked inbox uploads via OS file picker
  or drag-and-drop, outbox downloads, and coordinate-mapped X11 XDND v5 drops via `xdnd_drop`).
* Low-latency encrypted microphone passthrough (`client -> host` Opus over AES-GCM UDP, AES-256-GCM with the 32-byte session key).
* High-clarity remote desktop video extensions: hardware Packed YCoCg-R 4:4:4 (`ycocgr_p010_a1`),
  adaptive dirty-tile lossless QOI refinement (`SDTR` v1), true bit-exact lossless RGB24 video
  (`SDLL` v1, including Wayland zero-copy DMA-BUF -> Vulkan import & GPU pinning) with decoupled X11/Wayland hardware cursor (`SDCU` v1), per-session GPU/encoder/display-backend/Wayland+XRandR
  overrides, and live self-process resource telemetry (`/sds/v1/metrics`) + paired build provenance (`<sdsBuildCommit>`/`<sdsBuildVersion>`).
* Process-isolated simultaneous multi-host streaming windows on the client (`StreamSessionManager`) with cross-process `FOCUS` activation and dynamic per-host window titles.
* Strict post-quantum mTLS (`TLS 1.3`, `MLKEM1024` / `X25519MLKEM768`, `TLS_AES_256_GCM_SHA384`), CNSA 2.0 AES-256-GCM streams, active-stream binding, and per-client
  permissions on every sensitive operation.

Non-goals: internet/WAN traversal, external STUN/TURN relays, background directory sync,
arbitrary remote filesystem path access outside inbox/outbox or user-copied regular files, and
concurrent multi-client ownership of the native host file clipboard (`only_file_clipboard_stream`).

## 2. Threat model (summary)

| Actor | Can | Must not be able to |
| --- | --- | --- |
| Unpaired LAN device | reach open ports | bypass TLS client-cert signature checks or pass post-handshake pairing verification on `47984` (missing/malformed certs or invalid signatures fail TLS; valid unpaired certs complete TLS then receive HTTP `200 OK` with GameStream XML `status_code="401"` and close before request dispatch), exhaust unauthenticated admission/pairing slots or brute-force Web UI locks without source-grouped eviction/`429` lockout, use any `/sds/v1/*` endpoint, read/write clipboard, transfer files, or inject audio |
| Paired client without an active stream | reach mTLS endpoints | use clipboard, files, drops, metrics, tile refinement, lossless stream, or mic (all require an active stream of *that* client) |
| Paired client with a stream but without a permission | stream video/audio/input | use the feature guarded by an ungranted permission (`clipboard_read/write`, `file_upload/download`, `mic`) |
| Paired client whose pairing/disable or permission changes mid-stream | hold an open keep-alive socket or queued job | execute further requests (`401` + close on unpair/disable; `403 forbidden` on removed permissions; queued worker jobs abort via revocable `authority_t`) |
| Paired, permitted, malicious client | send bounded data | escape inbox/stage, overwrite files, follow symlinks/reparse points, fill disk below floor, exhaust host RAM via slowloris/unacked responses, or trigger host execution |
| Malicious host (client side) | send data to the client | downgrade TLS or fall back to plain HTTP once paired, write outside `~/Downloads/Moonlight` or private cache, overwrite files, bypass macOS Gatekeeper quarantine / Windows MOTW, or exhaust client memory |

Each "must not" maps to concrete runtime checks and automated regression tests in section 12.

## 3. Transport architecture

* **All `/sds/v1/*` endpoints run exclusively on the paired mTLS HTTPS server (`TCP 47984`).**
  The plain HTTP server (`47989`) registers a hard guard (`^/sds(?:/.*)?$`) returning `404`
  before any SDS handler runs, and is closed at the host firewall outside guided PIN pairing.
* **Host -> client notifications use HTTPS long-polling** (`GET /sds/v1/events`), keeping
  clipboard, outbox, capability, and lazy-clipboard notifications on one mTLS channel.
* **Adaptive dirty-tile QOI refinement** uses a dedicated mTLS long-poll
  (`GET /sds/v1/tile-refinement`) returning `SDTR` v1 binary batches alongside the 4:2:0 UDP
  video stream.
* **Bit-exact lossless video (`SDLL` v1)** upgrades an authenticated mTLS connection via
  `GET /sds/v1/lossless-stream` (`101 Switching Protocols`, `Upgrade: sds-lossless-v1`) into a
  framed bidirectional TLS stream carrying `SDLL` video frames, `SDCU` hardware cursor packets,
  and `SDLC` client control/ACK messages.
* **Microphone passthrough** uses a dedicated AES-GCM UDP stream (AES-256-GCM with the 32-byte session key) (`base + 13`, default
  `48002/udp`) negotiated over encrypted RTSP (`rtspenc://`).

### 3.0 Host HTTP/TLS engine (`sds-http-rs`) & worker model

Upstream `Simple-Web-Server` (Asio/OpenSSL) has been removed and replaced across all three
Sunshine HTTP servers (`47989` HTTP, `47984` mTLS HTTPS, `47990` Admin HTTPS) by
`sunshine/third-party/sds-http-rs` (`tokio` multi-threaded runtime + `rustls 0.23` (`>= 0.23.25`, locked `0.23.46`) +
`aws-lc-rs` + `httparse`, C ABI wrapped in `std::panic::catch_unwind`):

* **Post-quantum TLS 1.3 enforcement (`src/tls.rs`):** `pq_crypto_provider()` restricts key
  exchange strictly to `MLKEM1024` and `X25519MLKEM768`, the protocol version to `TLS 1.3`, and the
  cipher suites to `TLS13_AES_256_GCM_SHA384` only (CNSA 2.0). Classical ECDHE (`X25519`, `P-256`),
  TLS 1.2, `AES_128_GCM_SHA256` and `CHACHA20_POLY1305_SHA256` handshakes are rejected. TLS session resumption and tickets are disabled
  (`NoServerSessionStorage`, `send_tls13_tickets = 0`) so every connection performs a fresh
  `CertificateVerify` handshake.
* **Per-connection mTLS identity & live keep-alive revocation (`src/nvhttp.cpp`):** During the
  handshake on `47984`, `SunshineClientCertVerifier` requires a valid X.509 v3 client cert and
  verifies its TLS 1.3 signature; before reading HTTP bytes, `on_verify_client` passes the leaf
  DER and a monotonic 64-bit `connection_id` to `nvhttp::verify_client_connection`. Every
  subsequent request on that `connection_id` re-evaluates `is_client_enabled(cert)` under
  `client_auth_mutex()`. Unpairing or disabling a client immediately rejects kept-alive requests
  with `401` (`Connection: close`), and `on_connection_closed` purges `connection_id` on drop.
* **Strict HTTP/1.0 & HTTP/1.1 framing & transport deadlines (`src/http.rs`, `src/server.rs`):** Accepts HTTP/1.0 and HTTP/1.1
  (`Host` mandatory on HTTP/1.1, duplicate `Host` rejected on both; lossless upgrade requires
  HTTP/1.1). Enforces `timeout_handshake_ms = 2 s` (TLS handshake + first request byte), `pre_auth_lifetime_ms = 10 s`
  for unauthenticated sockets (lifted on authentication, paused for parked responses), and a single fixed `5 s`
  header read deadline across all socket reads (preventing 1-byte slowloris drips), capped at `64 KiB` and `512` headers.
  Canonical `\r\n` endings are required; NULs, bare `\r`/`\n`, `obs-fold`, `Transfer-Encoding`, and duplicate/malformed
  `Content-Length` close the connection before body allocation. Response headers are checked
  against CR/LF injection, `Response::set_wait_limit()` lets parked `/pair` responses outlive `timeout_content = 30 s` (plain HTTP `47989` and Web UI `47990`, vs `35 s` across the paired mTLS `47984` `https_server` instance) while monitoring peer EOF, and `RawStreamHandle::close()` uses `send_replace(true)` so early closes before loop subscription terminate the socket immediately.
* **Two-stage connection admission, host-state lock & memory budgets (`src/httpcommon.cpp`, `src/sds/http.cpp`, `src/sds/sds.cpp`):**
  1. Two-stage `http::connection_admission_t`: separates `pre_auth` (`64` base capacity, growing up to `2 * pre_auth = 128` for busy running handlers or parked responses before heavy-group eviction; `pre_auth_per_source = 8` on `47984`/`47989` and `16` on `47990`; `loopback_is_one_source = true`) and `authenticated` (`64` global, plus `8` mTLS connections per paired cert on `47984`), caps IPv6 shared-prefix groups (`fe80::/64%scope`, on-link `/64`, off-link `/56`) at `32`, displaces unprotected sockets first by dynamic fair share, and caps plain HTTP `47989` keep-alive requests at `4` (`address_family = ipv4` default; `both` logs `IPV6_FAIRNESS_WARNING`). `http::host_state_mutex()` serializes GameStream handlers (except `/sds*` and `/pair`) and Web UI state writers; `global_prep_cmd` enforces `PREP_COMMAND_TIMEOUT = 60 s` whole-tree kill (`5 s` wait, Windows no-breakaway Job Object).
  2. Pre-body header reservation (`on_request_header`): caps non-`/sds` GameStream HTTPS bodies
     at `64 KiB` (`nvhttp::HTTP_MAX_REQUEST_SIZE`) and `/sds*` bodies at
     `sds::max_request_body_size()`, reserving `2 * Content-Length` bytes (`<= 256 MiB` global,
     `<= 128 MiB` per client) and 1 request slot (`<= 64` global, `<= 8` per client) before
     buffering.
  3. Output & drain lifetime: `lease->response(body.size())` reserves `2 * response_size`
     against the same `256 MiB` / `128 MiB` budget, and Rust holds `CxxRequestGuard` until
     `write_all` + `flush` completes on the TLS socket (`sds::http::transport_limits_t::content_timeout = 35 s` applies to the entire paired mTLS `47984` `https_server` instance, overriding `nvhttp`/`confighttp` `timeout_content = 30 s` on `47989`/`47990`).
  4. Dedicated C++ workers & staging reservation: handlers never block Tokio threads; work is posted to `sds`
     (clipboard, events, tile refinement, stream lifecycle) and `sds-io` (uploads, outbox,
     drops, lazy staging, self-process `get_metrics` checking `deferred_failure`) under a second pending-work cap (`32` jobs /
     `128 MiB` global, `4` jobs / `64 MiB` per client -> `429 rate_limited`). `staging_budget_t` reserves declared unwritten bytes for open drops & client lazy offers (`file_max`/client, `2 * file_max` global) against `staging_floor = max(file_min_free_space, 64 MiB)` checked per chunk. Every queued job
     carries a revocable `authority_t` invalidated on stream end (`409`) or permission/pairing
     change (`403`).

### 3.1 Feature discovery & session launch overrides

`GET /serverinfo` on plain HTTP (`47989`) always returns `<PairStatus>0</PairStatus>`, zeroes
`<mac>`, and omits all `<sds*>` tags. Authenticated HTTPS `/serverinfo` (`47984`) emits:

* `<sdsVersion>1</sdsVersion>`
* `<sdsHostOs>`: host platform identifier (`linux`, `windows`, or `macos`) emitted exclusively on paired HTTPS `/serverinfo` (`47984`) and omitted on plain HTTP (`47989`).
* `<sdsBuildCommit>` / `<sdsBuildVersion>`: sanitized host commit SHA (`[0-9a-f]{7,64}`) and build version token (`[A-Za-z0-9.+_-]{1,64}`) from `sds::build_info()` (omitted if empty; stripped on unauthenticated plain HTTP `47989`).
* `<sdsFeatures>` — comma-separated capability tokens:
  * `clipboard`: `config::sds.clipboard` enabled and host clipboard backend available;
  * `files`: `config::sds.file_transfer` enabled;
  * `file_clipboard`: `clipboard` + `files` + X11 or Wayland `wlr-data-control` file-clipboard backend + (`file_clipboard = enabled` or `SDS_FILE_CLIPBOARD=1` on a non-root session with `DISPLAY` (optional valid `XAUTHORITY`) or a `uid`-owned `WAYLAND_DISPLAY` socket);
  * `lazy_clipboard`: advertised whenever `file_clipboard` is present;
  * `xdnd_drop`: advertised whenever `files` is present;
  * `mic`: `config::sds.mic_passthrough` enabled and `sds::mic::sink_available()` returns `true` at `sds::start()` (probed in production startup and re-evaluated in RTSP `DESCRIBE` `sds::mic::should_advertise()`);
  * `hw_ycocgr_444`: `video::is_vaapi_hevc_10bit_supported()` is true (also emits coded maximum `<sdsPacked444MaxSize>8192x4352</sdsPacked444MaxSize>`);
  * `host_display_backend`: advertised when the host exposes multiple runtime display backends (`available_display_backends().size() > 1`, e.g. dual Wayland+X11 Linux host; omitted on Windows, macOS, and single-backend hosts);
  * `focus_context`: zero-PII foreground application classifier (`normal` vs `terminal`, using only app ID / `WM_CLASS` / `.exe` / `bundleIdentifier` without window titles, paths, or command lines) for idiomatic terminal shortcut adaptation;
  * `lossless_video`: `config::sds.lossless_video` enabled;
  * `host_encoder`, `host_capture_adapter`, `host_resolution`, `adaptive_tile_refinement`: always advertised on paired HTTPS.
* `<sdsEncoders>`: available host encoders (e.g. `vaapi,vulkan,software`).
* `<sdsDisplayBackends>`: comma-separated runtime-available Linux display backends when present (e.g. `wayland,x11`); omitted on Windows/macOS.
* `<sdsDefaultDisplayBackend>`: host default display backend (`wayland` or `x11` via `SUNSHINE_DEFAULT_DISPLAY_BACKEND`; client validates membership in `<sdsDisplayBackends>` and clears `hostDisplayBackendOverrides` in `clearHostOverrides()`), omitted when `<sdsDisplayBackends>` is empty.
* `<sdsSoftwareCodecModeSupport>`: `uint32` codec bitmask for software encoder overrides.
* `<sdsLosslessBackends>`: available `SDLL` host backends (`vulkan,cpu` on Linux, `d3d11,cpu` on Windows, `metal,cpu` on macOS, or `cpu`).
* `<sdsAdapters>`: enumerated Linux DRM render devices (`<Adapter>` with `<ID>`, `<Name>`, `<Vendor>`, `<PciSlot>`, `<Default>`, `<CaptureDefault>`).

Paired `GET /launch` and `GET /resume` accept session-scoped SDS query parameters (malformed or
mutually incompatible values fail closed with HTTP `200 OK` carrying GameStream XML
`status_code="400"` and `status_message`, while display-backend switch failures return XML
`status_code="503"` with `status_message="Failed to switch display backend"`, distinct from SDS REST
HTTP error codes; overrides revert automatically on launch failure, `/cancel`, or stream teardown):

| Query Parameter | Values | Effect & Validation |
| --- | --- | --- |
| `sdsEncoder` | `auto\|vaapi\|vulkan\|software\|nvenc\|quicksync\|amdvce\|videotoolbox` | Per-session encoder override |
| `sdsAdapter` | Validated render device `<ID>` | Per-session encode/render GPU override |
| `sdsCaptureAdapter` | Validated render device `<ID>` | Per-session Linux X11/KMS capture GPU override |
| `sdsDisplayBackend` | `auto\|wayland\|x11` | Per-session Linux virtual display backend override (`400` if unavailable or non-Linux unless `auto`; `503` `"Failed to switch display backend"` if `SUNSHINE_DISPLAY_SWITCH_CMD` / `SUNSHINE_X11_ENV_FILE` switch fails); Moonlight UI displays this selector only when `host_display_backend` and ≥ 2 `<sdsDisplayBackends>` are advertised |
| `sdsHevc` | `0\|1` | Per-session HEVC availability override |
| `sdsMatchRes` | `0\|1` | Apply requested `width x height @ fps` via Wayland `zwlr_output_manager_v1` custom modes or Linux XRandR CVT 1.2 reduced-blanking modes (`640x480..7680x4320`, `24..240 Hz`) |
| `sdsRevertRes` | `0\|1` | Snapshot prior Wayland/XRandR output geometry and restore + delete temporary X11 modes on stream end |
| `sdsChromaMode` | `ycocgr_p010_a1` | Hardware Packed YCoCg-R 4:4:4 over VAAPI HEVC Main10 SDR (`400` if `hdrMode=1` or unsupported geometry/encoder) |
| `sdsTileRefinement` | `0\|1` | Enable `/sds/v1/tile-refinement` (`400` with `hdrMode=1`, `sdsChromaMode`, or `sdsLosslessMode=1`) |
| `sdsTileRefinementThreshold` | `0..32` (default `10`) | Max-RGB BT.601 4:2:0 round-trip error threshold (`0..10%` client slider -> `(pct * 255 + 50) / 100`; `400` if supplied without `sdsTileRefinement=1`) |
| `sdsLosslessMode` | `0\|1` | Enable `SDLL` v1 lossless mode; skips lossy `video::probe_encoders()` (`400` if disabled or combined with HDR / `sdsChromaMode` / `sdsTileRefinement=1`) |
| `sdsLosslessHash` | `crc32c\|blake3\|off\|none` | Per-frame RGB24 integrity hash (`crc32c` default; ignored unless `sdsLosslessMode=1`) |
| `sdsLosslessEncoder` | `auto\|gpu\|cpu` | Host lossless encoder selection (ignored unless `sdsLosslessMode=1`; host fixed `gpu`/`cpu` config takes precedence except client `cpu` may always force CPU) |

Client TLS pinning (`CertPinning` in `app/backend/certpinning.cpp`): applied uniformly across all
five HTTPS client paths (`NvHTTP`, `SdsClient`, `SdsTileRefinementClient`, `/sds/v1/metrics`
poller, and `SdsLosslessClient` `QSslSocket`). The CA store contains only the pinned host cert,
protocol is `TlsV1_3OrLater`, OpenSSL `Groups` is locked to `MLKEM1024:X25519MLKEM768`, the cipher suite to `TLS_AES_256_GCM_SHA384` (re-checked after the handshake), `3xx` redirects are
rejected, peer leaf DER is re-verified byte-for-byte after encryption, and once paired `NvHTTP`
never falls back to plain HTTP (`47989`).

## 4. Common rules for `/sds/v1/*`

### 4.0 Route inventory (25 routes on `47984/tcp`)

Path patterns enforce `{id} = [0-9a-f]{32}` and `{offer}` / `{entry} = [0-9A-Za-z_-]{1,64}`:

| Method & Path | Feature Gate | Permission(s) | Body Cap | Success |
| --- | --- | --- | --- | --- |
| `GET /sds/v1/capabilities` | `clipboard\|\|files\|\|mic\|\|focus_context` | none | `64 KiB` | `200` JSON |
| `GET /sds/v1/metrics` | always | none (`2/s` rate) | `64 KiB` | `200` JSON |
| `GET /sds/v1/events` | `clipboard\|\|files\|\|focus_context` | none | `64 KiB` | `200` JSON |
| `GET /sds/v1/tile-refinement` (`?timeout=<0..25, def 25>`) | `tile_refinement` session | none (`4 MiB/s` out) | `64 KiB` | `200` `SDTR` / `204` |
| `GET /sds/v1/lossless-stream` | `lossless_video` session | none (`Upgrade`) | `0 B` (`400` if non-empty) | `101` `SDLL`/`SDCU`/`SDLC` |
| `GET /sds/v1/clipboard` | `clipboard` | `clipboard_read` | `64 KiB` | `200` (`404`/`410`) |
| `PUT /sds/v1/clipboard` | `clipboard` | `clipboard_write` | `text_max` / `image_max` | `204` + `X-SDS-Host-Seq` |
| `GET /sds/v1/file-clipboard` | `file_clipboard` (sole stream) | `clipboard_read+file_download` (baseline: or `write+upload`) | `64 KiB` | `200` JSON / `204` |
| `PUT /sds/v1/file-clipboard` | `file_clipboard` (sole stream) | `clipboard_write+file_upload` | `12 MiB` wire | `204` + seq/epoch headers |
| `PUT /sds/v1/clipboard-offer` | `file_clipboard` (sole stream) | `clipboard_write+file_upload` | `64 KiB` | `200` `{"offer_id","generation"}` |
| `POST /sds/v1/clipboard-offer/{offer}/entries/{entry}` | `file_clipboard` | `clipboard_write+file_upload` | `64 KiB` | `201`/`200` `{"offset","chunk_max"}` |
| `PUT /sds/v1/clipboard-offer/{offer}/entries/{entry}` | `file_clipboard` | `clipboard_write+file_upload` | `file_chunk_max` | `200` `{"offset"}` |
| `POST /sds/v1/clipboard-offer/{offer}/complete` | `file_clipboard` | `clipboard_write+file_upload` | `64 KiB` | `200` `{"offer_id","ready":true}` |
| `POST /sds/v1/clipboard-offer/{offer}/cancel` | `file_clipboard` | `clipboard_write+file_upload` | `64 KiB` | `200` `{"cancelled":true}` |
| `GET /sds/v1/clipboard-offer/{offer}/entries/{entry}` | `file_clipboard` | `clipboard_read+file_download` | `64 KiB` | `200` bytes + SHA headers |
| `POST /sds/v1/files/uploads` | `files` | `file_upload` | `64 KiB` | `201` `{"id","chunk_max","offset":0}` |
| `PUT /sds/v1/files/uploads/{id}` | `files` | `file_upload` | `file_chunk_max` | `200` `{"offset"}` |
| `POST /sds/v1/files/uploads/{id}/complete` | `files` | `file_upload` | `64 KiB` | `201` `{"name","size"}` |
| `DELETE /sds/v1/files/uploads/{id}` | `files` | `file_upload` | `64 KiB` | `204` |
| `GET /sds/v1/files/outbox` | `files` | `file_download` | `64 KiB` | `200` `{"files":[...]}` |
| `GET /sds/v1/files/outbox/{id}` | `files` | `file_download` | `64 KiB` | `200` bytes + size/SHA headers |
| `POST /sds/v1/drops` | `files` | `file_upload` | `64 KiB` | `201` `{"id","chunk_max","files"}` |
| `PUT /sds/v1/drops/{id}` | `files` | `file_upload` | `file_chunk_max` | `200` `{"offset"}` |
| `POST /sds/v1/drops/{id}/complete` | `files` | `file_upload` | `64 KiB` | `200` `{"delivered","files"}` |
| `DELETE /sds/v1/drops/{id}` | `files` | `file_upload` | `64 KiB` | `200` `{"cancelled":true}` |

### 4.1 Authorization pipeline (every request, in this order)

1. Request arrived on `47984/tcp` over PQ TLS 1.3 (`MLKEM1024` / `X25519MLKEM768`, `TLS_AES_256_GCM_SHA384`) with a verified client
   certificate. Otherwise rejected before HTTP.
2. Map `connection_id` -> enabled paired client record (`uuid`). Unknown/disabled -> `401` + close.
3. Global feature switch enabled and backend available. Disabled -> `404`.
4. Calling client certificate currently owns an active stream session (and for `tile-refinement`
   or `lossless-stream`, that mode was negotiated at `/launch`). Otherwise -> `409 {"error":"no_active_stream"}`.
5. Required per-client permission(s) granted. Otherwise -> `403`.
6. Per-client rate limit (`clipboard_rate`, `metrics_rate`) or open upload+drop concurrency cap
   (`file_uploads_max_concurrent`). Exceeded -> `429` with `Retry-After`.
7. Operation body/range size limits (section 4.3). Exceeded -> `413`.
8. Worker queue admission budget (`sds` / `sds-io` pending job and byte caps). Exceeded -> `429` with `Retry-After`.

After step 1 (PQ TLS handshake and pre-body framing/budget checks) and before step 2 (`sds::authorize()`), unknown `/sds` paths return `404 not_found`, wrong HTTP methods return `405 bad_request`, duplicate query parameters return `400 bad_request`, duplicate `Content-Type` / `X-SDS-Client-Seq` headers return `400 bad_request` on clipboard/upload/offer/drop routes except `POST /sds/v1/clipboard-offer/{offer}/cancel` and `DELETE /sds/v1/drops/{id}` (while including `DELETE /sds/v1/files/uploads/{id}`), and duplicate `X-SDS-Clipboard-Seq` / `X-SDS-Clipboard-Epoch` / `Content-Type` headers return `400 bad_request` on `/sds/v1/file-clipboard`.

### 4.2 Permissions & Admin API

Per paired client, stored in `sunshine_state.json`:

| Permission | Meaning | Default for newly paired clients |
| --- | --- | --- |
| `clipboard_read` | read host clipboard (`host -> client`) | off |
| `clipboard_write` | write host clipboard (`client -> host`) | off |
| `file_upload` | upload to host inbox, stage client file clipboard, or drop files | off |
| `file_download` | list/read host outbox or pull host file-clipboard offers | off |
| `mic` | negotiate and send UDP microphone audio | off |

Admin Web UI (`127.0.0.1:47990` when `origin_web_ui_allowed = pc`): login checks reserve at most one
in-flight attempt per source (`try_begin` / `wait_for_finish`, `10 s` ceiling, counting concurrent checks
against the `50`-failure global lockout, with loopback `forget_failures = false`). Authenticated responses
issue and renew a `64`-hex `sds_session` cookie (`Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=3600`,
capped at `64`, bound to the `Authorization` MAC + credentials fingerprint) so an already-logged-in
session continues uninterrupted during a source lockout (`record_locked_attempt`). Every `POST`/`DELETE` on
`/api/*` **unconditionally requires** a valid `64`-hex `X-CSRF-Token` header obtained from
authenticated `GET /api/csrf-token` (1-hour TTL; `Origin`/`Referer` never bypass the token, and
when present must also match `csrf_allowed_origins`), and all Web UI responses (including `500` errors)
emit `X-Frame-Options: DENY` + `Content-Security-Policy`; mutating handlers hold `http::host_state_mutex()`.
Unauthenticated `/pair` tracks `connection_id` + `local_address`, caps pending sessions at `32` total /
`4` per source / `16` per IPv6 group with dynamic replacement (`503`) and socket-close cleanup.
`POST /api/clients/permissions` takes
`{"uuid":"...","permissions":[...]}`, updates `sunshine_state.json`, revokes in-flight worker
authority for dropped permissions, deletes open uploads and drops if `file_upload` was removed,
retires lazy clipboard offers if `file_upload` or `clipboard_write` was removed, and emits a
`capabilities` event to an active client.

`GET /sds/v1/capabilities` returns `version` (`1`), `host_os` (`linux`, `windows`, or `macos`), `features`, granted `permissions` filtered
to active `features`, `limits` (`clipboard_text_max`, `clipboard_image_max`, `file_max`,
`chunk_max`, `uploads_max_concurrent`), and `stream_active: true`. Client clamps all limits to
its own caps (`text <= 16 MiB`, `image <= 64 MiB`, `chunk <= 16 MiB`, `file <= 64 GiB`).

### 4.3 Host configuration keys & limits (`sunshine.conf`)

| Key | Default | Range / Values & Notes |
| --- | --- | --- |
| `clipboard` | `enabled` | Global text/PNG clipboard switch |
| `file_transfer` | `enabled` | Global inbox/outbox & `/sds/v1/drops` switch |
| `file_clipboard` | `disabled` | Native/lazy X11 (`DISPLAY` + optional valid `XAUTHORITY`) & Wayland (`zwlr_data_control_v1` + uid-owned `WAYLAND_DISPLAY`) non-root file clipboard (also enabled by `SDS_FILE_CLIPBOARD=1`) |
| `mic_passthrough` | `enabled` | Global UDP microphone switch (gated per client by `mic` permission) |
| `mic_device` | `""` (auto) | Windows WASAPI virtual-cable render endpoint override |
| `lossless_video` | `enabled` | Global `SDLL` v1 lossless video mode switch |
| `lossless_encoder` | `auto` | `auto` (hybrid GPU+CPU), `gpu`, or `cpu` |
| `lossless_hybrid_max_cpu_tiles` | `-1` | `-1` (adaptive EMA), `0` (always GPU), or `1..1000000` dirty tiles |
| `lossless_zero_copy` | `auto` | `auto` (Wayland DMA-BUF -> Vulkan GPU import) or `disabled` (system RAM) |
| `clipboard_text_max` | `1M` | `1 B .. 16 MiB` UTF-8 bytes |
| `clipboard_image_max` | `16M` | `1 B .. 64 MiB` PNG bytes |
| `clipboard_rate` | `10` | `1 .. 1000` requests/s per client |
| `file_max` | `4G` | `1 B .. 16 TiB` per file (and aggregate per drop / lazy offer) |
| `file_chunk_max` | `4M` | `64 KiB .. 32 MiB` chunk & range cap |
| `file_uploads_max_concurrent` | `2` | `1 .. 16` concurrent open inbox uploads + drops per client |
| `file_min_free_space` | `1G` | `0 .. 16 TiB` minimum free disk floor (`staging_floor = max(min, 64 MiB)` enforced per chunk; `507` if violated) |
| `file_upload_idle_timeout` | `120` | `10 .. 86400 s` before idle `.part` uploads/drops are reaped |
| `file_inbox_dir` | `""` | Absolute path; empty uses `~/Downloads/Moonlight` |
| `file_outbox_dir` | `""` | Absolute path; empty uses `<inbox>/Outbox` |
| `sds_default_permissions` | `""` | CSV of default permissions for newly paired clients |

`sds::max_request_body_size()` is
`max(file_chunk_max, clipboard_image_max, clipboard_text_max, file_clipboard ? 12 MiB : 0) + 64 KiB`.
Requests declaring a larger `Content-Length` are closed before body allocation; requests within
the transport cap that exceed the endpoint's own limit return `413 too_large`.

### 4.4 Errors

JSON error envelope: `{"error": "<code>", "message": "<detail>"}` (plus `"offset"` on `/files/uploads`
`409 conflict`, or `"expected_offset"` on `/clipboard-offer` and `/drops` chunk `409 conflict`). Codes: `unauthorized` (`401`), `forbidden` (`403`), `not_found` (`404`),
`bad_request` (`400`, `405`), `no_active_stream` (`409`), `clipboard_conflict` (`409`),
`conflict` (`409` offset/source-mutation, `410` stale clipboard seq), `too_large` (`413`),
`unsupported_type` / `unsupported_media_type` (`415`), `mismatch` / `invalid_file_bundle` (`422`),
`rate_limited` (`429` + `Retry-After`), `insufficient_space` (`507`), `internal` (`500`, `503`).
Every standard `/sds/v1/*` HTTP reply sets `Cache-Control: no-store` and
`X-Content-Type-Options: nosniff` (the raw `101 Switching Protocols` upgrade head on
`/sds/v1/lossless-stream` emits only `Upgrade: sds-lossless-v1` and `Connection: Upgrade`).

### 4.5 Event stream (`GET /sds/v1/events`)

```
GET /sds/v1/events?after=<last seen id>&timeout=<0..30, default 25>
-> 200 {"events":[...], "last_id":8}
```

* Per-client, per-stream monotonic `id` starting at `1`; up to `64` retained events; at most one
  parked poll per client (a newer poll completes the older one with an empty list).
* Event types:
  * `clipboard` (coalesced): `{"id":N,"type":"clipboard","seq":M,"types":[...],"sizes":{...}}` (`types` entries and `sizes` keys use `"text/plain"` or `"image/png"`, never `"text/plain;charset=utf-8"`)
  * `outbox` (coalesced, 2 s poll): `{"id":N,"type":"outbox","count":K}`
  * `capabilities` (coalesced): `{"id":N,"type":"capabilities"}`
  * `clipboard_offer` (coalesced): `{"id":N,"type":"clipboard_offer","offer_id":"<32hex>","kind":"files"|"image",["mime":"image/png"],"entries":[{"id","name","size"},...]}`
  * `clipboard_pull` (coalesced per `offer_id`): `{"id":N,"type":"clipboard_pull","offer_id":"<token>","targets":["text/uri-list",...]}`
  * `focus_context` (coalesced, zero-PII): `{"id":N,"type":"focus_context","kind":"normal"|"terminal"}` — emitted on stream start and transitions (`normal` vs `terminal`, never exposing window titles, command lines, or paths).
  * `stream_ended` (terminal, uncoalesced): `{"id":N,"type":"stream_ended"}`
* Client rules: single in-flight poll; `409`/`5xx`/transport errors back off `1 s .. 10 s` (and
  idle `200` replies arriving `< 1 s` after sending a long-poll also trigger backoff); `429`
  honors `Retry-After` (`<= 30 s`); `401`/`403`/`404` disable SDS features for the session.

## 5. Shared clipboard

### 5.1 Data model & validation

* `text/plain;charset=utf-8` — valid UTF-8, NUL bytes rejected.
* `image/png` — valid PNG signature + IHDR check (`1 <= width, height <= 2^31 - 1`, valid
  bit-depth/color-type/compression/filter/interlace, IHDR CRC32 on host, and
  `width * height * 4 <= 256 MiB`) before any decoder runs.

### 5.2 Client -> host & 5.3 Host -> client

* `PUT /sds/v1/clipboard` with `Content-Type: text/plain` (empty or `utf-8`/`utf8` charset) or
  `image/png` and `X-SDS-Client-Seq: <u64>` -> `204` with `X-SDS-Host-Seq: <u64>`. A second PUT with
  the other representation within `500 ms` and the same `X-SDS-Client-Seq` coalesces onto the same item.
* `GET /sds/v1/clipboard?seq=N&type=text/plain|image/png` -> `200` body (`Content-Type: text/plain; charset=utf-8` or `image/png`) + `X-SDS-Host-Seq: N`,
  or `410 conflict` (+ current `X-SDS-Host-Seq`) when superseded, or `404` if representation
  absent. Host suppresses echoing changes caused by that client's PUT (`ClipboardEchoGuard` +
  `NSPasteboard.changeCount` on client).
* Start & focus gating: client clipboard sync (text, PNG, legacy file clipboard, and lazy offers in both
  directions) is gated strictly to when the stream window has keyboard focus (`SDL_GetKeyboardFocus() == m_Window`).
  Initial startup local->host push defers until focus is gained, and host clipboard events/offers arriving
  while unfocused are dropped rather than queued. When focused, if the client holds `clipboard_read` and
  the host clipboard is non-empty, the host wins on initial `after=0&timeout=0` poll; otherwise `clipboard_write`
  pushes once and polls `NSPasteboard.changeCount` every `300 ms` while focused.
* Host backends: Windows (`AddClipboardFormatListener`, `CF_UNICODETEXT`, `PNG`/`CF_DIBV5` via
  WIC), Linux Wayland (`zwlr_data_control_manager_v1`), Linux X11 (`XFixes` `SelectionNotify` on
  `CLIPBOARD`, `INCR` for large payloads), and Linux GNOME Wayland (`org.freedesktop.portal.Clipboard`
  attached to `portalgrab.cpp`'s `RemoteDesktop` session). `auto_backend_t` probes Wayland when
  `active_display_backend() == "wayland"`, then Portal, X11, and Wayland fallback.

## 6. File transfer, lazy clipboard offers & unified drag-and-drop

### 6.1 Host & client folder confinement

* Host inbox: `file_inbox_dir` (default `~/Downloads/Moonlight`); outbox: `file_outbox_dir`
  (default `<inbox>/Outbox`). Created `0700` (POSIX: `st_uid == geteuid()`, no group/other
  write; Windows: protected DACL granting access only to session user, `SYSTEM`, and
  `Administrators`, refusing reparse points, null DACLs, or untrusted ACEs, retained open
  without `FILE_SHARE_DELETE`).
* Client download dir (`~/Downloads/Moonlight`): `0700`, `O_DIRECTORY | O_NOFOLLOW`, extended
  ACL inspection on macOS (`acl_get_fd` refusing non-owner mutation grants) and ancestor
  reparse/DACL checks on Windows.

### 6.2 Resumable inbox uploads (`/sds/v1/files/uploads`)

* `POST /sds/v1/files/uploads` (`{"name","size","sha256"}`) -> `201 {"id","chunk_max","offset":0}`
  (stages `.<id>.part` mode `0600` via `openat` + `O_CREAT|O_EXCL|O_NOFOLLOW`).
* `PUT /sds/v1/files/uploads/{id}?offset=<n>` -> `200 {"offset": n + len}` (or `409 {"error":"conflict","offset": expected}` for resume; incremental `EVP_DigestUpdate`; per-chunk free-space check -> `507`).
* `POST /sds/v1/files/uploads/{id}/complete` -> verifies size & SHA-256 (`422 mismatch` deletes
  `.part`), re-verifies inbox & `.part` identity, writes & flushes Windows `Zone.Identifier`
  (`ZoneId=3`, failing closed if ADS write fails), rechecks `authority_t`, and publishes via
  `renameat2(RENAME_NOREPLACE)` / `linkat` (`name`, `name (1..999).ext`) -> `201 {"name","size"}`.
* `DELETE /sds/v1/files/uploads/{id}` -> `204`.

### 6.3 Outbox downloads (`/sds/v1/files/outbox`)

* `GET /sds/v1/files/outbox` -> `200 {"files":[{"id","name","size","mtime"},...]}` (up to `1000`
  regular non-hidden user-owned files; `id` is an opaque 32-hex token formed from the first
  16 bytes of `HMAC-SHA256(boot_key, name\0size\0mtime_ns\0file_id\0device)`).
* `GET /sds/v1/files/outbox/{id}?offset=<n>&length=<m>` -> `200 application/octet-stream` with
  `X-SDS-File-Size` (and `X-SDS-File-Sha256` on `offset=0`). Client verifies full SHA-256, sets
  `com.apple.quarantine` (`0081;<hex time>;Moonlight;<UUID>`) on macOS or `Zone.Identifier` on
  Windows, enforces `0600` non-executable mode, and publishes without overwrite.

### 6.4 Filename sanitization (both sides)

Validates UTF-8 (rejecting surrogates/overlongs; host also rejects raw inputs `> 1024` bytes
before decoding), normalizes to NFC (`generate_sds_nfc_data.py`), rejects empty names, `.`, and `..`,
replaces `/ \ : * ? " < > |`, NUL, C0/C1, DEL (`U+007F`), and Unicode bidi controls (`U+061C`,
`U+200E..200F`, `U+202A..202E`, `U+2066..2069`) with `_`, strips trailing `.`/spaces, rewrites
leading `.`/`-` to `_`, prefixes Windows reserved stems (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`,
`LPT1..9`, `COM¹²³`, `LPT¹²³`, `CONIN$`, `CONOUT$` on both sides; client also prefixes `CLOCK$`
across all platforms), and shortens
names `> 200` UTF-8 bytes on a code-point boundary while preserving up to a `32`-byte extension.

### 6.5 Client UX & OS file picker fallback

* **Send:** Drag files onto the stream window or press **`Ctrl+Alt+Shift+F`** to open the OS
  file picker (`<= 16` regular files; `Sds::FilePickerGate` ensures local URLs are accepted only while a
  hotkey-opened picker is active and strictly once per opening, and `SdlInputHandler::releaseInputForModalDialog()`
  clears all pressed keys/buttons/axes before opening the dialog). Each source is reopened with `O_NOFOLLOW`.
* **Receive:** Auto-download on `outbox` events defaults on (`sdsautodownload = true`, distinct
  from opt-in native `fileClipboard`, and gated by host `file_transfer` and `file_download`),
  or press **`Ctrl+Alt+Shift+O`** manually. Outbox downloads and lazy file staging share a `1 GiB`
  (`kClientMinFreeSpace`) free-space floor checked at start and before every chunk write.

### 6.6 Native file clipboard, lazy chunked offers & unified XDND drops

See [native-file-clipboard.md](native-file-clipboard.md) for UX and consent details:

* **Permissions & isolation:** Requires explicit per-host consent on macOS (`fileClipboardHosts`),
  a sole active stream (`only_file_clipboard_stream`), `clipboard_write + file_upload` (`client -> host`),
  and `clipboard_read + file_download` (`host -> client`), unified `404 not_found` owner/reader checks
  (`reader_certs` on host offers, `from_client && cert == client.cert` across `cancel`, `entry_start`,
  `entry_chunk`, and pre-parse/`offer->mutex` `complete` without failing another client's offer, plus
  duplicate `complete` -> `409`), and monotonic client `BatchUpload::id` / `LazyFetch::token` stale-callback guards. Legacy small-bundle endpoints
  `GET/PUT /sds/v1/file-clipboard` (`<= 8 MiB` payload / `12 MiB` wire) remain supported: a
  baseline `GET` (no `after`, empty `X-SDS-Clipboard-Epoch`, no `X-SDS-Clipboard-Seq`) returns `204`
  with initial `X-SDS-Clipboard-Epoch` and `X-SDS-Clipboard-Seq`; subsequent `GET ?after=<seq>`
  requests carry `X-SDS-Clipboard-Epoch` only (sending `X-SDS-Clipboard-Seq` on `GET` fails with
  `400 bad_request`), and `PUT` carries both headers (`PUT` sends `{"files":[{"name":"...","data":"<base64>"}]}`),
  returning `409 clipboard_conflict` on stale epoch/sequence.
* **Client -> host lazy offer:** Copying Finder files (`1..16` client / `<= 64` host limit, sum
  `<= file_max`) or large images (`> 256 KiB` on both client `kLazyImageThresholdBytes` and host `lazy_image_threshold`)
  sends metadata only via `PUT /sds/v1/clipboard-offer` (`{"offer_id","kind":"files"|"image","entries":[{"id","name","size"}]}`) -> `200 {"offer_id","generation"}`.
  On X11, recognized background clipboard managers (`qlipper`, `klipper`, `parcellite`, `clipit`,
  `copyq`, `diodon`, `xfce4-clipman`, `gpaste-daemon`, matched heuristically via
  `WM_CLASS`/`WM_NAME`/`_NET_WM_PID` across 4 ancestors) receive `SelectionNotify(None)` without
  pulling bytes, and qualifying `SelectionRequest` targets park and emit `clipboard_pull`.
  On Wayland (`zwlr_data_control_v1`), no requestor identity exists, so clipboard-manager filtering is
  X11-only; Sunshine advertises `x-special/gnome-copied-files` + `text/uri-list` / `image/png` and parks
  up to `8` outgoing `send` pipes (`120 s` pull deadline, `64 KiB` fd-copy for staged PNGs).
  Client streams `4 MiB` chunks via `POST /sds/v1/clipboard-offer/{offer}/entries/{entry}`, `PUT ...?offset=<n>`
  (validating strict HTTP `200` `offset == sentOffset + dataSize` and bi-directional `409` seek/rehash), and
  `POST .../complete` (`{"entries":[{"id","sha256"}]}`), reserving declared unwritten bytes in `staging_budget_t`
  (`file_max`/client, `2 * file_max` global) and `staging_floor = max(file_min_free_space, 64 MiB)` per chunk
  into `$XDG_RUNTIME_DIR/sds-clipboard-stage` when `$XDG_RUNTIME_DIR == /run/user/<uid>` (otherwise `appdata/sds-clipboard-stage`, `0700`/`0600`,
  `3 min` TTL, fd-backed `256 KiB` `INCR` for large PNGs; legacy eager `PUT /sds/v1/file-clipboard`
  uses `/run/user/<uid>/sds-file-clipboard-<token>` without `appdata` fallback), and draining queued drops on completion/cancellation.
* **Host -> client lazy offer:** Host captures up to `64` copied regular files via `O_PATH | O_NOFOLLOW`
  (blocking `.ssh`, `.gnupg`, `Xauthority`, `sds-*-wayland`, and Sunshine config/credential paths; Moonlight caps accepted
  host offers at `16` files via `kFileClipboardCountMax = 16`, dropping offers above `16`) or stages
  `> 256 KiB` PNGs and emits `clipboard_offer`. On native pasteboard data demand, `SdsLazyPasteboardProvider`
  (`NSPasteboardItemDataProvider`) pulls `GET /sds/v1/clipboard-offer/{offer}/entries/{entry}?offset=<n>&length=<m>`
  (verifying `X-SDS-Chunk-Sha256`, `X-SDS-File-Size`, and mandatory final `X-SDS-File-Sha256`; `409` if
  source mutated). Host `image` offers (`33 B <= size <= min(clipboard_image_max, 64 MiB)`, single-entry) are
  never staged to disk and are PNG-validated in memory before publishing; `files` offers track and remove all
  stage directory entries via `fdopendir` on retirement, pumping the run loop up to `4.5 s` or publishing
  concrete quarantined `NSURL`s with a `"Files ready — press Cmd+V"` toast (`60 s` Finder read grace).
* **Unified Drag-and-Drop (`xdnd_drop`, Linux host):** Multi-file drops (`1..16` client / `1..64` host files) map cursor
  position to normalized `[0, 1]` video-rect coordinates `(nx, ny)` (`POST /sds/v1/drops` -> `201`,
  `PUT /sds/v1/drops/{id}?offset=<n>&index=<i>` -> `200`, `POST /sds/v1/drops/{id}/complete` ->
  `200 {"delivered":"xdnd"|"inbox","files":[...]}`), sharing `file_uploads_max_concurrent` with uploads on
  `sds-io` and reserving unwritten bytes in `staging_budget_t`. On Linux X11 (`active_display_backend() == "x11"`),
  Sunshine finds the deepest mapped `XdndAware >= 3` child window (following `XdndProxy`), drives XDND v5
  (`15 s` stage lease on accept), and falls back per-file atomically (`rename_noreplace`, without rolling
  back earlier committed files on a later entry failure; any commit failure returns `507 insufficient_space`)
  to `file_inbox_dir` when unaccepted. On Linux Wayland (`active_display_backend() != "x11"`),
  `POST /sds/v1/drops/{id}/complete` skips X11 XDND and commits directly into `file_inbox_dir`
  (`"delivered":"inbox"`). Current `/drops` staging requires Linux (non-Linux hosts return `507` on
  `POST /sds/v1/drops`; use `/sds/v1/files/uploads` for cross-platform uploads).

## 7. Microphone passthrough (`SdsMic`)

### 7.1 Negotiation & 7.2 Packet format

* Host advertises `sds::mic::FEATURE_FLAG = 0x10000000` (`LI_FF_SDS_MIC`) in RTSP `DESCRIBE` SDP when
  `mic_passthrough` is enabled, a sink is usable, and the paired client holds `mic`.
* Client sends `SETUP streamid=mic/0/0` over `rtspenc://` before `ANNOUNCE`, receiving
  `Transport: server_port=<base+13>` (`48002`) and a distinct 16-hex `X-SS-Ping-Payload`. Mic
  SETUP failures soft-disable mic without aborting the stream.
* Client sends 20-byte `SS_PING` every `500 ms` until audio starts, then every `5 s`. Host binds
  the first valid ping's source `(IP, port)` matching the RTSP peer IP and enforces exclusive binding
  across active mic sessions (`_bind_mutex` rejects an in-use endpoint with `ping_rejected`).
* UDP datagrams (`29..1400 B`): 12-byte big-endian AAD header
  `[u8 version=1, u8 flags=0, u16 reserved=0, u32 sequence_be32, u32 timestamp_be32]` + `tag[16]` + AES-GCM
  ciphertext (`1..1372 B` 48 kHz mono 20 ms Opus VOIP frame, `48 kbit/s` VBR, in-band FEC).
  Key = the mic channel key (the 32-byte session `rikey` unless per-channel keys are negotiated, so AES-256-GCM; the packet cipher also accepts a 16-byte key); 12-byte IV = `LE32(sequence) || 0x00*6 || 'C' || 'M'` (sequence halts
  at `2^32 - 1`). Host enforces active-permission check (`1 s`), bound source endpoint, token
  bucket (`200 pkt/s`, burst `40`), header check, `128`-packet replay window, and GCM tag.

### 7.3 Host & 7.4 Client audio pipelines

* **Host:** Sequence-ordered jitter buffer starts playout at `7` frames (`140 ms`) and caps span
  at `12` frames (`240 ms`, absorbing macOS 5-frame capture bursts; `64`-packet hard cap, `<= 5`
  consecutive FEC/PLC concealed frames). Linux creates a transient PipeWire `Audio/Source`
  (`node.name=sunshine-mic`, priority `3000` via PipeWire client rule `50-sds-microphone-priority.conf`, or ref-counted PulseAudio `module-null-sink` +
  `module-remap-source` fallback with `PA_STREAM_DONT_MOVE`); Windows renders via WASAPI into `CABLE Input` / `Steam
  Streaming Microphone` / `mic_device`.
* **Client (macOS):** `AVAudioEngine` input holds a `NSProcessInfo` latency-critical activity assertion (preventing App Nap throttling in background stream windows), supports optional echo cancellation (macOS 14+ `AVAudioVoiceProcessingOtherAudioDuckingLevelMin`) with automatic raw-capture fallback if VPIO fails in multi-stream sessions and generation-guarded restarts on `AVAudioEngineConfigurationChangeNotification`, `AVAudioConverter` to 48 kHz mono Float32 (setting `channelMap = @[@0]` for `kAudioChannelLayoutTag_DiscreteInOrder` or when voice processing expands channel count), `200 ms` capture queue, and mute hotkey **`Ctrl+Alt+Shift+U`**.

## 8. Video pipeline extensions

### 8.1 Hardware Packed YCoCg-R 4:4:4 (`sdsChromaMode=ycocgr_p010_a1`)

Delivers reversible 8-bit RGB 4:4:4 chroma over hardware GPUs that support 10-bit 4:2:0 (`P010`)
HEVC encode but lack native 4:4:4 hardware encode (such as AMD Radeon VAAPI):

* **Geometry (`compute_ycocgr_a1_layout`):** For logical `W x H` (`>= 64x64`), coded dimensions
  `enc_w = tile_w + half_w` (`tile_w = align64(W)`, `split_x = (W + 1) / 2`, `half_w = align64(split_x)`)
  and `enc_h = 2 * tile_h` (`tile_h = align64(H)`) must fit within `8192x4352` (for example,
  logical `3840x2160` encodes as `5760x4352`).
* **Packing & reconstruction:** Host EGL/GLES shaders (`ConvertYCoCgRPack{Y,UV}.frag`) pack all
  three full-resolution planes into the P010 10-bit luma plane (`[0..tile_w, 0..tile_h] = 4 * Y`,
  `[0..tile_w, tile_h..2*tile_h] = 512 + 2 * Co`, `[tile_w..enc_w, 0..tile_h]` left `Cg` and
  `[tile_w..enc_w, tile_h..2*tile_h]` right `Cg` = `512 + 2 * Cg`; UV plane neutral `512`).
  Client decodes HEVC Main10 P010 via VideoToolbox and reconstructs sRGB in Metal fragment shader
  `ps_draw_ycocgr_a1`.

### 8.2 Adaptive dirty-tile lossless QOI refinement (`GET /sds/v1/tile-refinement`, `SDTR` v1)

* **Polling contract:** `GET /sds/v1/tile-refinement?timeout=<N>` accepts unsigned `timeout`
  seconds (default `25`, clamped to `25`, `0` = immediate non-blocking poll; invalid values
  return `400 bad_request`). Returns `200 application/octet-stream` carrying an `SDTR` v1 batch
  when ready, or `204` (empty body) when idle, timed out, or superseded by a newer poll.

* **Host refiner (`tile_refiner_t` & `SdsTileRefinementWorker`):** Taps captured BGRA frames on a `64x64` grid. Tiles whose
  64-bit FNV-1a (+ `fmix64` avalanche) BGR hash stays unchanged across `3` consecutive inspections
  (initial capture plus `2` subsequent unchanged inspections, `settled_frames == 2`) simulate a
  full-range BT.601 4:2:0 round-trip; tiles with `max(|dR|, |dG|, |dB|) >= threshold` (`0..32`,
  default `10`) are QOI-encoded (`<= 24 KiB`/tile) under a `4 MiB/s` token bucket (`256 KiB`
  max batch, `<= 64` tiles/batch). Motion, cursor overlap (`cursor_rect`), or settling below
  `threshold` immediately emits unthrottled per-tile invalidations (`payload_len = 0`) or batch
  `FLAG_RESET_ALL = 0x0001` (`> 128` invalidations). On client, `CertPinning::wasRejected(reply)`
  stops `SdsTileRefinementWorker` immediately without backoff retries.
* **`SDTR` v1 wire format (little-endian `application/octet-stream`):**
  * 16-byte batch header: `magic[4] = "SDTR"`, `u16 version = 1`, `u16 flags`, `u16 frame_w`,
    `u16 frame_h`, `u16 tile_count`, `u16 reserved = 0`.
  * `tile_count` records (16-byte header + QOI payload): `u32 seq`, `u16 x`, `u16 y`, `u16 w`,
    `u16 h`, `u32 payload_len`.
* **Client GPU stale-tile guard (`cs_validate_tiles`):** Decodes QOI RGB24 into `RGBA8Unorm` storing
  colorimetry-matched `Y_ref` in alpha. Before every Metal draw pass, `cs_validate_tiles` compares
  live decoded video luma against `Y_ref` (`3x3` neighborhood tolerance), clearing stale tiles on
  GPU in `0 ms` before `ps_draw_{biplanar,triplanar}_refined` composites.

### 8.3 True bit-exact lossless video (`GET /sds/v1/lossless-stream`, `SDLL` / `SDCU` / `SDLC` v1)

* **Transport & RTSP coexistence:** `/launch` sets `sdsLosslessMode=1`; `moonlight-common-c` sets
  `sdsLosslessVideo = true` (bypassing `ML_ERROR_NO_VIDEO_TRAFFIC` and dropping stray UDP packets
  on the video socket). Client upgrades `GET /sds/v1/lossless-stream` over `HTTP/1.1` with an
  empty body, `Connection: Upgrade`, and a single `Upgrade: sds-lossless-v1` header (invalid
  upgrade requests return `400 bad_request`; success returns `101 Switching Protocols` with
  `Upgrade` + `Connection: Upgrade` and outbound queue cap `2`). Static inter-frames emit
  **`0` wire bytes**. On each upgrade `ack_pacing_enabled_` starts `false`; sending any `SDLC`
  `ack_frame` activates end-to-end pacing (`<= 2` unacked frames in flight, independent of
  the transport queue cap; the client sends `ack_frame(0)` as its initial sentinel), and nonzero
  `ack_frame(low32_frame_id)` cumulatively clears tracked in-flight frame IDs before subsequent delta encoding.
* **Wire messages (little-endian):**
  1. **`SDLL` frame (`Host -> Client`, 72-byte header + payload):**
     `magic[4]="SDLL"`, `u16 version=1`, `u16 flags` (`0x0001=KEYFRAME`, `0x0002=GPU_ENCODED`),
     `u64 frame_id`, `u64 capture_ts_us`, `u16 width`, `u16 height` (`1..16384`), `u8 tile_size=32`,
     `u8 hash_algo` (`0=none, 1=crc32c, 2=blake3`), `u8 copy_rect_count` (`0..4`), `u8 reserved=0`,
     `u32 dirty_tile_count`, `u32 payload_len` (`<= 128 MiB`), `u8 frame_hash[32]` (canonical
     top-down RGB24). Payload: `copy_rect_count * 12 B` (`u16 src_x, src_y, dst_x, dst_y, w, h`
     vertical scroll bands) + `ceil(total_tiles / 8)` LSB-first skip bitmap + `dirty_tile_count`
     records (`u8 mode`, `u16 len <= 3072`, `payload`):
     * `1 = solid` (`3 B` RGB), `2 = palette` (`2..16` colors + `1/2/4`-bit indices),
       `3 = ycocgr_med_rice` (reversible YCoCg-R + MED spatial predictor + zigzag + adaptive
       Golomb-Rice `k=0..7`, `RICE_ESCAPE_Q=16`), `4 = ycocgr_temporal_rice` (inter-frame YCoCg-R
       residual + adaptive Rice), `5 = raw_rgb24` (`w * h * 3 B`).
  2. **`SDCU` hardware cursor (`Host -> Client`, 28-byte header + optional BGRA8):**
     `magic[4]="SDCU"`, `u16 version=1`, `u16 flags` (`0x0001=VISIBLE`, `0x0002=SHAPE`),
     `u32 serial`, `i16 x`, `i16 y`, `u16 hot_x`, `u16 hot_y`, `u16 width`, `u16 height` (`<= 256`),
     `u32 shape_len` (`width * height * 4` straight-alpha BGRA8). When the client sends `SDLC`
     `set_cursor_mode(1)` in absolute mouse mode, Linux `x11grab` (`XFixesGetCursorImage`) and
     Wayland `wlgrab` (`ext-image-copy-capture-v1` pointer cursor session) omit cursor blending
     from captured desktop frames (`0` dirty video tiles on pointer motion) and stream cursor
     shapes via `SDCU` (host-rate-limited via `cursor_send_budget_t`: `120 pkt/s`, burst `8`, `4 MiB/s`;
     client-clamped to `kMaxDrawnCursorDim = 128` pt preserving aspect ratio, `16 ms` apply gate, and shown
     strictly inside `[0, window_w] x [0, window_h]` via `cursor_fits_in_window`).
  3. **`SDLC` control (`Client -> Host`, 12 bytes):**
     `magic[4]="SDLC"`, `u16 version=1`, `u16 type` (`1=request_keyframe`, `2=set_hash_algo`,
     `3=ack_frame` where any `ack_frame` enables pacing (`0` is the initial sentinel) and nonzero cumulatively acks through the low 32 bits
     of `frame_id`, `4=set_cursor_mode`), `u32 arg`.
* **Host & client acceleration & bounds:**
  * Host `hybrid_encoder_backend_t` dispatches keyframes and large damage above an EMA cutoff
    (`lossless_hybrid_max_cpu_tiles`) to Vulkan / D3D11 / Metal compute shaders and small edits
    to runtime-dispatched `AVX-512` / `AVX2` / `NEON` SIMD, with incremental full-row GF(2)
    `CRC32C` (on CPU; GPU backends compute full-frame GPU `CRC32C`) or `16-way` AVX-512 / `8-way` AVX2 / `4-way` NEON `BLAKE3`.
    On Wayland, `lossless_zero_copy = auto` imports DMA-BUF frames (`DRM_FORMAT_XRGB8888`/`ARGB8888`,
    `1..4`-plane non-disjoint single-BO explicit DRM modifier validated by `validate_dmabuf_frame_planes`, `kMaxDmabufCacheEntries = 3` LRU) directly on the pinned
    Vulkan 1.1 GPU (`vulkan_device_select` + `VK_EXT_physical_device_drm`, no silent GPU fallback):
    `hybrid_encoder_backend_t::encode_frame_dmabuf()` routes all DMA-BUF frames to Vulkan GPU compute,
    computing GPU per-row 256px-segment CRC32C hashes for CPU scroll-band detection (and falling back to RAM
    capture on error). Host validates `frame_analysis_t`, isolates control/early bytes (`<= 4096 B`) per
    `active_stream_id_`, enforces an acquire fence on `lossless_image_pool_t` (`capacity = 6`), cleans up on
    takeover, and re-checks session ownership after stream attach.
  * Client decodes on macOS Metal (`3`-slot async decode ring checking negotiated stream dims and slice buffer sizes,
    off-main-thread `CAMetalLayer` render thread, `3`-lane parallel `Y/Co/Cg` Rice/MED shader, incremental `256`-px
    segment CRC32C, automatic `request_keyframe` fault recovery), Linux Vulkan (precompiled SPIR-V compute + full-frame
    CRC32C + native `VkSwapchainKHR`), Windows D3D11 (CS 5.0 compute + full-frame CRC32C + flip swapchain), or
    multi-threaded scalar CPU decoder. `SdsLosslessClient` enforces negotiated dimensions across all decoders/renderers
    (`3000 ms` mismatch grace), bounds queued frames (`4` / `64 MiB`), survives `std::bad_alloc` by discarding payloads
    and queuing `request_keyframe`, and skips unread `SDCU` cursor payloads when `clientCursor == false`.

## 9. Self-process resource metrics & telemetry (`GET /sds/v1/metrics`)

* **Host endpoint:** `GET /sds/v1/metrics` requires a paired client cert with an active stream
  (`2 req/s` token bucket, `64 KiB` cap, no permission bit). `process_metrics_sampler_t` caches
  samples for `1000 ms` on `sds-io`, inspecting **only** the Sunshine process (`self`, zero
  subprocesses) and returning `200 {"cpu_percent":num|null,"gpu_percent":num|null,"ram_bytes":u64|null,"vram_bytes":u64|null}`:
  * Linux: `/proc/self/stat` + `/proc/self/status` (`VmRSS`) + `/proc/self/fdinfo/*` DRM
    `drm-engine-*` & `drm-resident-vram` (deduplicated by `drm-driver:drm-client-id`), with
    per-PID `dlopen("libnvidia-ml.so.1")` fallback.
  * Windows: `GetProcessTimes`, `GetProcessMemoryInfo` (`WorkingSetSize`), and DXGI
    `IDXGIAdapter3::QueryVideoMemoryInfo` (`vram_bytes`).
  * macOS: `proc_pid_rusage(getpid(), RUSAGE_INFO_V4)` (`cpu_percent`, `ri_phys_footprint`).
* **Client telemetry:** `StreamSessionManager` polls `GET /sds/v1/metrics` and samples each child
  stream PID every `2000 ms` via `processmetrics` (`proc_pid_rusage` on macOS, `/proc/<pid>` +
  DRM `fdinfo` on Linux, Win32 APIs on Windows). On macOS, child Metal renderers emit
  `SDS_CLIENT_GPU {"gpu_percent":...,"vram_bytes":...}` every `1.5 s` over `MOONLIGHT_METRICS_PIPE=1`.

## 10. Client runtime, multi-stream isolation, hotkeys & hardening

* **Multi-window streaming (`StreamSessionManager`, `StreamWindowLaunch`, `WindowActivation`):** When `separateStreamWindow` is active
  (default `true` on desktop environments outside exclusive fullscreen / Big Picture), launching a
  host spawns `<Moonlight> stream sdswindow.<hex(UTF-8 uuid)>.<hex(UTF-8 appName)>` (capped at
  `kMaxConcurrentStreams = 8`, resolved strictly by exact saved UUID, child stderr sanitized and capped
  at `300 chars`) so multiple hosts stream simultaneously without sharing SDL or `moonlight-common-c`
  globals. `MOONLIGHT_CONTROL_PIPE=1` (`FOCUS\n`) + `WindowActivation::prepareAndRaiseProcess`/`raiseSdlWindow`
  bring a running host window (and open file picker) to focus, while sanitized `MOONLIGHT_COMPUTER_NAME` /
  `computerNameResolved` drive dynamic PC window titles (`<name>` on macOS, `<name> - Moonlight` elsewhere).
* **Fleet updater & per-PC overrides (`UpdateManager`, `FleetUpdateDialog`, `StreamingPreferences`):** Overrides are keyed by the pinned host cert SHA-256 fingerprint (`-1` = global
  default), covering encoder, render/capture GPU, resolution match/revert, codec, `VideoMode`
  (`Standard`, `YUV 4:4:4`, `Adaptive Refinement` + `0..10%` tolerance slider, `HDR`, `HDR 4:4:4`,
  `Bit-Exact Lossless`), client lossless decoder (Auto/GPU/CPU; host lossless encoder and hash mode are global), audio, `Display Backend (Linux)` (cleared cleanly by `clearHostOverrides()`), and macOS file-clipboard consent. `UpdateManager` + `FleetUpdateDialog` invoke `sds-installer fleet-status` / `fleet-update` (`--ndjson`) using paired `<sdsBuildCommit>`/`<sdsBuildVersion>` telemetry. UI follows live OS Light/Dark color scheme (`Material` + `TintedImageProvider`).
* **In-stream hotkeys (`Ctrl+Alt+Shift+<Key>`, `Ctrl+Option+Shift+<Key>` on macOS):**
  `Q` quit stream, `E` quit host app & exit stream/Moonlight process, `Z` ungrab input, `X` fullscreen, `S` stats
  overlay (UDP video + HTTPS tiles / `SDLL` lossless stats), `M` mouse mode, `C` hide local
  cursor, `D` minimize, `V` type clipboard text, `L` pointer region lock, `K` system key grab,
  **`O`** download outbox, **`F`** send files via OS picker, **`U`** mute/unmute microphone.
  Optional macOS `Cmd <-> Ctrl` key remap applies to remote key events after local hotkey checks.
* **Protocol & platform hardening:**
  * `moonlight-common-c`: deleted `SimpleStun.c` & `ConnectionTester.c`; `AI_NUMERICHOST` socket
    resolution; strict `strncmp(..., "rtspenc://", 10)` (ENet RTSP refused); fail-closed
    `ENCFLG_ALL` (`SS_ENC_CONTROL_V2 | SS_ENC_VIDEO | SS_ENC_AUDIO`); `LiSetPullVideoDecoderReady`
    queue gating; `PltEncryptMessageAead` bounds & volatile `secureZeroMemory` key zeroization (`OPENSSL_cleanse` is used in `moonlight-qt`).
  * Client: `StartupHardening` (macOS bundle scrubs 50 named code-loading env vars — 18 Qt + 10 SDL + 4 OpenSSL + 10 Vulkan + 8 VA-API/VDPAU/GL/EGL/GLX — plus `SDL*`/`VK_*` patterns, locks mapped non-system `libcrypto` via `OPENSSL_INIT_NO_LOAD_CONFIG`, restricts `QCoreApplication::libraryPaths` to `Contents/PlugIns`, forces Metal Qt Quick + disables shader/QML caches; argv-free `QGuiApplication` on all platforms), `QmlNetworkPolicy` (`qrc:`/`file:`/`data:` `GET`/`HEAD` only, `Text.PlainText` everywhere, sanitized host/adapter/app strings), built-in-resource-only shaders/fonts/`gamecontrollerdb.txt` (`Path::readBuiltinDataFile`), physical-LAN allowlisted WoL (`WakePlan` + OS socket binding), numeric `LanPolicy`, macOS Keychain client key (`kSecAttrSynchronizable = false`, `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`), `<boxart>/<sha256(uuid)>/<appId>.png` containment, and Hardened Runtime signing without `allow-dyld-environment-variables` (`disable-library-validation` on ad-hoc builds motivates `StartupHardening`).
  * Host: `lan_encryption_mode=2`, `wan_encryption_mode=2`, `origin_web_ui_allowed=pc`
    (`127.0.0.1`/`::1` bind), `address_family=ipv4` (`both` when `config_gen.rs` configures an IPv6 controller; `both` logs `IPV6_FAIRNESS_WARNING`), `mdns_advertise=disabled`, `upnp=disabled`, mandatory pre-created
    PBKDF2-SHA256 (`600000` rounds, `0600`) Web UI credentials with `sds_session` lockout continuation & atomic login reservation, zero
    external URLs (`check-no-external-urls.sh`), no package `setcap`, `PREP_COMMAND_TIMEOUT = 60 s` process-tree kill (Windows no-breakaway Job Object), and fail-closed Linux `SUNSHINE_PRIVATE_WAYLAND_INPUT` (`zwlr_virtual_pointer_v1`/`zwp_virtual_keyboard_v1`) +
    `SUNSHINE_PRIVATE_X11_INPUT` XTEST isolation (unconditionally disabling `libvirtualhid` /
    `/dev/uinput`).

## 11. Implementation map

Host (`sunshine/`):

| Path | Content |
| --- | --- |
| `third-party/sds-http-rs/` | Rust Tokio + `rustls` (`aws-lc-rs`) PQ TLS 1.3 HTTP/HTTPS/Upgrade server & C++ header bridge |
| `src/sds/sds.h/.cpp`, `http.h/.cpp`, `auth.h/.cpp`, `permissions.h/.cpp`, `worker.h/.cpp`, `build_info.h/.cpp` | 25-route dispatcher, transport/worker/staging budgets, revocable `authority_t`, `sds`/`sds-io` workers, sanitized build provenance |
| `src/httpcommon.h/.cpp`, `src/process.h/.cpp` | Two-stage `connection_admission_t` fair-share eviction, IPv6 grouping, `host_state_mutex()`, `60 s` prep-command tree kill / Windows job containment |
| `src/sds/events.h/.cpp`, `clipboard.h/.cpp`, `file_clipboard.h/.cpp`, `files.h/.cpp`, `fs*.cpp`, `text.h/.cpp` | Long-poll event hub, UTF-8/NFC/PNG/filename validation, inbox/outbox, `staging_budget_t` & `64 MiB` floor |
| `src/sds/tile_refiner.h/.cpp`, `tile_qoi.h/.cpp` | `SDTR` v1 `64x64` settle, BT.601 chroma-error check, QOI encoder & invalidation queue |
| `src/sds/lossless_codec.*`, `lossless_hash.*`, `lossless_stream.*`, `lossless_gpu_{vulkan,d3d11,metal}.*`, `src_assets/linux/assets/shaders/vulkan/sds_lossless_encode.comp` | `SDLL`/`SDCU`/`SDLC` v1 codecs, hybrid GPU+SIMD (`AVX-512`/`AVX2`/`NEON`), Wayland DMA-BUF Vulkan import, `cursor_send_budget_t`, `CRC32C` & `BLAKE3` |
| `src/sds/metrics.h/.cpp` | Non-blocking `1000 ms`-cached self-process CPU/GPU/RAM/VRAM sampler (`/sds/v1/metrics`) |
| `src/sds/mic.h/.cpp`, `src/platform/linux/{mic_linux.cpp,mic_pipewire.cpp,mic_pipewire_frames.h,mic_sinks.h}`, `src/platform/windows/mic_wasapi.cpp` | AES-GCM (AES-256-GCM) UDP mic receiver, exclusive endpoint binding, replay/rate gates, jitter buffer, PipeWire / isolated PulseAudio `PA_STREAM_DONT_MOVE` / WASAPI sinks |
| `src/video_packed444.h/.cpp`, `src_assets/linux/assets/shaders/opengl/ConvertYCoCgRPack*.frag` | Layout A1 `1.5W x 2H` P010 luma packing & VAAPI HEVC Main10 validation |
| `src/platform/virtualhid_input.{h,cpp}`, `src/platform/linux/protocols/virtual-keyboard-unstable-v1.xml`, `src/platform/linux/{clipboard_wayland.cpp,clipboard_x11.cpp,clipboard_portal.cpp,xdnd_x11.cpp,wayland_display_mode.cpp,wayland_cursor.*,wayland_virtual_input.h,x11_display_mode.cpp,x11_virtual_input.h,vulkan_device_select.*,wlgrab.cpp,x11grab.cpp}` | Wayland `wlr-data-control`/X11/Portal clipboards, XDND v5, `zwlr_output_manager_v1` & XRandR CVT modes, `ext-image-copy-capture-v1` & X11 `SDCU` cursors, Vulkan DRM pinning, confined `wlr`/XTEST input (`src/platform/linux/protocols/virtual-keyboard-unstable-v1.xml`, `src/platform/virtualhid_input.{h,cpp}`) |
| `src/nvhttp.cpp`, `src/confighttp.cpp`, `src/webui_auth.cpp`, `src/rtsp.cpp` | mTLS keep-alive revocation, pairing caps, `/serverinfo` & `/launch` SDS overrides, loopback Web UI, `sds_session` cookies, atomic login limiter, `X-CSRF-Token`, RTSP mic |

Protocol, Client & Installer (`moonlight-common-c/`, `moonlight-qt/`, `installer/`):

| Path | Content |
| --- | --- |
| `moonlight-common-c/src/{RtspConnection.c,PlatformSockets.c,PlatformCrypto.c,VideoDepacketizer.c,VideoStream.c,SdsMic*}` | `AI_NUMERICHOST`, `rtspenc://` & `ENCFLG_ALL`, AEAD & key scrub, pull-decoder gate, `sdsLosslessVideo`, `SdsMic` |
| `app/{startuphardening.*,main.cpp,path.*}`, `app/gui/{qmlnetworkpolicy.*,FleetUpdateDialog.qml,*.qml}` | Mac bundle env/OpenSSL/plugin/Metal hardening, argv-free `QGuiApplication`, `QmlNetworkPolicy`, built-in-only QRC data, `Text.PlainText` UI safety, fleet updater dialog |
| `app/backend/{certpinning.*,lanpolicy.*,wakeplan.*,nvhttp.cpp,sdsclient.*,sdslaunchparams.h,streamsessionmanager.*,streamwindowlaunch.*,windowactivation*,updatemanager.*,processmetrics.*,keychain_mac.*,boxartmanager.cpp}` | PQ TLS 1.3 pinning, LAN/WoL policies, `/sds/v1/*` & tile workers, `/launch` param builders, UUID-encoded multi-stream, `FOCUS` window activation, `UpdateManager`, metrics polling, Keychain & box-art guards |
| `app/streaming/sds/{sdscontroller.*,sdssession.*,sdsfilepicker.*,clipboardsync.*,clipboard_mac.mm,fileclipboard.*,filesanitize.*}`, `app/streaming/sessionquitfilter.h` | Focus-gated clipboard/lazy-offer sync, single-shot `FilePickerGate`, PNG/echo validation, Finder pasteboard provider, sanitizer (`CONIN$`/`CONOUT$`/`CLOCK$`), quarantined `DownloadDir` & XDND, clean Qt/SDL quit teardown |
| `app/streaming/video/{packed444.*,adaptiverefinement*,clientgpumetrics.*,ffmpeg-renderers/vt_metal.mm}` & `app/shaders/vt_renderer.metal` | Packed YCoCg-R A1 & `SDTR` `cs_validate_tiles` Metal shaders, Metal GPU% & VRAM pipe |
| `app/streaming/video/{lossless_client.*,lossless_decoder.*,lossless_cursor.*,lossless_codec.*,lossless_hash.*,lossless_metal.*,lossless_vulkan.*,lossless_d3d11.*}` & `app/shaders/sds_lossless*` | `SDLL`/`SDCU`/`SDLC` upgrade client, `128 pt` window-only `16 ms` cursor controller, scalar CPU decoder, Metal 3-slot async ring (`sds_lossless.metal`), Linux `VkSwapchainKHR`, D3D11 CS 5.0 |
| `app/streaming/audio/{miccapture_mac.mm,miccapture_format_mac.h,micstreamer.*,micsession.*}` | `AVAudioEngine` App Nap assertion, VPIO->raw fallback, route-change restart, channel-0 map, Opus VOIP encoder |
| `installer/src/{archive.rs,cli.rs,config_gen.rs,deps.rs,elevation.rs,fleet.rs,host_deps.rs,installer_ops.rs,native_gui.rs,platform.rs,probe.rs,signing.rs,tui.rs,ui_state.rs,uninstall.rs,validation.rs}` | `sds-installer` CLI/GUI/TUI (`iced 0.13` CPU + EN/RU + Dark/Light), dependency check/install, PQ probe & pairing, Linux/Windows profiles & stale drop-in cleanup, Ed25519 manifest signing & one-click `fleet-update`, and allowlist-enforced uninstaller (`uninstall`) |

## 12. Security checks & automated test coverage

| # | Invariant | Automated Test Coverage |
| --- | --- | --- |
| S1 | `/sds/v1/*` returns `404` on plain HTTP (`47989`); `<sds*>` stripped on HTTP `/serverinfo` | `sunshine/tests/unit/sds/test_sds_http.cpp`, `test_nvhttp_https.cpp` |
| S2 | PQ TLS 1.3 (`MLKEM1024` / `X25519MLKEM768`, `TLS_AES_256_GCM_SHA384` only) enforced; TLS 1.2, classical ECDHE, unpaired certs & redirects rejected; zero HTTP fallback once paired | `sds-http-rs` (`src/http.rs`, `src/server.rs`, `tests/integration_tests.rs`), `tst_certpinning`, `tst_nvhttp`, `tst_sdsclient`, `installer` `probe` tests |
| S3 | Live keep-alive revocation (`401` + close) & revocable worker `authority_t` on stream end / permission change | `test_nvhttp_verified_clients.cpp`, `test_sds_http.cpp`, `test_sds_module.cpp` |
| S4 | Active stream (`409`), global switch (`404`), and per-endpoint permission (`403`) enforced | `test_sds_auth.cpp`, `test_sds_nvhttp_permissions.cpp`, `test_sds_lossless_nvhttp.cpp` |
| S5 | Two-stage fair-share connection admission, IPv6 grouping, `2 s`/`5 s`/`10 s` transport deadlines, body/output/worker memory caps, `60 s` prep-command tree kill & Windows job containment | `sds-http-rs` (`http.rs`, `integration_tests.rs`), `test_sds_http.cpp`, `test_sds_worker.cpp`, `test_httpcommon.cpp`, `test_http_pairing.cpp`, `test_process.cpp`, `test_network.cpp` |
| S6 | Strict Web UI loopback bind (`127.0.0.1:47990`), `X-CSRF-Token` required on POST/DELETE, atomic login reservation, `sds_session` lockout continuation, security headers on `500`, secret redaction | `test_confighttp.cpp`, `test_webui_auth.cpp`, `test_logging.cpp`, Vitest `tests/web/*.test.js` |
| S7 | UTF-8/NFC/bidi/reserved-name (`CONIN$`/`CONOUT$`/`CLOCK$`) file & clipboard validation | `test_sds_sanitize.cpp`, `test_sds_text.cpp`, `tst_sanitizer` |
| S8 | Symlink/reparse refusal, `openat`/`O_NOFOLLOW`, `0700`/`0600` confinement, POSIX ACL & Windows SDDL checks | `test_sds_fs.cpp`, `platform/windows/test_sds_fs.cpp`, `test_sds_files.cpp`, `tst_downloaddir`, `tst_fileclipboard` |
| S9 | No-overwrite `O_EXCL` (`name (n)`), cross-client upload/drop & unified `404` lazy-offer isolation, duplicate `complete` `409`, `staging_budget_t` (`64 MiB` floor), shared `1 GiB` client floor, single-shot picker, X11 clipboard-manager blocking & source-mutation `409` | `test_sds_files.cpp`, `test_sds_module.cpp`, `test_clipboard_x11.cpp`, `tst_downloaddir`, `tst_sdsclient`, `tst_controller`, `tst_filepicker` |
| S10–S13 | Upload/drop shared concurrency & rate limits (`S12`), clipboard UTF-8/PNG IHDR checks (`S13`), global switch `404` / auth caps (`S10`–`S11`) | `test_sds_clipboard.cpp`, `test_sds_auth.cpp`, `tst_clipboard`, `tst_sdsclient` |
| S14 | Received files non-executable; mandatory Windows `Zone.Identifier` (`ZoneId=3`) + macOS `com.apple.quarantine` xattr (and host-string `Text.PlainText` / `QmlNetworkPolicy` confinement) | `test_sds_fs.cpp`, `platform/windows/test_sds_fs.cpp`, `tst_downloaddir`, `tst_sdsclient` |
| S15–S16 | `SdsMic` AES-GCM tag/AAD, `128`-pkt replay window, exclusive ping binding, `PA_STREAM_DONT_MOVE`, `200 pkt/s` cap, full stream-end teardown, simultaneous macOS mic | `sds_hardening_test.c`, `sds_mic_test.c`, `sds_mic_stream_test.c`, `test_sds_mic.cpp`, `test_sds_rtsp.cpp`, `test_sds_module.cpp`, `moonlight-mic-tests` |
| S17 | Lazy host image offers capped at `min(clipboard_image_max, 64 MiB)`, never staged, PNG-checked before pasteboard; lazy files enforce `1 GiB` floor & mandatory `X-SDS-File-Sha256` | `tst_sdsclient` (`lazyHostImageCappedAndAlwaysValidated`, `lazyFetchNeedsFileHashAndFreeSpace`), `tst_controller`, `tst_fileclipboard` |
| S18 | `SDLL` frames mismatched to negotiated dimensions rejected before buffering; queue bounded (`4` / `64 MiB`); OOM drops frame & requests keyframe; Metal/Vulkan/D3D11 bounds & `3000 ms` grace + bounded keyframe desktop resize | `test_lossless_codec.cpp`, `test_metal_lossless.mm`, `test_vulkan_lossless.cpp`, `test_d3d11_lossless.cpp`, `test_lossless_dmabuf_hybrid.cpp`, `test_lossless_scroll_hashes.cpp`, `test_lossless_vulkan_select.cpp`, `test_video.cpp` |
| S19–S20 | Host strings sanitized & rendered as `Text.PlainText`, `QmlNetworkPolicy` blocks remote URLs, zero external URLs (`S19`); shaders, `ModeSeven.ttf` & `gamecontrollerdb.txt` loaded only from `qrc:`/`:/data/`, QML & RHI pipeline caches disabled (`S20`) | `tst_qmlsafety`, `tst_startuphardening`, `tst_sourcepolicy`, `check-no-external-urls.sh` |
| S21 | Hardened source-built `SDL3-3.4.22` & `sdl2-compat-2.32.74` with dynamic API compiled out (`@loader_path/libSDL3.dylib`-only lookup), 50-var bundle env scrub, `OPENSSL_INIT_NO_LOAD_CONFIG`, Metal-only Qt Quick, `qt.conf` plugin confinement, and direct + LaunchServices canary smoke | `tools/test_bundle_sdl_runtime.py`, `tst_startuphardening`, `tst_sourcepolicy`, `moonlight-qt/tests/smoke/macos-bundle-smoke.sh` |
| S22 | `SDCU` hardware cursor accepted only when `clientCursor` enabled, `1..256` px BGRA8 + inside hotspot, drawn `<= 128` pt only while strictly inside stream window, `<= 16 ms` cursor update cadence | `test_wayland_cursor.cpp`, `tst_losslesscursor` / `test_metal_lossless.mm` |
| S23–S24 | Physical-LAN-bound Wake-on-LAN (`WakePlan`, no `255.255.255.255` or non-LAN/VPN interfaces) + `AI_NUMERICHOST` + Keychain non-sync item (`S23`); dual Wayland/X11 switching, confined `zwlr_virtual_pointer_v1`/`zwp_virtual_keyboard_v1`, Wayland `zwlr_data_control_v1` `120 s` lazy clipboard & `/drops` inbox fallback, Packed `YCoCg-R` A1, `SDTR` `cs_validate_tiles`, self-process `/sds/v1/metrics` & `sds::build_info`, `SudoSecret` zeroization, Ed25519 fleet signing, & allowlist uninstaller (`S24`) | `sds_hardening_test.c`, `tst_lanpolicy`, `tst_streamsessionmanager`, `test_session_overrides_and_modes.cpp`, `test_sds_config.cpp`, `test_packed444.*`, `test_tile_refiner.cpp`, `test_metal_refinement.mm`, `test_sds_metrics.cpp`, `test_sds_build_info.cpp`, `tst_nvhttp`, `tst_preferences`, `tst_updatemanager`, `installer` Rust + bootstrap + `audit-pii` suites |

**Windows host acceptance:** Windows host builds and unit targets are **built in CI, not verified live**; see [windows-acceptance.md](windows-acceptance.md).

## 12a. Cryptography (CNSA 2.0)

Specification of what the merged code does (host: `sunshine/src/{crypto,nvhttp,httpcommon,rtsp,stream}.cpp`, `sunshine/src/sds/mic.cpp`,
`third-party/sds-http-rs/src/tls.rs`; client: `moonlight-qt/app/{backend/certpinning.cpp,backend/cnsa2pqc.cpp,backend/identitymanager.cpp,backend/nvhttp.cpp,backend/nvpairingmanager.cpp,streaming/session.cpp}`,
`moonlight-common-c/src/{Connection,RtspConnection,SdpGenerator,AudioStream,PlatformCrypto,SdsMic*}.c`; installer: `installer/src/{config_gen,installer_ops,pqc,probe}.rs`).
User-facing summary: [SECURITY.md](../SECURITY.md#cryptography-cnsa-20).

* **Suite id:** `CNSA-2.0-MLKEM1024-X25519-MLDSA87-ED25519-SLHDSA256F-AES256GCM-SHA384` (also `sdsCnsa2Suite` in `/serverinfo`; `sdsCnsa2Required` reports `require_cnsa2`).
* **Default strict enforcement (`require_cnsa2 = enabled`):** `require_cnsa2` defaults to `enabled` in Sunshine (`config.cpp`), `sds-installer` (`--no-require-cnsa2` to override), and all host profile templates.
* **TLS (`47984`, `47990`; Rust `rustls` + `aws-lc-rs`):** TLS 1.3 only, groups `MLKEM1024` and `X25519MLKEM768`, cipher suite `TLS13_AES_256_GCM_SHA384`, no tickets or resumption. The client (`CertPinning`, Qt/OpenSSL) sets the same groups and suite and aborts a handshake that is not TLS 1.3 with a 256-bit AES-GCM cipher; the installer `probe` uses the same provider and also proves that classical-only, TLS 1.2 and AES-128/ChaCha20 handshakes fail.
* **Identities & automatic rotation:** new host certificates are ECDSA P-384 signed with SHA-384 (`gen_cnsa2_tls_creds`); new client identities are P-384 / SHA-384 (`IdentityManager`). At startup and during `sds-installer` upgrades with `require_cnsa2 = enabled`, non-compliant legacy certificates (such as RSA-2048/SHA-256) are backed up (`*.legacy.bak*`) and replaced with ECDSA P-384 / SHA-384 credentials (requiring client re-pairing). EC keys >= 384 bits, RSA >= 3072 bits (SHA-384+), and FIPS 204/205 keys (`ML-DSA-*`, `SLH-DSA-*`) satisfy `is_cnsa2_compliant_cert()`.
* **Pairing (`/pair-v2`):** When `require_cnsa2 = enabled`, pairing runs exclusively over TLS 1.3 `/pair-v2` (`init` -> `confirm`, HKDF-SHA384 transcript keys + AES-256-GCM + SHA-384 signature bound to server certificate SHA-384 and user PIN); legacy HTTP/ECB `/pair` returns `403` and `47989/tcp` stays closed. Legacy `/pair` remains gated behind `require_cnsa2 = disabled`.
* **Session key & AAD:** the Moonlight client draws 32 random bytes per session (`rikey`), always sets `requireCnsa2`, sends `sdsGcmAad=1` and `sdsChannelKdf=1` when supported, verifies `<sdsGcmAad>1</sdsGcmAad>` and `<sdsChannelKdf>1</sdsChannelKdf>` on `/launch`/`/resume` (failing closed otherwise), and refuses a non-Sunshine host or a stream without AES-256-GCM, encrypted RTSP (`corever >= 1`), control, video and audio.
* **Per-channel keys (`sdsChannelKdf=1`):** When `sdsChannelKdf=1` or `sdsKemCt` is negotiated with a 32-byte `rikey`, both host and client derive 5 independent 32-byte channel keys via `HKDF-SHA384(master_secret, salt = big_endian_4B(rikeyid), info = label)` using labels `sds-stream-control-v2`, `sds-stream-video-v2`, `sds-stream-audio-v2`, `sds-stream-mic-v2`, and `sds-stream-rtsp-v2`. Audio uses a monotonic 64-bit big-endian counter (sent in front of each packet, IV = counter, two zero bytes, `'H' 'A'`) with a 512-packet client replay window; the microphone (`sds::mic::session_t`) supports both 16-byte and 32-byte AES-GCM keys with a 128-packet replay window.
* **Hybrid session KEM (`sdsKemCt` & `<sdsKem>1</sdsKem>`):** `sdsKemCt` = `hex(ML-KEM-1024 ciphertext) : hex(X25519 ephemeral public key)`. Sunshine regenerates its PQC KEM/signature identities in memory on each process start (never persisted). Right before `/launch` or `/resume` (never during background polling), if both host and client support OpenSSL 3.5+ PQC algorithms, the client requests `/serverinfo?sdsPqcManifest=1`, verifies the signed manifest, encapsulates `kem_ss = HKDF-SHA384(ml_ss || x_ss || ml_ct || eph_pub || host_ml_pk || host_x_pk, salt = "sds-cnsa2-hybrid-kem-v2", info = "ML-KEM-1024+X25519")`, and derives `combined_key = HKDF-SHA384(kem_ss || rikey, salt = "sds-cnsa2-session-kem-v2", info = rikey_hex_ascii)`. The client sends `sdsKemCt` on `/launch`/`/resume`, requires `<sdsKem>1</sdsKem>` in the response (failing closed on `403` otherwise), and commits `combined_key` to the active stream config only after the HTTP call succeeds (cleaning all temporary buffers with `OPENSSL_cleanse`). An invalid ciphertext rejects the launch on the host.
* **Signed manifest (`/serverinfo?sdsPqcManifest=1`):** On OpenSSL 3.5+, the host returns `sdsPqcCertSha384`, `sdsPqcKemPk`, `sdsPqcSigPk`, `sdsSlhDsaPk`, `sdsPqcHybridSig` (ML-DSA-87 + Ed25519, both must verify; 24-byte NUL-terminated domain `"sds-cnsa2-hybrid-sig-v2\0"`) and `sdsPqcSlhSig` (SLH-DSA-SHA2-256f, 17-byte context `"sds-cnsa2-root-v2"`) over UTF-8 `suite:cert_sha384:kem_pk:sig_pk:slh_pk`, checking `sdsPqcCertSha384` in constant time against the pinned TLS leaf cert's SHA-384. `sds-installer` (`pqc.rs`) verifies its own signed pairing manifest (epoch anti-downgrade, host id, certificate SHA-384, pinned SLH-DSA root and hybrid key) and signed release manifests with the same primitives.
* **OpenSSL < 3.5:** lacks ML-KEM, ML-DSA, SLH-DSA or signature context strings; the host's optional primitives fail closed (no key pair, no manifest, `sdsKemCt` rejected), and legacy OpenSSL clients fail closed if a host unexpectedly sends a PQC manifest. TLS 1.3 key exchange is unaffected (`aws-lc-rs`; macOS/Windows/Ubuntu 26.04 clients bundle/use OpenSSL 3.5+).

## 13. Revision log

* **`2026-11-21`:** Initial host/client v1 contract for `/sds/v1/{capabilities,events,clipboard,files/*}`, encrypted UDP `SdsMic`, sanitizer, `0700`/`0600` confinement, and hardening defaults.
* **`2026-11-24`:** Added `/serverinfo` encoder/adapter discovery, `/launch` session overrides (`sdsEncoder`, `sdsAdapter`, `sdsHevc`, `sdsMatchRes`, `sdsRevertRes`), opt-in `file_clipboard` / `lazy_clipboard` (`/sds/v1/clipboard-offer*`), X11 clipboard-manager blocking, and `/sds/v1/drops*` XDND v5 delivery.
* **`2026-12-03`:** Comprehensive sync with production codebase: documented `sds-http-rs` Rust Tokio/`rustls` PQ TLS 1.3 (`X25519MLKEM768`) server (replacing `Simple-Web-Server`), live keep-alive revocation, 4-layer memory budgets, strict Web UI `X-CSRF-Token`, all 25 `/sds/v1/*` routes, Hardware Packed YCoCg-R 4:4:4 (`ycocgr_p010_a1`), Adaptive Dirty-Tile Lossless QOI Refinement (`SDTR` v1 + Metal `cs_validate_tiles`), Bit-Exact Lossless Video (`SDLL`/`SDCU`/`SDLC` v1 + hybrid GPU/SIMD + X11 hardware cursor), self-process `/sds/v1/metrics` & client GPU telemetry, multi-window child-process isolation (`StreamSessionManager`), OS file picker (`Ctrl+Alt+Shift+F`), and full cross-repo test matrix.
* **`2026-12-04` (Display Backend Switching):** Added dual headless Wayland (`labwc` + `wlr` DMA-BUF, default) + X11 (`:97` `dummy`, fallback) virtual Linux host support: `host_display_backend`, `<sdsDisplayBackends>`, `<sdsDefaultDisplayBackend>`, `/launch`/`/resume` `sdsDisplayBackend`, `zwlr_output_manager_v1` resize/revert, `zwlr_data_control_v1` Wayland clipboard/`file_clipboard`, private `zwlr_virtual_pointer_v1`/`zwp_virtual_keyboard_v1` input (no `/dev/uinput`), Moonlight per-host `Display Backend (Linux)` selector (shown only for Linux dual-backend hosts), and `sds-installer` `linux-virtual-wayland` + dual-display option.
* **`2026-12-08` (Hardening, Wayland Zero-Copy, Focus & Fleet Update Sync):** Synced Sunshine PR #6/#8/#10/#11 + Wave 1/4 fixes (two-stage fair-share admission, IPv6 grouping, Web UI `sds_session` & atomic login limiter, `host_state_mutex`, `60 s` prep-command tree kill, `staging_budget_t`/`64 MiB` floor, unified `404` lazy-offer isolation, production `mic::sink_available()` probe, runtime `SUNSHINE_ASSETS_DIR` override & FreeBSD `KERN_PROC_PATHNAME` build-info lookup, Wayland DMA-BUF zero-copy `SDLL` & `ext-image-copy-capture-v1` `SDCU`, `VK_EXT_physical_device_drm` GPU pinning, paired `<sdsBuildCommit>`/`<sdsBuildVersion>` telemetry, 6 updated upstream CI workflows), Moonlight PR #5/#8/#10/#11 + Wave 1/4 fixes (`StartupHardening` 50-var env scrub, `QmlNetworkPolicy`, `WakePlan`, `StreamWindowLaunch` UUID argv, focus-gated clipboard, single-shot `FilePickerGate`, mandatory `X-SDS-File-Sha256` & shared `1 GiB` floor, client SDLL/cursor bounds, `MOONLIGHT_CONTROL_PIPE=1` `FOCUS` & titles, `StreamSessionManager` host-metrics stall watchdog & kill escalation, `SessionQuitFilter`, `AVAudioEngine` App Nap/VPIO-fallback/route-change resilience, `FleetUpdateDialog`/`UpdateManager` elide & `--dest-app`, v6.3.0 UI `buildCommit` display, hardened source-built `SDL3`/`sdl2-compat` passing `macos-bundle-smoke.sh`), and `sds-installer` signed fleet-update orchestrator + stale drop-in cleanup + `profiles/windows-host/` multi-controller firewall & SDDL hardening.
* **`2026-12-09` (Dynamic Resolution Adaptation, UI Mutual Exclusivity & Patch Version Bump):** Added `<sdsStreamWidth>`/`<sdsStreamHeight>` negotiated stream dimensions on `/launch` & `/resume`, multi-head/multi-GPU `output_name` & `sdsCaptureAdapter` target output selection in Wayland/X11 mode switchers, Windows `sdsMatchRes`/`sdsRevertRes` session override integration, `SDTR` Wayland VRAM sidecar BGRA8 readback & aspect-preserving bilinear rescaling on mismatched capture/stream sizes, client bounded dynamic `SDLL` keyframe desktop resize (`64..7680x4320`) across all 4 renderers + `Session`/`SdlInputHandler`, even-dimension normalization, strict UI mutual exclusivity with explicit override notices & per-PC override badges (`SettingsView.qml` & `PcView.qml`), and patch version bumps (`Moonlight v6.3.2`, `sds-installer v0.1.1`, `sds-http-rs v0.1.1`).
* **`2026-12-13` (CNSA 2.0 documentation):** Documented `MLKEM1024` / `X25519MLKEM768` with `TLS_AES_256_GCM_SHA384` only, ECDSA P-384 identities, AES-256-GCM streams with 32-byte session keys, and PQC pairing/release manifests (section 12a, `SECURITY.md`).
* **`2026-12-17` (CNSA 2.0 Strict Defaults, `/pair-v2`, Client PQC KEM/Manifest, GNOME Installer & `v0.1.2`):** Synced strict CNSA 2.0 defaults (`require_cnsa2 = enabled`), TLS 1.3 `/pair-v2`, automatic legacy cert rotation, 5-channel HKDF-SHA384 (`sdsChannelKdf=1` + 32-byte mic keys), `sdsGcmAad=1`, client `/serverinfo?sdsPqcManifest=1` (ML-DSA-87 + Ed25519 + SLH-DSA-SHA2-256f) and `sdsKemCt` / `<sdsKem>1</sdsKem>` (ML-KEM-1024 + X25519 6-component IKM) with Sunshine manifest hex fix, first-class `linux-physical-gnome` support in `sds-installer`, and `v0.1.2` release bump.
