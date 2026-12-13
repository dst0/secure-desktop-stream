# SDS transport admission and lifetime budget

Status: Current (`2026-12-08`; transport engine migrated from `Simple-Web-Server` to `sds-http-rs`, updated for two-stage `connection_admission_t` & staging-space reservations).

The worker queue budget starts too late to bound HTTPS transport memory by itself. A paired peer
can open many connections, announce large `Content-Length` bodies and stop sending, or stop
reading responses after a worker finishes. Those socket/body buffers exist outside the worker
queue and retain memory independently of queued job count.

Originally (`2026-11-22`), narrow admission and lifetime hooks were added to the C++
`Simple-Web-Server` adapter. Subsequently, `Simple-Web-Server` was completely removed and replaced
in-tree by **`sunshine/third-party/sds-http-rs`** (`tokio` multi-threaded runtime + `rustls 0.23`
(`>= 0.23.25`, locked `0.23.46`) + `aws-lc-rs` + `httparse`), which implements strict post-quantum TLS 1.3 (`MLKEM1024` / `X25519MLKEM768` and `TLS_AES_256_GCM_SHA384` only,
zero session resumption), single-deadline header reads, and raw HTTP `101 Switching Protocols`
stream upgrades while preserving and enforcing the exact C++ `sds::http::transport_budget_t`
four-layer admission contract below.

## Contract (`sds-http-rs` + `src/sds/http.cpp`)

1. **Two-stage connection admission, fair-share eviction & IPv6 grouping (`http::connection_admission_t`):**
   Separate `pre_auth` and `authenticated` pools protect servers (`nvhttp` HTTP `47989`, `nvhttp` mTLS
   HTTPS `47984`, and `confighttp` Web UI `47990`) without refusing legitimate newcomers when idle
   slots fill:
   - `pre_auth` defaults to `64` base capacity (`pre_auth_per_source = 8` on `47984`/`47989` and `16` on
     `47990`; `loopback_is_one_source = true` coalescing all `127.0.0.0/8` & `::1` aliases into `"loopback"`),
     and `authenticated` has an independent `64`-connection budget (plus `8` authenticated mTLS
     connections per paired certificate on `47984`). `HTTP_MAX_REQUESTS_PER_CONNECTION = 4` limits plain
     HTTP `47989` keep-alive requests per socket.
   - `connection_source()` normalizes IPv4-mapped IPv6 to IPv4 and groups shared IPv6 prefixes (`fe80::/64%scope`,
     on-link `/64` matching server `local_address`, and off-link `/56` buckets), capping any shared-prefix
     IPv6 group at `max(1, pre_auth / 2) = 32`. When saturated, dynamic fair-share eviction
     (`fair = max(1, pre_auth / active_groups)`) displaces unprotected sockets first; ONLY running
     handlers (after full request receipt) and parked responses (such as `/pair` PIN wait) are marked busy,
     allowing the pool to grow up to `2 * pre_auth = 128` before evicting from the heaviest group.
   - Connection leases (`CxxConnectionGuard` -> `connection_t`) live for the entire TCP/TLS lifetime,
     including idle keep-alive periods.
2. **TLS handshake, pre-auth lifetime & single-deadline header read:** `sds-http-rs` enforces a
   `2 s` TLS handshake + first-byte deadline (`timeout_handshake_ms`), a `10 s` total pre-auth
   lifetime (`pre_auth_lifetime_ms`, lifted by `mark_authenticated()` and paused for parked responses),
   and reads request headers into a buffer capped at `64 KiB` (`<= 512` headers) under a single fixed `5 s`
   (`timeout_request`) deadline across all `read()` calls so 1-byte slowloris drips cannot extend header reads.
   Canonical `\r\n` line endings are required; HTTP/1.0 and HTTP/1.1 are accepted, `Host` is mandatory for HTTP/1.1,
   duplicate `Host` is rejected for both, and the lossless upgrade requires HTTP/1.1.
3. **Pre-body framing & path-scoped size gate (`on_request_header`):** Any `Transfer-Encoding`
   header, duplicate/non-decimal/overflowing `Content-Length`, non-`/sds` GameStream HTTPS body
   `> 64 KiB` (`nvhttp::HTTP_MAX_REQUEST_SIZE`), or `/sds*` body above `sds::max_request_body_size()`
   (`max(file_chunk_max, clipboard_image_max, clipboard_text_max, file_clipboard ? 12 MiB : 0) + 64 KiB`,
   default `16 MiB + 64 KiB`) is rejected before body allocation and closes the connection.
4. **Input reservation (`2x` declared length):** Before Rust allocates and reads the request body,
   `on_request_header` reserves `2 * Content-Length` bytes plus `1` active request slot (`<= 64`
   global, `<= 8` per certificate) against the `256 MiB` global and `128 MiB` per-certificate byte
   budgets, covering both the Rust/C++ request buffer and the worker dispatch payload copy.
5. **Output reservation (`2x` serialized body):** Before copying a serialized reply into the
   outbound response buffer, `lease->response(body.size())` reserves `2 * response_body_size`
   against the same `256 MiB` / `128 MiB` budget. If reservation fails, `response.abort()` closes
   the connection without allocating another large output buffer.
6. **Socket-drain lifetime, parked wait-limits & raw HTTP upgrade handoff:** Rust holds `CxxRequestGuard`
   until asynchronous `stream.write_all(&wire_bytes)` + `stream.flush()` completes (or fails/times out
   under `timeout_content = 30 s` on plain HTTP `47989` / Web UI `47990`, or `35 s` across the entire paired mTLS
   `47984` `https_server` instance via `sds::http::transport_limits_t::content_timeout`, overriding `30 s` `timeout_content`), so an unreading TLS peer holds its own
   quota rather than freeing it when the C++ worker finishes. Parked responses (such as unauthenticated
   `/pair` PIN wait) can outlive `timeout_content` via `Response::set_wait_limit()`
   (`PAIRING_SESSION_TIMEOUT = 5 min`) while
   watching peer EOF so closed clients release state promptly. For `GET /sds/v1/lossless-stream`
   (`101 Switching Protocols`), `Response::upgrade_raw` flushes the `101` header, releases the HTTP
   `req_guard`, retains `conn_guard` for connection accounting, uses `send_replace(true)` so early
   `RawStreamHandle::close()` calls before loop subscription still shut down the socket, and bounds
   outbound frames via a `capacity = 2` Tokio channel (`10 s` write timeout).
7. **Second-stage worker queue gate & staging reservation (`src/sds/sds.cpp`, `src/sds/file_clipboard.cpp`):**
   Independently caps queued/executing jobs across `sds` and `sds-io` threads (including `GET /sds/v1/metrics`
   on `sds-io`, re-checking `deferred_failure` on execution) at `32` jobs / `128 MiB` globally and `4` jobs /
   `64 MiB` per client (`429 rate_limited`, `Retry-After: 1`). Additionally, `staging_budget_t` reserves
   declared unwritten bytes across open drops and client lazy clipboard offers (`file_max` per client,
   `2 * file_max` global), enforcing `staging_floor = max(file_min_free_space, 64 MiB)` on stage creation
   and on every chunk write (`507 insufficient_space`), while `drop_create` and `upload_create` re-check
   shared `file_uploads_max_concurrent` atomically on `sds-io`.

At the maximum `64 MiB` raw clipboard body, the `2x` input reservation consumes exactly the
default `128 MiB` per-client byte limit.

## Automated Regression Coverage

* **`sunshine/third-party/sds-http-rs` (`cargo test`, `20` tests):** Unit (`8`) and loopback mTLS integration (`12`) tests
  covering PQ `MLKEM1024`/`X25519MLKEM768` + `TLS_AES_256_GCM_SHA384` enforcement, classical KEX & TLS 1.2 rejection, slowloris single
  deadline, `2 s` handshake/first-byte deadline, `10 s` pre-auth lifetime & eviction, parked responses
  outliving `timeout_content` + peer EOF, IPv6 link-local scope preservation, NUL/bare-LF/`obs-fold`/`Transfer-Encoding`/duplicate-`Host` framing rejection,
  keep-alive lease release, and `101 Switching Protocols` bidirectional upgrade backpressure + early close.
* **`sunshine/tests/unit/{sds/test_sds_http,test_nvhttp_https,test_httpcommon,test_http_pairing,test_confighttp}.cpp`:** Loopback mTLS & flood/admission tests
  covering two-stage `connection_admission_t` fair-share eviction, IPv6 `/56` & on-link `/64` grouping,
  partial-body reservation, per-client vs cross-client budget isolation, slow-TLS-reader output retention
  until socket drain, timeout/reset recovery, live keep-alive client revocation (`401` + close),
  pairing session fair-share replacement & dead-connection cleanup, `host_state_mutex()` serialization, and payloads above `5 MiB`.
