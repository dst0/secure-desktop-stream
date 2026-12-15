# End-to-end acceptance

This is the acceptance specification for a host + client pair, and the tool that runs it:
`tools/e2e/sds_e2e.py`. Every release that is installed on a host is accepted with it.

## Test identity and pairing

The run never uses the owner's client identity, Keychain item or pairing. It creates its own:

- A dedicated client folder per host (`--client-root`, default `~/.local/state/sds-e2e/<host>`,
  mode 0700) holds `portable.dat`, so the client keeps its settings there. The client creates
  its own test identity on first start: the certificate goes into that folder's `Moonlight.ini`,
  the private key into a Keychain item the client creates itself, so no Keychain prompt appears.
- `pair` also creates the harness's own P-384 identity in `<folder>/api/` (key mode 0600) for the
  `serverinfo` requests of F1 and F10, then executes real TLS 1.3 `/pair-v2` handshakes for both
  `sds-e2e-<label>` (via `Moonlight pair --pin`, which pins the verified host certificate into
  `Moonlight.ini`) and `sds-e2e-<label>-api` (via `/pair-v2`), approving each PIN over an
  SSH-tunneled pinned TLS 1.3 connection to Sunshine Web Admin (`/api/pin`) and copying the owner's
  permissions via `/api/clients/permissions`. No host state file edits or service restarts.
- `unpair` removes both named devices again; delete the client folder afterwards to drop the
  test identities.

No private key is printed or copied off the client.

## Flows and pass criteria

| ID | Flow | Pass when |
|---|---|---|
| F1 | Pair (test identity) | `serverinfo` requested with the harness's own test identity (`sds-e2e-<label>-api`) reports `PairStatus` 1 over TLS 1.3 with an ML-KEM group and `TLS_AES_256_GCM_SHA384`; the client's `list` with its test identity shows the `Desktop` app. |
| F2 | Connect | `stream <host> Desktop` starts; the host logs `CLIENT CONNECTED` for the test client, video encryption enabled, a hardware encoder; the client logs decoded frames. |
| F3 | Video | At least 10 s of stream with decoded frames > 0 and no decoder errors in the client log. |
| F4 | Audio | The host starts audio capture (Opus initialized) and, on disconnect, logs no sink error (for example `Couldn't set default-sink`). |
| F5 | Clipboard text, client → host | Unique text put on the client's pasteboard while the stream window has focus appears on the host's clipboard within 5 s. |
| F6 | Clipboard text, host → client | Unique text set on the host's clipboard appears on the client's pasteboard within 5 s. |
| F7 | File, host → client | A unique file dropped in the host outbox arrives in `~/Downloads/Moonlight` with the same SHA-256, quarantined, without any save dialog. |
| F8 | Disconnect | Quitting the client ends the session: the host logs `CLIENT DISCONNECTED` (ENet disconnect) or, when it ends the session itself, `stopped watching the host clipboard`. |
| F9 | Reconnect | A second `stream` after F8 connects again (F2 criteria). |
| F10 | Display backends | `serverinfo` advertises exactly the backends expected for the host (`display_backends` in `hosts.json`), the default is one of them, and so the client shows the Display Backend selector when there is more than one. Seeing the selector on screen is part of the attended pass. |
| F11 | Input (attended) | A click and typed text in the stream window reach the host: the acceptance fixture (`tools/desktop-acceptance-fixture.py`) counts the click and sees the text. Needs the owner's approval for desktop control on the client Mac. |
| F12 | Microphone (attended) | Client microphone audio reaches the host's SDS microphone source (non-zero RMS over 3 s). Uses the client Mac's real microphone. |

F1–F10 run unattended. F11 and F12 need the owner at the client (desktop control approval,
microphone). The client's pasteboard is snapshotted before the run and restored after the client
has exited; test files are deleted on both sides afterwards.

## Running

Build the two helpers once: the settings helper (Homebrew Qt 6) and `pbsnap`, which snapshots
every item and type of the client's pasteboard before a run and restores it after the client exits:

```bash
(cd tools/e2e/qsettings-ini && mkdir -p build && cd build && qmake6 .. && make)
```

```bash
mkdir -p tools/e2e/pbsnap/build && swiftc -O -o tools/e2e/pbsnap/build/pbsnap tools/e2e/pbsnap/pbsnap.swift
```

`tools/e2e/pbsnap/test-pbsnap.sh` checks the round trip on a private named pasteboard; it never
touches the general one. A run refuses to start without `pbsnap`.

The client's screen must be unlocked for F5/F6: clipboard sync only runs while the stream window
has focus, so on a locked screen the run reports them as SKIP (attended).


```bash
python3 tools/e2e/sds_e2e.py --config <hosts.json> pair --host <name>
python3 tools/e2e/sds_e2e.py --config <hosts.json> run --host <name>
python3 tools/e2e/sds_e2e.py --config <hosts.json> unpair --host <name>
```

`hosts.json` (kept with the host's private configuration, not in this repository):

```json
{
  "client_app": "~/Applications/Moonlight Secure Desktop.app",
  "openssl": "/opt/homebrew/bin/openssl",
  "hosts": {
    "example": {
      "ssh": "user@host",
      "address": "192.168.1.10",
      "unit": "sds-example-sunshine.service",
      "state_file": "~/.config/sds-example-sunshine/sunshine_state.json",
      "server_cert": "~/.config/sds-example-sunshine/server.pem",
      "log_file": "~/.config/sds-example-sunshine/sunshine.log",
      "outbox_dir": "~/Outbox",
      "session_env": "/run/user/1000/sds-example-wayland/env.sh",
      "admin_user": "admin",
      "web_port": 47990,
      "display_backends": ["wayland", "x11"]
    }
  }
}
```

Set `SDS_E2E_ADMIN_PASSWORD` (or omit it to be prompted interactively) when running `pair` so it
can approve `/api/pin` requests over the pinned SSH tunnel. The run writes a report (per flow:
PASS/FAIL and the evidence) to `--report`.

`openssl` must be 3.5 or newer (ML-KEM); the macOS system LibreSSL cannot reach a hardened host.

## Lessons from the first runs

- Wrap every client launch, including one-off experiments, in the pasteboard snapshot: clipboard
  sync can overwrite the owner's pasteboard the moment a stream window takes focus.
- A locked client screen is not a failure of F5/F6; the harness reports SKIP so the attended pass
  covers them.
- The CLI `quit` used to hang because only a later host poll completed it (fixed in the client).
- F10 caught hosts that never offered the backend selector: in a systemd user unit with
  `InaccessiblePaths=`, root-owned files appear as uid 65534, so a root-owned
  `SUNSHINE_DISPLAY_SWITCH_CMD` script was rejected without a log line.
