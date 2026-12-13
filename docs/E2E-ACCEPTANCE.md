# End-to-end acceptance

This is the acceptance specification for a host + client pair, and the tool that runs it:
`tools/e2e/sds_e2e.py`. Every release that is installed on a host is accepted with it.

## Test identity and pairing

The run never uses the owner's client identity, Keychain item or pairing. It creates its own:

- A dedicated client folder (`--client-dir`) holds `portable.dat`, so the client keeps its
  settings there and its private key in its own Keychain item (created by the client itself,
  so no Keychain prompt appears).
- `pair` generates an ECDSA P-384 test identity, writes it and the host entry (host UUID,
  LAN address, pinned server certificate) into that folder with `tools/e2e/qsettings-ini`,
  and adds the test certificate as a named device `sds-e2e-<label>` to the host's paired
  clients (Sunshine stopped while its state file is edited, backup kept, then restarted).
- `unpair` removes that named device again and deletes the folder. No PIN, no web UI login.

The private key never leaves the client folder (mode 0700) and is never printed.

## Flows and pass criteria

| ID | Flow | Pass when |
|---|---|---|
| F1 | Pair (test identity) | The host lists `sds-e2e-<label>` as enabled; the client's HTTPS request with the test identity is accepted (paired) over TLS 1.3 with ML-KEM and AES-256-GCM. |
| F2 | Connect | `stream <host> Desktop` starts; the host logs `CLIENT CONNECTED` for the test client, video encryption enabled, a hardware encoder; the client logs decoded frames. |
| F3 | Video | At least 10 s of stream with decoded frames > 0 and no decoder errors in the client log. |
| F4 | Audio | The host starts audio capture (Opus initialized) and, on disconnect, logs no sink error (for example `Couldn't set default-sink`). |
| F5 | Clipboard text, client → host | Unique text put on the client's pasteboard while the stream window has focus appears on the host's clipboard within 5 s. |
| F6 | Clipboard text, host → client | Unique text set on the host's clipboard appears on the client's pasteboard within 5 s. |
| F7 | File, host → client | A unique file dropped in the host outbox arrives in `~/Downloads/Moonlight` with the same SHA-256, quarantined, without any save dialog. |
| F8 | Disconnect | Quitting the client ends the session: the host logs `CLIENT DISCONNECTED`, no stream ports stay open. |
| F9 | Reconnect | A second `stream` after F8 connects again (F2 criteria). |
| F10 | Display backends | `serverinfo` advertises every compiled display backend (`sdsDisplayBackends`) and the client shows the Display Backend selector for hosts with more than one. |
| F11 | Input (attended) | A click and typed text in the stream window reach the host: the acceptance fixture (`tools/desktop-acceptance-fixture.py`) counts the click and sees the text. Needs the owner's approval for desktop control on the client Mac. |
| F12 | Microphone (attended) | Client microphone audio reaches the host's SDS microphone source (non-zero RMS over 3 s). Uses the client Mac's real microphone. |

F1–F10 run unattended. F11 and F12 need the owner at the client (desktop control approval,
microphone). The client's pasteboard is snapshotted before the run and restored after the client
has exited; test files are deleted on both sides afterwards.

## Running

Build the settings helper once (Homebrew Qt 6):

```bash
(cd tools/e2e/qsettings-ini && mkdir -p build && cd build && qmake6 .. && make)
```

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
  "hosts": {
    "example": {
      "ssh": "user@host",
      "address": "192.168.1.10",
      "unit": "sds-example-sunshine.service",
      "state_file": "~/.config/sds-example-sunshine/sunshine_state.json",
      "server_cert": "~/.config/sds-example-sunshine/server.pem",
      "log_file": "~/.config/sds-example-sunshine/sunshine.log",
      "outbox_dir": "~/Outbox",
      "session_env": "/run/user/1000/sds-example-wayland/env.sh"
    }
  }
}
```

The run writes a report (per flow: PASS/FAIL and the evidence) to `--report`.
