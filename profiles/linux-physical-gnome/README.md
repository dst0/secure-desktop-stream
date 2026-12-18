# Profile: Linux Physical GNOME Wayland (`linux-physical-gnome`)

Streams the logged-in physical GNOME Wayland session using `xdg-desktop-portal` (`ScreenCast` + `RemoteDesktop` + `Clipboard` via PipeWire), `/dev/uinput` input (`virtualhid` with `uaccess` udev permissions), and the user session's PipeWire/PulseAudio graph.

## Capture Mode (`portal` vs `portal-virtual`)

- **`capture = portal`** (physical monitor attached): captures the existing GNOME monitor(s) via `org.freedesktop.portal.ScreenCast` (`SOURCE_TYPE_MONITOR`).
- **`capture = portal-virtual`** (headless GNOME host with zero physical monitors): requests a virtual monitor (`SOURCE_TYPE_VIRTUAL`) from Mutter via `xdg-desktop-portal` so GNOME Wayland can be streamed without a physical display or dummy HDMI plug.

## Input & Audio

- **Input**: Sunshine's non-private Linux input backend (`virtualhid`) uses `/dev/uinput`. Install [`60-sds-uinput.rules`](60-sds-uinput.rules) in `/etc/udev/rules.d/` so the active seat user has `uaccess` permissions on `/dev/uinput` without running Sunshine as root.
- **Audio**: Connect Sunshine to the user session's PipeWire/PulseAudio sockets (`%t/pipewire-0` and `%t/pulse/native`), not an isolated private audio graph.

## One-Time Owner Approval on GNOME

GNOME / Mutter enforces two security gates for portal streaming:

1. **Session must be unlocked**: When the GNOME lock screen is active (`LockedHint=yes`), Mutter rejects `RemoteDesktop.CreateSession` with `Session creation inhibited`. Unlock the physical GNOME session before connecting (or disable screen locking if unattended headless GNOME streaming is intended).
2. **One-time portal dialog**: On the first connection, `xdg-desktop-portal-gnome` shows a native **"Screen Sharing" / "Remote Desktop"** approval prompt on the GNOME screen. Approve it once; Sunshine requests `persist_mode = 2` (`PERSIST_UNTIL_REVOKED`) and saves the `restore_token` under `$XDG_CONFIG_HOME/sunshine/portal_token.<desktop>[.virtual]` so subsequent connections reuse the grant unattended while the session is unlocked.

## Quick Generation with `sds-installer`

```bash
sds-installer gen-config --profile linux-physical-gnome --controller-ip 192.168.10.20 --out ./out-gnome
```

Or deploy locally / remotely with automatic `xdg-desktop-portal`, `xdg-desktop-portal-gnome`, PipeWire, and `udevadm` setup via `sds-installer install-host --profile linux-physical-gnome` or `sds-installer deploy-ssh --profile linux-physical-gnome`.

## Files

- [`sunshine.conf.template`](sunshine.conf.template) — Hardened Sunshine configuration (`portal-virtual` + VAAPI + CNSA 2.0/TLS 1.3).
- [`systemd/sds-host-sunshine.service`](systemd/sds-host-sunshine.service) — User unit wired to the GNOME session D-Bus, Wayland display, and PipeWire/PulseAudio.
- [`60-sds-uinput.rules`](60-sds-uinput.rules) — Udev rule granting seat `uaccess` to `/dev/uinput`.
