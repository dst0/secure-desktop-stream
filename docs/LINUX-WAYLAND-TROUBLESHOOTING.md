# Linux Virtual Wayland Troubleshooting Guide

Operational reference for deploying and debugging the headless `linux-virtual-wayland` host profile (`labwc` + `wlr-randr` + LXQt + private PipeWire/WirePlumber + hardened Sunshine).

See also:
- [Virtual Wayland profile templates](../profiles/linux-virtual-wayland/README.md)
- [Signed Sunshine host releases](SUNSHINE-HOST-RELEASE.md)
- [Native file clipboard specification](native-file-clipboard.md)
- [Protocol & config reference](DESIGN.md)
- [E2E acceptance checklist](E2E-ACCEPTANCE.md)

---

## 1. Headless `labwc` & systemd Readiness

### Strip `NOTIFY_SOCKET` before `dbus-run-session`
Both `start-wayland.sh` and `start-audio.sh` capture `NOTIFY_SOCKET` (or accept an `SDS_NOTIFY_SOCKET` wrapper variable when an outer launcher strips `NOTIFY_SOCKET`) and `unset NOTIFY_SOCKET` **before** spawning `dbus-run-session`, `labwc`, `pipewire`, `wireplumber`, `pipewire-pulse`, or desktop shell processes. Only the final readiness call runs with the saved socket:

```bash
notify_sock=${SDS_NOTIFY_SOCKET:-${NOTIFY_SOCKET:-}}
unset NOTIFY_SOCKET
# ... start compositor/audio stack and poll until sockets & outputs are ready ...
NOTIFY_SOCKET="$notify_sock" systemd-notify --ready
```

Without clearing `NOTIFY_SOCKET`, child processes under `NotifyAccess=all` can emit premature `READY=1` or status messages and race systemd readiness, causing Sunshine to start before `wayland-0` or the audio sink exists.

### Core unit lifecycle & directory permissions
- Keep `Type=notify`, `RuntimeDirectoryMode=0700`, and `UMask=0077` so `wayland-0`, `pipewire-0`, and `pulse/native` stay private to the service user.
- Keep `Upholds=<instance>-sunshine.service` on the Wayland unit (with `BindsTo=` / `PartOf=` on the Sunshine unit) so Sunshine stays alive while the compositor is healthy and restarts cleanly when the compositor resets.
- Use `XDG_CURRENT_DESKTOP=LXQt:labwc` when deploying LXQt builds that load `libwmbackend_wlroots.so` based on desktop session tokens (the base profile template defaults to `LXQt`; append `:labwc` if wlroots backend detection does not trigger).

### `labwc` configuration (`rc.xml`)
- `<numLock>on</numLock>` only takes effect on compositor **start**, not on live reload (`labwc --reconfigure`). Restart the Wayland service after changing it.
- Enable `<xwaylandPersistence>yes</xwaylandPersistence>` so XWayland stays alive after the last X11 window closes, avoiding cold-start stalls and selection drops for X11 apps inside the headless session.

### Explicit output origin in `wlr-randr`
When setting resolution on `HEADLESS-1` with `wlr-randr`, include `--pos 0,0` alongside `--custom-mode "${MODE}@60Hz"` so multi-step mode changes never leave the headless output shifted off-origin (which breaks pointer coordinate mapping and capture bounds).

### `InaccessiblePaths=-/run/docker.sock` and script ownership
Systemd hardening directives such as `InaccessiblePaths=-/run/docker.sock` create mount/user-namespace views where `root` (UID 0) can map to `65534` (nobody). Any display-switch or helper script invoked from inside the hardened Sunshine unit must be owned by the service user (or tested inside the unit's namespace) rather than assuming `root` ownership matches inside the sandbox.

### `SUNSHINE_ASSETS_DIR` / shader directory mismatch
If `SUNSHINE_ASSETS_DIR` points to an outdated, empty, or wrong-version `assets/` directory, Sunshine can fail to compile GPU shaders and silently fall back to software encoding or degraded capture. Always swap `sunshine` and `assets/` atomically together (this is handled automatically by `sds-installer fleet-install-release`).

### Input & encoding QoS drop-in (`55-input-qos.conf`)
Apply scheduler and memory protection **only to the Sunshine unit**, never to the entire desktop slice or heavy GUI apps:

```ini
# ~/.config/systemd/user/sds-host-sunshine.service.d/55-input-qos.conf
[Service]
CPUWeight=1000
MemoryLow=256M
MemorySwapMax=0
```

This keeps input injection, control threads, and capture/encode responsive under CPU or memory pressure without starving other workloads or locking browser/app memory out of swap.

### Restarting from inside the streamed desktop
When triggering a restart of the Wayland or Sunshine service from a shell running **inside** the streamed session, detach the command with `systemd-run --user` so stopping the desktop cgroup does not kill the restart sequence mid-flight:

```bash
systemd-run --user --collect --unit=sds-restart-tmp \
  systemctl --user restart sds-host-wayland.service
```

### Signed-only hosts (`REQUIRE-ATTESTED-RELEASE` / `DO-NOT-OVERWRITE.md`)
Hosts marked with `REQUIRE-ATTESTED-RELEASE` in their install directory accept only GitHub-signed attested Sunshine releases. Never bypass `DO-NOT-OVERWRITE.md` or replace binaries with a local source build on those hosts; update them with `sds-installer fleet-install-release` (see [SUNSHINE-HOST-RELEASE.md](SUNSHINE-HOST-RELEASE.md)).

---

## 2. GPU, Rendering & Cursor

### `gles2` DMA-BUF vs `pixman` on older / small-BAR PCIe GPUs
- On modern GPUs with healthy BAR / memory bandwidth, `WLR_RENDERER=gles2` with DMA-BUF zero-copy capture (`lossless_zero_copy = auto`) delivers the lowest overhead.
- On older PCIe or small-BAR GPUs where `HOST_VISIBLE` zero-copy buffers cause PCIe thrashing, frame stalls, or sluggish cursor response, switch the compositor to software rendering and CPU lossless encoding:
  - In `start-wayland.sh`: `export WLR_RENDERER=pixman`
  - In `sunshine.conf`:
    ```ini
    lossless_encoder = cpu
    lossless_zero_copy = disabled
    ```

### Stable DRM render device paths (`by-path`, not `renderD*`)
Kernel enumeration order for `/dev/dri/renderD128`, `renderD129`, etc. can change across reboots, driver upgrades, or PCIe device changes. Pin `SDS_RENDER_DEVICE` / `WLR_RENDER_DRM_DEVICE` to a stable PCI path instead:

```bash
SDS_RENDER_DEVICE=/dev/dri/by-path/pci-0000:01:00.0-render
```

Replace `0000:01:00.0` with your GPU's real PCI address from `ls -l /dev/dri/by-path/`.

Note that **`adapter_name` in `sunshine.conf` selects the encode GPU only** — it does not control which GPU `labwc` uses to render or capture frames. Always verify both `WLR_RENDER_DRM_DEVICE` (compositor/capture) and `adapter_name` (encoder) when debugging multi-GPU hosts, and remove stale `renderD*` overrides after hardware swaps.

### Missing or invisible Wayland cursor
`profiles/linux-virtual-wayland/lxqt/lxqt.conf` configures `[Mouse] cursor_theme=breeze_cursors`. If the matching cursor theme package (for example `breeze-cursor-theme`) is not installed on the host, Wayland apps and `labwc` may render invisible, undersized, or inconsistent fallback cursors. Install the theme package or update `cursor_theme` to an installed Wayland-compatible theme and restart the Wayland unit.

---

## 3. Headless PipeWire / WirePlumber Audio & Microphone

### Isolated `sds-private` graph vs host socket bridging
- **Default (`sds-private`):** `profiles/linux-virtual-wayland/audio/` runs a dedicated `pipewire` + `wireplumber --profile=sds-private` + `pipewire-pulse` graph inside its own `RUNTIME_DIRECTORY`. `50-sds-no-dynamic-sinks.conf` sets `pulse.allow-module-loading = false` so clients cannot load stray sinks or touch physical ALSA/Bluetooth/camera devices.
- **Host audio bridging (optional):** If you intentionally want to share an existing host user session's audio instead of running `sds-private`, bridge `/run/user/<uid>/pipewire-0`, `/run/user/<uid>/pipewire-0-manager`, and `/run/user/<uid>/pulse` into Sunshine's private `RUNTIME_DIRECTORY` rather than disabling `UMask=0077` or exposing the entire host runtime dir. Keep the isolated graph unless host-device access is explicitly required.

### Explicit `audio_sink` and `auto_null` placeholder trap
Set `audio_sink` explicitly in `sunshine.conf` to match the sink created in PipeWire (for example `audio_sink = sds-host-output` matching `SDS_OUTPUT_SINK`, or `audio_sink = sink-sunshine-stereo` on deployments that create a named Sunshine stereo sink). If WirePlumber/PipeWire exposes only `auto_null` ("Dummy Output") when Sunshine initializes, playback binds to the placeholder or captures silence. Confirm the configured sink exists before declaring audio ready (as `start-audio.sh` checks with `wpctl status -n`).

### Virtual microphone priority (`50-sds-microphone-priority.conf`)
Install `profiles/linux-virtual-wayland/pipewire/client.conf.d/50-sds-microphone-priority.conf` inside Sunshine's **private** `XDG_CONFIG_HOME/pipewire/client.conf.d/`:

```conf
stream.rules = [ { matches = [ { node.name = "sunshine-mic" media.class = "Audio/Source" } ] actions = { update-props = { priority.session = 3000 } } } ]
```

Raising `priority.session` to `3000` on `node.name = "sunshine-mic"` (`media.class = "Audio/Source"`) ensures the virtual microphone takes precedence over physical ALSA output `.monitor` sources when apps pick a default input device.

### Firewall rule for microphone passthrough (`48002/udp`)
Encrypted microphone passthrough uses `48002/udp`. Write LAN-scoped firewall rules **without** hardcoding a network interface name (no `in on eth0` / `enp...`) so rules survive NIC renames after kernel, firmware, or PCIe slot changes:

```bash
# Example with ufw (replace 192.0.2.0/24 with your controller LAN subnet)
sudo ufw allow from 192.0.2.0/24 to any port 48002 proto udp
```

### Web UI & pairing port hygiene
- `origin_web_ui_allowed = pc` configures HTTP-only access controls and does **not** add TLS encryption for remote exposure. Keep `47990/tcp` loopback-only (blocked externally) and access it through a PQ SSH tunnel.
- With CNSA 2.0 default `/pair-v2` over `47984/tcp`, keep legacy plaintext pairing port `47989/tcp` closed.

### Per-client permissions in `sunshine_state.json`
`sds_default_permissions` applies **only to newly paired clients**. Existing paired entries in `sunshine_state.json` with `""` permissions are **not** updated retroactively. Grant `clipboard_read`, `clipboard_write`, `file_upload`, `file_download`, and `mic` explicitly per paired client (stop Sunshine before editing `sunshine_state.json` directly, or update via the Web UI).

### Client-side macOS microphone & audio notes
- **Echo Cancellation / `VoiceProcessingIO` downlink fault:** On macOS clients, enabling Echo Cancellation (`micechocancel`) switches capture onto `VoiceProcessingIO`, which can trigger downlink audio I/O faults or dropouts on affected audio hardware/routes. If downlink audio breaks when mic passthrough starts, disable Echo Cancellation on the client and retest.
- **Bluetooth HFP & multichannel USB/aggregate inputs:** Bluetooth headsets in HFP mode drop audio quality to 16 kHz bidirectional mono, and certain USB or aggregate macOS input devices expose 9-channel discrete input layouts that need channel/rate inspection if capture sounds distorted or silent.
- **Mic jitter-buffer sizing:** Use a 7/12 jitter-buffer sizing (target/max frames) to absorb typical macOS 5-frame audio capture bursts without starving or adding excessive latency.

### Inspecting PipeWire when `pactl` is absent
Minimal Linux images often omit PulseAudio utilities (`pactl`). Query the private audio graph directly with PipeWire tools:

```bash
PIPEWIRE_RUNTIME_DIR="$XDG_RUNTIME_DIR/sds-host-audio" wpctl status -n
PIPEWIRE_RUNTIME_DIR="$XDG_RUNTIME_DIR/sds-host-audio" pw-cli ls Node
PIPEWIRE_RUNTIME_DIR="$XDG_RUNTIME_DIR/sds-host-audio" pw-top
```

---

## 4. Wayland Clipboard & File Transfer

### `zwlr_data_control_v1` `file_offer` fallthrough (Sunshine PR #49)
Earlier Sunshine builds used an exclusive `if/else` branch when inspecting Wayland `zwlr_data_control_v1` offers. If a clipboard selection exposed file-offer metadata alongside plain text or PNG data, the exclusive branch consumed the offer and silently dropped live host→client text/PNG clipboard reads. This fallthrough is fixed in `dst0/Sunshine` PR #49 — upgrade the host Sunshine build if host→client text or PNG copies arrive empty while Wayland `wl-paste` shows content locally.

### Do not run third-party clipboard managers with `file_clipboard`
Because `zwlr_data_control_v1` does not expose the requestor PID/identity, third-party clipboard managers eagerly read advertised lazy file offers, disrupting ownership tracking and echo suppression. Disable standalone clipboard managers inside the virtual session when `file_clipboard = enabled`. See [native-file-clipboard.md](native-file-clipboard.md) for the full lifecycle design.

### Checking Wayland clipboard state from the CLI
Use `wl-clipboard` pointed at the private compositor socket:

```bash
env XDG_RUNTIME_DIR="$XDG_RUNTIME_DIR/sds-host-wayland" WAYLAND_DISPLAY=wayland-0 \
  wl-paste --list-types
env XDG_RUNTIME_DIR="$XDG_RUNTIME_DIR/sds-host-wayland" WAYLAND_DISPLAY=wayland-0 \
  wl-paste --no-newline
```

### Focus gating and lazy-stage lifetime caveats
- Clipboard sync requires explicit per-client `clipboard_read` / `clipboard_write` permissions and is gated by active session focus/ownership.
- Lazy file-clipboard offers have a bounded stage lifetime (120 s by default in the protocol contract). If a paste is attempted after the offer expires or after a compositor restart, use the explicit inbox/outbox file transfer path for persistent transfers.

---

## 5. Isolated `XDG_CONFIG_HOME` Desktop Quirks

### Blank menu or missing panel plugins (`lxqt-menu-data` & `type=`)
- Install `lxqt-menu-data` so the LXQt application menu populates instead of rendering empty.
- Keep explicit `type=<plugin>` entries under every plugin section in `panel.conf` (for example `[taskbar]\ntype=taskbar`). Without `type=`, `lxqt-panel` silently skips the plugin.

### Never kill `pcmanfm-qt` live
`start-wayland.sh` waits on `labwc`, `pcmanfm-qt`, and `lxqt-panel` using `wait -n`. Killing `pcmanfm-qt` (or any other tracked child) tears down the entire Wayland session and coupled Sunshine service. **Stop the Wayland service first** before editing `pcmanfm-qt/<instance>/settings.conf` (otherwise `pcmanfm-qt` overwrites changes on exit).

### Desktop trust metadata with `GVFS_DISABLE_FUSE=1`
The headless session sets `GVFS_DISABLE_FUSE=1` to avoid FUSE mount failures. Running `/usr/libexec/gvfsd` on the isolated session DBus allows `gio set <file.desktop> metadata::trusted true` to store trust flags cleanly so desktop shortcuts launch without untrusted-file prompts.

### `lxqt-policykit-agent`, `lxqt-notificationd`, and `pgrep -x` truncation
Run `lxqt-policykit-agent` and `lxqt-notificationd` if GUI apps need polkit authentication dialogs or desktop notifications. Note that Linux truncates `/proc/<pid>/comm` to **15 characters**, so `pgrep -x lxqt-policykit-agent` fails even when the agent is running. Match with `pgrep -f lxqt-policykit-agent` or the truncated name `lxqt-policykit-`.

### XDG Desktop Portals (`xdg-desktop-portal-wlr` + `lxqt-portals.conf`)
Install `xdg-desktop-portal-wlr` and place `lxqt-portals.conf` under `$XDG_CONFIG_HOME/xdg-desktop-portal/` so portal calls route to working headless backends:

```ini
[preferred]
default=lxqt
org.freedesktop.impl.portal.ScreenCast=wlr
org.freedesktop.impl.portal.Screenshot=wlr
org.freedesktop.impl.portal.FileChooser=lxqt
```

### Display settings launcher (`wdisplays` override)
`lxqt-config-monitor` is unsupported on headless wlroots `labwc`. Override `lxqt-config-monitor.desktop` inside the isolated `XDG_DATA_HOME/applications/` to launch `wdisplays` instead, leaving any physical X11 sessions untouched.

### GTK / CSD window decorations & dark theme (`dconf`)
In isolated sessions without a full GNOME settings daemon, client-side-decorated (CSD) GTK apps can lose minimize/maximize buttons or ignore dark mode. Set defaults via `dconf` on the session DBus:

```bash
dconf write /org/gnome/desktop/wm/preferences/button-layout "'appmenu:minimize,maximize,close'"
dconf write /org/gnome/desktop/interface/color-scheme "'prefer-dark'"
```

### `user-dirs.dirs`, `fontconfig/fonts.conf`, and `mimeapps.list`
- Keep `user-dirs.dirs` isolated inside `$XDG_CONFIG_HOME` (pointing `XDG_DESKTOP_DIR` into `$XDG_DATA_HOME/Desktop`) so virtual desktop icons stay separate from physical logins.
- Provide `$XDG_CONFIG_HOME/fontconfig/fonts.conf` if fonts render with inconsistent hinting, antialiasing, or missing fallbacks in headless apps.
- Populate `$XDG_CONFIG_HOME/mimeapps.list` with default `x-scheme-handler/...` mappings so browser OAuth callbacks and deep links open the intended desktop application.

### Omit `gnome-keyring` in headless Wayland
Without a PAM login password event, `gnome-keyring-daemon` cannot auto-unlock and stalls applications behind interactive unlock prompts. Omit it from the headless Wayland session startup unless an explicit unlock workflow is provided.

### Taskbar icons on Wayland (`app_id` vs `StartupWMClass`)
On Wayland, `lxqt-panel` and compositors match running windows to `.desktop` launchers using the Wayland `app_id` (and `.desktop` filename), not X11's `StartupWMClass`. If a pinned or launched app displays a generic icon, align the `.desktop` filename/ID with the app's Wayland `app_id`.

---

## 6. Quick Diagnostic Commands

```bash
# Service status and recent logs
systemctl --user status sds-host-audio.service sds-host-wayland.service sds-host-sunshine.service
journalctl --user -u sds-host-wayland.service -u sds-host-sunshine.service -n 80 --no-pager

# Confirm stable GPU render paths
ls -l /dev/dri/by-path/

# Inspect virtual output resolution and origin
env XDG_RUNTIME_DIR="$XDG_RUNTIME_DIR/sds-host-wayland" WAYLAND_DISPLAY=wayland-0 wlr-randr

# Check private PipeWire sinks/sources (works without pactl)
env PIPEWIRE_RUNTIME_DIR="$XDG_RUNTIME_DIR/sds-host-audio" wpctl status -n
```
