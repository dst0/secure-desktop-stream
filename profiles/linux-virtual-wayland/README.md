# Profile: Linux Virtual Wayland (`linux-virtual-wayland`)

Isolated headless virtual desktop using `labwc` (`WLR_BACKENDS=headless`, `WLR_RENDERER=gles2`), `wlr-randr`, `LXQt`, `PCManFM-Qt` (`GVFS_DISABLE_FUSE=1`), and a dedicated private `PipeWire` + `WirePlumber` (`sds-private`) audio graph. Recommended default for headless Linux hosts.

## Highlights

- **Zero-Copy Capture & Decoupled Cursor (`wlr` + `ext-image-copy-capture-v1` + Vulkan DMA-BUF):**
  - Captures headless compositor frames via `wlr` DMA-BUF (`lossless_zero_copy = auto` imports single-BO frames directly into Vulkan compute on compatible GPUs) and streams pointer shape/position cleanly via `SDCU`.
  - Dynamic per-session stream resolutions work via `zwlr_output_manager_v1` (`sdsMatchRes` / `sdsRevertRes`).
- **Private Wayland Input Isolation (Zero `/dev/uinput`):**
  - Drop-in `systemd/drop-ins/35-private-wayland-input.conf` sets `SUNSHINE_PRIVATE_WAYLAND_INPUT=%t/sds-host-wayland/wayland-0`, confining mouse/keyboard injection strictly to the private compositor (`zwlr_virtual_pointer_v1` / `zwp_virtual_keyboard_v1`) without `/dev/uinput`.
- **Optional Dual Wayland + X11 Mode:**
  - Combining this profile with `linux-virtual-x11` lets Moonlight switch backends per stream (`PC Settings -> Display Backend (Linux)`). Leave `capture =` unset in `sunshine.conf`, expose both `WAYLAND_DISPLAY` and `DISPLAY`/`XAUTHORITY` in `sds-host-sunshine.service`, and install `drop-ins/36-dual-display-default.conf` (`SUNSHINE_DEFAULT_DISPLAY_BACKEND=wayland`).
- **Systemd `NoNewPrivileges` Split:**
  - `sds-host-sunshine.service` and `sds-host-audio.service` enforce `NoNewPrivileges=true`, `LockPersonality=true`, `RestrictSUIDSGID=true`, and `InaccessiblePaths=-/run/docker.sock`.
  - `sds-host-wayland.service` omits `NoNewPrivileges` by default (`allow-sudo`) so interactive `sudo` works inside the virtual desktop; install `drop-ins/50-no-new-privileges.conf` for strict non-privileged confinement.

## Manual Template Placement Summary

If applying templates manually instead of using `sds-installer gen-config`:
- Scripts & private audio config under `/opt/secure-desktop-stream-sds-host/` (`start-wayland.sh` mode `0755`, `audio/` subtree).
- User units in `~/.config/systemd/user/` (`sds-host-audio.service`, `sds-host-wayland.service`, `sds-host-sunshine.service`) plus drop-ins under `sds-host-wayland.service.d/` (`20-private-audio.conf`, optional `50-no-new-privileges.conf`) and `sds-host-sunshine.service.d/` (`20-private-audio.conf`, `35-private-wayland-input.conf`, `40-native-file-clipboard.conf`, optional `36-dual-display-default.conf`).
- Private LXQt configs in `~/.config/sds-host-desktop/` (`lxqt/lxqt.conf`, `lxqt/panel.conf`, `pcmanfm-qt/sds-host/settings.conf`, `user-dirs.dirs`) and PipeWire mic priority rule in `~/.config/sds-host-sunshine/config/pipewire/client.conf.d/50-sds-microphone-priority.conf`.

## Troubleshooting

See [docs/LINUX-WAYLAND-TROUBLESHOOTING.md](../../docs/LINUX-WAYLAND-TROUBLESHOOTING.md) for headless `labwc`/systemd readiness, `pixman` fallback on small-BAR GPUs, PipeWire audio/mic priority and firewall rules, Wayland clipboard caveats, and isolated `XDG_CONFIG_HOME` desktop quirks.

## Generating a Concrete Instance Bundle

```bash
sds-installer gen-config \
  --profile linux-virtual-wayland \
  --controller-ip 192.0.2.10 \
  --instance-name sds-host \
  --resolution 1920x1080 \
  --desktop-privileges allow-sudo \
  --out ./generated-wayland-bundle
```
