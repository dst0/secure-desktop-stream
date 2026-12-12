# Virtual monitor for a headless X11 host

A host that streams its physical X11 desktop needs a connected screen on the streaming GPU, or X
has nothing to draw on. These files force a 1920x1080 EDID onto one HDMI connector of that GPU
whenever no real monitor is plugged into it, and drop the override again when one is.

The check runs at boot and again after every DRM hotplug event, so all of these work:

| Situation | Result |
|---|---|
| Boot without a monitor | Override on the GPU's first HDMI connector |
| Boot with a monitor | No override |
| Monitor unplugged after boot | Override applied; X switches to it |
| Monitor plugged in while the override is active | Override removed; X switches to the monitor |
| Monitor only on another GPU | Override applied (X uses only the configured GPU) |

A monitor plugged into the connector that holds the override receives the virtual EDID; use another
port for a physical monitor.

## Files

| File | Install as |
|---|---|
| `sds-host-virtual-display.sh` | `/usr/local/libexec/sds-host-virtual-display` (root, 0755) |
| `sds-host-display-refresh.sh` | `/usr/local/libexec/sds-host-display-refresh` (root, 0755) |
| `sds-host-virtual-display.service` | `/etc/systemd/system/` (enable it) |
| `sds-host-display-hotplug.service` | `/etc/systemd/system/` (started by the udev rule) |
| `sds-host-display-refresh.service` | `/etc/systemd/system/` (started by the udev rule) |
| `70-sds-host-display-hotplug.rules` | `/etc/udev/rules.d/` |
| `sds-host-virtual-display.default` | `/etc/default/sds-host-virtual-display` (edit it) |

You also need a 1920x1080 EDID at `/lib/firmware/<SDS_VIRTUAL_DISPLAY_FIRMWARE>`, owned by root
with mode 0644. Pin its sha256 in the defaults file.

```bash
sudo install -m 0755 sds-host-virtual-display.sh /usr/local/libexec/sds-host-virtual-display
sudo install -m 0755 sds-host-display-refresh.sh /usr/local/libexec/sds-host-display-refresh
sudo install -m 0644 sds-host-*.service /etc/systemd/system/
sudo install -m 0644 70-sds-host-display-hotplug.rules /etc/udev/rules.d/
sudo install -m 0644 sds-host-virtual-display.default /etc/default/sds-host-virtual-display
sudo systemctl daemon-reload && sudo udevadm control --reload
sudo systemctl enable --now sds-host-virtual-display.service
```

A host that selects its GPU at boot can keep these files unchanged and point the units at its own
environment file with a drop-in that overrides `EnvironmentFile=` and `ExecStart=`.

## How it works

- `sds-host-virtual-display` reads `/sys/module/drm/parameters/edid_firmware` and the GPU's
  connector states. Each pass makes one change at most: apply the override (`<connector>:<edid>`
  plus `on-digital`) or remove it (empty mapping plus `detect`). It repeats until a pass changes
  nothing, then checks once more after half a second, so a hotplug event that systemd merges into
  the running start job is not lost. A run that finds the right state writes nothing.
- Runs hold a lock in `/run/sds-host-virtual-display`, so the boot and hotplug runs never
  interleave. A mapping that is not exactly `<connector>:<this edid>` belongs to someone else and
  is left alone.
- If the kernel does not confirm a 1920x1080 connected screen within 3 seconds, or the run is
  stopped, the override is removed again. The override is then not retried for 60 seconds, so a
  refused override cannot turn its own hotplug events into a loop (delete
  `/run/sds-host-virtual-display/last-failure` to retry at once). Removing an override for a real
  monitor is never held back. The hotplug units have no start limit, so no event of a burst is
  refused.
- To run the re-check by hand, write a synthetic hotplug event to the GPU's card device as root:
  `echo "change $(cat /proc/sys/kernel/random/uuid) HOTPLUG=1" > /sys/class/drm/cardN/uevent`.
  Forcing a connector status through sysfs does not send a hotplug event on its own.
- `sds-host-display-refresh` runs `xrandr --auto` as the desktop user, using the `DISPLAY` and
  `XAUTHORITY` of the session's environment file. Without that file (no X session, for example
  while a private Wayland desktop is streamed) it does nothing. `xrandr --auto` also re-enables any
  other connected output you turned off by hand, but only after a hotplug event.

## Tests

`tests/test_virtual_display.py` runs both scripts against a fake sysfs with a thread that plays
the kernel, and checks the units and the udev rule.
