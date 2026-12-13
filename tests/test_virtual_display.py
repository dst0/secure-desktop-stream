"""Tests for profiles/linux-physical-x11/virtual-display (run: python3 -m unittest tests/test_virtual_display.py).

The scripts run against a fake /sys and /lib/firmware tree (SDS_VD_ROOT). A small thread plays the
kernel: a connector forced "on-digital" becomes "connected" with the override EDID and its modes, and
"detect" re-probes it to the state of the (simulated) physical monitor. They need GNU coreutils
(stat -c, sha256sum, realpath), so they run on Linux.
"""
import hashlib
import os
import pwd
import signal
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PROFILE = REPO / "profiles" / "linux-physical-x11" / "virtual-display"
SCRIPT = PROFILE / "sds-host-virtual-display.sh"
REFRESH = PROFILE / "sds-host-display-refresh.sh"
GPU = "0000:01:00.0"
OTHER_GPU = "0000:02:00.0"
FIRMWARE = "edid/sds-test-1080p.bin"
EDID = bytes(range(128))
MONITOR_EDID = bytes(reversed(range(128)))
LINUX = sys.platform.startswith("linux")


class FakeHost:
    """A fake sysfs with two GPUs and a thread that plays the DRM core."""

    def __init__(self, root: Path):
        self.root = root
        self.physical = {}  # connector node -> True when a real monitor is plugged in
        self.param = root / "sys/module/drm/parameters/edid_firmware"
        self.param.parent.mkdir(parents=True)
        self.param.write_text("\n")
        blob = root / "lib/firmware" / FIRMWARE
        blob.parent.mkdir(parents=True)
        blob.write_bytes(EDID)
        blob.chmod(0o644)
        self.blob = blob
        self.add_gpu(GPU, "card1", ["HDMI-A-1", "HDMI-A-2", "DP-1", "Writeback-1"])
        self.add_gpu(OTHER_GPU, "card0", ["HDMI-A-3", "DP-3"])
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._kernel, daemon=True)
        self.kernel_enabled = True

    def add_gpu(self, pci, card, names):
        dev = self.root / "sys/devices/pci0000:00" / pci
        (self.root / "sys/bus/pci/devices").mkdir(parents=True, exist_ok=True)
        os.symlink(dev, self.root / "sys/bus/pci/devices" / pci)
        (self.root / "sys/class/drm").mkdir(parents=True, exist_ok=True)
        for name in names:
            node = f"{card}-{name}"
            conn = dev / "drm" / card / node
            conn.mkdir(parents=True)
            (conn / "status").write_text("unknown\n" if name.startswith("Writeback") else "disconnected\n")
            (conn / "edid").write_bytes(b"")
            (conn / "modes").write_text("")
            os.symlink(conn, self.root / "sys/class/drm" / node)

    def conn(self, node):
        return self.root / "sys/class/drm" / node

    def plug(self, node, plugged=True):
        """A real monitor is plugged in (or out); the kernel reports it at once."""
        self.physical[node] = plugged
        c = self.conn(node)
        if plugged:
            (c / "status").write_text("connected\n")
            (c / "edid").write_bytes(MONITOR_EDID)
            (c / "modes").write_text("2560x1440\n1920x1080\n")
        else:
            (c / "status").write_text("disconnected\n")
            (c / "edid").write_bytes(b"")
            (c / "modes").write_text("")

    def status(self, node):
        return (self.conn(node) / "status").read_text().strip()

    def mapping(self):
        return self.param.read_text().strip()

    def _kernel(self):
        while not self._stop.is_set():
            if self.kernel_enabled:
                override = self.mapping()
                for c in (self.root / "sys/class/drm").iterdir():
                    status = (c / "status").read_text().strip()
                    name = c.name.split("-", 1)[1]
                    if status == "on-digital" and override.startswith(name + ":"):
                        (c / "edid").write_bytes(EDID)
                        (c / "modes").write_text("1920x1080\n1280x720\n")
                        (c / "status").write_text("connected\n")
                    elif status == "detect":
                        # Re-read right before acting: the script may already have forced the
                        # connector on again, and a stale re-probe would undo that (a real kernel
                        # handles each write in order, so this race exists only in the fake).
                        if (c / "status").read_text().strip() == "detect":
                            self.plug(c.name, self.physical.get(c.name, False))
            time.sleep(0.01)

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self._stop.set()
        self._thread.join()


@unittest.skipUnless(LINUX, "the host scripts use GNU coreutils; CI runs them on Linux")
class VirtualDisplayTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="sds-vd-"))
        self.host = FakeHost(self.tmp)
        self.host.__enter__()

    def tearDown(self):
        self.host.__exit__(None, None, None)
        shutil.rmtree(self.tmp)

    def run_script(self, *extra, pci=GPU, firmware=FIRMWARE):
        args = ["sh", str(SCRIPT), "--pci", pci, "--firmware", firmware, *extra]
        env = {"PATH": os.environ["PATH"], "SDS_VD_ROOT": str(self.tmp)}
        return subprocess.run(args, env=env, capture_output=True, text=True, timeout=60)

    def assert_override_on(self, node):
        name = node.split("-", 1)[1]
        self.assertEqual(self.host.mapping(), f"{name}:{FIRMWARE}")
        self.assertEqual(self.host.status(node), "connected")

    def test_headless_boot_applies_override_on_first_hdmi(self):
        r = self.run_script()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("Virtual display ready: 0000:01:00.0/HDMI-A-1 1920x1080", r.stdout)
        self.assert_override_on("card1-HDMI-A-1")

    def test_monitor_present_at_boot_gets_no_override(self):
        self.host.plug("card1-HDMI-A-2")
        r = self.run_script()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("State: monitor connected on card1-HDMI-A-2; no virtual display", r.stdout)
        self.assertEqual(self.host.mapping(), "")
        self.assertEqual(self.host.status("card1-HDMI-A-1"), "disconnected")

    def test_monitor_removed_after_boot_gets_the_override(self):
        """The case this revision fixes: boot with a monitor, unplug it, X must keep a screen."""
        self.host.plug("card1-HDMI-A-2")
        self.assertEqual(self.run_script().returncode, 0)
        self.assertEqual(self.host.mapping(), "")
        self.host.plug("card1-HDMI-A-2", False)  # the hotplug event re-runs the script
        r = self.run_script()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assert_override_on("card1-HDMI-A-1")

    def test_monitor_plugged_back_removes_the_override(self):
        self.assertEqual(self.run_script().returncode, 0)
        self.assert_override_on("card1-HDMI-A-1")
        self.host.plug("card1-HDMI-A-2")
        r = self.run_script()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("virtual display removed from HDMI-A-1", r.stdout)
        self.assertEqual(self.host.mapping(), "")
        deadline = time.time() + 2
        while self.host.status("card1-HDMI-A-1") != "disconnected" and time.time() < deadline:
            time.sleep(0.01)
        self.assertEqual(self.host.status("card1-HDMI-A-1"), "disconnected")
        self.assertEqual(self.host.status("card1-HDMI-A-2"), "connected")

    def test_active_override_is_left_alone(self):
        self.assertEqual(self.run_script().returncode, 0)
        before = {n: self.host.status(n) for n in ("card1-HDMI-A-1", "card1-HDMI-A-2")}
        mtime = self.host.param.stat().st_mtime_ns
        r = self.run_script()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("State: virtual display on HDMI-A-1 (0000:01:00.0)", r.stdout)
        self.assertNotIn("ready", r.stdout)
        self.assertEqual(self.host.param.stat().st_mtime_ns, mtime, "a converged run must not write")
        self.assertEqual({n: self.host.status(n) for n in before}, before)

    def test_runs_converge_without_further_writes(self):
        """Each write makes the kernel send another hotplug event; the next run must be quiet."""
        for plugged in (False, True, False):
            self.host.plug("card1-HDMI-A-2", plugged)
            self.assertEqual(self.run_script().returncode, 0)
            mtime = self.host.param.stat().st_mtime_ns
            self.assertEqual(self.run_script().returncode, 0)
            self.assertEqual(self.host.param.stat().st_mtime_ns, mtime)

    def test_monitor_on_another_gpu_does_not_count(self):
        """X uses only the configured GPU, so a monitor on another card leaves it without a screen."""
        self.host.plug("card0-HDMI-A-3")
        r = self.run_script()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assert_override_on("card1-HDMI-A-1")

    def test_writeback_connector_is_not_a_monitor(self):
        (self.host.conn("card1-Writeback-1") / "status").write_text("connected\n")
        r = self.run_script()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assert_override_on("card1-HDMI-A-1")

    def test_foreign_mapping_is_left_in_place(self):
        self.host.param.write_text("DP-1:edid/someone-else.bin\n")
        r = self.run_script()
        self.assertEqual(r.returncode, 1)
        self.assertIn("belongs to another configuration", r.stderr)
        self.assertEqual(self.host.mapping(), "DP-1:edid/someone-else.bin")

    def test_mapping_list_with_our_entry_is_still_foreign(self):
        foreign = f"HDMI-A-3:edid/other.bin,HDMI-A-1:{FIRMWARE}"
        self.host.param.write_text(foreign + "\n")
        r = self.run_script()
        self.assertEqual(r.returncode, 1)
        self.assertIn("belongs to another configuration", r.stderr)
        self.assertEqual(self.host.mapping(), foreign)

    def test_mapping_with_extra_colon_is_foreign(self):
        foreign = f"card1:HDMI-A-1:{FIRMWARE}"
        self.host.param.write_text(foreign + "\n")
        r = self.run_script()
        self.assertEqual(r.returncode, 1)
        self.assertEqual(self.host.mapping(), foreign)

    def test_lost_override_is_applied_again(self):
        """Our mapping is set but the connector no longer shows the virtual screen."""
        self.assertEqual(self.run_script().returncode, 0)
        (self.host.conn("card1-HDMI-A-1") / "status").write_text("disconnected\n")
        r = self.run_script()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("not confirmed by the kernel", r.stderr)
        self.assert_override_on("card1-HDMI-A-1")

    def test_failure_while_active_leaves_no_half_override(self):
        self.assertEqual(self.run_script().returncode, 0)
        self.host.kernel_enabled = False
        (self.host.conn("card1-HDMI-A-1") / "status").write_text("disconnected\n")
        r = self.run_script()
        self.assertEqual(r.returncode, 1)
        self.assertEqual(self.host.mapping(), "")
        self.assertEqual(self.host.status("card1-HDMI-A-1"), "detect")

    def test_refused_override_is_not_retried_at_once(self):
        """A refused override must not turn its own hotplug events into a loop."""
        self.host.kernel_enabled = False
        self.assertEqual(self.run_script().returncode, 1)
        self.host.kernel_enabled = True
        self.host.plug("card1-HDMI-A-1", False)
        mtime = self.host.param.stat().st_mtime_ns
        r = self.run_script()
        self.assertEqual(r.returncode, 1)
        self.assertIn("not retrying yet", r.stderr)
        self.assertEqual(self.host.param.stat().st_mtime_ns, mtime)
        mark = self.tmp / "run/sds-host-virtual-display/last-failure"
        mark.write_text(str(int(time.time()) - 120) + "\n")
        r = self.run_script()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assert_override_on("card1-HDMI-A-1")
        self.assertFalse(mark.exists())

    def test_backoff_does_not_block_removing_the_override(self):
        self.assertEqual(self.run_script().returncode, 0)
        mark = self.tmp / "run/sds-host-virtual-display/last-failure"
        mark.write_text(str(int(time.time())) + "\n")
        self.host.plug("card1-HDMI-A-2")
        r = self.run_script()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.host.mapping(), "")

    def test_concurrent_runs_are_serialized(self):
        """The boot unit and a hotplug run may start together; they must not interleave."""
        env = {"PATH": os.environ["PATH"], "SDS_VD_ROOT": str(self.tmp)}
        args = ["sh", str(SCRIPT), "--pci", GPU, "--firmware", FIRMWARE]
        procs = [subprocess.Popen(args, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) for _ in range(3)]
        results = [p.communicate(timeout=60) + (p.returncode,) for p in procs]
        for out, err, rc in results:
            self.assertEqual(rc, 0, err)
        self.assertEqual(sum(out.count("Virtual display ready") for out, _, _ in results), 1)
        self.assert_override_on("card1-HDMI-A-1")

    def test_event_during_a_run_is_not_lost(self):
        """systemd merges a start request into the running job; the run must see the new state."""
        env = {"PATH": os.environ["PATH"], "SDS_VD_ROOT": str(self.tmp)}
        self.assertEqual(self.run_script().returncode, 0)
        p = subprocess.Popen(["sh", str(SCRIPT), "--pci", GPU, "--firmware", FIRMWARE], env=env,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        time.sleep(0.2)  # the run is in its pause before the final check
        self.host.plug("card1-HDMI-A-2")
        out, err = p.communicate(timeout=60)
        self.assertEqual(p.returncode, 0, err)
        self.assertEqual(self.host.mapping(), "")
        self.assertIn("State: monitor connected on card1-HDMI-A-2", out)

    def test_termination_restores_the_previous_state(self):
        self.host.kernel_enabled = False
        env = {"PATH": os.environ["PATH"], "SDS_VD_ROOT": str(self.tmp)}
        p = subprocess.Popen(["sh", str(SCRIPT), "--pci", GPU, "--firmware", FIRMWARE], env=env,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        deadline = time.time() + 10
        while self.host.mapping() != f"HDMI-A-1:{FIRMWARE}" and time.time() < deadline:
            time.sleep(0.01)
        self.assertEqual(self.host.mapping(), f"HDMI-A-1:{FIRMWARE}")
        p.send_signal(signal.SIGTERM)
        p.communicate(timeout=30)
        self.assertEqual(p.returncode, 143)
        self.assertEqual(self.host.mapping(), "")
        self.assertEqual(self.host.status("card1-HDMI-A-1"), "detect")

    def test_override_on_another_gpu_moves_to_this_gpu(self):
        self.host.param.write_text(f"HDMI-A-3:{FIRMWARE}\n")
        (self.host.conn("card0-HDMI-A-3") / "status").write_text("on-digital\n")
        r = self.run_script()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assert_override_on("card1-HDMI-A-1")
        deadline = time.time() + 2
        while self.host.status("card0-HDMI-A-3") != "disconnected" and time.time() < deadline:
            time.sleep(0.01)
        self.assertEqual(self.host.status("card0-HDMI-A-3"), "disconnected")

    def test_kernel_refusal_restores_previous_state(self):
        self.host.kernel_enabled = False
        r = self.run_script()
        self.assertEqual(r.returncode, 1)
        self.assertIn("Could not activate the virtual display", r.stderr)
        self.assertEqual(self.host.mapping(), "")
        self.assertEqual(self.host.status("card1-HDMI-A-1"), "detect")
        self.assertTrue((self.tmp / "run/sds-host-virtual-display/last-failure").exists())

    def test_pinned_edid_hash(self):
        good = hashlib.sha256(EDID).hexdigest()
        r = self.run_script("--sha256", good)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.host.param.write_text("\n")
        self.host.plug("card1-HDMI-A-1", False)
        r = self.run_script("--sha256", "0" * 64)
        self.assertEqual(r.returncode, 1)
        self.assertIn("does not match its pinned sha256", r.stderr)
        self.assertEqual(self.host.mapping(), "")

    def test_edid_with_wrong_permissions_is_refused(self):
        self.host.blob.chmod(0o666)
        r = self.run_script()
        self.assertEqual(r.returncode, 1)
        self.assertIn("unexpected permissions", r.stderr)
        self.assertEqual(self.host.mapping(), "")

    def test_ambiguous_connector_name_is_refused(self):
        self.host.add_gpu("0000:99:00.0", "card2", [])
        dup = self.tmp / "sys/class/drm/card2-HDMI-A-1"
        os.symlink(self.host.conn("card0-HDMI-A-3").resolve(), dup)
        r = self.run_script()
        self.assertEqual(r.returncode, 1)
        self.assertIn("ambiguous", r.stderr)
        self.assertEqual(self.host.mapping(), "")

    def test_bad_arguments(self):
        for args in (
            ["--pci", "0000:1:00.0"],
            ["--pci", "garbage"],
            ["--pci", GPU, "--firmware", "../etc/passwd"],
            ["--pci", GPU, "--firmware", "edid/../../x.bin"],
            ["--pci", GPU, "--sha256", "ABC"],
            ["--pci", GPU, "--unknown"],
            [],
        ):
            env = {"PATH": os.environ["PATH"], "SDS_VD_ROOT": str(self.tmp)}
            r = subprocess.run(["sh", str(SCRIPT), *args], env=env, capture_output=True, text=True, timeout=30)
            self.assertEqual(r.returncode, 2, args)
        self.assertEqual(self.host.mapping(), "")

    def test_missing_gpu_fails_closed(self):
        r = self.run_script(pci="0000:00:00.0")
        self.assertEqual(r.returncode, 1)
        self.assertIn("has no HDMI output", r.stderr)


@unittest.skipUnless(LINUX, "the host scripts use GNU coreutils; CI runs them on Linux")
class DisplayRefreshTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="sds-refresh-"))
        self.log = self.tmp / "calls.log"
        bin_dir = self.tmp / "bin"
        bin_dir.mkdir()
        self.setpriv = bin_dir / "setpriv"
        self.setpriv.write_text(f'#!/bin/sh\nprintf "setpriv %s\\n" "$*" >>"{self.log}"\nwhile [ "$1" != -- ]; do shift; done\nshift\nexec "$@"\n')
        self.xrandr = bin_dir / "xrandr"
        self.xrandr.write_text(f'#!/bin/sh\nprintf "xrandr %s DISPLAY=%s XAUTHORITY=%s HOME=%s\\n" "$*" "$DISPLAY" "$XAUTHORITY" "${{HOME:-}}" >>"{self.log}"\n')
        for f in (self.setpriv, self.xrandr):
            f.chmod(0o755)
        self.cookie = self.tmp / "xauth_test"
        self.cookie.write_text("cookie")
        self.env_file = self.tmp / "session.env"

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def write_env(self, display=":0", auth=None):
        self.env_file.write_text(f"DISPLAY={display}\nXAUTHORITY={auth or self.cookie}\nOTHER=1\n")

    def run_refresh(self, *args):
        env = {
            "PATH": os.environ["PATH"],
            "SDS_VD_ROOT": str(self.tmp),
            "SDS_VD_SETPRIV": str(self.setpriv),
            "SDS_VD_XRANDR": str(self.xrandr),
            "HOME": "/should/not/leak",
        }
        return subprocess.run(["sh", str(REFRESH), *args], env=env, capture_output=True, text=True, timeout=30)

    def calls(self):
        return self.log.read_text().splitlines() if self.log.exists() else []

    def test_no_x_session_is_a_no_op(self):
        r = self.run_refresh("--x-env", str(self.env_file))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("No X session", r.stdout)
        self.assertEqual(self.calls(), [])

    def test_runs_xrandr_auto_as_the_session_user(self):
        self.write_env(":0")
        r = self.run_refresh("--x-env", str(self.env_file))
        self.assertEqual(r.returncode, 0, r.stderr)
        uid = os.getuid()
        gid = pwd.getpwuid(uid).pw_gid
        self.assertEqual(
            self.calls(),
            [
                f"setpriv --reuid={uid} --regid={gid} --clear-groups -- /usr/bin/env -i PATH=/usr/bin:/bin DISPLAY=:0 XAUTHORITY={self.cookie} {self.xrandr} --auto",
                f"xrandr --auto DISPLAY=:0 XAUTHORITY={self.cookie} HOME=",
            ],
        )

    def test_refuses_unsafe_session_files(self):
        link = self.tmp / "link.env"
        self.write_env()
        os.symlink(self.env_file, link)
        cases = [
            ("symlinked env file", link, None),
            ("remote display", self.env_file, ("host:0", None)),
            ("display with shell syntax", self.env_file, (":0;id", None)),
            ("relative cookie", self.env_file, (":0", "xauth")),
            ("missing cookie", self.env_file, (":0", str(self.tmp / "absent"))),
            ("cookie with shell syntax", self.env_file, (":0", str(self.cookie) + "$(id)")),
        ]
        for label, path, env in cases:
            with self.subTest(label):
                if env:
                    self.write_env(*env)
                r = self.run_refresh("--x-env", str(path))
                self.assertEqual(r.returncode, 1, label)
                self.assertIn("Refusing", r.stderr)
                self.assertEqual(self.calls(), [])

    def test_bad_arguments(self):
        for args in ([], ["--x-env"], ["--x-env", "relative.env"], ["--other"]):
            self.assertEqual(self.run_refresh(*args).returncode, 2, args)


class UnitFileTests(unittest.TestCase):
    """The units and the udev rule wire the scripts as the README describes."""

    def read(self, name):
        return (PROFILE / name).read_text()

    def test_boot_and_hotplug_units_run_the_same_check(self):
        boot = self.read("sds-host-virtual-display.service")
        hotplug = self.read("sds-host-display-hotplug.service")
        exec_line = re.compile(r"^ExecStart=(.*)$", re.M)
        self.assertEqual(exec_line.findall(boot), exec_line.findall(hotplug))
        self.assertIn("/usr/local/libexec/sds-host-virtual-display --pci ${SDS_VIRTUAL_DISPLAY_PCI}", boot)
        self.assertIn("Before=display-manager.service", boot)
        self.assertIn("RemainAfterExit=yes", boot)
        self.assertNotIn("RemainAfterExit", hotplug, "every hotplug event must run the check again")
        self.assertIn("After=sds-host-virtual-display.service", hotplug)
        for unit in (boot, hotplug):
            for line in ("ProtectSystem=strict", "PrivateNetwork=yes", "NoNewPrivileges=yes", "CapabilityBoundingSet=\n",
                         "RuntimeDirectory=sds-host-virtual-display\n", "RuntimeDirectoryPreserve=yes\n"):
                self.assertIn(line, unit)
        self.assertIn("StartLimitIntervalSec=0", hotplug, "a burst of plug events must not be refused")

    def test_refresh_unit_runs_after_the_check(self):
        refresh = self.read("sds-host-display-refresh.service")
        self.assertIn("After=sds-host-display-hotplug.service", refresh)
        self.assertIn("StartLimitIntervalSec=0", refresh)
        self.assertIn("ExecStart=/usr/local/libexec/sds-host-display-refresh --x-env ${SDS_DISPLAY_X_ENV}", refresh)
        self.assertIn("CapabilityBoundingSet=CAP_SETUID CAP_SETGID CAP_DAC_READ_SEARCH", refresh)

    def test_udev_rule_starts_both_units_on_connector_changes(self):
        rules = [l for l in self.read("70-sds-host-display-hotplug.rules").splitlines() if l and not l.startswith("#")]
        self.assertEqual(len(rules), 2)
        run = 'RUN+="/usr/bin/systemctl --no-block start sds-host-display-hotplug.service sds-host-display-refresh.service"'
        # A kernel hotplug event, and a synthetic one written to the card's uevent file (HOTPLUG=1
        # arrives as SYNTH_ARG_HOTPLUG=1 there), start the same two units.
        for rule, key in zip(rules, ('ENV{HOTPLUG}=="1"', 'ENV{SYNTH_ARG_HOTPLUG}=="1"')):
            for part in ('ACTION=="change"', 'SUBSYSTEM=="drm"', 'KERNEL=="card[0-9]*"', key, run):
                self.assertIn(part, rule)

    def test_default_config_names_every_variable_the_units_use(self):
        defaults = self.read("sds-host-virtual-display.default")
        used = set()
        for name in ("sds-host-virtual-display.service", "sds-host-display-hotplug.service", "sds-host-display-refresh.service"):
            used |= set(re.findall(r"\$\{([A-Z0-9_]+)\}", self.read(name)))
        defined = set(re.findall(r"^([A-Z0-9_]+)=", defaults, re.M))
        self.assertEqual(used, defined)

    def test_edid_is_compared_through_a_pipe(self):
        """sysfs reports st_size 0 for connector/edid; cmp on the file itself says "differs".

        Found on real hardware: a direct `cmp blob .../edid` failed on a correct override and the
        script removed it. The fake sysfs uses regular files, so this is checked in the source.
        """
        script = SCRIPT.read_text()
        self.assertIn('cat "$1/edid" | cmp -s "$blob" -', script)
        self.assertNotRegex(script, r'cmp -s "\$blob" "\$1/edid"')

    def test_scripts_are_posix_sh(self):
        for script in (SCRIPT, REFRESH):
            self.assertTrue(script.read_text().startswith("#!/bin/sh\n"))
            r = subprocess.run(["sh", "-n", str(script)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)


if __name__ == "__main__":
    unittest.main()
