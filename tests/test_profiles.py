"""Tests for host deployment profiles under profiles/."""

import os
from pathlib import Path
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
PROFILES_DIR = REPO_ROOT / "profiles"
GNOME_PROFILE = PROFILES_DIR / "linux-physical-gnome"


class ProfileTests(unittest.TestCase):
    def test_linux_physical_gnome_profile_structure(self) -> None:
        required = [
            GNOME_PROFILE / "README.md",
            GNOME_PROFILE / "60-sds-uinput.rules",
            GNOME_PROFILE / "sunshine.conf.template",
            GNOME_PROFILE / "systemd" / "sds-host-sunshine.service",
        ]
        for path in required:
            self.assertTrue(path.is_file(), f"Missing profile file: {path}")

    def test_linux_physical_gnome_sunshine_template_hardened(self) -> None:
        conf = (GNOME_PROFILE / "sunshine.conf.template").read_text(encoding="utf-8")
        for expected in (
            "origin_web_ui_allowed = pc",
            "lan_encryption_mode = 2",
            "wan_encryption_mode = 2",
            "require_cnsa2 = enabled",
            "upnp = disabled",
            "mdns_advertise = disabled",
            "capture = portal-virtual",
        ):
            self.assertIn(expected, conf, f"Expected '{expected}' in sunshine.conf.template")

    def test_linux_physical_gnome_systemd_unit_wiring(self) -> None:
        unit = (GNOME_PROFILE / "systemd" / "sds-host-sunshine.service").read_text(
            encoding="utf-8"
        )
        self.assertIn("DBUS_SESSION_BUS_ADDRESS=unix:path=%t/bus", unit)
        self.assertIn("PIPEWIRE_RUNTIME_DIR=%t", unit)
        self.assertIn("PULSE_SERVER=unix:%t/pulse/native", unit)
        self.assertIn("XDG_SESSION_TYPE=wayland", unit)
        self.assertNotIn("SUNSHINE_PRIVATE_", unit)
        self.assertIn("NoNewPrivileges=true", unit)
        self.assertIn("UMask=0077", unit)

    def test_linux_physical_gnome_uinput_rule(self) -> None:
        rule = (GNOME_PROFILE / "60-sds-uinput.rules").read_text(encoding="utf-8")
        self.assertIn('KERNEL=="uinput"', rule)
        self.assertIn('TAG+="uaccess"', rule)

    def test_all_profile_shell_scripts_are_executable(self) -> None:
        scripts = sorted(PROFILES_DIR.rglob("*.sh"))
        self.assertTrue(scripts, "Expected shell scripts under profiles/")
        for script in scripts:
            self.assertTrue(
                os.access(script, os.X_OK),
                f"Expected executable permission bit on {script.relative_to(REPO_ROOT)}",
            )


if __name__ == "__main__":
    unittest.main()
