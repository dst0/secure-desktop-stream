"""Tests for host deployment profiles under profiles/."""

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
GNOME_PROFILE = REPO_ROOT / "profiles" / "linux-physical-gnome"


def test_linux_physical_gnome_profile_structure() -> None:
    required = [
        GNOME_PROFILE / "README.md",
        GNOME_PROFILE / "60-sds-uinput.rules",
        GNOME_PROFILE / "sunshine.conf.template",
        GNOME_PROFILE / "systemd" / "sds-host-sunshine.service",
    ]
    for path in required:
        assert path.is_file(), f"Missing profile file: {path}"


def test_linux_physical_gnome_sunshine_template_hardened() -> None:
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
        assert expected in conf, f"Expected '{expected}' in sunshine.conf.template"


def test_linux_physical_gnome_systemd_unit_wiring() -> None:
    unit = (GNOME_PROFILE / "systemd" / "sds-host-sunshine.service").read_text(
        encoding="utf-8"
    )
    assert "DBUS_SESSION_BUS_ADDRESS=unix:path=%t/bus" in unit
    assert "PIPEWIRE_RUNTIME_DIR=%t" in unit
    assert "PULSE_SERVER=unix:%t/pulse/native" in unit
    assert "XDG_SESSION_TYPE=wayland" in unit
    assert "SUNSHINE_PRIVATE_" not in unit
    assert "NoNewPrivileges=true" in unit
    assert "UMask=0077" in unit


def test_linux_physical_gnome_uinput_rule() -> None:
    rule = (GNOME_PROFILE / "60-sds-uinput.rules").read_text(encoding="utf-8")
    assert 'KERNEL=="uinput"' in rule
    assert 'TAG+="uaccess"' in rule
