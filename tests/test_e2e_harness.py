"""Tests for the pure parts of tools/e2e (pairing state edits, client settings, log parsing)."""
import base64
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tools", "e2e"))
import sds_e2e  # noqa: E402
import sds_e2e_run  # noqa: E402

CERT = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
OWNER = {"name": "owner-mac", "cert": CERT.replace("MIIB", "OWNER"), "uuid": "A", "enabled": "true",
         "permissions": ["launch", "clipboard_read"]}


def state(*devices):
    return {"root": {"uniqueid": "0123", "named_devices": [dict(d) for d in devices]}}


class PairingStateTests(unittest.TestCase):
    def test_adds_test_device_with_owner_permissions(self):
        new = sds_e2e.add_test_device(state(OWNER), "sds-e2e-host", CERT, "B")
        devices = new["root"]["named_devices"]
        self.assertEqual([d["name"] for d in devices], ["owner-mac", "sds-e2e-host"])
        self.assertEqual(devices[1]["permissions"], ["launch", "clipboard_read"])
        self.assertEqual(devices[1]["enabled"], "true")

    def test_input_state_is_not_modified(self):
        original = state(OWNER)
        sds_e2e.add_test_device(original, "sds-e2e-host", CERT, "B")
        self.assertEqual(len(original["root"]["named_devices"]), 1)

    def test_re_pairing_replaces_the_previous_test_device(self):
        once = sds_e2e.add_test_device(state(OWNER), "sds-e2e-host", CERT, "B")
        twice = sds_e2e.add_test_device(once, "sds-e2e-host", CERT, "C")
        names = [d["name"] for d in twice["root"]["named_devices"]]
        self.assertEqual(names.count("sds-e2e-host"), 1)
        self.assertEqual(twice["root"]["named_devices"][-1]["uuid"], "C")

    def test_refuses_names_that_could_hit_real_devices(self):
        with self.assertRaises(ValueError):
            sds_e2e.add_test_device(state(OWNER), "owner-mac", CERT, "B")

    def test_refuses_non_pem_certificates(self):
        with self.assertRaises(ValueError):
            sds_e2e.add_test_device(state(OWNER), "sds-e2e-host", "not a cert", "B")

    def test_unpair_removes_only_test_devices(self):
        paired = sds_e2e.add_test_device(state(OWNER), "sds-e2e-host", CERT, "B")
        new, removed = sds_e2e.remove_test_devices(paired, "sds-e2e-host")
        self.assertEqual(removed, 1)
        self.assertEqual([d["name"] for d in new["root"]["named_devices"]], ["owner-mac"])

    def test_unpair_without_test_devices_is_a_no_op(self):
        new, removed = sds_e2e.remove_test_devices(state(OWNER), "sds-e2e-host")
        self.assertEqual(removed, 0)
        self.assertEqual(new, state(OWNER))

    def test_device_name_is_sanitized(self):
        self.assertEqual(sds_e2e.device_name("Lab Host_2"), "sds-e2e-lab-host-2")


class ClientSettingsTests(unittest.TestCase):
    def test_host_entry_matches_client_keys(self):
        values = sds_e2e.host_entry_values(1, "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "Host", "192.168.1.10",
                                           47989, CERT)
        by_key = {v["key"]: v for v in values}
        for key in ("hostname", "uuid", "localaddress", "localport", "manualaddress", "manualport", "srvcert"):
            self.assertIn(f"hosts/1/{key}", by_key)
        self.assertEqual(by_key["hosts/1/uuid"]["str"], "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE")
        self.assertEqual(base64.b64decode(by_key["hosts/1/srvcert"]["bytes_b64"]).decode(), CERT)

    def test_host_entry_rejects_a_bad_uuid(self):
        with self.assertRaises(ValueError):
            sds_e2e.host_entry_values(1, "not-a-uuid", "Host", "192.168.1.10", 47989, CERT)


class LogParsingTests(unittest.TestCase):
    LOG = ("[x]: Info: Found HEVC encoder: hevc_vaapi [vaapi]\n"
           "[x]: Info: CLIENT CONNECTED\n[x]: Info: Video encryption enabled\n"
           "[x]: Info: Opus initialized: 48 kHz\n"
           "[x]: Error: Couldn't set default-sink [auto_null]: No such entity\n"
           "[x]: Info: CLIENT DISCONNECTED\n")

    def test_host_events(self):
        ev = sds_e2e.parse_log_events(self.LOG)
        self.assertEqual((ev["connected"], ev["disconnected"]), (1, 1))
        self.assertTrue(ev["video_encryption"])
        self.assertEqual(ev["encoder"], "hevc_vaapi")
        self.assertTrue(ev["opus"])
        self.assertEqual(len(ev["sink_errors"]), 1)
        self.assertEqual(len(ev["errors"]), 1)

    def test_session_end_markers(self):
        self.assertTrue(sds_e2e_run.SESSION_END.search("Info: CLIENT DISCONNECTED"))
        self.assertTrue(sds_e2e_run.SESSION_END.search("Info: sds: stopped watching the host clipboard"))
        self.assertFalse(sds_e2e_run.SESSION_END.search("Info: CLIENT CONNECTED"))

    def test_video_stats_block(self):
        log = ("Global video stats\n------------------\nIncoming frame rate from network: 59.80 FPS\n"
               "Rendering frame rate: 59.70 FPS\nFrames dropped by your network connection: 0.10%\n"
               "Average decoding time: 1.20 ms\n")
        stats = sds_e2e_run.video_stats(log)
        self.assertTrue(stats["present"])
        self.assertAlmostEqual(stats["rendered_fps"], 59.7)
        self.assertAlmostEqual(stats["decode_ms"], 1.2)

    def test_video_stats_absent(self):
        self.assertFalse(sds_e2e_run.video_stats("no stats here")["present"])


class ReportTests(unittest.TestCase):
    def test_report_fails_when_any_flow_fails(self):
        rep = sds_e2e.Report("h")
        rep.add("F1", True, "ok")
        rep.add("F2", False, "bad")
        self.assertFalse(rep.ok)
        self.assertIn("F2: FAIL - bad", rep.text())


if __name__ == "__main__":
    unittest.main()
