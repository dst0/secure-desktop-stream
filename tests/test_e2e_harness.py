"""Tests for the pure parts of tools/e2e (pairing state edits, client settings, log parsing)."""
import base64
import hashlib
import io
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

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

    def test_api_identity_has_its_own_test_device_name(self):
        self.assertEqual(sds_e2e.api_device_name("Lab Host_2"), "sds-e2e-lab-host-2-api")

    def test_unpair_removes_both_identities_of_one_host_only(self):
        s = state(OWNER)
        for n in ("sds-e2e-host", "sds-e2e-host-api", "sds-e2e-hostx"):
            s = sds_e2e.add_test_device(s, n, CERT, n)
        new, removed = sds_e2e.remove_test_devices(s, {"sds-e2e-host", "sds-e2e-host-api"})
        self.assertEqual(removed, 2)
        self.assertEqual([d["name"] for d in new["root"]["named_devices"]], ["owner-mac", "sds-e2e-hostx"])


class ApiIdentityTests(unittest.TestCase):
    def test_creates_a_private_p384_identity_once(self):
        with tempfile.TemporaryDirectory() as d:
            cert, key = sds_e2e.make_api_identity(sds_e2e.Path(d), "openssl", "sds-e2e-host-api")
            self.assertEqual(stat.S_IMODE(os.stat(key).st_mode), 0o600)
            text = subprocess.run(["openssl", "x509", "-in", str(cert), "-noout", "-text"],
                                  capture_output=True, text=True, check=True).stdout
            self.assertIn("CN=sds-e2e-host-api", text.replace(" = ", "="))
            self.assertRegex(text, r"(P-384|secp384r1)")
            before = cert.read_bytes()
            sds_e2e.make_api_identity(sds_e2e.Path(d), "openssl", "sds-e2e-host-api")
            self.assertEqual(cert.read_bytes(), before)


SERVERINFO = """HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\n\r\n<?xml version="1.0" encoding="utf-8"?>
<root status_code="200"><hostname>lab</hostname><PairStatus>1</PairStatus>
<sdsDisplayBackends>wayland,x11</sdsDisplayBackends><sdsDefaultDisplayBackend>wayland</sdsDefaultDisplayBackend>
<sdsCnsa2Suite>CNSA-2.0-MLKEM1024</sdsCnsa2Suite></root>"""

BRIEF = """Connecting to 192.0.2.10
CONNECTION ESTABLISHED
Protocol version: TLSv1.3
Ciphersuite: TLS_AES_256_GCM_SHA384
Peer certificate: CN=Sunshine Gamestream Host
Hash used: SHA384
Signature type: ecdsa_secp384r1_sha384
Verification error: self-signed certificate
Negotiated TLS1.3 group: X25519MLKEM768
DONE
"""


class ServerInfoTests(unittest.TestCase):
    def test_parses_the_xml_body_of_an_http_response(self):
        info = sds_e2e_run.parse_serverinfo(SERVERINFO)
        self.assertEqual(info["PairStatus"], "1")
        self.assertEqual(info["sdsDisplayBackends"], "wayland,x11")

    def test_rejects_an_error_status(self):
        with self.assertRaises(ValueError):
            sds_e2e_run.parse_serverinfo('HTTP/1.1 200 OK\r\n\r\n<root status_code="401" status_message="x"/>')

    def test_rejects_a_response_without_xml(self):
        with self.assertRaises(ValueError):
            sds_e2e_run.parse_serverinfo("HTTP/1.1 400 Bad Request\r\n\r\n")

    def test_tls_summary(self):
        tls = sds_e2e_run.parse_tls_brief(BRIEF)
        self.assertEqual(tls, {"protocol": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384",
                               "group": "X25519MLKEM768"})
        self.assertTrue(sds_e2e_run.tls_is_cnsa(tls))
        self.assertFalse(sds_e2e_run.tls_is_cnsa(dict(tls, group="X25519")))
        self.assertFalse(sds_e2e_run.tls_is_cnsa(dict(tls, cipher="TLS_AES_128_GCM_SHA256")))
        self.assertFalse(sds_e2e_run.tls_is_cnsa({}))

    def test_display_backends_match_the_expected_set(self):
        info = sds_e2e_run.parse_serverinfo(SERVERINFO)
        ok, why = sds_e2e_run.check_display_backends(info, ["x11", "wayland"])
        self.assertTrue(ok, why)
        self.assertIn("selector shown", why)

    def test_display_backends_fail_on_a_missing_backend_or_bad_default(self):
        info = sds_e2e_run.parse_serverinfo(SERVERINFO)
        self.assertFalse(sds_e2e_run.check_display_backends(info, ["wayland"])[0])
        self.assertFalse(sds_e2e_run.check_display_backends(dict(info, sdsDefaultDisplayBackend="vnc"), None)[0])
        self.assertFalse(sds_e2e_run.check_display_backends({"PairStatus": "1"}, None)[0])

    def test_a_single_backend_hides_the_selector(self):
        info = {"sdsDisplayBackends": "x11", "sdsDefaultDisplayBackend": "x11"}
        ok, why = sds_e2e_run.check_display_backends(info, ["x11"])
        self.assertTrue(ok, why)
        self.assertIn("selector hidden", why)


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


class ToolPathTests(unittest.TestCase):
    def test_pbsnap_defaults_to_the_build_next_to_its_source(self):
        self.assertTrue((sds_e2e.HERE / "pbsnap" / "pbsnap.swift").exists())
        self.assertEqual(sds_e2e.PBSNAP_DEFAULT, sds_e2e.HERE / "pbsnap" / "build" / "pbsnap")

    def test_missing_pbsnap_fails_before_any_launch_with_the_build_command(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(FileNotFoundError) as cm:
                sds_e2e.pbsnap_tool({"pbsnap": os.path.join(d, "absent")})
            self.assertIn("swiftc", str(cm.exception))
            present = os.path.join(d, "pbsnap")
            open(present, "w").close()
            self.assertEqual(str(sds_e2e.pbsnap_tool({"pbsnap": present})), present)


class PairV2CryptoTests(unittest.TestCase):
    def test_hkdf_and_transcript_and_aes256_gcm_roundtrip_and_tamper(self):
        salt = b"\x01" * 32
        cnonce = b"\x02" * 32
        snonce = b"\x03" * 32
        cfp = b"\x04" * 48
        sfp = b"\x05" * 48
        ht = sds_e2e.compute_pair_v2_transcript_hash(salt, cnonce, snonce, cfp, sfp, "0123456789ABCDEF")
        self.assertEqual(len(ht), 48)
        expected_ht = hashlib.sha384(
            b"SDS-PAIR-V2\x00" + salt + cnonce + snonce + cfp + sfp + (16).to_bytes(4, "big") + b"0123456789ABCDEF"
        ).digest()
        self.assertEqual(ht, expected_ht)
        key = sds_e2e.hkdf_sha384(b"4829", ht, b"SDS-PAIR-V2-S2C\x00" + ht, 32)
        self.assertEqual(len(key), 32)

        iv = b"\x07" * 12
        aad = b"SDS-PAIR-V2-S2C\x00" + ht
        pt = b"verified-pair-v2-payload"
        sealed = sds_e2e.aes_256_gcm_seal(key, iv, aad, pt)
        self.assertEqual(len(sealed), 16 + len(pt))
        self.assertEqual(sds_e2e.aes_256_gcm_open(key, iv, aad, sealed), pt)

        with self.assertRaises(ValueError):
            sds_e2e.aes_256_gcm_open(key, iv, aad + b"x", sealed)
        tampered = bytes([sealed[0] ^ 1]) + sealed[1:]
        with self.assertRaises(ValueError):
            sds_e2e.aes_256_gcm_open(key, iv, aad, tampered)

    def test_cmd_pair_uses_real_pair_v2_without_ssh_state_bypass(self):
        class FakeHost:
            name = "lab"
            cfg = {"address": "127.0.0.1", "https_port": 47984, "web_port": 47990,
                   "admin_user": "admin", "admin_password": "pw", "ssh": "u@h"}

            def read(self, key):
                assert key == "server_cert"
                return "-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----\n"

            def write_state(self, _state):
                raise AssertionError("cmd_pair must never bypass pairing by writing sunshine_state.json")

        class FakeProc:
            def poll(self):
                return 0

            def wait(self, timeout=None):
                return 0

        class FakeClient:
            def __init__(self, folder):
                self.folder = folder

            def ensure_identity(self):
                return "CERT"

            def start(self, *args):
                assert args[0] == "pair" and args[2] == "--pin"
                return FakeProc()

            def write(self, _vals):
                raise AssertionError("cmd_pair must never bypass pinning by writing Moonlight.ini")

        class FakeTunnel:
            def __init__(self, *a):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                pass

        approvals = []
        api_calls = []
        orig_tunnel = sds_e2e._AdminTunnel
        orig_approve = sds_e2e._approve_pin_and_copy_permissions
        orig_pair_v2 = sds_e2e.pair_v2_identity
        try:
            sds_e2e._AdminTunnel = FakeTunnel
            sds_e2e._approve_pin_and_copy_permissions = lambda port, cert, auth, pin, lbl, perms=None, web_port=None, abort_check=None: approvals.append((pin, lbl, web_port, callable(abort_check)))
            sds_e2e.pair_v2_identity = lambda addr, port, cpath, kpath, lbl, uid, ossl, fn: api_calls.append(lbl) or fn("1234", lbl)
            with tempfile.TemporaryDirectory() as d:
                sds_e2e.cmd_pair(FakeHost(), FakeClient(sds_e2e.Path(d)), "openssl")
        finally:
            sds_e2e._AdminTunnel = orig_tunnel
            sds_e2e._approve_pin_and_copy_permissions = orig_approve
            sds_e2e.pair_v2_identity = orig_pair_v2

        self.assertEqual([(lbl, wp) for _, lbl, wp, _ in approvals], [("sds-e2e-lab", 47990), ("sds-e2e-lab-api", 47990)])
        self.assertTrue(approvals[0][3])
        self.assertEqual(api_calls, ["sds-e2e-lab-api"])

    def test_approve_pin_uses_csrf_token_endpoint_origin_web_port_and_fails_fast(self):
        calls = []

        def fake_admin_req(local_port, cert_pem, method, path, auth, csrf_token=None, json_body=None, origin_port=None):
            calls.append((local_port, method, path, origin_port))
            if path == "/api/csrf":
                raise AssertionError("Must call /api/csrf-token, not /api/csrf")
            if path == "/api/csrf-token":
                return 200, "{\"csrf_token\": \"tok123\"}"
            if path == "/api/clients/list":
                return 200, "{\"named_certs\": [{\"name\": \"owner\", \"uuid\": \"u1\", \"permissions\": [\"clipboard\"]}]}"
            if path == "/api/pin" and method == "GET":
                return 200, "{\"pairings\": []}"
            if path == "/api/pin" and method == "POST":
                return 200, "{\"status\": true}"
            if path == "/api/clients/permissions":
                return 200, "{\"status\": true}"
            raise AssertionError(f"Unexpected admin path: {method} {path}")

        orig_req = sds_e2e._pinned_admin_request
        try:
            sds_e2e._pinned_admin_request = fake_admin_req
            with self.assertRaises(RuntimeError) as ctx:
                sds_e2e._approve_pin_and_copy_permissions(
                    51234,
                    "CERT",
                    "Basic YWRtaW46cHc=",
                    "1234",
                    "sds-e2e-lab",
                    web_port=47990,
                    abort_check=lambda: "Moonlight CLI pair exited early with code 2",
                )
            self.assertIn("exited early", str(ctx.exception))
        finally:
            sds_e2e._pinned_admin_request = orig_req

        self.assertEqual(calls[0], (51234, "GET", "/api/csrf-token", 47990))
        self.assertEqual(calls[1], (51234, "GET", "/api/clients/list", 47990))

        # Verify _pinned_admin_request builds Host/Origin from origin_port while connecting to local_port
        sent_wires = []

        class FakeSock:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                pass

            def sendall(self, data):
                sent_wires.append(data.decode("utf-8"))

            def recv(self, _n):
                if not hasattr(self, "_done"):
                    self._done = True
                    return b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}"
                return b""

        class FakeCtx:
            def __init__(self, *a):
                pass

            def load_verify_locations(self, **kw):
                pass

            def wrap_socket(self, raw, server_hostname=None):
                return FakeSock()

        connected = []
        orig_ssl_ctx = sds_e2e.ssl.SSLContext
        orig_conn = sds_e2e.socket.create_connection
        try:
            sds_e2e.ssl.SSLContext = FakeCtx
            sds_e2e.socket.create_connection = lambda addr, timeout=15: connected.append(addr) or FakeSock()
            st, body = sds_e2e._pinned_admin_request(
                54321, "CERT", "GET", "/api/csrf-token", "Basic YWRtaW46cHc=", origin_port=47990
            )
            self.assertEqual(st, 200)
            self.assertEqual(body, "{}")
        finally:
            sds_e2e.ssl.SSLContext = orig_ssl_ctx
            sds_e2e.socket.create_connection = orig_conn

        self.assertEqual(connected, [("127.0.0.1", 54321)])
        self.assertIn("Host: 127.0.0.1:47990\r\n", sent_wires[0])
        self.assertIn("Origin: https://127.0.0.1:47990\r\n", sent_wires[0])

    def test_pair_v2_identity_cancels_s_client_on_approve_error(self):
        cancelled = []
        orig_cert_der = sds_e2e._cert_der_and_sha384
        orig_tls = sds_e2e._tls13_get_pair_v2
        try:
            sds_e2e._cert_der_and_sha384 = lambda pem, ossl: (b"DER", b"\x01" * 48)

            def fake_tls(addr, port, path, cpath, kpath, ossl, cancel_event=None, proc_sink=None):
                assert cancel_event is not None and proc_sink is not None
                class DummyProc:
                    def poll(self):
                        return None if not cancelled else -15
                    def terminate(self):
                        cancelled.append("terminated")
                    def kill(self):
                        cancelled.append("killed")
                proc_sink.append(DummyProc())
                cancel_event.wait(timeout=5)
                raise RuntimeError("cancelled")

            sds_e2e._tls13_get_pair_v2 = fake_tls
            with tempfile.TemporaryDirectory() as d:
                dp = sds_e2e.Path(d)
                (dp / "c.pem").write_text("CERT")
                (dp / "k.pem").write_text("KEY")
                with self.assertRaises(RuntimeError):
                    sds_e2e.pair_v2_identity(
                        "127.0.0.1", 47984, dp / "c.pem", dp / "k.pem", "lbl", "0123456789ABCDEF",
                        "openssl", lambda pin, lbl, abort_cb=None: (_ for _ in ()).throw(RuntimeError("boom"))
                    )
        finally:
            sds_e2e._cert_der_and_sha384 = orig_cert_der
            sds_e2e._tls13_get_pair_v2 = orig_tls

        self.assertIn("terminated", cancelled)

    def test_pair_v2_identity_runs_confirm_while_approve_waits(self):
        import threading
        import urllib.parse

        confirm_seen = threading.Event()
        approve_released = threading.Event()
        captured_pin = {}
        peer_der = b"MOCK-SERVER-DER"
        srv_fp = hashlib.sha384(peer_der).digest()
        srv_nonce = b"\x02" * 32
        cli_fp = b"\x01" * 48
        unique_id = "0123456789ABCDEF"
        h_t_box = {}
        orig_cert_der = sds_e2e._cert_der_and_sha384
        orig_tls = sds_e2e._tls13_get_pair_v2
        orig_open = sds_e2e.aes_256_gcm_open
        orig_seal = sds_e2e.aes_256_gcm_seal
        orig_verify = sds_e2e._verify_sha384_der_cert
        orig_sign = sds_e2e._sign_sha384
        try:
            sds_e2e._cert_der_and_sha384 = lambda pem, ossl: (b"DER", cli_fp)
            sds_e2e._verify_sha384_der_cert = lambda der, data, sig, ossl: True
            sds_e2e._sign_sha384 = lambda kpath, data, ossl: b"CSIG"
            sds_e2e.aes_256_gcm_seal = lambda k, iv, aad, pt, ossl: b"PROOF"

            def fake_open(key, iv, aad, ct, ossl):
                if ct == b"\x00" * 16 + b"S2C":
                    return srv_fp + len(peer_der).to_bytes(2, "big") + peer_der + (4).to_bytes(2, "big") + b"SSIG"
                return b"SDS-PAIRED-V2\x00" + h_t_box["ht"]

            sds_e2e.aes_256_gcm_open = fake_open

            def fake_tls(addr, port, path, cpath, kpath, ossl, cancel_event=None, proc_sink=None):
                qs = urllib.parse.parse_qs(urllib.parse.urlsplit(path).query)
                phrase = qs["phrase"][0]
                if phrase == "init":
                    salt = bytes.fromhex(qs["salt"][0])
                    cli_nonce = bytes.fromhex(qs["clientnonce"][0])
                    h_t_box["ht"] = sds_e2e.compute_pair_v2_transcript_hash(
                        salt, cli_nonce, srv_nonce, cli_fp, srv_fp, unique_id
                    )
                    xml = (
                        f"<root><paired>1</paired>"
                        f"<servernonce>{srv_nonce.hex()}</servernonce>"
                        f"<serverfp>{srv_fp.hex()}</serverfp>"
                        f"<iv>{(bytes([3]) * 12).hex()}</iv>"
                        f"<payload>{(bytes(16) + b'S2C').hex()}</payload></root>"
                    )
                    return peer_der, xml
                self.assertEqual(phrase, "confirm")
                confirm_seen.set()
                xml = f"<root><paired>1</paired><iv>{(bytes([4]) * 12).hex()}</iv><receipt>{(bytes(16) + b'RCPT').hex()}</receipt></root>"
                return peer_der, xml

            sds_e2e._tls13_get_pair_v2 = fake_tls

            def blocking_approve(pin, lbl, abort_cb=None):
                captured_pin["pin"] = pin
                if not confirm_seen.wait(timeout=5):
                    raise RuntimeError("deadlock: approve_fn blocked before phrase=confirm")
                approve_released.set()

            with tempfile.TemporaryDirectory() as d:
                dp = sds_e2e.Path(d)
                (dp / "c.pem").write_text("CERT")
                (dp / "k.pem").write_text("KEY")
                got = sds_e2e.pair_v2_identity(
                    "127.0.0.1", 47984, dp / "c.pem", dp / "k.pem", "lbl", unique_id, "openssl", blocking_approve
                )
        finally:
            sds_e2e._cert_der_and_sha384 = orig_cert_der
            sds_e2e._tls13_get_pair_v2 = orig_tls
            sds_e2e.aes_256_gcm_open = orig_open
            sds_e2e.aes_256_gcm_seal = orig_seal
            sds_e2e._verify_sha384_der_cert = orig_verify
            sds_e2e._sign_sha384 = orig_sign

        self.assertEqual(got, peer_der)
        self.assertTrue(confirm_seen.is_set())
        self.assertTrue(approve_released.is_set())
        self.assertEqual(len(captured_pin["pin"]), 4)

    def test_pair_v2_identity_rejects_peer_cert_change_and_malformed_s2c_payload(self):
        import urllib.parse

        peer_der = b"MOCK-SERVER-DER"
        other_der = b"OTHER-SERVER-DER"
        srv_fp = hashlib.sha384(peer_der).digest()
        srv_nonce = b"\x02" * 32
        cli_fp = b"\x01" * 48
        unique_id = "0123456789ABCDEF"
        h_t_box = {}
        orig_cert_der = sds_e2e._cert_der_and_sha384
        orig_tls = sds_e2e._tls13_get_pair_v2
        orig_open = sds_e2e.aes_256_gcm_open
        orig_seal = sds_e2e.aes_256_gcm_seal
        orig_verify = sds_e2e._verify_sha384_der_cert
        orig_sign = sds_e2e._sign_sha384
        try:
            sds_e2e._cert_der_and_sha384 = lambda pem, ossl: (b"DER", cli_fp)
            sds_e2e._verify_sha384_der_cert = lambda der, data, sig, ossl: True
            sds_e2e._sign_sha384 = lambda kpath, data, ossl: b"CSIG"
            sds_e2e.aes_256_gcm_seal = lambda k, iv, aad, pt, ossl: b"\x00" * 16 + b"PROOF"

            def run_case(plain_s2c, confirm_der, sealed_s2c=b"\x00" * 16 + b"S2C"):
                def fake_open(key, iv, aad, ct, ossl):
                    if ct == sealed_s2c:
                        return plain_s2c
                    return b"SDS-PAIRED-V2\x00" + h_t_box["ht"]

                def fake_tls(addr, port, path, cpath, kpath, ossl, cancel_event=None, proc_sink=None):
                    qs = urllib.parse.parse_qs(urllib.parse.urlsplit(path).query)
                    if qs["phrase"][0] == "init":
                        salt = bytes.fromhex(qs["salt"][0])
                        cli_nonce = bytes.fromhex(qs["clientnonce"][0])
                        h_t_box["ht"] = sds_e2e.compute_pair_v2_transcript_hash(
                            salt, cli_nonce, srv_nonce, cli_fp, srv_fp, unique_id
                        )
                        xml = (
                            f"<root><paired>1</paired>"
                            f"<servernonce>{srv_nonce.hex()}</servernonce>"
                            f"<serverfp>{srv_fp.hex()}</serverfp>"
                            f"<iv>{(bytes([3]) * 12).hex()}</iv>"
                            f"<payload>{sealed_s2c.hex()}</payload></root>"
                        )
                        return peer_der, xml
                    xml = (
                        f"<root><paired>1</paired><iv>{(bytes([4]) * 12).hex()}</iv>"
                        f"<receipt>{(bytes(16) + b'RCPT').hex()}</receipt></root>"
                    )
                    return confirm_der, xml

                sds_e2e.aes_256_gcm_open = fake_open
                sds_e2e._tls13_get_pair_v2 = fake_tls
                with tempfile.TemporaryDirectory() as d:
                    dp = sds_e2e.Path(d)
                    (dp / "c.pem").write_text("CERT")
                    (dp / "k.pem").write_text("KEY")
                    sds_e2e.pair_v2_identity(
                        "127.0.0.1", 47984, dp / "c.pem", dp / "k.pem", "lbl", unique_id, "openssl",
                        lambda pin, lbl: None,
                    )

            valid_s2c = srv_fp + len(peer_der).to_bytes(2, "big") + peer_der + (4).to_bytes(2, "big") + b"SSIG"
            with self.assertRaisesRegex(RuntimeError, "certificate changed before confirm"):
                run_case(valid_s2c, other_der)
            with self.assertRaisesRegex(RuntimeError, "payload length mismatch"):
                run_case(valid_s2c + b"X", peer_der)
            with self.assertRaisesRegex(RuntimeError, "payload length mismatch"):
                run_case(srv_fp + len(peer_der).to_bytes(2, "big") + peer_der + (0).to_bytes(2, "big"), peer_der)
            with self.assertRaisesRegex(RuntimeError, "malformed Stage 1 payload"):
                run_case(valid_s2c, peer_der, sealed_s2c=b"short")
        finally:
            sds_e2e._cert_der_and_sha384 = orig_cert_der
            sds_e2e._tls13_get_pair_v2 = orig_tls
            sds_e2e.aes_256_gcm_open = orig_open
            sds_e2e.aes_256_gcm_seal = orig_seal
            sds_e2e._verify_sha384_der_cert = orig_verify
            sds_e2e._sign_sha384 = orig_sign

        with self.assertRaises(ValueError):
            sds_e2e.aes_256_gcm_seal(b"\x00" * 16, b"\x00" * 12, b"aad", b"pt")
        with self.assertRaises(ValueError):
            sds_e2e.aes_256_gcm_open(b"\x00" * 32, b"\x00" * 16, b"aad", b"\x00" * 16)

    def test_tls13_get_pair_v2_accepts_openssl3_and_openssl4_headers_and_rejects_tls12(self):
        cert_pem = "-----BEGIN CERTIFICATE-----\nMOCK\n-----END CERTIFICATE-----"
        body = f"{cert_pem}\n<root><paired>1</paired></root>"
        orig_cert_der = sds_e2e._cert_der_and_sha384
        try:
            sds_e2e._cert_der_and_sha384 = lambda pem, ossl: (b"DER", b"\x01" * 48)
            for label, header, should_pass in [
                ("openssl4", "Protocol: TLSv1.3\n", True),
                ("openssl3", "Protocol  : TLSv1.3\n", True),
                ("brief", "Protocol version: TLSv1.3\n", True),
                ("tls12", "Protocol: TLSv1.2\n", False),
            ]:
                with self.subTest(label=label):
                    class FakeProc:
                        def communicate(self, input=None, timeout=None):
                            return (body, header)

                        def poll(self):
                            return 0

                    with tempfile.TemporaryDirectory() as d, mock.patch.object(
                        sds_e2e.subprocess, "Popen", return_value=FakeProc()
                    ):
                        dp = sds_e2e.Path(d)
                        if should_pass:
                            der, xml = sds_e2e._tls13_get_pair_v2(
                                "127.0.0.1", 47984, "/pair-v2?phrase=init", dp / "c.pem", dp / "k.pem", "openssl"
                            )
                            self.assertEqual(der, b"DER")
                            self.assertEqual(xml, "<root><paired>1</paired></root>")
                        else:
                            with self.assertRaisesRegex(RuntimeError, "did not negotiate TLS 1.3"):
                                sds_e2e._tls13_get_pair_v2(
                                    "127.0.0.1", 47984, "/pair-v2?phrase=init", dp / "c.pem", dp / "k.pem", "openssl"
                                )
        finally:
            sds_e2e._cert_der_and_sha384 = orig_cert_der


class ReportTests(unittest.TestCase):
    def test_report_fails_when_any_flow_fails(self):
        rep = sds_e2e.Report("h")
        rep.add("F1", True, "ok")
        rep.add("F2", False, "bad")
        self.assertFalse(rep.ok)
        self.assertIn("F2: FAIL - bad", rep.text())


class MacosKeychainCleanupTests(unittest.TestCase):
    def test_service_hash_matches_cleaned_absolute_path(self):
        raw = "/var/folders/test//sub/../secure-desktop-stream.local/Moonlight.ini"
        expected_clean = "/var/folders/test/secure-desktop-stream.local/Moonlight.ini"
        expected = (
            "local.secure-desktop-stream.Moonlight.identity."
            + hashlib.sha256(expected_clean.encode("utf-8")).hexdigest()
        )
        self.assertEqual(sds_e2e.macos_keychain_service_for_ini(sds_e2e.Path(raw)), expected)

    def test_service_hash_edge_cases(self):
        expected_clean = "/var/folders/test/secure-desktop-stream.local/Moonlight.ini"
        expected = (
            "local.secure-desktop-stream.Moonlight.identity."
            + hashlib.sha256(expected_clean.encode("utf-8")).hexdigest()
        )
        self.assertEqual(
            sds_e2e.macos_keychain_service_for_ini("//var/folders/test/secure-desktop-stream.local/Moonlight.ini"),
            expected,
        )
        self.assertEqual(
            sds_e2e.macos_keychain_service_for_ini("/var/folders/test/secure-desktop-stream.local/Moonlight.ini/"),
            expected,
        )
        with self.assertRaises(ValueError):
            sds_e2e.macos_keychain_service_for_ini("")

    def test_cleanup_removes_both_accounts_on_darwin(self):
        client = sds_e2e.Client("/Applications/Moonlight.app", sds_e2e.Path("/tmp/sds-e2e-test"), sds_e2e.Path("qsi"))
        physical_ini = sds_e2e.Path(os.path.realpath(client.folder)) / "secure-desktop-stream.local" / "Moonlight.ini"
        service = sds_e2e.macos_keychain_service_for_ini(physical_ini)
        calls = []
        codes = iter([0, 44, 0, 44])

        def fake_run(cmd, capture_output=True, text=True, timeout=None):
            calls.append((cmd, timeout))
            return subprocess.CompletedProcess(cmd, next(codes), stdout="", stderr="")

        with mock.patch.object(sds_e2e.sys, "platform", "darwin"), mock.patch.object(
            sds_e2e.subprocess, "run", side_effect=fake_run
        ):
            removed = client.cleanup_macos_keychain()

        self.assertEqual(removed, 2)
        self.assertEqual(
            calls,
            [
                (["security", "delete-generic-password", "-s", service, "-a", "client-key"], 30),
                (["security", "delete-generic-password", "-s", service, "-a", "client-key"], 30),
                (["security", "delete-generic-password", "-s", service, "-a", "client-key-legacy-backup"], 30),
                (["security", "delete-generic-password", "-s", service, "-a", "client-key-legacy-backup"], 30),
            ],
        )

    def test_cleanup_resolves_symlinked_folder_via_realpath(self):
        with tempfile.TemporaryDirectory() as td:
            real_dir = sds_e2e.Path(td) / "real"
            real_dir.mkdir()
            link_dir = sds_e2e.Path(td) / "link"
            os.symlink(real_dir, link_dir)

            client = sds_e2e.Client("/Applications/Moonlight.app", link_dir, sds_e2e.Path("qsi"))
            expected_ini = (
                sds_e2e.Path(os.path.realpath(real_dir)) / "secure-desktop-stream.local" / "Moonlight.ini"
            )
            expected_service = sds_e2e.macos_keychain_service_for_ini(expected_ini)
            self.assertNotEqual(expected_service, sds_e2e.macos_keychain_service_for_ini(client.ini))

            seen_services = []

            def fake_run(cmd, capture_output=True, text=True, timeout=None):
                seen_services.append(cmd[cmd.index("-s") + 1])
                return subprocess.CompletedProcess(cmd, 44, stdout="", stderr="")

            with mock.patch.object(sds_e2e.sys, "platform", "darwin"), mock.patch.object(
                sds_e2e.subprocess, "run", side_effect=fake_run
            ):
                removed = client.cleanup_macos_keychain()

            self.assertEqual(removed, 0)
            self.assertEqual(seen_services, [expected_service, expected_service])

    def test_cleanup_loops_until_44_and_caps_at_10_with_timeout_30(self):
        client = sds_e2e.Client("/Applications/Moonlight.app", sds_e2e.Path("/tmp/sds-e2e-test"), sds_e2e.Path("qsi"))
        calls = []
        # client-key: 2 items then 44; client-key-legacy-backup: 3 items then 44
        codes = iter([0, 0, 44, 0, 0, 0, 44])

        def fake_run(cmd, capture_output=True, text=True, timeout=None):
            calls.append((cmd[-1], timeout))
            return subprocess.CompletedProcess(cmd, next(codes), stdout="", stderr="")

        with mock.patch.object(sds_e2e.sys, "platform", "darwin"), mock.patch.object(
            sds_e2e.subprocess, "run", side_effect=fake_run
        ):
            removed = client.cleanup_macos_keychain()

        self.assertEqual(removed, 5)
        self.assertEqual(
            calls,
            [
                ("client-key", 30),
                ("client-key", 30),
                ("client-key", 30),
                ("client-key-legacy-backup", 30),
                ("client-key-legacy-backup", 30),
                ("client-key-legacy-backup", 30),
                ("client-key-legacy-backup", 30),
            ],
        )

        # Verify safety cap of 10 iterations per account if 44 is never returned.
        capped_calls = []

        def always_zero(cmd, capture_output=True, text=True, timeout=None):
            capped_calls.append((cmd[-1], timeout))
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with mock.patch.object(sds_e2e.sys, "platform", "darwin"), mock.patch.object(
            sds_e2e.subprocess, "run", side_effect=always_zero
        ):
            capped_removed = client.cleanup_macos_keychain()

        self.assertEqual(capped_removed, 20)
        self.assertEqual(len(capped_calls), 20)

    def test_cleanup_ignores_exit_code_44(self):
        client = sds_e2e.Client("/Applications/Moonlight.app", sds_e2e.Path("/tmp/sds-e2e-test"), sds_e2e.Path("qsi"))
        codes = iter([0, 44, 44])

        def fake_run(cmd, capture_output=True, text=True, timeout=None):
            return subprocess.CompletedProcess(cmd, next(codes), stdout="", stderr="SecKeychainSearchCopyNext: item not found")

        with mock.patch.object(sds_e2e.sys, "platform", "darwin"), mock.patch.object(
            sds_e2e.subprocess, "run", side_effect=fake_run
        ):
            removed = client.cleanup_macos_keychain()

        self.assertEqual(removed, 1)

    def test_cleanup_raises_on_unexpected_exit_code(self):
        client = sds_e2e.Client("/Applications/Moonlight.app", sds_e2e.Path("/tmp/sds-e2e-test"), sds_e2e.Path("qsi"))

        def fake_run(cmd, capture_output=True, text=True, timeout=None):
            return subprocess.CompletedProcess(cmd, 36, stdout="", stderr="user canceled")

        with mock.patch.object(sds_e2e.sys, "platform", "darwin"), mock.patch.object(
            sds_e2e.subprocess, "run", side_effect=fake_run
        ):
            with self.assertRaises(RuntimeError) as ctx:
                client.cleanup_macos_keychain()
        self.assertIn("exit code 36", str(ctx.exception))
        self.assertIn("user canceled", str(ctx.exception))

    def test_cleanup_is_noop_on_non_darwin(self):
        client = sds_e2e.Client("/Applications/Moonlight.app", sds_e2e.Path("/tmp/sds-e2e-test"), sds_e2e.Path("qsi"))
        with mock.patch.object(sds_e2e.sys, "platform", "linux"), mock.patch.object(
            sds_e2e.subprocess, "run", side_effect=AssertionError("security must not run on non-darwin")
        ):
            self.assertEqual(client.cleanup_macos_keychain(), 0)

    def test_cmd_unpair_cleans_macos_keychain_and_prints_count_on_darwin(self):
        class FakeHost:
            name = "lab"

            def read(self, key):
                assert key == "state_file"
                return '{"root": {"named_devices": [{"name": "owner"}]}}'

        class FakeClient:
            def cleanup_macos_keychain(self):
                return 2

        buf = io.StringIO()
        with mock.patch.object(sds_e2e.sys, "platform", "darwin"), redirect_stdout(buf):
            sds_e2e.cmd_unpair(FakeHost(), FakeClient())
        self.assertIn("removed 0 test device(s) from lab", buf.getvalue())
        self.assertIn("; removed 2 macOS Keychain item(s)", buf.getvalue())

    def test_cleanup_removes_ini_only_when_keychain_items_deleted(self):
        with tempfile.TemporaryDirectory() as td:
            folder = sds_e2e.Path(td)
            client = sds_e2e.Client("/Applications/Moonlight.app", folder, sds_e2e.Path("qsi"))
            client.ini.parent.mkdir(parents=True, exist_ok=True)
            client.ini.write_text("certificate=stale\n")

            with mock.patch.object(sds_e2e.sys, "platform", "darwin"), mock.patch.object(
                sds_e2e.subprocess, "run", return_value=subprocess.CompletedProcess([], 44, "", "")
            ):
                removed = client.cleanup_macos_keychain()
            self.assertEqual(removed, 0)
            self.assertTrue(client.ini.exists())

            codes = iter([0, 44, 44])
            with mock.patch.object(sds_e2e.sys, "platform", "darwin"), mock.patch.object(
                sds_e2e.subprocess, "run", side_effect=lambda *a, **kw: subprocess.CompletedProcess([], next(codes), "", "")
            ):
                removed = client.cleanup_macos_keychain()
            self.assertEqual(removed, 1)
            self.assertFalse(client.ini.exists())

    def test_cmd_unpair_omits_keychain_count_on_non_darwin(self):
        class FakeHost:
            name = "lab"

            def read(self, key):
                assert key == "state_file"
                return '{"root": {"named_devices": [{"name": "owner"}]}}'

        class FakeClient:
            def cleanup_macos_keychain(self):
                return 0

        buf = io.StringIO()
        with mock.patch.object(sds_e2e.sys, "platform", "linux"), redirect_stdout(buf):
            sds_e2e.cmd_unpair(FakeHost(), FakeClient())
        self.assertEqual(buf.getvalue().strip(), "removed 0 test device(s) from lab")


if __name__ == "__main__":
    unittest.main()
