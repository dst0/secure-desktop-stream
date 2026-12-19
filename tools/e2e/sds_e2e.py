#!/usr/bin/env python3
"""End-to-end acceptance for a Sunshine host and the macOS client (docs/E2E-ACCEPTANCE.md).

Subcommands: pair, unpair, run. The run uses a dedicated portable client folder and its own
test identity; the owner's identity, Keychain item and pairing are never touched.
"""
from __future__ import annotations

import argparse
import base64
import ctypes
import ctypes.util
import getpass
import hashlib
import inspect
import hmac
import json
import os
import re
import secrets
import shlex
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import uuid
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path

TEST_DEVICE_PREFIX = "sds-e2e-"
HERE = Path(__file__).resolve().parent
QSI_DEFAULT = Path(os.environ.get("SDS_E2E_QSI", HERE / "qsettings-ini" / "build" / "qsettings-ini"))
PBSNAP_DEFAULT = HERE / "pbsnap" / "build" / "pbsnap"


def pbsnap_tool(cfg: dict) -> Path:
    """The pasteboard snapshot tool: hosts.json "pbsnap", else the build in tools/e2e/pbsnap/build."""
    tool = Path(os.path.expanduser(cfg.get("pbsnap", str(PBSNAP_DEFAULT))))
    if not tool.exists():
        raise FileNotFoundError(f"{tool} is missing; build it with: swiftc -O -o {PBSNAP_DEFAULT} "
                                f"{HERE / 'pbsnap' / 'pbsnap.swift'}")
    return tool


# ---------- pure helpers (unit-tested) ----------

def add_test_device(state: dict, name: str, cert_pem: str, device_uuid: str) -> dict:
    """Return a copy of a Sunshine state with the test device added (replacing one of the same name)."""
    if not name.startswith(TEST_DEVICE_PREFIX):
        raise ValueError(f"test device names must start with {TEST_DEVICE_PREFIX}")
    if "-----BEGIN CERTIFICATE-----" not in cert_pem:
        raise ValueError("cert_pem is not a PEM certificate")
    new = json.loads(json.dumps(state))
    root = new.setdefault("root", {})
    devices = [d for d in root.get("named_devices", []) if d.get("name") != name]
    # Same permission set as an existing paired device, so the test client sees what the owner sees.
    permissions = next((list(d.get("permissions", [])) for d in devices if d.get("permissions")), [])
    devices.append({"name": name, "cert": cert_pem, "uuid": device_uuid, "enabled": "true",
                    "permissions": permissions})
    root["named_devices"] = devices
    return new


def remove_test_devices(state: dict, name: str | set[str] | None = None) -> tuple[dict, int]:
    """Remove the named test device(s) (or every sds-e2e-* device). Never removes other devices."""
    names = {name} if isinstance(name, str) else name
    new = json.loads(json.dumps(state))
    devices = new.get("root", {}).get("named_devices", [])
    keep = []
    removed = 0
    for d in devices:
        n = d.get("name", "")
        if n.startswith(TEST_DEVICE_PREFIX) and (names is None or n in names):
            removed += 1
        else:
            keep.append(d)
    if "root" in new:
        new["root"]["named_devices"] = keep
    return new, removed


def host_entry_values(index: int, host_uuid: str, name: str, address: str, port: int,
                      server_cert_pem: str) -> list[dict]:
    """QSettings values for one host in the client's hosts array (see app/backend/nvcomputer.cpp)."""
    if not re.fullmatch(r"[0-9A-Fa-f-]{36}", host_uuid):
        raise ValueError("host uuid must be a UUID")
    p = f"hosts/{index}/"
    cert_b64 = base64.b64encode(server_cert_pem.encode()).decode()
    return [
        {"key": p + "hostname", "str": name},
        {"key": p + "uuid", "str": host_uuid.upper()},
        {"key": p + "localaddress", "str": address},
        {"key": p + "localport", "int": port},
        {"key": p + "manualaddress", "str": address},
        {"key": p + "manualport", "int": port},
        {"key": p + "srvcert", "bytes_b64": cert_b64},
        {"key": p + "customname", "bool": False},
        {"key": p + "nvidiasw", "bool": False},
    ]


def parse_log_events(text: str) -> dict:
    """Count the host log events the acceptance criteria look at."""
    return {
        "connected": len(re.findall(r"CLIENT CONNECTED", text)),
        "disconnected": len(re.findall(r"CLIENT DISCONNECTED", text)),
        "video_encryption": bool(re.search(r"[Vv]ideo encryption enabled", text)),
        "encoder": (re.findall(r"(?:Found (?:H\.264|HEVC|AV1) encoder|Creating encoder \[?): ?\[?([a-z0-9_]+)", text)
                    or [None])[-1],
        "opus": bool(re.search(r"Opus initialized", text)),
        "sink_errors": re.findall(r"Couldn't set default-sink[^\n]*", text),
        "errors": [line for line in text.splitlines() if ": Error: " in line or ": Fatal: " in line],
    }


@dataclass
class Result:
    flow: str
    ok: bool
    evidence: str
    skipped: bool = False

    def line(self) -> str:
        state = "SKIP" if self.skipped else ("PASS" if self.ok else "FAIL")
        return f"{self.flow}: {state} - {self.evidence}"


@dataclass
class Report:
    host: str
    results: list[Result] = field(default_factory=list)

    def add(self, flow: str, ok: bool, evidence: str, skipped: bool = False) -> Result:
        r = Result(flow, ok or skipped, evidence, skipped)
        self.results.append(r)
        print(r.line(), flush=True)
        return r

    @property
    def ok(self) -> bool:
        return all(r.ok for r in self.results)

    def text(self) -> str:
        lines = [f"# E2E acceptance: {self.host}", ""] + [f"- {r.line()}" for r in self.results]
        lines += ["", f"Result: {'PASS' if self.ok else 'FAIL'}"]
        return "\n".join(lines) + "\n"


# ---------- host and client plumbing ----------

class Host:
    def __init__(self, name: str, cfg: dict):
        self.name = name
        self.cfg = cfg

    def ssh(self, script: str, check: bool = True, timeout: int = 120) -> str:
        args = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8"]
        args += self.cfg.get("ssh_options", [])
        args += [self.cfg["ssh"], "bash", "-s"]
        p = subprocess.run(args, input=script, capture_output=True, text=True, timeout=timeout)
        if check and p.returncode != 0:
            raise RuntimeError(f"ssh {self.name} failed ({p.returncode}): {p.stderr.strip()[-500:]}")
        return p.stdout

    def path(self, key: str) -> str:
        return self.cfg[key]

    def read(self, key: str) -> str:
        return self.ssh(f"cat {self.cfg[key]}")

    def unit(self, verb: str) -> None:
        self.ssh(f"systemctl --user {verb} {shlex.quote(self.cfg['unit'])}")

    def log_size(self) -> int:
        return int(self.ssh(f"stat -c %s {self.cfg['log_file']}").strip() or 0)

    def log_since(self, offset: int) -> str:
        return self.ssh(f"tail -c +{offset + 1} {self.cfg['log_file']}")

    def write_state(self, state: dict) -> None:
        data = json.dumps(state, indent=4)
        # Back up once per run, replace atomically, keep mode 0600.
        self.ssh(f"set -e; f={self.cfg['state_file']}; cp -p \"$f\" \"$f.e2e-bak\"; "
                 f"t=$(mktemp \"$f.XXXXXX\"); cat > \"$t\" <<'SDS_E2E_EOF'\n{data}\nSDS_E2E_EOF\n"
                 f"chmod 600 \"$t\"; mv -f \"$t\" \"$f\"; rm -f \"$f.e2e-bak\"")

    def session_env(self) -> str:
        return f"set -a; . {self.cfg['session_env']}; set +a; export XDG_RUNTIME_DIR=$(dirname {self.cfg['session_env']})"


class Client:
    def __init__(self, app: str, folder: Path, qsi: Path):
        self.exe = Path(os.path.expanduser(app)) / "Contents" / "MacOS" / "Moonlight"
        self.folder = folder
        self.qsi = qsi
        self.ini = folder / "secure-desktop-stream.local" / "Moonlight.ini"

    def run(self, *args: str, timeout: float) -> subprocess.CompletedProcess:
        return subprocess.run([str(self.exe), *args], cwd=self.folder, capture_output=True, text=True,
                              timeout=timeout)

    def start(self, *args: str) -> subprocess.Popen:
        return subprocess.Popen([str(self.exe), *args], cwd=self.folder, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL)

    def ensure_identity(self) -> str:
        self.folder.mkdir(parents=True, exist_ok=True)
        os.chmod(self.folder, 0o700)
        (self.folder / "portable.dat").touch()
        if not self.ini.exists() or "certificate=" not in self.ini.read_text():
            p = self.start("list", "127.0.0.1")  # any start creates the identity; no host needed
            time.sleep(10)
            p.terminate()
            p.wait(timeout=10)
        cert_b64 = subprocess.run([str(self.qsi), "read", str(self.ini), "certificate"], capture_output=True,
                                  text=True, check=True).stdout.strip()
        return base64.b64decode(cert_b64).decode()

    def write(self, values: list[dict]) -> None:
        subprocess.run([str(self.qsi), "write", str(self.ini)], input=json.dumps(values), text=True, check=True)

    def logs(self) -> str:
        return "\n".join(p.read_text(errors="replace") for p in sorted(self.folder.glob("Moonlight-*.log")))

    def cleanup_macos_keychain(self) -> int:
        if sys.platform != "darwin":
            return 0
        physical_ini = Path(os.path.realpath(self.folder)) / "secure-desktop-stream.local" / "Moonlight.ini"
        service = macos_keychain_service_for_ini(physical_ini)
        removed = 0
        for account in ("client-key", "client-key-legacy-backup"):
            for _ in range(10):
                res = subprocess.run(
                    ["security", "delete-generic-password", "-s", service, "-a", account],
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                if res.returncode == 0:
                    removed += 1
                elif res.returncode == 44:
                    break
                else:
                    detail = (res.stderr or res.stdout or "").strip()
                    raise RuntimeError(
                        f"security delete-generic-password failed for {service} ({account}) "
                        f"with exit code {res.returncode}: {detail}"
                    )
        if removed > 0:
            self.ini.unlink(missing_ok=True)
        return removed


def macos_keychain_service_for_ini(ini_path: Path | str) -> str:
    """Return the macOS Keychain service name matching Keychain::identityServiceForProfile."""
    raw = os.fspath(ini_path)
    if not raw:
        raise ValueError("ini_path must not be empty")
    # Match QDir::cleanPath(QFileInfo(settingsPath).absoluteFilePath()): normalize without resolving symlinks.
    clean_path = os.path.normpath(os.path.abspath(raw))
    while clean_path.startswith("//"):
        clean_path = clean_path[1:]
    digest = hashlib.sha256(clean_path.encode("utf-8")).hexdigest()
    return f"local.secure-desktop-stream.Moonlight.identity.{digest}"


def device_name(label: str) -> str:
    return TEST_DEVICE_PREFIX + re.sub(r"[^a-z0-9-]", "-", label.lower())


def api_device_name(label: str) -> str:
    """Second test identity, used by the harness itself for HTTPS requests (serverinfo, F1/F10)."""
    return device_name(label) + "-api"


def make_api_identity(folder: Path, openssl: str, common_name: str) -> tuple[Path, Path]:
    """Create (once) a P-384 key and self-signed certificate for the harness's own HTTPS requests."""
    d = folder / "api"
    cert, key = d / "cert.pem", d / "key.pem"
    if cert.exists() and key.exists():
        return cert, key
    d.mkdir(parents=True, exist_ok=True)
    os.chmod(d, 0o700)
    old = os.umask(0o077)
    try:
        subprocess.run([openssl, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384",
                        "-sha384", "-nodes", "-days", "30", "-subj", f"/CN={common_name}",
                        "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True)
    finally:
        os.umask(old)
    os.chmod(key, 0o600)
    return cert, key


# ---------- TLS 1.3 /pair-v2 + Web Admin PIN helpers ----------

def hkdf_sha384(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    """RFC 5869 HKDF-SHA384."""
    prk = hmac.new(salt if salt else b"\x00" * 48, ikm, hashlib.sha384).digest()
    okm = bytearray()
    prev = b""
    counter = 1
    while len(okm) < length:
        prev = hmac.new(prk, prev + info + bytes([counter]), hashlib.sha384).digest()
        okm.extend(prev)
        counter += 1
    return bytes(okm[:length])


def compute_pair_v2_transcript_hash(
    salt32: bytes,
    client_nonce32: bytes,
    server_nonce32: bytes,
    client_fp48: bytes,
    server_fp48: bytes,
    unique_id: str,
) -> bytes:
    """Transcript hash H_t matching Sunshine & Moonlight /pair-v2."""
    uid_bytes = unique_id.encode("utf-8")
    buf = (
        b"SDS-PAIR-V2\x00"
        + salt32
        + client_nonce32
        + server_nonce32
        + client_fp48
        + server_fp48
        + len(uid_bytes).to_bytes(4, "big")
        + uid_bytes
    )
    return hashlib.sha384(buf).digest()


def _load_libcrypto(openssl_bin: str = "openssl") -> ctypes.CDLL:
    candidates: list[str] = []
    if openssl_bin and "/" in openssl_bin:
        prefix = Path(openssl_bin).resolve().parent.parent
        for name in ("lib/libcrypto.dylib", "lib/libcrypto.3.dylib", "lib/libcrypto.so.3", "lib64/libcrypto.so.3"):
            p = prefix / name
            if p.exists():
                candidates.append(str(p))
    found = ctypes.util.find_library("crypto")
    if found:
        candidates.append(found)
    candidates.extend([
        "/opt/homebrew/opt/openssl@3/lib/libcrypto.dylib",
        "/usr/local/opt/openssl@3/lib/libcrypto.dylib",
        "libcrypto.so.3",
        "libcrypto.dylib",
    ])
    for cand in candidates:
        try:
            lib = ctypes.CDLL(cand)
            lib.EVP_CIPHER_CTX_new.restype = ctypes.c_void_p
            lib.EVP_CIPHER_CTX_free.argtypes = [ctypes.c_void_p]
            lib.EVP_aes_256_gcm.restype = ctypes.c_void_p
            lib.EVP_EncryptInit_ex.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
            lib.EVP_DecryptInit_ex.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
            lib.EVP_CIPHER_CTX_ctrl.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_void_p]
            lib.EVP_EncryptUpdate.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int), ctypes.c_void_p, ctypes.c_int]
            lib.EVP_EncryptFinal_ex.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int)]
            lib.EVP_DecryptUpdate.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int), ctypes.c_void_p, ctypes.c_int]
            lib.EVP_DecryptFinal_ex.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int)]
            return lib
        except OSError:
            continue
    raise RuntimeError("Unable to locate OpenSSL libcrypto shared library for AES-256-GCM")


_EVP_CTRL_AEAD_SET_IVLEN = 0x9
_EVP_CTRL_AEAD_GET_TAG = 0x10
_EVP_CTRL_AEAD_SET_TAG = 0x11


def aes_256_gcm_seal(key32: bytes, iv12: bytes, aad: bytes, plaintext: bytes, openssl_bin: str = "openssl") -> bytes:
    """Encrypt with AES-256-GCM returning [16-byte tag || ciphertext]."""
    if len(key32) != 32 or len(iv12) != 12 or not aad:
        raise ValueError("AES-256-GCM requires a 32-byte key, 12-byte IV, and non-empty AAD")
    lib = _load_libcrypto(openssl_bin)
    ctx = lib.EVP_CIPHER_CTX_new()
    if not ctx:
        raise RuntimeError("EVP_CIPHER_CTX_new failed")
    try:
        if lib.EVP_EncryptInit_ex(ctx, lib.EVP_aes_256_gcm(), None, None, None) != 1:
            raise RuntimeError("EVP_EncryptInit_ex cipher failed")
        if lib.EVP_CIPHER_CTX_ctrl(ctx, _EVP_CTRL_AEAD_SET_IVLEN, len(iv12), None) != 1:
            raise RuntimeError("SET_IVLEN failed")
        if lib.EVP_EncryptInit_ex(ctx, None, None, key32, iv12) != 1:
            raise RuntimeError("EVP_EncryptInit_ex key/iv failed")
        outlen = ctypes.c_int(0)
        if aad and lib.EVP_EncryptUpdate(ctx, None, ctypes.byref(outlen), aad, len(aad)) != 1:
            raise RuntimeError("AAD update failed")
        ct = ctypes.create_string_buffer(len(plaintext) + 16)
        ct_len = ctypes.c_int(0)
        if plaintext and lib.EVP_EncryptUpdate(ctx, ct, ctypes.byref(ct_len), plaintext, len(plaintext)) != 1:
            raise RuntimeError("EncryptUpdate failed")
        fin_len = ctypes.c_int(0)
        if lib.EVP_EncryptFinal_ex(ctx, ctypes.byref(ct, ct_len.value), ctypes.byref(fin_len)) != 1:
            raise RuntimeError("EncryptFinal_ex failed")
        tag = ctypes.create_string_buffer(16)
        if lib.EVP_CIPHER_CTX_ctrl(ctx, _EVP_CTRL_AEAD_GET_TAG, 16, tag) != 1:
            raise RuntimeError("GET_TAG failed")
        return tag.raw + ct.raw[:ct_len.value + fin_len.value]
    finally:
        lib.EVP_CIPHER_CTX_free(ctx)


def aes_256_gcm_open(key32: bytes, iv12: bytes, aad: bytes, tagged_cipher: bytes, openssl_bin: str = "openssl") -> bytes:
    """Decrypt [16-byte tag || ciphertext] with AES-256-GCM."""
    if len(key32) != 32 or len(iv12) != 12 or not aad:
        raise ValueError("AES-256-GCM requires a 32-byte key, 12-byte IV, and non-empty AAD")
    if len(tagged_cipher) < 16:
        raise ValueError("AES-GCM payload shorter than 16-byte tag")
    tag, ct = tagged_cipher[:16], tagged_cipher[16:]
    lib = _load_libcrypto(openssl_bin)
    ctx = lib.EVP_CIPHER_CTX_new()
    if not ctx:
        raise RuntimeError("EVP_CIPHER_CTX_new failed")
    try:
        if lib.EVP_DecryptInit_ex(ctx, lib.EVP_aes_256_gcm(), None, None, None) != 1:
            raise RuntimeError("EVP_DecryptInit_ex cipher failed")
        if lib.EVP_CIPHER_CTX_ctrl(ctx, _EVP_CTRL_AEAD_SET_IVLEN, len(iv12), None) != 1:
            raise RuntimeError("SET_IVLEN failed")
        if lib.EVP_DecryptInit_ex(ctx, None, None, key32, iv12) != 1:
            raise RuntimeError("EVP_DecryptInit_ex key/iv failed")
        outlen = ctypes.c_int(0)
        if aad and lib.EVP_DecryptUpdate(ctx, None, ctypes.byref(outlen), aad, len(aad)) != 1:
            raise RuntimeError("AAD update failed")
        pt = ctypes.create_string_buffer(len(ct) + 16)
        pt_len = ctypes.c_int(0)
        if ct and lib.EVP_DecryptUpdate(ctx, pt, ctypes.byref(pt_len), ct, len(ct)) != 1:
            raise RuntimeError("DecryptUpdate failed")
        tag_buf = ctypes.create_string_buffer(tag, 16)
        if lib.EVP_CIPHER_CTX_ctrl(ctx, _EVP_CTRL_AEAD_SET_TAG, 16, tag_buf) != 1:
            raise RuntimeError("SET_TAG failed")
        fin_len = ctypes.c_int(0)
        if lib.EVP_DecryptFinal_ex(ctx, ctypes.byref(pt, pt_len.value), ctypes.byref(fin_len)) != 1:
            raise ValueError("AES-256-GCM authentication tag verification failed")
        return pt.raw[:pt_len.value + fin_len.value]
    finally:
        lib.EVP_CIPHER_CTX_free(ctx)


def _cert_der_and_sha384(cert_pem: str, openssl_bin: str) -> tuple[bytes, bytes]:
    der = subprocess.run(
        [openssl_bin, "x509", "-outform", "DER"],
        input=cert_pem.encode("utf-8"),
        capture_output=True,
        check=True,
    ).stdout
    return der, hashlib.sha384(der).digest()


def _sign_sha384(key_path: Path, message: bytes, openssl_bin: str) -> bytes:
    return subprocess.run(
        [openssl_bin, "dgst", "-sha384", "-sign", str(key_path)],
        input=message,
        capture_output=True,
        check=True,
    ).stdout


def _verify_sha384_der_cert(cert_der: bytes, message: bytes, signature: bytes, openssl_bin: str) -> bool:
    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        pub_path = tdp / "pub.pem"
        sig_path = tdp / "sig.bin"
        pub_pem = subprocess.run(
            [openssl_bin, "x509", "-inform", "DER", "-pubkey", "-noout"],
            input=cert_der,
            capture_output=True,
            check=True,
        ).stdout
        pub_path.write_bytes(pub_pem)
        sig_path.write_bytes(signature)
        res = subprocess.run(
            [openssl_bin, "dgst", "-sha384", "-verify", str(pub_path), "-signature", str(sig_path)],
            input=message,
            capture_output=True,
        )
        return res.returncode == 0


def _tls13_get_pair_v2(
    address: str,
    port: int,
    target_path: str,
    cert_path: Path,
    key_path: Path,
    openssl_bin: str,
    cancel_event=None,
    proc_sink: list | None = None,
) -> tuple[bytes, str]:
    """Execute a strict TLS 1.3 + ML-KEM GET request with client cert and capture peer leaf cert DER + body."""
    req = f"GET {target_path} HTTP/1.1\r\nHost: {address}:{port}\r\nConnection: close\r\n\r\n"
    proc = subprocess.Popen(
        [
            openssl_bin,
            "s_client",
            "-connect",
            f"{address}:{port}",
            "-tls1_3",
            "-groups",
            "X25519MLKEM768:MLKEM1024",
            "-cert",
            str(cert_path),
            "-key",
            str(key_path),
            "-showcerts",
            "-ign_eof",
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    if proc_sink is not None:
        proc_sink.append(proc)
    try:
        if cancel_event is not None and cancel_event.is_set():
            proc.terminate()
            raise RuntimeError(f"/pair-v2 request cancelled for {target_path}")
        stdout, stderr = proc.communicate(input=req, timeout=30)
    except BaseException:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3)
        raise
    combined_meta = stderr + "\n" + stdout
    if not re.search(r"(?m)^Protocol(?:\s+version)?\s*:\s*TLSv1\.3\b", combined_meta):
        raise RuntimeError(f"/pair-v2 connection did not negotiate TLS 1.3: {stderr[-300:]}")
    m = re.search(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", stdout, re.S)
    if not m:
        raise RuntimeError(f"missing peer certificate in s_client output for {target_path}")
    peer_der, _ = _cert_der_and_sha384(m.group(0), openssl_bin)
    xml_start = stdout.find("<root")
    xml_end = stdout.rfind("</root>")
    if xml_start < 0 or xml_end < 0:
        raise RuntimeError(f"missing XML root in response for {target_path}: {stdout[-300:]}")
    return peer_der, stdout[xml_start:xml_end + len("</root>")]


def _pick_free_local_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _AdminTunnel:
    """SSH loopback tunnel to Sunshine's pinned HTTPS Web Admin port."""

    def __init__(self, host: Host, local_port: int, remote_port: int):
        self.host = host
        self.local_port = local_port
        self.remote_port = remote_port
        self.proc: subprocess.Popen | None = None

    def __enter__(self):
        args = [
            "ssh",
            "-o",
            "BatchMode=yes",
            "-o",
            "ExitOnForwardFailure=yes",
            "-o",
            "ConnectTimeout=8",
            "-N",
            "-L",
            f"127.0.0.1:{self.local_port}:127.0.0.1:{self.remote_port}",
        ]
        args += self.host.cfg.get("ssh_options", [])
        args.append(self.host.cfg["ssh"])
        self.proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                err = self.proc.stderr.read() if self.proc.stderr else ""
                raise RuntimeError(f"SSH admin tunnel failed: {err.strip()}")
            try:
                with socket.create_connection(("127.0.0.1", self.local_port), timeout=0.5):
                    return self
            except OSError:
                time.sleep(0.15)
        raise RuntimeError("Timed out waiting for SSH admin tunnel")

    def __exit__(self, *exc):
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)


def _pinned_admin_request(
    local_port: int,
    pinned_cert_pem: str,
    method: str,
    path: str,
    auth_header: str,
    csrf_token: str | None = None,
    json_body: dict | None = None,
    origin_port: int | None = None,
) -> tuple[int, str]:
    effective_origin_port = origin_port if origin_port is not None else local_port
    with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=True) as tf:
        tf.write(pinned_cert_pem)
        tf.flush()
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(cafile=tf.name)

        body = json.dumps(json_body) if json_body is not None else ""
        headers = [
            f"{method} {path} HTTP/1.1",
            f"Host: 127.0.0.1:{effective_origin_port}",
            f"Origin: https://127.0.0.1:{effective_origin_port}",
            f"Authorization: {auth_header}",
            "Connection: close",
        ]
        if csrf_token:
            headers.append(f"X-CSRF-Token: {csrf_token}")
        if json_body is not None:
            headers.append("Content-Type: application/json")
            headers.append(f"Content-Length: {len(body.encode('utf-8'))}")
        wire = ("\r\n".join(headers) + "\r\n\r\n" + body).encode("utf-8")

        with socket.create_connection(("127.0.0.1", local_port), timeout=15) as raw:
            with ctx.wrap_socket(raw, server_hostname="127.0.0.1") as tls:
                tls.sendall(wire)
                chunks: list[bytes] = []
                while True:
                    data = tls.recv(8192)
                    if not data:
                        break
                    chunks.append(data)
        resp = b"".join(chunks)
    hdr_raw, _, resp_body = resp.partition(b"\r\n\r\n")
    status_line = hdr_raw.decode("utf-8", "replace").splitlines()[0]
    code = int(status_line.split()[1])
    if "transfer-encoding: chunked" in hdr_raw.decode("utf-8", "replace").lower():
        decoded = bytearray()
        pos = 0
        while pos < len(resp_body):
            crlf = resp_body.find(b"\r\n", pos)
            if crlf < 0:
                break
            size = int(resp_body[pos:crlf].split(b";", 1)[0], 16)
            pos = crlf + 2
            if size == 0:
                break
            decoded.extend(resp_body[pos:pos + size])
            pos += size + 2
        resp_body = bytes(decoded)
    return code, resp_body.decode("utf-8", "replace")


def _resolve_admin_auth(host: Host) -> str:
    user = host.cfg.get("admin_user", "admin")
    pw = os.environ.get("SDS_E2E_ADMIN_PASSWORD") or host.cfg.get("admin_password")
    if not pw:
        if sys.stdin.isatty():
            pw = getpass.getpass(f"Sunshine Web Admin password for {user}@{host.name}: ")
        else:
            raise RuntimeError(
                "Sunshine Web Admin credentials required for real /pair-v2 approval: "
                "set SDS_E2E_ADMIN_PASSWORD or configure admin_user/admin_password in hosts.json"
            )
    tok = base64.b64encode(f"{user}:{pw}".encode("utf-8")).decode("ascii")
    return f"Basic {tok}"


def _approve_pin_and_copy_permissions(
    local_port: int,
    server_cert_pem: str,
    auth_header: str,
    pin: str,
    device_label: str,
    fallback_perms: list[str] | None = None,
    web_port: int | None = None,
    abort_check=None,
) -> None:
    st, csrf_raw = _pinned_admin_request(
        local_port, server_cert_pem, "GET", "/api/csrf-token", auth_header, origin_port=web_port
    )
    if st != 200:
        raise RuntimeError(f"GET /api/csrf-token failed with HTTP {st}")
    csrf_json = json.loads(csrf_raw)
    csrf_token = csrf_json.get("csrf_token") or csrf_json.get("csrf")
    if not csrf_token:
        raise RuntimeError("Missing CSRF token from Sunshine /api/csrf-token")

    st_c, clients_raw = _pinned_admin_request(
        local_port, server_cert_pem, "GET", "/api/clients/list", auth_header, origin_port=web_port
    )
    existing_uuids: set[str] = set()
    owner_perms: list[str] = list(fallback_perms or [])
    if st_c == 200:
        named = json.loads(clients_raw).get("named_certs", [])
        for c in named:
            if c.get("uuid"):
                existing_uuids.add(c["uuid"])
            if not owner_perms and c.get("permissions"):
                owner_perms = list(c["permissions"])

    pairing_id = None
    deadline = time.monotonic() + 20.0
    while time.monotonic() < deadline:
        if abort_check is not None:
            abort_reason = abort_check()
            if abort_reason:
                raise RuntimeError(f"Aborted waiting for pending /pair-v2 session for {device_label}: {abort_reason}")
        st_p, pending_raw = _pinned_admin_request(
            local_port, server_cert_pem, "GET", "/api/pin", auth_header, origin_port=web_port
        )
        if st_p == 200:
            pairings = json.loads(pending_raw).get("pairings", [])
            if pairings:
                pairing_id = pairings[-1]["id"]
                break
        time.sleep(0.25)
    if not pairing_id:
        raise RuntimeError(f"Timed out waiting for pending /pair-v2 session for {device_label}")

    st_sub, pin_raw = _pinned_admin_request(
        local_port,
        server_cert_pem,
        "POST",
        "/api/pin",
        auth_header,
        csrf_token=csrf_token,
        json_body={"pairing_id": pairing_id, "pin": pin, "name": device_label},
        origin_port=web_port,
    )
    if st_sub != 200 or not json.loads(pin_raw).get("status"):
        raise RuntimeError(f"POST /api/pin rejected approval (HTTP {st_sub}): {pin_raw}")

    if owner_perms:
        st_l, list_raw = _pinned_admin_request(
            local_port, server_cert_pem, "GET", "/api/clients/list", auth_header, origin_port=web_port
        )
        if st_l == 200:
            named = json.loads(list_raw).get("named_certs", [])
            target = next(
                (c for c in reversed(named) if c.get("name") == device_label or c.get("uuid") not in existing_uuids),
                None,
            )
            if target and target.get("uuid"):
                st_perm, perm_raw = _pinned_admin_request(
                    local_port,
                    server_cert_pem,
                    "POST",
                    "/api/clients/permissions",
                    auth_header,
                    csrf_token=csrf_token,
                    json_body={"uuid": target["uuid"], "permissions": owner_perms},
                    origin_port=web_port,
                )
                if st_perm != 200:
                    raise RuntimeError(f"POST /api/clients/permissions failed (HTTP {st_perm}): {perm_raw}")


def pair_v2_identity(
    address: str,
    https_port: int,
    cert_path: Path,
    key_path: Path,
    device_label: str,
    unique_id: str,
    openssl_bin: str,
    approve_fn,
) -> bytes:
    """Run a genuine TLS 1.3 /pair-v2 handshake for an identity and return verified server cert DER."""
    cert_pem = cert_path.read_text()
    cert_der, client_fp = _cert_der_and_sha384(cert_pem, openssl_bin)
    salt = os.urandom(32)
    client_nonce = os.urandom(32)
    pin = f"{secrets.randbelow(10000):04d}"

    init_query = urllib.parse.urlencode({
        "phrase": "init",
        "uniqueid": unique_id,
        "devicename": device_label,
        "salt": salt.hex(),
        "clientnonce": client_nonce.hex(),
        "clientfp": client_fp.hex(),
        "clientcert": cert_pem.encode("utf-8").hex(),
    })

    result_box: dict = {}
    approve_box: dict = {}
    cancel_ev = threading.Event()
    stage1_signal = threading.Event()
    proc_sink: list[subprocess.Popen] = []

    def _run_init():
        try:
            result_box["res"] = _tls13_get_pair_v2(
                address,
                https_port,
                f"/pair-v2?{init_query}",
                cert_path,
                key_path,
                openssl_bin,
                cancel_event=cancel_ev,
                proc_sink=proc_sink,
            )
        except BaseException as exc:  # noqa: BLE001
            result_box["err"] = exc
        finally:
            stage1_signal.set()

    def _init_abort_check() -> str | None:
        if "err" in result_box:
            return str(result_box["err"])
        return None

    def _run_approve():
        try:
            params = inspect.signature(approve_fn).parameters
            if len(params) >= 3 or any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in params.values()):
                approve_fn(pin, device_label, _init_abort_check)
            else:
                approve_fn(pin, device_label)
        except BaseException as exc:  # noqa: BLE001
            approve_box["err"] = exc
            stage1_signal.set()

    t_init = threading.Thread(target=_run_init, daemon=True)
    t_approve = threading.Thread(target=_run_approve, daemon=True)
    t_init.start()
    t_approve.start()

    def _cancel_init() -> None:
        cancel_ev.set()
        for p in list(proc_sink):
            if p.poll() is None:
                p.terminate()
        t_init.join(timeout=5)
        for p in list(proc_sink):
            if p.poll() is None:
                p.kill()

    stage1_signal.wait(timeout=30)
    if "err" in approve_box:
        _cancel_init()
        t_approve.join(timeout=5)
        raise approve_box["err"]
    if t_init.is_alive():
        _cancel_init()
        t_approve.join(timeout=5)
        raise RuntimeError(f"/pair-v2 init timed out for {device_label}")
    if "err" in result_box:
        t_approve.join(timeout=5)
        raise result_box["err"]
    if "res" not in result_box:
        _cancel_init()
        t_approve.join(timeout=5)
        raise RuntimeError(f"/pair-v2 init timed out for {device_label}")

    try:
        peer_der, init_xml = result_box["res"]
        root = ET.fromstring(init_xml)
        if root.findtext("paired") != "1":
            raise RuntimeError(f"/pair-v2 Stage 1 failed: {init_xml}")
        server_nonce = bytes.fromhex(root.findtext("servernonce", ""))
        server_fp_xml = bytes.fromhex(root.findtext("serverfp", ""))
        iv_s2c = bytes.fromhex(root.findtext("iv", ""))
        sealed_s2c = bytes.fromhex(root.findtext("payload", ""))
        if len(server_nonce) != 32 or len(server_fp_xml) != 48 or len(iv_s2c) != 12 or len(sealed_s2c) < 16:
            raise RuntimeError("/pair-v2 malformed Stage 1 payload")
        tls_server_fp = hashlib.sha384(peer_der).digest()
        if server_fp_xml != tls_server_fp:
            raise RuntimeError("/pair-v2 TLS server fingerprint mismatch")

        h_t = compute_pair_v2_transcript_hash(salt, client_nonce, server_nonce, client_fp, tls_server_fp, unique_id)
        k_s2c = hkdf_sha384(pin.encode("utf-8"), h_t, b"SDS-PAIR-V2-S2C\x00" + h_t, 32)
        k_c2s = hkdf_sha384(pin.encode("utf-8"), h_t, b"SDS-PAIR-V2-C2S\x00" + h_t, 32)
        k_receipt = hkdf_sha384(pin.encode("utf-8"), h_t, b"SDS-PAIR-V2-RECEIPT\x00" + h_t, 32)

        plain_s2c = aes_256_gcm_open(k_s2c, iv_s2c, b"SDS-PAIR-V2-S2C\x00" + h_t, sealed_s2c, openssl_bin)
        if len(plain_s2c) < 52:
            raise RuntimeError("/pair-v2 Stage 1 plaintext truncated")
        emb_fp = plain_s2c[:48]
        der_len = int.from_bytes(plain_s2c[48:50], "big")
        if len(plain_s2c) < 52 + der_len:
            raise RuntimeError("/pair-v2 Stage 1 embedded cert truncated")
        emb_der = plain_s2c[50:50 + der_len]
        sig_len = int.from_bytes(plain_s2c[50 + der_len:52 + der_len], "big")
        if sig_len == 0 or len(plain_s2c) != 52 + der_len + sig_len:
            raise RuntimeError("/pair-v2 Stage 1 payload length mismatch")
        srv_sig = plain_s2c[52 + der_len:52 + der_len + sig_len]
        if emb_fp != tls_server_fp or emb_der != peer_der:
            raise RuntimeError("/pair-v2 embedded server cert mismatch")
        if not _verify_sha384_der_cert(peer_der, b"SDS-PAIR-V2-SERVER-SIG\x00" + h_t, srv_sig, openssl_bin):
            raise RuntimeError("/pair-v2 server ECDSA P-384 transcript signature invalid")

        cli_sig = _sign_sha384(key_path, b"SDS-PAIR-V2-CLIENT-SIG\x00" + h_t, openssl_bin)
        pt_c2s = client_fp + len(cli_sig).to_bytes(2, "big") + cli_sig
        iv_c2s = os.urandom(12)
        proof = aes_256_gcm_seal(k_c2s, iv_c2s, b"SDS-PAIR-V2-C2S\x00" + h_t, pt_c2s, openssl_bin)
        confirm_query = urllib.parse.urlencode({
            "phrase": "confirm",
            "uniqueid": unique_id,
            "iv": iv_c2s.hex(),
            "proof": proof.hex(),
        })
        confirm_peer_der, confirm_xml = _tls13_get_pair_v2(
            address, https_port, f"/pair-v2?{confirm_query}", cert_path, key_path, openssl_bin
        )
        if confirm_peer_der != peer_der:
            raise RuntimeError("/pair-v2 TLS server certificate changed before confirm")
        c_root = ET.fromstring(confirm_xml)
        if c_root.findtext("paired") != "1":
            raise RuntimeError(f"/pair-v2 Stage 2 failed: {confirm_xml}")
        iv_r = bytes.fromhex(c_root.findtext("iv", ""))
        receipt = bytes.fromhex(c_root.findtext("receipt", ""))
        if len(iv_r) != 12 or len(receipt) < 16:
            raise RuntimeError("/pair-v2 malformed Stage 2 receipt")
        plain_r = aes_256_gcm_open(k_receipt, iv_r, b"SDS-PAIR-V2-RECEIPT\x00" + h_t, receipt, openssl_bin)
        if plain_r != b"SDS-PAIRED-V2\x00" + h_t:
            raise RuntimeError("/pair-v2 server receipt verification failed")
    except BaseException:
        t_approve.join(timeout=5)
        raise

    t_approve.join(timeout=30)
    if t_approve.is_alive():
        raise RuntimeError(f"POST /api/pin approval timed out for {device_label}")
    if "err" in approve_box:
        raise approve_box["err"]
    return peer_der


def cmd_pair(host: Host, client: Client, openssl: str) -> None:
    """Pair both the Moonlight test client and API harness identity via genuine TLS 1.3 /pair-v2."""
    client.ensure_identity()
    api_cert, api_key = make_api_identity(client.folder, openssl, api_device_name(host.name))
    server_cert_pem = host.read("server_cert")
    auth_header = _resolve_admin_auth(host)
    address = host.cfg["address"]
    https_port = int(host.cfg.get("https_port", 47984))
    web_port = int(host.cfg.get("web_port", 47990))
    fallback_perms = host.cfg.get("permissions")
    name = device_name(host.name)
    api_name = api_device_name(host.name)
    local_port = _pick_free_local_port()

    with _AdminTunnel(host, local_port, web_port):
        # 1. Pair Moonlight test client natively over TLS 1.3 /pair-v2 (persists srvcert in Moonlight.ini)
        client_pin = f"{secrets.randbelow(10000):04d}"
        proc = client.start("pair", address, "--pin", client_pin)

        def _client_early_exit() -> str | None:
            rc = proc.poll()
            if rc is not None:
                return f"Moonlight CLI pair exited early with code {rc}"
            return None

        try:
            _approve_pin_and_copy_permissions(
                local_port,
                server_cert_pem,
                auth_header,
                client_pin,
                name,
                fallback_perms,
                web_port=web_port,
                abort_check=_client_early_exit,
            )
            rc = proc.wait(timeout=60)
            if rc != 0:
                raise RuntimeError(f"Moonlight CLI pair exited with code {rc}")
        except BaseException:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
            raise

        # 2. Pair the harness API identity via full cryptographic TLS 1.3 /pair-v2
        pair_v2_identity(
            address,
            https_port,
            api_cert,
            api_key,
            api_name,
            uuid.uuid4().hex[:16],
            openssl,
            lambda p, lbl, abort_cb=None: _approve_pin_and_copy_permissions(
                local_port,
                server_cert_pem,
                auth_header,
                p,
                lbl,
                fallback_perms,
                web_port=web_port,
                abort_check=abort_cb,
            ),
        )
    print(f"paired test devices {name} and {api_name} with {host.name} via TLS 1.3 /pair-v2")


def cmd_unpair(host: Host, client: Client) -> None:
    state = json.loads(host.read("state_file"))
    new, removed = remove_test_devices(state, {device_name(host.name), api_device_name(host.name)})
    if removed:
        host.unit("stop")
        try:
            host.write_state(new)
        finally:
            host.unit("start")
    kc_removed = client.cleanup_macos_keychain()
    msg = f"removed {removed} test device(s) from {host.name}"
    if sys.platform == "darwin":
        msg += f"; removed {kc_removed} macOS Keychain item(s)"
    print(msg)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--config", required=True, type=Path)
    ap.add_argument("--host", required=True)
    ap.add_argument("--client-root", type=Path, default=Path.home() / ".local/state/sds-e2e")
    ap.add_argument("--report", type=Path)
    ap.add_argument("action", choices=["pair", "unpair", "run"])
    args = ap.parse_args(argv)
    cfg = json.loads(args.config.read_text())
    host = Host(args.host, cfg["hosts"][args.host])
    client = Client(cfg["client_app"], args.client_root / args.host, Path(cfg.get("qsettings_ini", QSI_DEFAULT)))
    if args.action == "pair":
        cmd_pair(host, client, cfg.get("openssl", "openssl"))
    elif args.action == "unpair":
        cmd_unpair(host, client)
    else:
        from sds_e2e_run import run  # noqa: E402  (flows live in their own module)
        report = run(host, client, cfg)
        if args.report:
            args.report.write_text(report.text())
        return 0 if report.ok else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
