#!/usr/bin/env python3
"""End-to-end acceptance for a Sunshine host and the macOS client (docs/E2E-ACCEPTANCE.md).

Subcommands: pair, unpair, run. The run uses a dedicated portable client folder and its own
test identity; the owner's identity, Keychain item and pairing are never touched.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import re
import shlex
import subprocess
import sys
import time
import uuid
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


def cmd_pair(host: Host, client: Client, openssl: str) -> None:
    cert = client.ensure_identity()
    api_cert, _ = make_api_identity(client.folder, openssl, api_device_name(host.name))
    state = json.loads(host.read("state_file"))
    server_cert = host.read("server_cert")
    host_uuid = state["root"]["uniqueid"]
    name = device_name(host.name)
    new = add_test_device(state, name, cert, str(uuid.uuid4()).upper())
    new = add_test_device(new, api_device_name(host.name), api_cert.read_text(), str(uuid.uuid4()).upper())
    host.unit("stop")
    try:
        host.write_state(new)
    finally:
        host.unit("start")
    client.write([{"key": "hosts/size", "int": 1}] +
                 host_entry_values(1, host_uuid, host.cfg.get("display_name", host.name), host.cfg["address"],
                                   int(host.cfg.get("http_port", 47989)), server_cert))
    print(f"paired test devices {name} and {api_device_name(host.name)} with {host.name}")


def cmd_unpair(host: Host, client: Client) -> None:
    state = json.loads(host.read("state_file"))
    new, removed = remove_test_devices(state, {device_name(host.name), api_device_name(host.name)})
    if removed:
        host.unit("stop")
        try:
            host.write_state(new)
        finally:
            host.unit("start")
    print(f"removed {removed} test device(s) from {host.name}")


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
