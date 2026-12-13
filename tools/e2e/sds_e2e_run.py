"""Unattended flows F1-F10 of docs/E2E-ACCEPTANCE.md (imported by sds_e2e.py)."""
from __future__ import annotations

import base64
import hashlib
import os
import re
import secrets
import shlex
import subprocess
import time
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path

import sds_e2e
from sds_e2e import Client, Host, Report, parse_log_events

DOWNLOADS = Path.home() / "Downloads" / "Moonlight"


def wait_for(predicate, timeout: float, interval: float = 0.5):
    end = time.monotonic() + timeout
    while True:
        value = predicate()
        if value or time.monotonic() >= end:
            return value
        time.sleep(interval)


def video_stats(client_log: str) -> dict:
    """Parse the client's 'Global video stats' block (logged when a session ends)."""
    block = client_log.split("Global video stats")[-1] if "Global video stats" in client_log else ""
    nums = {}
    for key, pattern in {
        "received_fps": r"Incoming frame rate from network: ([0-9.]+)",
        "rendered_fps": r"Rendering frame rate: ([0-9.]+)",
        "dropped_network": r"Frames dropped by your network connection: ([0-9.]+)%",
        "decode_ms": r"Average decoding time: ([0-9.]+) ms",
    }.items():
        m = re.search(pattern, block)
        if m:
            nums[key] = float(m.group(1))
    nums["present"] = bool(block)
    return nums


def parse_serverinfo(response: str) -> dict:
    """Return the <root> children of a serverinfo HTTP response; raise ValueError on an error status."""
    start = response.find("<root")
    if start < 0:
        raise ValueError(f"no serverinfo XML in response: {response[:120]!r}")
    end = response.rfind("</root>")
    xml = response[start:end + len("</root>")] if end > start else response[start:]
    root = ET.fromstring(xml)
    if root.get("status_code", "200") != "200":
        raise ValueError(f"serverinfo status {root.get('status_code')}: {root.get('status_message', '')}")
    return {child.tag: (child.text or "").strip() for child in root}


def parse_tls_brief(text: str) -> dict:
    """Protocol, cipher suite and key-exchange group from 'openssl s_client -brief' output."""
    out = {}
    for key, pattern in {"protocol": r"Protocol version: (\S+)", "cipher": r"Ciphersuite: (\S+)",
                         "group": r"Negotiated TLS1\.3 group: (\S+)"}.items():
        m = re.search(pattern, text)
        if m:
            out[key] = m.group(1)
    return out


def tls_is_cnsa(tls: dict) -> bool:
    return (tls.get("protocol") == "TLSv1.3" and tls.get("cipher") == "TLS_AES_256_GCM_SHA384"
            and "MLKEM" in tls.get("group", ""))


def check_display_backends(info: dict, expected: list[str] | None) -> tuple[bool, str]:
    """F10: the host advertises its display backends; the client shows the selector for more than one."""
    advertised = [b for b in info.get("sdsDisplayBackends", "").split(",") if b]
    default = info.get("sdsDefaultDisplayBackend", "")
    selector = "selector shown" if len(advertised) > 1 else "selector hidden"
    why = f"advertised={advertised} default={default!r} expected={expected}; client {selector}"
    ok = bool(advertised) and default in advertised and (expected is None or set(expected) == set(advertised))
    return ok, why


def serverinfo(host: Host, cert: Path, key: Path, openssl: str) -> tuple[dict, dict]:
    """GET /serverinfo over HTTPS with the harness's API identity; return (tls summary, serverinfo)."""
    address = host.cfg["address"]
    port = int(host.cfg.get("https_port", 47984))
    request = (f"GET /serverinfo?uniqueid=0123456789ABCDEF&uuid={uuid.uuid4()} HTTP/1.1\r\n"
               f"Host: {address}:{port}\r\nConnection: close\r\n\r\n")
    p = subprocess.run([openssl, "s_client", "-connect", f"{address}:{port}", "-tls1_3",
                        "-groups", "X25519MLKEM768:MLKEM1024", "-cert", str(cert), "-key", str(key),
                        "-brief", "-ign_eof"], input=request, capture_output=True, text=True, timeout=30)
    return parse_tls_brief(p.stderr + p.stdout), parse_serverinfo(p.stdout)


def run_pairing_and_backends(host: Host, client: Client, cfg: dict, rep: Report) -> None:
    """F1 (paired over CNSA TLS, the client lists the Desktop app) and F10 (display backends)."""
    cert, key = client.folder / "api" / "cert.pem", client.folder / "api" / "key.pem"
    if not cert.exists():
        rep.add("F1 pair", False, "no API identity; run 'pair' first")
        rep.add("F10 display backends", False, "no API identity; run 'pair' first")
        return
    try:
        tls, info = serverinfo(host, cert, key, cfg.get("openssl", "openssl"))
    except (ValueError, ET.ParseError, subprocess.TimeoutExpired) as e:
        rep.add("F1 pair", False, f"serverinfo failed: {e}")
        rep.add("F10 display backends", False, f"serverinfo failed: {e}")
        return
    listed = client.run("list", host.cfg["address"], timeout=90)
    has_desktop = "Desktop" in listed.stdout
    rep.add("F1 pair", info.get("PairStatus") == "1" and tls_is_cnsa(tls) and has_desktop,
            f"PairStatus={info.get('PairStatus')} tls={tls} list_exit={listed.returncode} desktop={has_desktop}")
    ok, why = check_display_backends(info, host.cfg.get("display_backends"))
    rep.add("F10 display backends", ok, why)


def front_pid() -> int | None:
    asn = subprocess.run(["lsappinfo", "front"], capture_output=True, text=True).stdout.strip()
    out = subprocess.run(["lsappinfo", "info", "-only", "pid", asn], capture_output=True, text=True).stdout
    m = re.search(r"pid\"?\s*=\s*(\d+)", out)
    return int(m.group(1)) if m else None


def screen_locked() -> bool:
    """True while the login window covers the console (no app can take focus)."""
    out = subprocess.run(["ioreg", "-n", "Root", "-d1", "-a"], capture_output=True, text=True).stdout
    return "<key>CGSSessionScreenIsLocked</key>\n\t\t\t\t<true/>" in out or bool(
        re.search(r"CGSSessionScreenIsLocked</key>\s*<true/>", out))


def pbpaste() -> str:
    return subprocess.run(["pbpaste"], capture_output=True, text=True).stdout


def pbcopy(text: str) -> None:
    subprocess.run(["pbcopy"], input=text, text=True, check=True)


class Pasteboard:
    """Full pasteboard snapshot (all items and types) taken before and restored after a run."""

    def __init__(self, tool: str, folder: Path):
        self.tool = tool
        self.file = folder / "pasteboard-before.plist"

    def __enter__(self):
        subprocess.run([self.tool, "save", str(self.file)], check=True, capture_output=True)
        os.chmod(self.file, 0o600)
        return self

    def restore(self) -> None:
        if self.file.exists():
            subprocess.run([self.tool, "restore", str(self.file)], check=True, capture_output=True)
            self.file.unlink()

    def __exit__(self, *exc):
        self.restore()


def host_clipboard_get(host: Host) -> str:
    return host.ssh(host.session_env() + "; if command -v wl-paste >/dev/null; then wl-paste -n 2>/dev/null; "
                    "else xclip -o -selection clipboard 2>/dev/null; fi", check=False)


def host_clipboard_set(host: Host, text: str) -> None:
    q = shlex.quote(text)
    host.ssh(host.session_env() + f"; if command -v wl-copy >/dev/null; then printf %s {q} | wl-copy; "
             f"else printf %s {q} | setsid xclip -i -selection clipboard >/dev/null 2>&1 & fi", check=False)


def run_clipboard(host: Host, rep: Report) -> None:
    token = "sds-e2e-" + secrets.token_hex(8)
    pbcopy(token)
    got = wait_for(lambda: token in host_clipboard_get(host), 10)
    rep.add("F5 clipboard client->host", bool(got), f"token {'seen' if got else 'not seen'} on host")
    token2 = "sds-e2e-" + secrets.token_hex(8)
    host_clipboard_set(host, token2)
    got2 = wait_for(lambda: pbpaste() == token2, 10)
    rep.add("F6 clipboard host->client", bool(got2), f"token {'seen' if got2 else 'not seen'} on client")


def stream_args(cfg: dict, address: str) -> list[str]:
    return ["stream", address, "Desktop", "--display-mode", "windowed", "--resolution", "1280x720",
            "--fps", "60", "--no-microphone"]


SESSION_END = re.compile(r"CLIENT DISCONNECTED|stopped watching the host clipboard")


def stop_client(proc: subprocess.Popen) -> None:
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=20)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=10)


def end_session(host: Host, client: Client, proc: subprocess.Popen, offset: int,
                use_quit: bool = False) -> tuple[bool, str, str]:
    """End the session by closing the client (or with the CLI 'quit'); return (ended, host log, note)."""
    note = "client closed"
    if use_quit:
        try:
            r = client.run("quit", host.cfg["address"], timeout=90)
            note = f"quit exit={r.returncode}"
        except subprocess.TimeoutExpired:
            note = "quit did not return within 90 s"
    stop_client(proc)
    text = wait_for(lambda: (lambda t: t if SESSION_END.search(t) else "")(host.log_since(offset)), 30)
    return bool(text), text or host.log_since(offset), note


def run(host: Host, client: Client, cfg: dict) -> Report:
    rep = Report(host.name)
    address = host.cfg["address"]
    pbsnap = str(sds_e2e.pbsnap_tool(cfg))  # fail before any client launch if it is missing
    for p in client.folder.glob("Moonlight-*.log"):
        p.unlink()
    run_pairing_and_backends(host, client, cfg, rep)
    with Pasteboard(pbsnap, client.folder):
        offset = host.log_size()
        proc = client.start(*stream_args(cfg, address))
        try:
            text = wait_for(lambda: (lambda t: t if "CLIENT CONNECTED" in t else "")(host.log_since(offset)), 40)
            ev = parse_log_events(text or host.log_since(offset))
            rep.add("F2 connect", ev["connected"] >= 1 and ev["video_encryption"],
                    f"connected={ev['connected']} video_encryption={ev['video_encryption']} encoder={ev['encoder']}")
            time.sleep(4)
            locked = screen_locked()
            focused = not locked and wait_for(lambda: front_pid() == proc.pid, 10)
            if locked or not focused:
                why = "client screen is locked" if locked else f"stream window not frontmost (front pid {front_pid()})"
                rep.add("F5 clipboard client->host", False, f"{why}; clipboard sync needs focus (attended)", skipped=True)
                rep.add("F6 clipboard host->client", False, f"{why}; clipboard sync needs focus (attended)", skipped=True)
            else:
                run_clipboard(host, rep)

            name = f"sds-e2e-{secrets.token_hex(6)}.bin"
            data = os.urandom(300_000)
            digest = hashlib.sha256(data).hexdigest()
            outbox = host.cfg["outbox_dir"]
            target = outbox + "/" + name
            subprocess.run(["ssh", "-o", "BatchMode=yes", *host.cfg.get("ssh_options", []), host.cfg["ssh"],
                            f"mkdir -p {shlex.quote(outbox)} && base64 -d > {shlex.quote(target)}.part && "
                            f"mv {shlex.quote(target)}.part {shlex.quote(target)}"],
                           input=base64.b64encode(data), check=True, timeout=60)
            dest = DOWNLOADS / name
            arrived = wait_for(lambda: dest.exists() and dest.stat().st_size == len(data), 30)
            ok = bool(arrived) and hashlib.sha256(dest.read_bytes()).hexdigest() == digest
            quarantined = bool(arrived) and "com.apple.quarantine" in subprocess.run(
                ["xattr", str(dest)], capture_output=True, text=True).stdout
            rep.add("F7 file host->client", ok and quarantined,
                    f"arrived={bool(arrived)} sha256_ok={ok} quarantined={quarantined}")
            if dest.exists():
                dest.unlink()
            host.ssh(f"rm -f {shlex.quote(outbox + '/' + name)} {shlex.quote(outbox + '/' + name)}.part", check=False)

            time.sleep(6)
        finally:
            ended, text, note = end_session(host, client, proc, offset)
        ev = parse_log_events(text)
        rep.add("F8 disconnect", ended, f"{note}; session end logged={ended} disconnected={ev['disconnected']}")
        rep.add("F4 audio", ev["opus"] and not ev["sink_errors"],
                f"opus={ev['opus']} sink_errors={len(ev['sink_errors'])}")
        stats = video_stats(client.logs())
        rep.add("F3 video", stats.get("present", False) and stats.get("rendered_fps", 0) > 0,
                f"stats={stats}")
        bad = [e for e in ev["errors"] if "Couldn't load cuda" not in e]
        rep.add("host errors", not bad, f"{len(bad)} error line(s)" + (f": {bad[:3]}" if bad else ""))

        offset2 = host.log_size()
        proc2 = client.start(*stream_args(cfg, address))
        try:
            text2 = wait_for(lambda: (lambda t: t if "CLIENT CONNECTED" in t else "")(host.log_since(offset2)), 40)
            time.sleep(5)
        finally:
            ended2, _, note2 = end_session(host, client, proc2, offset2, use_quit=True)
        rep.add("F9 reconnect", bool(text2), f"connected={bool(text2)}")
        rep.add("F9b quit command", ended2 and note2.startswith("quit exit=0"), f"{note2}; session ended={ended2}")
    return rep
