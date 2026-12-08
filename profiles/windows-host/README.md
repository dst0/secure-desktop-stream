# Profile: Windows Host (`windows-host`)

Hardened Windows 10/11 Sunshine host configuration with protected SDDL directory ACLs (current user + `SYSTEM` + `Administrators` only), `RemoteAddress`-scoped Defender Firewall rules, guided temporary `47989/tcp` pairing switches, and clean `-Uninstall` support.

## Generating a Concrete Instance Bundle

```bash
sds-installer gen-config \
  --profile windows-host \
  --controller-ip 192.168.1.10 \
  --out ./generated-windows-bundle
```

## `configure-windows-host.ps1`

Run it from an elevated PowerShell as the user Sunshine runs as (the DACL owner is the current user).

```powershell
# One or more LAN controllers (comma-separated also works with -File)
powershell -ExecutionPolicy Bypass -File configure-windows-host.ps1 -ControllerIp 192.168.1.10,192.168.1.11
powershell -ExecutionPolicy Bypass -File configure-windows-host.ps1 -ControllerIp 192.168.1.10 -OpenPairing
powershell -ExecutionPolicy Bypass -File configure-windows-host.ps1 -ControllerIp 192.168.1.10 -ClosePairing
powershell -ExecutionPolicy Bypass -File configure-windows-host.ps1 -Uninstall
```

- Controller addresses must be LAN literals (RFC 1918, link-local, IPv6 ULA).
- `-SunshineExe` names the binary for the program-scoped rules (default `<InstallDir>\sunshine.exe`).
  Sunshine reads its config from `<directory of sunshine.exe>\config`, so keep `sunshine.exe` directly in
  `InstallDir` (or pass the real path when it lives elsewhere).
- `-EnableMic $false` leaves out the `48002/udp` microphone rule.

Rules (group `Secure Desktop Stream`, all named `SDS-*`):

| Rule | Effect |
| --- | --- |
| `SDS-Allow-HTTPS-47984`, `SDS-Allow-RTSP-48010`, `SDS-Allow-Stream-UDP`, `SDS-Allow-Mic-48002` | Inbound from the controllers only, Private/Domain networks |
| `SDS-Block-WebUI-47990`, `SDS-Block-Pairing-47989` | Inbound from everyone; `-OpenPairing` disables the 47989 block and adds `SDS-Pairing-47989` for the controllers, `-ClosePairing` reverts |
| `SDS-Block-NonController-TCP` / `-UDP` | Sunshine ports from every address except the controllers (block rules win over any allow rule) |
| `SDS-Block-Sunshine-NonController-In` | Anything inbound to `sunshine.exe` from non-controller addresses |
| `SDS-Block-Sunshine-NonLAN-Out` | Anything outbound from `sunshine.exe` to non-LAN addresses (only loopback, RFC 1918, link-local and ULA stay reachable) |

The script warns about non-SDS rules that reference `sunshine.exe` (for example ones created from an
"Allow access" prompt) and about Public networks, where the allow rules do not apply.
