# Windows Host Acceptance Status

**Status:** Built in CI, not verified live.

## Summary

The Windows host components (`Sunshine` Windows builds in `sunshine/.github/workflows/ci-windows.yml`, `profiles/windows-host/`, `installer/bootstrap/install-windows.ps1`, and `tools/builder-sunshine-windows/`) are **built in CI, not verified live**.

Live end-to-end streaming acceptance against a Windows host (per [E2E-ACCEPTANCE.md](E2E-ACCEPTANCE.md)) was not performed because the available Windows VM environment provides only KVM/QEMU virtual display and software encoding without GPU passthrough (`VFIO`/hardware display adapter or hardware video encoder). Because only software capture and software encoding are available there, a live stream pass in that VM does not meaningfully validate Windows hardware capture, DXGI/D3D11 paths, or real-host streaming performance.

## Coverage Boundary

- **Covered in CI / automated tests:**
  - Windows `Sunshine` compilation and unit test targets (including Windows filesystem/SDDL and D3D11 lossless shader/codec tests).
  - Windows portable builder tooling tests (`tools/builder-sunshine-windows/`).
- **Not verified live:**
  - End-to-end pairing, encrypted stream launch, hardware capture/encoding, WASAPI audio/microphone, clipboard/file transfer, and Windows Defender Firewall / SDDL profile application on a physical Windows host with a real GPU.

## Requirements for Future Live Acceptance

To complete live acceptance for `windows-host`, run [E2E-ACCEPTANCE.md](E2E-ACCEPTANCE.md) against a physical Windows host (or a VM with dedicated GPU passthrough) equipped with a supported hardware display adapter and encoder.
