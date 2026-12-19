# ORCA Phase 5.2 — Windows Desktop Hardware Validation

## Local Toolchain Status
- `rustc`: **MISSING**
- `cargo`: **MISSING**
- Visual Studio C++ Build Tools (`cl.exe`): **MISSING**
- Windows 10/11 SDK: **MISSING**
- **Interactive hardware validation:** **BLOCKED** on local host.

## Compilation vs. Hardware Verification
- **CI compilation & Rust unit tests (`cargo check` / `cargo test --features native-capture-windows`):** **VERIFIED** on `windows-latest` in run [50486195587](https://github.com/suyashsuryawanshi20-arch/Orca/actions/runs/50486195587) (commit `4010dd8`). Phase 5 safety hardening (`MapGuard`, `checked_mul`, 64 MiB frame cap, `pitch >= row_bytes`) is **IMPLEMENTED BUT NOT VERIFIED** until the new CI run completes.
- **Interactive Notepad & Excel capture (all 12 scenarios):** **BLOCKED** — compilation alone does **not** verify real capture.

## Required Interactive Test Checklist (Run Once Rust + MSVC + Windows SDK Are Installed)
```powershell
cd companion\src-tauri
cargo test --features native-capture-windows -- --ignored test_real_notepad_window_capture --nocapture
```
Verify manually with fake data only:
1. Authorized Notepad window capture (frame size == window size, OCR contains typed text).
2. Authorized Excel window capture (table row layout preserved).
3. Switching between two authorized windows.
4. Minimized window returns `WINDOW_MINIMIZED`; restored window succeeds.
5. Closing target window mid-capture exits cleanly without panic; indicator stays visible in `Error`.
6. Invalid HWND returns `INVALID_HWND_FORMAT` / explicit error.
7. Missing OCR language pack returns explicit error.
8. 100% and 125%/150% DPI scaling (`GetWindowRect` vs physical `ContentSize`).
9. `RowPitch >= row_bytes` and frame cap enforced.
10. Repeated capture cycles show no leaked D3D11/WGC handles (`WgcGuard` + `MapGuard`).
11. Revoked grant fails immediately with `GRANT_REQUIRED`.
12. Background decoy window content never appears in OCR output (`D1`).

## macOS Requirements (Hardware Unavailable — **BLOCKED**)
- macOS host with Xcode Command Line Tools + Apple Silicon/Intel hardware.
- `ScreenCaptureKit` with `SCContentFilter(desktopIndependentWindow:)` (single-window filter only).
- Local `Apple Vision` OCR in memory (`Zeroizing<Vec<u8>>`).
- macOS TCC Screen Recording lazy permission prompt + menu-bar indicator.
- Developer ID Application code signing + Apple notarization.
