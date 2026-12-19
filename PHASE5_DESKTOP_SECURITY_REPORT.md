# ORCA Phase 5 — Desktop Security Report

## Windows Implementation Review (`companion/src-tauri/src/`)
| Control | Status | Evidence / Notes |
| --- | --- | --- |
| Explicit user consent (`C2`) | **Verified (CI unit test)** | `gesture.rs`: 256-bit `OsRng` one-time token minted strictly inside Rust (not a `#[tauri::command]`), 30s TTL, atomic consume; `lib.rs` uses `#[serde(deny_unknown_fields)]` rejecting renderer `user_gesture: true` booleans. |
| Capture permissions (`C1a`) | **Partially verified** | Both `screen_recording_perm` and `file_access_perm` default to `NotRequested`. Real OS install/first-launch prompt behavior unverified locally. |
| Data minimization & capture boundary (`D1`, `C1b`) | **Partially verified** | Only `capture_window.rs` may import capture APIs (`T5` allow-list). Uses `IGraphicsCaptureItemInterop::CreateForWindow(hwnd)` (never monitor/display APIs). `IsIconic(hwnd)` rejects minimized windows. **Interactive Notepad window test still Blocked by external requirements.** |
| Memory & temp-file handling (`D3`) | **Verified (static + CI compile)** | Zero `std::fs` / temp file writes in `companion/src-tauri/src/`. Raw pixels held in `Zeroizing<Vec<u8>>` and dropped before indicator turns off. |
| Safe unsafe-block bounds & teardown (Phase 5 fix) | **Verified (source review; pending CI re-run)** | Added `MapGuard` RAII `Unmap`, `checked_mul` overflow protection, `MAX_FRAME_BYTES` (64 MiB), and `pitch >= row_bytes` check in `capture_window.rs`. `WgcGuard` closes `session` and `frame_pool` on drop. |
| Persistent indicator (`C1c`) | **Partially verified** | `Idle -> Capturing -> Idle`; stays visible in `Error` until acknowledged (`lib.rs`). Visual OS tray check unverified. |
| Sensitive-content handling | **Not verified** | `Windows.Media.Ocr` does not expose per-word confidence or redact password fields automatically. Sensitive-window deny-list (e.g., password managers) is recommended before public release. |
| Permission revocation | **Verified (CI unit test)** | `revoke_window` sets `active = false` immediately; next capture fails closed with `GRANT_REQUIRED`. |
| Local Chrome extension (`C1`, `C2`) | **Verified (static)** | Only `tabs`, `activeTab`, `scripting`, `storage`, `identity`; button-click-only; **Phase 5 fix:** `popup.js` enforces HTTPS or loopback HTTP only. |

## macOS Status
**Blocked by external requirements** (no macOS hardware available). Target design remains:
- `ScreenCaptureKit` with `SCContentFilter(desktopIndependentWindow:)` (single-window filter only; never display filters).
- Local `Apple Vision` OCR in memory (`Zeroizing<Vec<u8>>`).
- Lazy Screen Recording permission request via macOS TCC on first user gesture.
- Menu-bar persistent indicator synchronized to capture state.
