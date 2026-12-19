# ORCA Phase 5.1 — Windows Desktop Capture Validation

## Environment Check
- `rustc`: **MISSING**
- `cargo`: **MISSING**
- Visual Studio C++ Build Tools / Windows SDK: **MISSING**
- **Interactive hardware capture validation:** **BLOCKED** locally.

## Static & Source Audit of `companion/src-tauri/src/capture_window.rs`
| Check | Status | Details |
| --- | --- | --- |
| Single-HWND capture only (`D1`) | **VERIFIED** (static + T5 allow-list) | Uses `IGraphicsCaptureItemInterop::CreateForWindow(hwnd)` only; `T5` bans monitor/display APIs and restricts capture imports strictly to `capture_window.rs`. |
| Minimized-window guard | **IMPLEMENTED BUT NOT VERIFIED** | `IsIconic(hwnd)` fails closed with `WINDOW_MINIMIZED`. |
| D3D11 resource teardown | **IMPLEMENTED BUT NOT VERIFIED** | `WgcGuard` RAII `Drop` calls `session.Close()` + `frame_pool.Close()`. |
| `MapGuard` RAII `Unmap` | **IMPLEMENTED BUT NOT VERIFIED** | Added in Phase 5 so `ctx.Unmap()` executes even on error/panic. |
| Buffer overflow & `RowPitch` safety | **IMPLEMENTED BUT NOT VERIFIED** | Uses `checked_mul` for `row_bytes`, `total_bytes`, `row_offset`; enforces `0 < total_bytes <= 64 MiB` and `pitch >= row_bytes`. |
| Memory zeroization (`D3`) & zero temp files | **VERIFIED** (static) | `Zeroizing<Vec<u8>>` dropped before indicator transitions off; zero `std::fs` writes. |
| Explicit consent (`C2`) & revocation (`T1`) | **VERIFIED** (CI unit tests in `50486195587`) | `gesture.rs` native one-time 256-bit tokens; `#[serde(deny_unknown_fields)]` rejects renderer booleans. |
| Interactive Notepad & Excel capture (100% & 150% DPI, background decoy window, OCR pack check, repeated teardown) | **BLOCKED** | Requires local Rust + VS C++ Build Tools + Windows SDK and interactive desktop session. |
| macOS ScreenCaptureKit + Apple Vision | **BLOCKED** | No macOS hardware available. |

## Required Local Hardware Command (Once Rust + MSVC + Windows SDK Installed)
```powershell
cd companion\src-tauri
cargo test --features native-capture-windows -- --ignored test_real_notepad_window_capture --nocapture
```
