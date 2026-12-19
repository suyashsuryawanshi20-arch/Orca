//! D1 / D2 / D3 / C1b: SINGLE ALLOW-LISTED CAPTURE MODULE.
//!
//! T5 CI GREP GATE ALLOW-LIST:
//! This file (`companion/src-tauri/src/capture_window.rs`) is the **ONLY** file in the
//! entire ORCA repository permitted to import OS capture APIs (Windows Graphics Capture,
//! ScreenCaptureKit single-window filters, or local OS OCR APIs).
//!
//! Display-level / monitor-level capture handles are strictly forbidden everywhere,
//! including inside this file.

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}

impl Rect {
    pub fn contains(&self, inner: &Rect) -> bool {
        if self.width <= 0 || self.height <= 0 || inner.width <= 0 || inner.height <= 0 {
            return false;
        }
        inner.x >= self.x
            && inner.y >= self.y
            && (inner.x + inner.width) <= (self.x + self.width)
            && (inner.y + inner.height) <= (self.y + self.height)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WindowMetadata {
    pub window_id: String,
    pub title: String,
    pub app_name: String,
    pub rect: Rect,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Span {
    pub text: String,
    pub char_start: usize,
    pub char_end: usize,
    pub ocr_confidence: Option<f32>,
}

pub trait WindowMetadataAdapter {
    fn list_windows(&self) -> Vec<WindowMetadata>;
}

pub trait WindowCaptureAdapter {
    /// D1: Accepts single window_id (HWND string on Windows) ONLY.
    /// Returns `(captured_bounds, raw_rgba_buffer)` wrapped in `Zeroizing<Vec<u8>>`.
    fn capture_window(&self, window_id: &str) -> Result<(Rect, Zeroizing<Vec<u8>>), String>;
}

pub trait LocalOcrAdapter {
    /// D2: Local in-memory OCR only. Never writes pixels to disk or calls cloud OCR.
    fn recognize_in_memory(
        &self,
        frame: &[u8],
        width: u32,
        height: u32,
    ) -> Result<(String, String, Vec<Span>), String>;
}

pub struct NotWiredAdapters;

impl WindowMetadataAdapter for NotWiredAdapters {
    fn list_windows(&self) -> Vec<WindowMetadata> {
        vec![]
    }
}

impl WindowCaptureAdapter for NotWiredAdapters {
    fn capture_window(&self, _window_id: &str) -> Result<(Rect, Zeroizing<Vec<u8>>), String> {
        Err("NATIVE_BINDING_NOT_WIRED: compile with --features native-capture-windows".into())
    }
}

impl LocalOcrAdapter for NotWiredAdapters {
    fn recognize_in_memory(
        &self,
        _frame: &[u8],
        _width: u32,
        _height: u32,
    ) -> Result<(String, String, Vec<Span>), String> {
        Err("NATIVE_OCR_NOT_WIRED: compile with --features native-capture-windows".into())
    }
}

// ============================================================================
// Windows Graphics Capture (single HWND ONLY) + Windows.Media.Ocr
// ============================================================================

#[cfg(all(target_os = "windows", feature = "native-capture-windows"))]
pub mod windows_native {
    use super::*;
    use windows::core::Interface;
    use windows::Graphics::Capture::{Direct3D11CaptureFramePool, GraphicsCaptureItem};
    use windows::Graphics::DirectX::DirectXPixelFormat;
    use windows::Graphics::Imaging::{BitmapPixelFormat, SoftwareBitmap};
    use windows::Media::Ocr::OcrEngine;
    use windows::Storage::Streams::{DataWriter, InMemoryRandomAccessStream};
    use windows::Win32::Foundation::{HWND, RECT};
    use windows::Win32::Graphics::Direct3D::D3D_DRIVER_TYPE_HARDWARE;
    use windows::Win32::Graphics::Direct3D11::{
        D3D11CreateDevice, ID3D11Device, ID3D11Texture2D, D3D11_CPU_ACCESS_READ,
        D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_MAP_READ, D3D11_MAPPED_SUBRESOURCE,
        D3D11_SDK_VERSION, D3D11_TEXTURE2D_DESC, D3D11_USAGE_STAGING,
    };
    use windows::Win32::Graphics::Dxgi::IDXGIDevice;
    use windows::Win32::System::WinRT::Direct3D11::CreateDirect3D11DeviceFromDXGIDevice;
    use windows::Win32::System::WinRT::Graphics::Capture::IGraphicsCaptureItemInterop;
    use windows::Win32::UI::WindowsAndMessaging::{GetWindowRect, IsIconic};

    pub struct WindowsGraphicsCaptureAdapter;

    /// RAII teardown guard so WGC session & frame pool are always closed, even on error/timeout.
    struct WgcGuard {
        session: windows::Graphics::Capture::GraphicsCaptureSession,
        pool: Direct3D11CaptureFramePool,
    }

    impl Drop for WgcGuard {
        fn drop(&mut self) {
            let _ = self.session.Close();
            let _ = self.pool.Close();
        }
    }

    pub fn get_window_rect(window_id: &str) -> Result<Rect, String> {
        let raw_hwnd = window_id
            .parse::<isize>()
            .map_err(|_| "INVALID_HWND_FORMAT".to_string())?;
        let hwnd = HWND(raw_hwnd as *mut core::ffi::c_void);
        let mut r = RECT::default();
        unsafe { GetWindowRect(hwnd, &mut r) }.map_err(|e| format!("GET_WINDOW_RECT_FAILED: {e}"))?;
        Ok(Rect {
            x: r.left,
            y: r.top,
            width: r.right - r.left,
            height: r.bottom - r.top,
        })
    }

    impl WindowCaptureAdapter for WindowsGraphicsCaptureAdapter {
        fn capture_window(&self, window_id: &str) -> Result<(Rect, Zeroizing<Vec<u8>>), String> {
            let raw_hwnd = window_id
                .parse::<isize>()
                .map_err(|_| "INVALID_HWND_FORMAT".to_string())?;
            let hwnd = HWND(raw_hwnd as *mut core::ffi::c_void);
            // Fail closed on minimized windows (otherwise WGC may capture a tiny iconic stub).
            if unsafe { IsIconic(hwnd) }.as_bool() {
                return Err("WINDOW_MINIMIZED".into());
            }
            let rect = get_window_rect(window_id)?;

            // Single-HWND capture item ONLY (D1). Never monitor/display APIs.
            let interop: IGraphicsCaptureItemInterop =
                windows::core::factory::<GraphicsCaptureItem, IGraphicsCaptureItemInterop>()
                    .map_err(|e| format!("WGC_FACTORY_FAILED: {e}"))?;
            let item: GraphicsCaptureItem = unsafe { interop.CreateForWindow(hwnd) }
                .map_err(|e| format!("WGC_CREATE_FOR_WINDOW_FAILED: {e}"))?;
            let size = item.Size().map_err(|e| format!("WGC_SIZE_FAILED: {e}"))?;

            let mut d3d_device: Option<ID3D11Device> = None;
            let mut d3d_context = None;
            unsafe {
                D3D11CreateDevice(
                    None,
                    D3D_DRIVER_TYPE_HARDWARE,
                    None,
                    D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                    None,
                    D3D11_SDK_VERSION,
                    Some(&mut d3d_device),
                    None,
                    Some(&mut d3d_context),
                )
            }
            .map_err(|e| format!("D3D11_DEVICE_FAILED: {e}"))?;
            let d3d_device = d3d_device.ok_or("D3D11_DEVICE_NONE")?;
            let d3d_context = d3d_context.ok_or("D3D11_CONTEXT_NONE")?;

            let dxgi_device: IDXGIDevice = d3d_device.cast().map_err(|e| e.to_string())?;
            let winrt_device: windows::Graphics::DirectX::Direct3D11::IDirect3DDevice =
                unsafe { CreateDirect3D11DeviceFromDXGIDevice(&dxgi_device) }
                    .map_err(|e| format!("WINRT_DEVICE_FAILED: {e}"))?
                    .cast()
                    .map_err(|e| e.to_string())?;

            let frame_pool = Direct3D11CaptureFramePool::CreateFreeThreaded(
                &winrt_device,
                DirectXPixelFormat::B8G8R8A8UIntNormalized,
                1,
                size,
            )
            .map_err(|e| format!("WGC_POOL_FAILED: {e}"))?;
            let session = frame_pool
                .CreateCaptureSession(&item)
                .map_err(|e| format!("WGC_SESSION_FAILED: {e}"))?;
            let _wgc_guard = WgcGuard {
                session: session.clone(),
                pool: frame_pool.clone(),
            };
            session
                .StartCapture()
                .map_err(|e| format!("WGC_START_FAILED: {e}"))?;

            // Wait for first frame from this single HWND only.
            let frame = (0..50)
                .find_map(|_| {
                    frame_pool
                        .TryGetNextFrame()
                        .ok()
                        .or_else(|| {
                            std::thread::sleep(std::time::Duration::from_millis(20));
                            None
                        })
                })
                .ok_or("WGC_FRAME_TIMEOUT")?;

            let surface = frame.Surface().map_err(|e| e.to_string())?;
            let content_size = frame.ContentSize().map_err(|e| e.to_string())?;
            let access: windows::Win32::System::WinRT::Direct3D11::IDirect3DDxgiInterfaceAccess =
                surface.cast().map_err(|e| e.to_string())?;
            let src_tex: ID3D11Texture2D =
                unsafe { access.GetInterface() }.map_err(|e| e.to_string())?;

            let mut desc = D3D11_TEXTURE2D_DESC::default();
            unsafe { src_tex.GetDesc(&mut desc) };
            desc.Usage = D3D11_USAGE_STAGING;
            desc.BindFlags = 0;
            desc.CPUAccessFlags = D3D11_CPU_ACCESS_READ.0 as u32;
            desc.MiscFlags = 0;

            let mut staging: Option<ID3D11Texture2D> = None;
            unsafe { d3d_device.CreateTexture2D(&desc, None, Some(&mut staging)) }
                .map_err(|e| e.to_string())?;
            let staging = staging.ok_or("STAGING_TEXTURE_NONE")?;
            unsafe { d3d_context.CopyResource(&staging, &src_tex) };

            let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
            unsafe { d3d_context.Map(&staging, 0, D3D11_MAP_READ, 0, Some(&mut mapped)) }
                .map_err(|e| e.to_string())?;

            // RAII Unmap guard so the staging texture is always unmapped even on error/panic.
            struct MapGuard<'a> {
                ctx: &'a windows::Win32::Graphics::Direct3D11::ID3D11DeviceContext,
                tex: &'a ID3D11Texture2D,
            }
            impl<'a> Drop for MapGuard<'a> {
                fn drop(&mut self) {
                    unsafe { self.ctx.Unmap(self.tex, 0) };
                }
            }
            let _map_guard = MapGuard {
                ctx: &d3d_context,
                tex: &staging,
            };

            const MAX_FRAME_BYTES: usize = 64 * 1024 * 1024; // 64 MiB cap (DoS defense)
            let width = content_size.Width.max(0) as usize;
            let height = content_size.Height.max(0) as usize;
            let row_bytes = width.checked_mul(4).ok_or("FRAME_SIZE_OVERFLOW")?;
            let total_bytes = row_bytes.checked_mul(height).ok_or("FRAME_SIZE_OVERFLOW")?;
            if total_bytes == 0 || total_bytes > MAX_FRAME_BYTES {
                return Err("FRAME_SIZE_OUT_OF_RANGE".into());
            }
            let pitch = mapped.RowPitch as usize;
            if pitch < row_bytes {
                return Err("INVALID_ROW_PITCH".into());
            }
            let mut pixels = Zeroizing::new(Vec::with_capacity(total_bytes));
            for y in 0..height {
                let row_offset = y.checked_mul(pitch).ok_or("FRAME_PITCH_OVERFLOW")?;
                let row_ptr = unsafe { (mapped.pData as *const u8).add(row_offset) };
                let row_slice = unsafe { std::slice::from_raw_parts(row_ptr, row_bytes) };
                pixels.extend_from_slice(row_slice);
            }
            drop(_map_guard);
            // Explicit drop of `_wgc_guard` closes session & frame pool immediately (also runs on error).
            drop(_wgc_guard);

            let captured = Rect {
                x: rect.x,
                y: rect.y,
                width: content_size.Width,
                height: content_size.Height,
            };
            Ok((captured, pixels))
        }
    }

    pub struct WindowsMediaOcrAdapter;

    impl LocalOcrAdapter for WindowsMediaOcrAdapter {
        fn recognize_in_memory(
            &self,
            frame: &[u8],
            width: u32,
            height: u32,
        ) -> Result<(String, String, Vec<Span>), String> {
            let stream = InMemoryRandomAccessStream::new().map_err(|e| e.to_string())?;
            let writer = DataWriter::CreateDataWriter(&stream).map_err(|e| e.to_string())?;
            writer.WriteBytes(frame).map_err(|e| e.to_string())?;
            let buffer = writer.DetachBuffer().map_err(|e| e.to_string())?;

            let bitmap = SoftwareBitmap::CreateCopyFromBuffer(
                &buffer,
                BitmapPixelFormat::Bgra8,
                width as i32,
                height as i32,
            )
            .map_err(|e| e.to_string())?;

            let engine = OcrEngine::TryCreateFromUserProfileLanguages()
                .map_err(|e| format!("WIN_OCR_ENGINE_FAILED: {e}"))?;
            let result = engine
                .RecognizeAsync(&bitmap)
                .map_err(|e| e.to_string())?
                .get()
                .map_err(|e| format!("WIN_OCR_RECOGNIZE_FAILED: {e}"))?;

            let lines = result.Lines().map_err(|e| e.to_string())?;
            let mut extraction_text = String::new();
            let mut spans = Vec::new();
            for line_idx in 0..lines.Size().map_err(|e| e.to_string())? {
                if line_idx > 0 {
                    extraction_text.push('\n');
                }
                let line = lines.GetAt(line_idx).map_err(|e| e.to_string())?;
                let words = line.Words().map_err(|e| e.to_string())?;
                for w_idx in 0..words.Size().map_err(|e| e.to_string())? {
                    if w_idx > 0 {
                        extraction_text.push(' ');
                    }
                    let word = words.GetAt(w_idx).map_err(|e| e.to_string())?;
                    let text = word.Text().map_err(|e| e.to_string())?.to_string_lossy();
                    let char_start = extraction_text.chars().count();
                    extraction_text.push_str(&text);
                    let char_end = extraction_text.chars().count();
                    spans.push(Span {
                        text,
                        char_start,
                        char_end,
                        // Windows.Media.Ocr does not expose per-word float confidence directly.
                        ocr_confidence: None,
                    });
                }
            }
            Ok(("windows_media_ocr".into(), extraction_text, spans))
        }
    }

    /// Real-window Notepad integration test plan (Phase 1.5b Gate 1).
    /// Requires interactive Windows desktop session + `cargo test --features native-capture-windows -- --ignored`.
    /// Also verify manually when running on Windows:
    /// 1. DPI scaling: test at 100% and 125%/150% display scale (GetWindowRect vs ContentSize).
    /// 2. Minimized/occluded: minimized Notepad must return `WINDOW_MINIMIZED`; occluded window captures only its own HWND.
    /// 3. OCR language packs: confirm explicit error if no Windows OCR language pack is installed.
    /// 4. Teardown: repeated captures & timeouts must close session/frame pool cleanly via `WgcGuard`.
    #[test]
    #[ignore = "requires interactive Windows desktop session with Notepad"]
    fn test_real_notepad_window_capture() {
        let mut child = std::process::Command::new("notepad.exe")
            .spawn()
            .expect("failed to launch notepad.exe");
        std::thread::sleep(std::time::Duration::from_millis(800));

        // Enumerate top-level windows to locate launched Notepad PID's HWND (no capture).
        use windows::Win32::Foundation::LPARAM;
        use windows::Win32::UI::WindowsAndMessaging::{EnumWindows, GetWindowThreadProcessId, IsWindowVisible};

        struct SearchCtx {
            pid: u32,
            found: Option<isize>,
        }
        unsafe extern "system" fn enum_proc(hwnd: HWND, lparam: LPARAM) -> windows::Win32::Foundation::BOOL {
            let ctx = &mut *(lparam.0 as *mut SearchCtx);
            let mut win_pid = 0u32;
            GetWindowThreadProcessId(hwnd, Some(&mut win_pid));
            if win_pid == ctx.pid && IsWindowVisible(hwnd).as_bool() {
                ctx.found = Some(hwnd.0 as isize);
                return windows::Win32::Foundation::BOOL(0);
            }
            windows::Win32::Foundation::BOOL(1)
        }

        let mut ctx = SearchCtx { pid: child.id(), found: None };
        let _ = unsafe { EnumWindows(Some(enum_proc), LPARAM(&mut ctx as *mut _ as isize)) };
        let hwnd_str = ctx.found.expect("Notepad HWND not found").to_string();
        let expected_rect = get_window_rect(&hwnd_str).expect("GetWindowRect failed");

        let adapter = WindowsGraphicsCaptureAdapter;
        let (captured_bounds, raw_buf) = adapter.capture_window(&hwnd_str).expect("capture failed");
        assert_eq!(captured_bounds.width, expected_rect.width);
        assert_eq!(captured_bounds.height, expected_rect.height);
        assert!(!raw_buf.is_empty());

        let _ = child.kill();
    }
}
